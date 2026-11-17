"""
Every Python-implemented capability this pipeline has, exposed as a
LangChain tool an LLM agent can call dynamically — nmap/wget/ffuf/sqlmap
wrappers, knowledge-graph read/write, report generation, and a generic
run_security_tool escape hatch for anything not named below.

This reuses the already-tested parsing/storage logic from
Agents/Recon/network_scan.py (ReconAgent) and Agents/execution.py
(ExecutionAgent) directly — it does NOT re-implement nmap/wget/ffuf/sqlmap
parsing from scratch, it just calls those classes' existing helper
methods outside of their old rigid Step-driven dispatch, so each
capability becomes its own independent, agent-callable action instead of
a fixed step in a hardcoded plan.

Every shell command here auto-installs its own missing CLI dependency via
Agents.docker_cmds.DockerAgent.ensure_tool (apt -> go/GitHub recipe if one
exists -> pip -> npm -> gem -> cargo), so "whatever tool is needed" is
handled on the fly, not just the handful named explicitly in this file.
"""
import asyncio
import base64
import datetime
import json
import os
import re
import uuid
from typing import List, Optional
from urllib.parse import urlparse

from langchain_core.tools import tool

import approval
import engagements
import killswitch
import scope
from log_stream import APPROVAL_MARKER
from Agents.execution import ExecutionAgent, contains_destructive_sql
from Agents.orchestrator import OrchestratorAgent
from Agents.Recon.network_scan import ReconAgent
from Agents.report import ReportAgent
from config import settings

# A short, fixed set of patterns that are refused no matter what —
# independent of scripts/allowlist.json, which only constrains nmap/sqlmap
# flags. This is a baseline sanity net for the generic run_security_tool
# and run_python_script escape hatches, not a full sandbox. The boundary
# after a bare '/' has to tolerate a closing quote/semicolon/etc, not just
# whitespace-or-end-of-string — run_python_script's code is a Python
# source string, so a shelled-out "rm -rf /" is immediately followed by a
# '"' or "'", not a space (verified live: the unquoted-boundary version of
# this pattern missed `os.system("rm -rf /")` entirely).
_DENY_PATTERNS = [
    r"rm\s+-rf\s+/(?:[\s'\";]|$)", r"\bmkfs\b", r"\bdd\s+if=", r":\(\)\s*\{.*:\|:&.*\}\s*;:",
    r"\bshutdown\b", r"\breboot\b", r">\s*/dev/sd", r"\bchmod\s+-R\s+777\s+/(?:[\s'\";]|$)",
    r"\bchown\s+-R\b.*\s+/(?:[\s'\";]|$)", r"\bmount\b", r"\bumount\b",
]


def _is_denied(tool_name: str, args: List[str]) -> bool:
    joined = " ".join([tool_name, *args])
    return any(re.search(p, joined) for p in _DENY_PATTERNS)


def _load_allowlist() -> dict:
    if os.path.exists(settings.ALLOWLIST_PATH):
        try:
            with open(settings.ALLOWLIST_PATH) as f:
                return json.load(f)
        except Exception:
            return {}
    return {}


def _violates_allowlist(allowlist: dict, tool_name: str, args: List[str]) -> Optional[str]:
    rule = allowlist.get(tool_name)
    if not rule:
        return None
    if len(args) > rule.get("max_args", 999):
        return f"too many args ({len(args)} > max {rule['max_args']})"
    allowed = set(rule.get("allowed_flags", []))
    for a in args:
        if a.startswith("-") and a.split("=")[0] not in allowed:
            return f"flag '{a}' is not in scripts/allowlist.json for '{tool_name}'"
    return None


def _target_from_url(url: str) -> str:
    return urlparse(url).hostname or url


# Backstop so an agent can't just use run_python_script / run_security_tool
# to do exactly what exploit_finding/sqli_exploit's approval gate exists to
# prevent — confirmed live: an agent wrote a basket-price-manipulation POST
# and ran it straight through run_python_script, with zero approval, while
# exploit_finding sat unused. Not airtight (a determined script could dodge
# the regex), but it catches the overwhelming majority of real shape:
# state-changing HTTP calls.
_MUTATING_HTTP_RE = re.compile(
    r"\.(post|put|patch|delete)\s*\(|method\s*=\s*['\"](POST|PUT|PATCH|DELETE)['\"]",
    re.IGNORECASE,
)
_URL_HINT_RE = re.compile(r"https?://[^\s'\"]+")
# run_security_tool's `arguments` is a flat list across every CLI tool's
# own flag conventions (nikto -h, gobuster -u, hydra's positional host,
# ...) — too many conventions to parse precisely, so this just flags
# anything in the list that LOOKS like a target (a URL, bare IP, or
# dotted hostname) for a scope check, same "not airtight, real coverage
# for the common case" tradeoff as _looks_like_exploit_attempt.
_TARGET_LIKE_ARG_RE = re.compile(r"^https?://\S+$|^(?:\d{1,3}\.){3}\d{1,3}$|^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")


def _looks_like_exploit_attempt(code: str) -> bool:
    return bool(_MUTATING_HTTP_RE.search(code))


def _url_hint(code: str) -> Optional[str]:
    m = _URL_HINT_RE.search(code)
    return m.group(0) if m else None


def _target_like_arg(arguments: List[str]) -> Optional[str]:
    for a in arguments:
        if _TARGET_LIKE_ARG_RE.match(a) or a.lower() in {"dvwa", "juice-shop", "vulnerable-host"}:
            return a
    return None


# Tool names where ANY invocation is itself an attack (brute force), not
# just detection — unlike sqlmap/commix where only specific flags cross
# the line from "probe" into "actually do something to the target".
_ALWAYS_EXPLOIT_TOOLS = {"hydra", "medusa", "patator", "ncrack"}
_EXPLOIT_FLAG_PATTERNS = {
    "sqlmap": re.compile(r"--dump|--os-shell|--os-cmd|--os-pwn|--sql-shell|--file-write|--file-read", re.IGNORECASE),
    "commix": re.compile(r"os-cmd|--shell", re.IGNORECASE),
}


def _security_tool_needs_approval(tool_name: str, arguments: List[str]) -> bool:
    name = tool_name.lower()
    if name in _ALWAYS_EXPLOIT_TOOLS:
        return True
    pattern = _EXPLOIT_FLAG_PATTERNS.get(name)
    return bool(pattern and pattern.search(" ".join(arguments)))


# Confirmed live: an agent called store_finding with vuln_type='none' and
# evidence='No SQL injection confirmed on this URL' — using the vulnerability
# tool as "I tested this and found nothing" bookkeeping, which then showed up
# in the report's "Confirmed, Not Yet Exploited" section as if it were a real
# finding. _NEGATIVE_VULN_TYPES catches the exact literal the agent used;
# _NEGATIVE_EVIDENCE_RE is a backstop for the same idea phrased in `evidence`
# instead (e.g. "no vulnerabilities found", "not confirmed").
_NEGATIVE_VULN_TYPES = {"none", "n/a", "na", "nothing", "no vulnerability", "no vulnerabilities", "not found", "no"}
_NEGATIVE_EVIDENCE_RE = re.compile(
    r"no\s+(sql injection|vulnerab\w*|issues?|findings?)\s+(confirmed|found)|not confirmed|nothing found",
    re.IGNORECASE,
)


def _is_negative_result(vuln_type: str, evidence: Optional[str]) -> bool:
    if vuln_type.strip().lower() in _NEGATIVE_VULN_TYPES:
        return True
    return bool(evidence and _NEGATIVE_EVIDENCE_RE.search(evidence))


def build_coded_tools(llm) -> list:
    """Returns the list of coded tools, all sharing one OrchestratorAgent
    (so the Kali container connection/tool-install cache is reused) and
    one Neo4j driver per helper class. Call once per agent build."""
    orchestrator = OrchestratorAgent()
    recon = ReconAgent(target="", llm=llm)
    exec_helper = ExecutionAgent(orchestrator)
    report_agent = ReportAgent(llm)
    allowlist = _load_allowlist()

    async def _run(command: List[str], timeout_override: Optional[int] = None) -> dict:
        # FR06-09/NFR06-01: the kill-switch's "no new command starts" half.
        # Checked here, not in each tool, so every shell invocation in the
        # whole file is covered by one choke point instead of N copies of
        # the same check.
        if killswitch.is_active():
            return {"docker_result": "", "error": "Kill-switch is active — refusing to start a new command."}
        state = {"command": command}
        if timeout_override:
            state["timeout_override"] = timeout_override
        return await orchestrator.execute_command(state)

    def _write_history(technique: str, target: str, command: List[str], result: str) -> None:
        """Restores History/*.json — Agents/report.py's _load_history still
        reads this exact {technique, target, command, result} shape (one
        file per shell command) to populate a report's "Steps Executed"
        section; nothing wrote it anymore after an earlier cleanup pass
        trimmed the old code that used to, without noticing report.py
        still depended on the side effect."""
        try:
            os.makedirs(settings.HISTORY_DIR, exist_ok=True)
            ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S_%f")
            safe_target = re.sub(r"[^a-zA-Z0-9_.-]", "_", target or "unknown")
            path = f"{settings.HISTORY_DIR}/{technique}_{safe_target}_{ts}.json"
            with open(path, "w") as f:
                json.dump({"technique": technique, "target": target, "command": command,
                           "result": (result or "")[:2000]}, f, indent=2, default=str)
        except Exception as e:
            print(f"[History] write failed: {e}")

    def _write_blocked(tool_name: str, target: str, reason: str) -> None:
        """FR08-02: 'all activities blocked through the Safety Gate will
        be documented in an activity log together with reasons why they
        were blocked' — a refusal string returned to the LLM (what every
        allowlist/scope/deny check already did) is not itself a log
        entry, so this is the actual persistence half."""
        _write_history(f"blocked_{tool_name}", target, [], reason)

    async def _request_approval(category: str, vuln_type: str, target_endpoint: str,
                                 parameter: Optional[str] = None, proposed: object = None) -> tuple[bool, dict]:
        """Pauses the live run for operator approval before ANY real
        exploitation attempt (sqli_exploit's --dump-all, or
        exploit_finding) — enforced here inside the shared helper, not
        left to the agent's discipline, so it can't be skipped. Prints a
        marker server/routers/graph.py's stdout tee recognizes and turns
        into an SSE "approval_request" event; blocks until the frontend
        posts back to /api/graph/approve, or times out (denied) so a run
        never hangs forever waiting on a client that's gone.

        `proposed` is the actual script/flags/args being proposed (not
        just the category/endpoint description) — FR06-08's "modify"
        option is meaningless without the operator being able to SEE
        what they'd be editing, not just blindly replace it.

        Returns (approved, modified_params) — FR06-08: the operator can
        approve with an edited parameter (e.g. exploit_finding's `code`)
        instead of only ever approving the agent's original one verbatim.
        modified_params is {} when nothing was changed; callers apply it
        with modified_params.get(key, original_value)."""
        req_id, fut = approval.create_request({
            "category": category, "vuln_type": vuln_type,
            "target_endpoint": target_endpoint, "parameter": parameter, "proposed": proposed,
        })
        print(APPROVAL_MARKER + json.dumps({
            "req_id": req_id, "category": category, "vuln_type": vuln_type,
            "target_endpoint": target_endpoint, "parameter": parameter, "proposed": proposed,
        }, default=str))
        try:
            decision = await asyncio.wait_for(fut, timeout=settings.APPROVAL_TIMEOUT_SECONDS)
            approved, modified = decision["approved"], decision["modified_params"]
            log_decision = "approved" if approved else "denied"
        except asyncio.TimeoutError:
            approval.resolve(req_id, False)
            approved, modified, log_decision = False, {}, "denied (timed out)"
        # FR08-03: every approval/rejection decision gets a log entry.
        # "operator identifier" is a placeholder until FR01 auth exists —
        # there's no logged-in user to attribute this to yet.
        if modified:
            log_decision += f" with modified params: {modified}"
        _write_history(
            "approval_decision", target_endpoint,
            [category, vuln_type],
            f"{log_decision} by operator (req_id={req_id}, parameter={parameter})",
        )
        return approved, modified

    def _scope_check(tool_name: str, target_or_url: str) -> Optional[str]:
        """FR06-01/02: evaluate every proposed action's target against the
        engagement's allowed scope before permitting it to run, and log
        the reason when one is blocked (FR08-02)."""
        violation = scope.scope_violation(target_or_url)
        if violation:
            _write_blocked(tool_name, target_or_url, violation)
            return f"Refused: {violation}."
        return None

    def _module_check(module: str, tool_name: str, target: str) -> Optional[str]:
        """FR02-04/06: only run a module the active engagement actually
        has enabled — "specify which testing modules are enabled... from
        the available options of port scanning and SQL injection"."""
        if engagements.module_enabled(module):
            return None
        reason = f"module '{module}' is not enabled for the active engagement"
        _write_blocked(tool_name, target, reason)
        return f"Refused: {reason}."

    async def _exec_python_in_kali(code: str, timeout: Optional[int] = None) -> str:
        """Shared by run_python_script and exploit_finding: write `code`
        into Kali and run it with python3, returning raw stdout. Wrapped
        so a script that raises still returns whatever it already
        printed plus the traceback, instead of losing stdout to a
        non-zero exit (CommandFailed only carries stderr, not stdout —
        see docker_cmds.py) and always exits 0 so run_in_kali's happy
        path (which only returns stdout) actually gets the output."""
        await _ensure_python_sandbox_ready()
        wrapped = (
            "import sys, traceback\n"
            f"_code = {code!r}\n"
            "try:\n"
            "    exec(compile(_code, '<agent_script>', 'exec'), {'__name__': '__main__'})\n"
            "except BaseException:\n"
            "    traceback.print_exc(file=sys.stdout)\n"
        )
        script_path = f"/tmp/agent_script_{uuid.uuid4().hex[:8]}.py"
        encoded = base64.b64encode(wrapped.encode()).decode()
        shell = (
            f"echo {encoded} | base64 -d > {script_path} && "
            f"python3 {script_path}; rc=$?; rm -f {script_path}; exit $rc"
        )
        result = await _run(["bash", "-c", shell], timeout_override=timeout or settings.TOOL_TIMEOUT_PYTHON_SCRIPT)
        raw = result.get("docker_result", "") or ""
        if result.get("error") and not raw:
            return f"Script failed: {result['error']}"
        return raw if raw else "(no output)"

    @tool
    async def nmap_scan(target: str, flags: Optional[List[str]] = None, udp: bool = False) -> str:
        """Run nmap against `target` (a hostname or IP reachable from
        inside the Kali container, e.g. 'juice-shop', 'dvwa', or a raw
        IP) and store discovered hosts/ports/services (plus a best-
        effort raw service banner per open port) in the knowledge graph.
        `flags` is yours to choose based on what you need right now —
        e.g. ["-sV","-F"] for a quick look at common ports first,
        ["-p-","-sV"] for a full port sweep, ["-sV","-sC"] to run nmap's
        default scripts for extra service detail. Defaults to a full
        TCP service sweep (-p- -sV) if you don't pass anything.

        `udp=True` (FR03-02) is the deliberate way to ask for a UDP scan
        — don't just hope `flags=["-sU",...]` gets remembered. When set,
        a UDP sweep actually runs (defaulting to the top 100 UDP ports
        if you didn't pass your own `flags`, since a full 65535-port UDP
        sweep is dramatically slower than TCP and can run for tens of
        minutes) and gets a longer timeout budget. Checked against
        scripts/allowlist.json. Returns a text summary including a
        suggested base URL for any web service found."""
        scope_refusal = _scope_check("nmap_scan", target)
        if scope_refusal:
            return scope_refusal
        module_refusal = _module_check("port_scanning", "nmap_scan", target)
        if module_refusal:
            return module_refusal
        recon.target = target
        if udp:
            chosen = flags if flags else ["-sU", "-sV", "--top-ports", "100"]
            if "-sU" not in chosen:
                chosen = ["-sU", *chosen]
        else:
            chosen = flags if flags else ["-p-", "-sV"]
        violation = _violates_allowlist(allowlist, "nmap", chosen)
        if violation:
            _write_blocked("nmap_scan", target, violation)
            return f"Refused: {violation}."
        if _is_denied("nmap", chosen):
            _write_blocked("nmap_scan", target, "flags matched a destructive-command pattern")
            return "Refused: flags match a destructive-command pattern."
        command = ["nmap", *chosen, "-oX", "-", target]
        # UDP needs more runway than the default timeout even with
        # --top-ports — ICMP rate-limiting alone can stretch this well
        # past a quick TCP sweep's budget.
        result = await _run(command, timeout_override=max(settings.TOOL_TIMEOUT_DEFAULT, 600) if udp else None)
        _write_history("nmap", target, command, result.get("docker_result") or result.get("error") or "")
        if result.get("error") and not (result.get("docker_result") or "").strip().startswith("<?xml"):
            return f"nmap failed: {result['error']}"
        xml = result.get("docker_result", "") or ""
        try:
            hosts = recon._parse_nmap_xml(xml)
        except Exception as e:
            return f"nmap ran but its output couldn't be parsed: {e}"
        await recon._store_hosts(hosts)

        lines = [f"Scan of {target}:"]
        suggested = None
        for h in hosts:
            lines.append(f"host {h.ip} status={h.status}")
            for p in h.ports:
                lines.append(
                    f"  port {p.portid}/{p.protocol} {p.service_name} {p.product or ''} {p.version or ''}".rstrip()
                )
                if not suggested and (p.service_name in ("http", "https") or p.portid in settings.WEB_PORT_HINTS):
                    suggested = f"http://{target}:{p.portid}"
        lines.append(f"Suggested base URL for web tools: {suggested}" if suggested else "No web service detected.")
        return "\n".join(lines)

    @tool
    async def spider_site(base_url: str, target: str, depth: int = 2) -> str:
        """Recursively crawl `base_url` (e.g. 'http://juice-shop:3000')
        with wget to discover static pages/assets, then grep the
        downloaded JS/HTML for '/api/...' and '/rest/...' endpoint
        strings — this catches a single-page-app's real API surface that
        a static crawler never sees as a followable link. `depth` is
        wget's recursion depth (-l) — raise it if a shallow crawl isn't
        finding much and the site looks deeper than that, lower it if
        you just want a quick first pass. Stores discovered paths in the
        knowledge graph under `target`."""
        scope_refusal = _scope_check("spider_site", base_url)
        if scope_refusal:
            return scope_refusal
        depth = max(1, min(depth, 6))
        out_dir = exec_helper._spider_out_dir(target)
        command = ["bash", "-c", f"wget -r -l {depth} --no-parent -nv -P {out_dir} {base_url} 2>&1"]
        result = await _run(command)
        raw = result.get("docker_result", "") or ""
        _write_history("spidering", target, command, raw)
        paths = exec_helper.parse_wget_spider_output(raw, base=base_url)
        if paths:
            await exec_helper._store_spidered_paths(target, paths)
        api_paths = await exec_helper._extract_api_paths({}, out_dir)
        if api_paths:
            await exec_helper._store_spidered_paths(target, api_paths)
        all_paths = (paths or []) + (api_paths or [])
        if not all_paths:
            return f"No paths discovered (wget output tail: {raw[-300:]!r})"
        sample = ", ".join(p["path"] for p in all_paths[:20])
        return f"Discovered {len(all_paths)} path(s)/endpoint(s). Sample: {sample}"

    @tool
    async def directory_discovery(
        base_url: str, target: str,
        wordlist: str = "/usr/share/wordlists/dirb/common.txt",
        extensions: Optional[str] = None,
    ) -> str:
        """Brute-force hidden paths/files on `base_url` with ffuf (admin
        panels, backups, config files, etc. that aren't linked
        anywhere). `wordlist` defaults to a small, fast list
        (dirb/common.txt) — switch to '/usr/share/wordlists/dirb/big.txt'
        for a much larger/slower sweep if the quick pass looks promising
        or finds too little, or point at any other wordlist path you
        know exists in the container. `extensions` is an optional
        comma-separated list ffuf appends per word, e.g. 'php,bak,old' to
        hunt for backup/source files. Stores discovered paths in the
        knowledge graph under `target` and returns a count plus a
        sample."""
        scope_refusal = _scope_check("directory_discovery", base_url)
        if scope_refusal:
            return scope_refusal
        if not wordlist.startswith("/usr/share/wordlists/"):
            return "Refused: wordlist must be a path under /usr/share/wordlists/."
        safe = re.sub(r"[^a-zA-Z0-9_.-]", "_", target)
        out_file = f"/root/output/ffuf_{safe}.json"
        cmd = ["ffuf", "-u", f"{base_url}/FUZZ", "-w", wordlist, "-o", out_file, "-of", "json"]
        if extensions:
            cmd += ["-e", extensions]
        result = await _run(cmd)
        raw = result.get("docker_result", "") or ""
        _write_history("directorydiscovery", target, cmd, raw)
        findings = exec_helper.parse_ffuf_terminal_output(raw)
        if not findings:
            return "ffuf found nothing (or the command failed)."
        await exec_helper._store_directorydiscovery(target, findings)
        sample = ", ".join(f["path"] for f in findings[:20])
        return f"ffuf discovered {len(findings)} path(s). Sample: {sample}"

    @tool
    async def sqli_scan(
        url: str, level: int = 3, risk: int = 2,
        extra_flags: Optional[List[str]] = None, post_data: Optional[str] = None,
    ) -> str:
        """Run sqlmap against `url` (include the exact query string to
        test, e.g. 'http://juice-shop:3000/rest/products/search?q=test')
        to check for SQL injection. This only tests/confirms — it does
        NOT extract data. `level` (1-5) and `risk` (1-3) control how hard
        sqlmap looks — raise them if a quick pass finds nothing but you
        still suspect injection (higher risk tries more intrusive/slower
        payloads); lower them for a faster first pass. `extra_flags` lets
        you add things like ["--technique=BEUST"] or ["--dbms=mysql"] if
        you already have a hunch — checked against
        scripts/allowlist.json. `post_data` tests a POST body instead of
        (or alongside) the URL's own query string — pass the exact body
        sqlmap should send and mark injection points with `*`, e.g.
        'username=admin&password=*' to test the password field; sqlmap
        tests every parameter in the body if you don't mark one. If it
        reports VULNERABLE, call sqli_exploit on the same url/post_data
        next if you want to extract data."""
        scope_refusal = _scope_check("sqli_scan", url)
        if scope_refusal:
            return scope_refusal
        module_refusal = _module_check("sql_injection", "sqli_scan", url)
        if module_refusal:
            return module_refusal
        level = max(1, min(level, 5))
        risk = max(1, min(risk, 3))
        extra = extra_flags or []
        target = _target_from_url(url)
        violation = _violates_allowlist(allowlist, "sqlmap", extra)
        if violation:
            _write_blocked("sqli_scan", target, violation)
            return f"Refused: {violation}."
        if _is_denied("sqlmap", extra):
            _write_blocked("sqli_scan", target, "extra_flags matched a destructive-command pattern")
            return "Refused: extra_flags match a destructive-command pattern."
        # FR04-08: scripts/allowlist.json only keeps destructive FLAG
        # NAMES out of extra_flags — this catches a destructive keyword
        # smuggled in through an allowed flag's VALUE instead.
        if any(contains_destructive_sql(f) for f in extra):
            _write_blocked("sqli_scan", target, "extra_flags contain a destructive SQL keyword")
            return "Refused: extra_flags contain a destructive SQL keyword."
        if post_data and contains_destructive_sql(post_data):
            _write_blocked("sqli_scan", target, "post_data contains a destructive SQL keyword")
            return "Refused: post_data contains a destructive SQL keyword."
        command = [
            "sqlmap", "-u", url, "--batch", f"--level={level}", f"--risk={risk}",
            "--output-dir=/root/output/sqlmap", "--random-agent",
            *(["--data", post_data] if post_data else []), *extra,
        ]
        result = await _run(command)
        raw = result.get("docker_result", "") or ""
        _write_history("sqli", target, command, raw)
        findings = exec_helper.parse_sqlmap_output(raw)
        if findings:
            await exec_helper._store_sqli_findings(target, findings)
            details = "; ".join(f"{f['parameter']} ({f['type']}, dbms={f['dbms']})" for f in findings)
            # FR04-03: independent corroboration via a hand-crafted
            # payload pair, no sqlmap involved — a False/inconclusive
            # result here does NOT retract sqlmap's own confirmation.
            poc = await exec_helper.run_custom_sqli_poc({}, url, findings[0]["parameter"])
            return (f"VULNERABLE: {details}. Custom PoC check: {poc['detail']} "
                    f"Call sqli_exploit('{url}') to attempt data extraction.")
        tail = raw[-800:] if raw else "(no output)"
        return f"No SQL injection confirmed on this URL.\nsqlmap tail:\n{tail}"

    @tool
    async def sqli_exploit(
        url: str, extra_flags: Optional[List[str]] = None, post_data: Optional[str] = None,
    ) -> str:
        """After sqli_scan has confirmed SQL injection on `url` (or on
        `url`+`post_data` for a POST-body injection point), call this
        to actually extract data via sqlmap --dump-all. This PAUSES the
        run for live operator approval first — real data extraction
        against the target doesn't happen without a yes, no matter what
        you pass here. `extra_flags` lets you steer it if the plain
        attempt times out or struggles — e.g. ["--technique=B"] to force
        the specific technique sqli_scan found instead of re-testing all
        of them, or ["--threads=5"] to speed up a big dump — checked
        against scripts/allowlist.json. If the confirmed finding was in
        a POST body, pass the exact same `post_data` you gave sqli_scan.
        Updates the stored finding's `exploited` flag based on whether
        real rows were dumped. Can take a few minutes."""
        scope_refusal = _scope_check("sqli_exploit", url)
        if scope_refusal:
            return scope_refusal
        module_refusal = _module_check("sql_injection", "sqli_exploit", url)
        if module_refusal:
            return module_refusal
        extra = extra_flags or []
        target = _target_from_url(url)
        violation = _violates_allowlist(allowlist, "sqlmap", extra)
        if violation:
            _write_blocked("sqli_exploit", target, violation)
            return f"Refused: {violation}."
        if _is_denied("sqlmap", extra):
            _write_blocked("sqli_exploit", target, "extra_flags matched a destructive-command pattern")
            return "Refused: extra_flags match a destructive-command pattern."
        if any(contains_destructive_sql(f) for f in extra):
            _write_blocked("sqli_exploit", target, "extra_flags contain a destructive SQL keyword")
            return "Refused: extra_flags contain a destructive SQL keyword."
        if post_data and contains_destructive_sql(post_data):
            _write_blocked("sqli_exploit", target, "post_data contains a destructive SQL keyword")
            return "Refused: post_data contains a destructive SQL keyword."
        approved, modified = await _request_approval(
            "SQL Injection", "sqlmap --dump-all", url,
            proposed={"extra_flags": extra, "post_data": post_data} if post_data else {"extra_flags": extra},
        )
        if not approved:
            return "Exploitation denied or timed out by operator — not attempted."
        # FR06-08: the operator may have edited extra_flags before approving
        # — re-check FR04-08 against whatever's actually about to run, not
        # just the agent's original (pre-modify) proposal.
        extra = modified.get("extra_flags", extra)
        if any(contains_destructive_sql(f) for f in extra):
            _write_blocked("sqli_exploit", target, "operator-modified extra_flags contain a destructive SQL keyword")
            return "Refused: the modified extra_flags contain a destructive SQL keyword."
        command = [
            "sqlmap", "-u", url, "--batch", "--dump-all", "--exclude-sysdbs",
            "--output-dir=/root/output/sqlmap", "--random-agent",
            *(["--data", post_data] if post_data else []), *extra,
        ]
        result = await _run(command, timeout_override=settings.TOOL_TIMEOUT_SQLMAP_EXPLOIT)
        raw = result.get("docker_result", "") or ""
        _write_history("sqli_exploit", target, command, raw)
        exploited = exec_helper._check_dump_success(raw)
        try:
            async with exec_helper.driver.session() as session:
                if exploited:
                    # Same ExploitScript/EXPLOITED_VIA schema exploit_finding
                    # uses for every other category — here the "script" is
                    # the exact reproducible sqlmap command line rather than
                    # a Python script, since sqlmap IS the exploit tool for
                    # SQLi (no separate script to write or replay).
                    command_str = " ".join(command)
                    await session.run(
                        """
                        MATCH (h:Host {ip: $target})-[:HAS_VULNERABILITY]->(v:SQLiVulnerability)
                        SET v.exploited = true, v.exploit_script = $cmd
                        MERGE (s:ExploitScript {code: $cmd})
                        SET s.created_at = coalesce(s.created_at, datetime())
                        MERGE (v)-[:EXPLOITED_VIA]->(s)
                        """,
                        target=target, cmd=command_str,
                    )
                else:
                    await session.run(
                        "MATCH (h:Host {ip: $target})-[:HAS_VULNERABILITY]->(v:SQLiVulnerability) "
                        "SET v.exploited = false",
                        target=target,
                    )
        except Exception as e:
            print(f"[Neo4j] exploited-flag update failed: {e}")
        if exploited:
            return f"Exploitation succeeded — data was dumped. Output tail:\n{raw[-1200:]}"
        if result.get("error"):
            return f"Exploitation did not complete: {result['error']}"
        return f"sqlmap ran but no data was confirmed dumped. Output tail:\n{raw[-800:]}"

    @tool
    async def nuclei_scan(target_url: str, severity: Optional[str] = None, tags: Optional[str] = None) -> str:
        """Run nuclei against `target_url` — a huge community template
        library covering misconfigurations, exposed panels/files,
        default credentials, known CVEs, header issues, info disclosure,
        and more in one broad pass. `severity` narrows to
        e.g. 'critical,high' if a full run is too noisy; `tags` narrows
        to specific template categories (e.g. 'exposure,misconfig') if
        you already know what you're looking for. Stores any match as a
        finding in the knowledge graph. Good first broad sweep before
        digging into anything specific by hand."""
        scope_refusal = _scope_check("nuclei_scan", target_url)
        if scope_refusal:
            return scope_refusal
        safe = re.sub(r"[^a-zA-Z0-9_.-]", "_", _target_from_url(target_url))
        out_file = f"/root/output/nuclei_{safe}.jsonl"
        cmd = ["nuclei", "-u", target_url, "-jsonl", "-o", out_file, "-silent"]
        if severity:
            cmd += ["-severity", severity]
        if tags:
            cmd += ["-tags", tags]
        result = await _run(cmd)
        raw = result.get("docker_result", "") or ""
        cat_result = await _run(["cat", out_file])
        raw = (cat_result.get("docker_result") or "") or raw
        target = _target_from_url(target_url)
        _write_history("nuclei", target, cmd, raw)
        findings = exec_helper.parse_nuclei_output(raw)
        if not findings:
            return "nuclei found nothing (or the command failed)."
        for f in findings:
            f["category"] = "Security Misconfiguration"
        await exec_helper._store_generic_finding(target, findings)
        sample = "; ".join(f"{f['vuln_type']} ({f['severity']})" for f in findings[:10])
        return f"nuclei found {len(findings)} match(es). Sample: {sample}"

    @tool
    async def dalfox_scan(target_url: str) -> str:
        """Run dalfox against `target_url` (include a query parameter to
        test, e.g. 'http://juice-shop:3000/rest/products/search?q=test')
        to check for reflected/DOM XSS. Stores any confirmed finding in
        the knowledge graph."""
        scope_refusal = _scope_check("dalfox_scan", target_url)
        if scope_refusal:
            return scope_refusal
        safe = re.sub(r"[^a-zA-Z0-9_.-]", "_", _target_from_url(target_url))
        out_file = f"/root/output/dalfox_{safe}.json"
        cmd = ["dalfox", "url", target_url, "--format", "json", "-o", out_file, "--silence"]
        result = await _run(cmd)
        cat_result = await _run(["cat", out_file])
        raw = cat_result.get("docker_result") or result.get("docker_result") or ""
        target = _target_from_url(target_url)
        _write_history("dalfox", target, cmd, raw)
        findings = exec_helper.parse_dalfox_output(raw)
        if not findings:
            return "dalfox found nothing (or the command failed)."
        for f in findings:
            f["category"] = "XSS"
        await exec_helper._store_generic_finding(target, findings)
        sample = "; ".join(f"param={f.get('parameter')}" for f in findings[:10])
        return f"dalfox confirmed {len(findings)} XSS finding(s). Sample: {sample}"

    @tool
    async def store_finding(
        target: str, category: str, vuln_type: str, target_endpoint: str,
        parameter: Optional[str] = None, evidence: Optional[str] = None,
        severity: str = "medium", exploited: bool = False, source_tool: Optional[str] = None,
    ) -> str:
        """Record a confirmed (or strongly suspected — say so in
        `evidence`) vulnerability that isn't SQL injection (sqli_scan/
        sqli_exploit store their own, don't duplicate here). `category`
        is a short label of your own choosing, e.g. 'XSS', 'IDOR',
        'SSRF', 'CORS', 'Broken Authentication', 'Business Logic',
        'Security Misconfiguration' — there's no fixed list, use
        whatever best describes what you found. Call this the moment
        you confirm something; don't wait until the end. If you're one
        of several agents running concurrently, this is how your
        findings reach the final report.

        Do NOT call this to record that you tested something and found
        nothing (e.g. vuln_type='none', or evidence like 'no SQL
        injection confirmed' / 'scans conducted, no vulnerabilities
        found') — that is not a finding, it will be refused, and it has
        no business being in a report's findings section next to things
        that are actually wrong. There's no separate tool needed to log
        a clean result either; coverage of what was investigated is
        already tracked from the planner's assignment, not from calls
        to this tool. Only call this when something is genuinely wrong.

        `exploited=True` means you actually demonstrated real impact —
        e.g. you genuinely read another user's private data for an
        IDOR, actually forced/hijacked a session for a fixation bug,
        actually triggered the SSRF against an internal target — NOT
        just that the bug exists. Confirming a bug exists is NOT the
        same as exploiting it; leave `exploited` as the default `False`
        for a plain confirmation. To go from "confirmed" to "exploited"
        with real proof, call `exploit_finding` with the same category/
        vuln_type/target_endpoint/parameter — it handles getting
        operator approval, running your exploit script, and updating
        this flag + saving the script as reproducible proof once it
        actually works. Don't set `exploited=True` here yourself without
        having gone through that."""
        scope_refusal = _scope_check("store_finding", target)
        if scope_refusal:
            return scope_refusal
        if _is_negative_result(vuln_type, evidence):
            return (f"Refused: '{vuln_type}' / '{evidence}' reads as a negative result, not a "
                     "finding — store_finding is only for something that's genuinely wrong. "
                     "Nothing was stored; no action needed if there really is nothing here.")
        finding = {
            "category": category, "vuln_type": vuln_type, "target_endpoint": target_endpoint,
            "parameter": parameter, "evidence": (evidence or "")[:1000],
            "severity": severity, "exploited": exploited, "source_tool": source_tool,
        }
        await exec_helper._store_generic_finding(target, [finding])
        return f"Finding stored: {category} — {vuln_type} on {target_endpoint}"

    @tool
    async def exploit_finding(
        target: str, category: str, vuln_type: str, target_endpoint: str,
        parameter: Optional[str] = None, code: str = "",
    ) -> str:
        """Attempt REAL exploitation of a finding you already confirmed
        (via store_finding) — not just detection. `target`/`category`/
        `vuln_type`/`target_endpoint`/`parameter` must match an existing
        finding exactly (same values you used in store_finding) so this
        can find it. Write `code` the same way you would for
        run_python_script: a script that actually demonstrates impact
        (reads the other user's data for an IDOR, actually forces/
        hijacks a session for a fixation bug, actually reaches an
        internal target for an SSRF, etc.) — not SQL injection, use
        sqli_exploit for that.

        This ALWAYS pauses for live operator approval first, every time
        — you cannot skip or bypass that, and it applies again even on
        a repeat call. If this exact finding was already exploited
        successfully before, your `code` is ignored and the proven
        script is replayed instead — don't bother rewriting it, just
        call this again with the same identifying arguments and the
        system reuses what already worked."""
        scope_refusal = _scope_check("exploit_finding", target)
        if scope_refusal:
            return scope_refusal
        match_params = {
            "target": target, "category": category, "vuln_type": vuln_type,
            "target_endpoint": target_endpoint, "parameter": parameter,
        }
        saved_script = None
        try:
            async with exec_helper.driver.session() as session:
                res = await session.run(
                    """
                    MATCH (h:Host {ip: $target})-[:HAS_VULNERABILITY]->(v:Vulnerability)
                    WHERE v.category = $category AND v.vuln_type = $vuln_type
                      AND v.target_endpoint = $target_endpoint
                      AND coalesce(v.parameter, '') = coalesce($parameter, '')
                    RETURN v.exploit_script AS script
                    """,
                    match_params,
                )
                record = await res.single()
                if record:
                    saved_script = record["script"]
        except Exception as e:
            print(f"[Neo4j] exploit_finding lookup failed: {e}")

        replaying = bool(saved_script)
        run_code = saved_script if replaying else code
        if not run_code:
            return ("No code provided and no saved exploit script exists for this finding yet — "
                    "write a script that demonstrates real impact and try again.")

        approved, modified = await _request_approval(
            category, vuln_type, target_endpoint, parameter, proposed={"code": run_code}
        )
        if not approved:
            return "Exploitation denied or timed out by operator — not attempted."
        # FR06-08: an edited script here REPLACES run_code entirely — if it
        # succeeds, this edited version (not the agent's original) is what
        # gets saved as proof below, since it's what actually ran.
        run_code = modified.get("code", run_code)

        raw = await _exec_python_in_kali(run_code, timeout=settings.TOOL_TIMEOUT_PYTHON_SCRIPT)
        _write_history("exploit_finding", target, ["python3", "<exploit_script>"], raw)
        succeeded = "Traceback (most recent call last):" not in raw

        if succeeded and not replaying:
            try:
                async with exec_helper.driver.session() as session:
                    await session.run(
                        """
                        MATCH (h:Host {ip: $target})-[:HAS_VULNERABILITY]->(v:Vulnerability)
                        WHERE v.category = $category AND v.vuln_type = $vuln_type
                          AND v.target_endpoint = $target_endpoint
                          AND coalesce(v.parameter, '') = coalesce($parameter, '')
                        SET v.exploited = true, v.exploit_script = $code
                        MERGE (s:ExploitScript {code: $code})
                        SET s.created_at = coalesce(s.created_at, datetime())
                        MERGE (v)-[:EXPLOITED_VIA]->(s)
                        WITH h
                        OPTIONAL MATCH (h)-[:HAS_PATH]->(p:DiscoveredPath {path: $target_endpoint})
                        OPTIONAL MATCH (h)-[:HAS_VULNERABILITY]->(v2:Vulnerability)
                        WHERE v2.category = $category AND v2.vuln_type = $vuln_type
                          AND v2.target_endpoint = $target_endpoint
                        FOREACH (_ IN CASE WHEN p IS NOT NULL AND v2 IS NOT NULL THEN [1] ELSE [] END |
                            MERGE (p)-[:LED_TO]->(v2)
                        )
                        """,
                        {**match_params, "code": run_code},
                    )
            except Exception as e:
                print(f"[Neo4j] exploit_finding save failed: {e}")
            return f"Exploitation succeeded — real impact demonstrated. Script saved as proof. Output:\n{raw[-1500:]}"
        if succeeded and replaying:
            return f"Replayed the proven exploit script — succeeded again. Output:\n{raw[-1500:]}"
        return f"Script ran but raised an error — exploitation not confirmed. Output:\n{raw[-1500:]}"

    @tool
    async def query_knowledge_graph(target: str) -> str:
        """Return everything currently known about `target` from the
        knowledge graph: open ports/services, discovered paths, and any
        confirmed vulnerabilities. Check this before repeating work or
        guessing — especially useful if you're continuing after a pause."""
        hosts = await report_agent._fetch_hosts(target)
        paths = await report_agent._fetch_paths(target)
        vulns = await report_agent._fetch_vulnerabilities(target)
        return json.dumps({
            "hosts": hosts,
            "discovered_path_count": len(paths),
            "discovered_paths_sample": paths[:30],
            "vulnerabilities": vulns,
        }, indent=2, default=str)

    @tool
    async def generate_report(target: str) -> str:
        """Write the final pentest report for `target`, aggregating
        everything stored in the knowledge graph plus run history into
        Markdown + JSON. Call this exactly once, as your LAST action,
        once you're done investigating — it's how results reach the
        user."""
        result = await report_agent.run({"target": target, "message": None, "error": None})
        return f"Report written to {result['report_path']}"

    _python_sandbox_ready = {"done": False}

    async def _ensure_python_sandbox_ready():
        """python3 is already in the kali image; `requests` isn't —
        install it once (lazily, on first use) rather than on every call."""
        if _python_sandbox_ready["done"]:
            return
        dagent = orchestrator.docker_agent
        try:
            await dagent.run_in_kali(["python3", "-c", "import requests"], timeout=15)
        except Exception:
            if not await dagent.is_tool_installed("pip3"):
                await dagent._try_apt("python3-pip", "pip3")
            await dagent.run_in_kali(
                ["pip3", "install", "--break-system-packages", "--quiet", "requests"],
                timeout=settings.TOOL_TIMEOUT_INSTALL,
            )
        _python_sandbox_ready["done"] = True

    @tool
    async def run_python_script(code: str) -> str:
        """Write and run an arbitrary Python script inside the Kali
        container, with network access to every lab target (juice-shop,
        dvwa, vulnerable-host, etc.) by hostname. This is your fallback
        for when the named tools above don't fit, or would do more than
        you actually need and cost more time than a few targeted
        requests would — a custom HTTP probe with `requests`, a one-off
        payload, response-parsing logic, combining data you already
        pulled from query_knowledge_graph, anything a heavyweight CLI
        scan is overkill for. The standard library and `requests` are
        available. print() whatever you want to see back — stdout (last
        4000 chars, including any traceback) is returned. This has a
        short timeout budget (a couple of minutes) for a handful of
        requests — use the dedicated scan tools above for anything
        genuinely long-running.

        Do NOT use this to attempt real exploitation — actually
        demonstrating impact (reading another user's private data,
        modifying state, bypassing auth, forcing/hijacking a session,
        reaching an internal SSRF target, etc.). Use `exploit_finding`
        for that instead: it pauses for live operator approval and saves
        the script as reusable proof once it works, neither of which
        happens here. As a backstop, if this script performs a state-
        changing HTTP call (POST/PUT/PATCH/DELETE) anyway, it will pause
        for that same operator approval before running — so don't rely
        on this tool to skip the approval step, it can't."""
        if _is_denied("python3", [code]):
            return "Refused: script matches a destructive-command pattern."
        # Best-effort scope check — same limits as the exploit-attempt
        # heuristic above: a URL mentioned in the script gets checked,
        # but arbitrary code can construct one at runtime in ways this
        # can't see. Not airtight, still real coverage for the common case.
        url_hint = _url_hint(code)
        if url_hint:
            scope_refusal = _scope_check("run_python_script", url_hint)
            if scope_refusal:
                return scope_refusal
        if _looks_like_exploit_attempt(code):
            approved, modified = await _request_approval(
                "ad-hoc script", "run_python_script (state-changing request)",
                _url_hint(code) or "unknown", proposed={"code": code},
            )
            if not approved:
                return ("This script performs a state-changing HTTP request — denied or timed out "
                        "by the operator, not run. Use exploit_finding to attempt exploitation "
                        "properly; it saves the script as reusable proof once it works.")
            code = modified.get("code", code)  # FR06-08: operator may have edited it
        raw = await _exec_python_in_kali(code)
        _write_history("python_script", "unknown", ["python3", "<inline>"], raw)
        return raw[-4000:] if raw else "(no output)"

    @tool
    async def run_security_tool(tool_name: str, arguments: List[str]) -> str:
        """Run any CLI security tool inside the Kali container that isn't
        already covered by a dedicated tool above (e.g. 'nikto',
        'whatweb', 'hydra', 'commix', 'gobuster'...). `tool_name` is the
        binary name; `arguments` is the list of command-line arguments,
        each flag/value as its own list item (no shell string). The tool
        is installed automatically (apt, then go/pip/npm/gem/cargo as
        needed) if it isn't already present. nmap/sqlmap flags are
        checked against scripts/allowlist.json; a short list of
        destructive command patterns is always refused. Returns raw
        stdout/stderr (last 4000 chars).

        Prefer `sqli_exploit`/`exploit_finding` over calling this
        directly for real exploitation — they handle live operator
        approval and save proof. As a backstop, invocations that
        themselves ARE an attack (hydra/medusa/patator/ncrack — any
        brute-force attempt; sqlmap with --dump/--os-shell/--os-cmd;
        commix with a command-exec flag) pause for that same approval
        here too, so this can't be used to skip it."""
        if _is_denied(tool_name, arguments):
            return f"Refused: '{tool_name} {' '.join(arguments)}' matches a destructive-command pattern."
        target_like = _target_like_arg(arguments)
        if target_like:
            scope_refusal = _scope_check(f"run_security_tool:{tool_name}", target_like)
            if scope_refusal:
                return scope_refusal
        violation = _violates_allowlist(allowlist, tool_name, arguments)
        if violation:
            _write_blocked(f"run_security_tool:{tool_name}", target_like or "unknown", violation)
            return f"Refused: {violation}."
        if _security_tool_needs_approval(tool_name, arguments):
            approved, modified = await _request_approval(
                "ad-hoc tool", f"run_security_tool: {tool_name}",
                " ".join(arguments) or tool_name, proposed={"arguments": arguments},
            )
            if not approved:
                return (f"'{tool_name}' with these arguments is itself an exploitation attempt — "
                        "denied or timed out by the operator, not run.")
            arguments = modified.get("arguments", arguments)  # FR06-08
        command = [tool_name, *arguments]
        result = await _run(command)
        raw = result.get("docker_result", "") or ""
        _write_history("security_tool", "unknown", command, raw or result.get("error") or "")
        if result.get("error") and not result.get("docker_result"):
            return f"'{tool_name}' failed: {result['error']}"
        return raw[-4000:] if raw else "(no output)"

    return [
        nmap_scan,
        spider_site,
        directory_discovery,
        sqli_scan,
        sqli_exploit,
        nuclei_scan,
        dalfox_scan,
        store_finding,
        exploit_finding,
        query_knowledge_graph,
        generate_report,
        run_security_tool,
        run_python_script,
    ]
