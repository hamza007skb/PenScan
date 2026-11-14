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
import base64
import json
import os
import re
import uuid
from typing import List, Optional
from urllib.parse import urlparse

from langchain_core.tools import tool

from Agents.execution import ExecutionAgent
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
        state = {"command": command}
        if timeout_override:
            state["timeout_override"] = timeout_override
        return await orchestrator.execute_command(state)

    @tool
    async def nmap_scan(target: str, flags: Optional[List[str]] = None) -> str:
        """Run nmap against `target` (a hostname or IP reachable from
        inside the Kali container, e.g. 'juice-shop', 'dvwa', or a raw
        IP) and store discovered hosts/ports/services in the knowledge
        graph. `flags` is yours to choose based on what you need right
        now — e.g. ["-sV","-F"] for a quick look at common ports first,
        ["-p-","-sV"] for a full port sweep, ["-sV","-sC"] to run nmap's
        default scripts for extra service detail, ["-sU","-p-"] for UDP.
        Defaults to a full TCP service sweep (-p- -sV) if you don't pass
        anything. Checked against scripts/allowlist.json. Returns a text
        summary including a suggested base URL for any web service
        found."""
        recon.target = target
        chosen = flags if flags else ["-p-", "-sV"]
        violation = _violates_allowlist(allowlist, "nmap", chosen)
        if violation:
            return f"Refused: {violation}."
        if _is_denied("nmap", chosen):
            return "Refused: flags match a destructive-command pattern."
        result = await _run(["nmap", *chosen, "-oX", "-", target])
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
        depth = max(1, min(depth, 6))
        out_dir = exec_helper._spider_out_dir(target)
        result = await _run(["bash", "-c", f"wget -r -l {depth} --no-parent -nv -P {out_dir} {base_url} 2>&1"])
        raw = result.get("docker_result", "") or ""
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
        if not wordlist.startswith("/usr/share/wordlists/"):
            return "Refused: wordlist must be a path under /usr/share/wordlists/."
        safe = re.sub(r"[^a-zA-Z0-9_.-]", "_", target)
        out_file = f"/root/output/ffuf_{safe}.json"
        cmd = ["ffuf", "-u", f"{base_url}/FUZZ", "-w", wordlist, "-o", out_file, "-of", "json"]
        if extensions:
            cmd += ["-e", extensions]
        result = await _run(cmd)
        raw = result.get("docker_result", "") or ""
        findings = exec_helper.parse_ffuf_terminal_output(raw)
        if not findings:
            return "ffuf found nothing (or the command failed)."
        await exec_helper._store_directorydiscovery(target, findings)
        sample = ", ".join(f["path"] for f in findings[:20])
        return f"ffuf discovered {len(findings)} path(s). Sample: {sample}"

    @tool
    async def sqli_scan(
        url: str, level: int = 3, risk: int = 2,
        extra_flags: Optional[List[str]] = None,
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
        scripts/allowlist.json. If it reports VULNERABLE, call
        sqli_exploit on the same url next if you want to extract data."""
        level = max(1, min(level, 5))
        risk = max(1, min(risk, 3))
        extra = extra_flags or []
        violation = _violates_allowlist(allowlist, "sqlmap", extra)
        if violation:
            return f"Refused: {violation}."
        if _is_denied("sqlmap", extra):
            return "Refused: extra_flags match a destructive-command pattern."
        target = _target_from_url(url)
        result = await _run([
            "sqlmap", "-u", url, "--batch", f"--level={level}", f"--risk={risk}",
            "--output-dir=/root/output/sqlmap", "--random-agent", *extra,
        ])
        raw = result.get("docker_result", "") or ""
        findings = exec_helper.parse_sqlmap_output(raw)
        if findings:
            await exec_helper._store_sqli_findings(target, findings)
            details = "; ".join(f"{f['parameter']} ({f['type']}, dbms={f['dbms']})" for f in findings)
            return f"VULNERABLE: {details}. Call sqli_exploit('{url}') to attempt data extraction."
        tail = raw[-800:] if raw else "(no output)"
        return f"No SQL injection confirmed on this URL.\nsqlmap tail:\n{tail}"

    @tool
    async def sqli_exploit(url: str, extra_flags: Optional[List[str]] = None) -> str:
        """After sqli_scan has confirmed SQL injection on `url`, call this
        to actually extract data via sqlmap --dump-all. `extra_flags`
        lets you steer it if the plain attempt times out or struggles —
        e.g. ["--technique=B"] to force the specific technique
        sqli_scan found instead of re-testing all of them, or
        ["--threads=5"] to speed up a big dump — checked against
        scripts/allowlist.json. Updates the stored finding's `exploited`
        flag based on whether real rows were dumped. Can take a few
        minutes."""
        extra = extra_flags or []
        violation = _violates_allowlist(allowlist, "sqlmap", extra)
        if violation:
            return f"Refused: {violation}."
        if _is_denied("sqlmap", extra):
            return "Refused: extra_flags match a destructive-command pattern."
        target = _target_from_url(url)
        result = await _run([
            "sqlmap", "-u", url, "--batch", "--dump-all", "--exclude-sysdbs",
            "--output-dir=/root/output/sqlmap", "--random-agent", *extra,
        ], timeout_override=settings.TOOL_TIMEOUT_SQLMAP_EXPLOIT)
        raw = result.get("docker_result", "") or ""
        exploited = exec_helper._check_dump_success(raw)
        try:
            async with exec_helper.driver.session() as session:
                await session.run(
                    "MATCH (h:Host {ip: $target})-[:HAS_VULNERABILITY]->(v:SQLiVulnerability) "
                    "SET v.exploited = $exploited",
                    target=target, exploited=exploited,
                )
        except Exception as e:
            print(f"[Neo4j] exploited-flag update failed: {e}")
        if exploited:
            return f"Exploitation succeeded — data was dumped. Output tail:\n{raw[-1200:]}"
        if result.get("error"):
            return f"Exploitation did not complete: {result['error']}"
        return f"sqlmap ran but no data was confirmed dumped. Output tail:\n{raw[-800:]}"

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
        genuinely long-running."""
        if _is_denied("python3", [code]):
            return "Refused: script matches a destructive-command pattern."
        await _ensure_python_sandbox_ready()

        # Wrapped so a script that raises still returns whatever it already
        # printed plus the traceback, instead of losing stdout to a non-zero
        # exit (CommandFailed only carries stderr, not stdout — see
        # docker_cmds.py) and always exits 0 so run_in_kali's happy path
        # (which only returns stdout) actually gets the output.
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
        result = await _run(["bash", "-c", shell], timeout_override=settings.TOOL_TIMEOUT_PYTHON_SCRIPT)
        raw = result.get("docker_result", "") or ""
        if result.get("error") and not raw:
            return f"Script failed: {result['error']}"
        return raw[-4000:] if raw else "(no output)"

    @tool
    async def run_security_tool(tool_name: str, arguments: List[str]) -> str:
        """Run any CLI security tool inside the Kali container that isn't
        already covered by a dedicated tool above (e.g. 'nikto',
        'whatweb', 'hydra', 'gobuster', 'nuclei'...). `tool_name` is the
        binary name; `arguments` is the list of command-line arguments,
        each flag/value as its own list item (no shell string). The tool
        is installed automatically (apt, then go/pip/npm/gem/cargo as
        needed) if it isn't already present. nmap/sqlmap flags are
        checked against scripts/allowlist.json; a short list of
        destructive command patterns is always refused. Returns raw
        stdout/stderr (last 4000 chars)."""
        if _is_denied(tool_name, arguments):
            return f"Refused: '{tool_name} {' '.join(arguments)}' matches a destructive-command pattern."
        violation = _violates_allowlist(allowlist, tool_name, arguments)
        if violation:
            return f"Refused: {violation}."
        result = await _run([tool_name, *arguments])
        if result.get("error") and not result.get("docker_result"):
            return f"'{tool_name}' failed: {result['error']}"
        raw = result.get("docker_result", "") or ""
        return raw[-4000:] if raw else "(no output)"

    return [
        nmap_scan,
        spider_site,
        directory_discovery,
        sqli_scan,
        sqli_exploit,
        query_knowledge_graph,
        generate_report,
        run_security_tool,
        run_python_script,
    ]
