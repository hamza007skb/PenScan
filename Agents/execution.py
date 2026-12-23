"""
Parsing + Neo4j-storage helpers shared by Agents/coded_tools.py's
spider_site, directory_discovery, sqli_scan and sqli_exploit tools. Each
tool builds and runs its own command directly (the agent decides what URL
to target, not a fixed Step-dispatch table), then calls back into these
proven parsers/writers to turn raw tool output into structured findings.

parse_sqlmap_output() recognizes a vulnerability from a resumed sqlmap
session too, not only sqlmap's fresh "is vulnerable" discovery line —
a resumed session (sqlmap's own caching behavior) would otherwise mean a
genuinely confirmed finding is never written to Neo4j.

Also home to two FR04 gap-closers that live here rather than in
coded_tools.py so they have exactly one definition each:

- contains_destructive_sql(): an ACTIVE, word-boundary-aware keyword
  guard (FR04-08) — scripts/allowlist.json only keeps destructive
  sqlmap FLAG NAMES (--sql-shell etc.) out of extra_flags; it never
  looks at the *content* of an allowed flag's value (e.g. --data=...,
  or extra_flags like ["--tamper=...DROP..."]). This is the check that
  would actually catch a destructive SQL keyword smuggled in through a
  flag's value instead of its name.
- ExecutionAgent.run_custom_sqli_poc(): a lightweight, independent
  custom-PoC validator (FR04-03) — sends a hand-crafted boolean-true /
  boolean-false payload pair straight via stdlib urllib, no sqlmap, as
  corroborating evidence for a sqlmap-confirmed finding.
"""
import base64
import json
import re
import uuid
from typing import List, Optional
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from neo4j import AsyncGraphDatabase

from config import settings

# ----------------------------------------------------------------
# FR04-08: active destructive-SQL-keyword guard
# ----------------------------------------------------------------
# Word-boundary-anchored so this doesn't false-positive on a keyword that's
# merely a substring of something benign — 'updated_at', 'dropdown',
# 'alternate', 'truncated' must NOT match; a bare DROP/DELETE/TRUNCATE/
# ALTER/UPDATE token (as its own word, however it's surrounded by
# punctuation/whitespace) must. Deliberately a short, explainable list
# (not a general SQL-injection detector) — this is a last-resort content
# check on flag VALUES (extra_flags, --data), not a replacement for
# scripts/allowlist.json's flag-NAME allowlist, which still does the bulk
# of the work of keeping outright destructive flags (--sql-shell etc.)
# out in the first place.
_DESTRUCTIVE_SQL_RE = re.compile(r"\b(?:DROP|DELETE|TRUNCATE|ALTER|UPDATE)\b", re.IGNORECASE)


def contains_destructive_sql(text: str) -> bool:
    """True if `text` contains a destructive SQL keyword as a standalone
    word, case-insensitively. Meant to be called on the actual CONTENT of
    anything that reaches sqlmap/a crafted request — extra_flags items,
    --data payloads, custom-PoC payloads this module builds itself —
    before it's sent, as a backstop independent of (and in addition to)
    scripts/allowlist.json's flag-name allowlist."""
    if not text:
        return False
    return bool(_DESTRUCTIVE_SQL_RE.search(text))


class ExecutionAgent:
    def __init__(self, orchestrator,
                 uri: str = settings.NEO4J_URI,
                 user: str = settings.NEO4J_USER,
                 password: str = settings.NEO4J_PASSWORD,
                 username: Optional[str] = None):
        self.orchestrator = orchestrator
        # Whoever is running THIS scan — stamped onto every Host node this
        # agent's _store_* methods write (same reasoning as ReconAgent's
        # own `username`, Agents/Recon/network_scan.py), so paths/
        # vulnerabilities found during this run only ever attach to THIS
        # account's own Host node.
        self.username = username
        self.driver = AsyncGraphDatabase.driver(uri, auth=(user, password))

    # ----------------------------------------------------------------
    def _spider_out_dir(self, target: str) -> str:
        safe = re.sub(r'[^a-zA-Z0-9_.-]', '_', target)
        return f"/tmp/wget_spider_{safe}"

    async def _extract_api_paths(self, state: dict, out_dir: str) -> list:
        """Greps the wget-downloaded JS/HTML for /api/... and /rest/...
        strings — the only way to see an SPA's real API surface, since a
        static crawler never follows a JS fetch() call as a link."""
        grep_cmd = ["bash", "-c", f"grep -rhoE '/(rest|api)/[a-zA-Z0-9_/-]+' {out_dir} 2>/dev/null | sort -u"]
        result = await self.orchestrator.execute_command({**state, "command": grep_cmd})
        raw = result.get("docker_result", "") or ""
        findings = []
        for line in raw.splitlines():
            p = line.strip()
            if not p or " " in p:
                continue
            suffix = "?q=test" if p.rstrip("/").endswith("search") else "?id=1"
            findings.append({"path": p + suffix})
        return findings

    def _check_dump_success(self, raw: str) -> bool:
        return bool(re.search(r"\d+\s+entries", raw, re.IGNORECASE)) or "Database: " in raw

    # ----------------------------------------------------------------
    # FR04-03: lightweight custom-PoC validator
    # ----------------------------------------------------------------
    async def run_custom_sqli_poc(self, state: dict, url: str, parameter: str, timeout: int = 30) -> dict:
        """Independent corroboration for a sqlmap-confirmed SQLi finding
        on `url`'s `parameter` (a GET query-string param) — sqlmap's own
        built-in payload set is otherwise the ONLY signal a finding ever
        gets. Sends a hand-crafted boolean-true ("' OR '1'='1") vs
        boolean-false ("' OR '1'='2") payload pair via stdlib urllib,
        no sqlmap involved, and reports whether the two responses
        diverge (status code, or body length by more than a small
        tolerance) in a way consistent with real injection.

        Runs the request script INSIDE Kali via self.orchestrator (same
        base64-a-script-in / python3 / clean-up-after pattern
        coded_tools.py's _exec_python_in_kali uses) because dvwa/
        juice-shop/vulnerable-host hostnames only resolve on Kali's
        docker network, not wherever this backend process itself runs.
        `state` is the same dict shape _extract_api_paths already passes
        through to self.orchestrator.execute_command (whatever the
        caller's current graph state is; only "command"/"timeout_override"
        are overridden here).

        This is EXTRA corroborating evidence, not a replacement for
        sqlmap's own confirmation: {"diverges": False} does NOT mean the
        sqlmap finding is wrong — plenty of real injections (pure
        time-based blind, UNION-only, error suppressed to a generic
        page) show no visible content divergence from a cheap boolean
        probe. Only GET query-string params are supported; POST-body
        injection (FR04-02) is a separate, already-handled path via
        sqlmap's own --data flag and isn't touched here.

        Returns a dict always containing "ok" (bool, whether the probe
        ran at all) and "detail" (human-readable); on success also
        "diverges" (bool) plus the raw true_status/false_status/
        true_len/false_len/true_ms/false_ms the probe observed."""
        parsed = urlparse(url)
        qs = parse_qsl(parsed.query, keep_blank_values=True)
        if not any(k == parameter for k, _ in qs):
            return {
                "ok": False, "diverges": False,
                "detail": f"parameter '{parameter}' not found in '{url}' query string "
                          f"(this validator only supports GET query-string params).",
            }

        def _build(payload_suffix: str) -> str:
            new_qs = [(k, v + payload_suffix if k == parameter else v) for k, v in qs]
            return urlunparse(parsed._replace(query=urlencode(new_qs)))

        true_url = _build("' OR '1'='1")
        false_url = _build("' OR '1'='2")
        # These two payloads are hardcoded read-only boolean probes, but
        # run them past the same FR04-08 guard anyway — belt-and-braces,
        # and it means this function stays safe even if someone later
        # parameterizes the payload strings.
        if contains_destructive_sql(true_url) or contains_destructive_sql(false_url):
            return {"ok": False, "diverges": False, "detail": "refused: crafted PoC payload matched the destructive-SQL-keyword guard."}

        # Uses stdlib urllib.request instead of `requests` so the probe
        # needs nothing installed in the Kali container (python3 is always
        # present; `requests` was NOT, which silently broke this
        # corroboration with ModuleNotFoundError). HTTPError is caught on
        # purpose: an error-based SQLi (e.g. juice-shop's `q` param)
        # returns HTTP 500 on the TRUE payload — that status/body IS the
        # divergence signal, so a non-2xx must be recorded, not raised away.
        script = (
            "import json, time, urllib.request, urllib.error\n"
            "def _probe(u):\n"
            "    t0 = time.perf_counter()\n"
            "    try:\n"
            "        resp = urllib.request.urlopen(u, timeout=10)\n"
            "        body = resp.read(); status = resp.getcode()\n"
            "    except urllib.error.HTTPError as e:\n"
            "        body = e.read(); status = e.code\n"
            "    ms = round((time.perf_counter() - t0) * 1000, 1)\n"
            "    return status, len(body), ms\n"
            f"ts, tl, tms = _probe({true_url!r})\n"
            f"fs, fl, fms = _probe({false_url!r})\n"
            "print(json.dumps({\n"
            "    'true_status': ts, 'false_status': fs,\n"
            "    'true_len': tl, 'false_len': fl,\n"
            "    'true_ms': tms, 'false_ms': fms,\n"
            "}))\n"
        )
        encoded = base64.b64encode(script.encode()).decode()
        script_path = f"/tmp/sqli_poc_{uuid.uuid4().hex[:8]}.py"
        shell = (
            f"echo {encoded} | base64 -d > {script_path} && "
            f"python3 {script_path}; rc=$?; rm -f {script_path}; exit $rc"
        )
        result = await self.orchestrator.execute_command(
            {**state, "command": ["bash", "-c", shell], "timeout_override": timeout}
        )
        raw = result.get("docker_result", "") or ""
        if result.get("error") and not raw:
            return {"ok": False, "diverges": False, "detail": f"PoC probe failed to run: {result['error']}"}
        try:
            data = json.loads(raw.strip().splitlines()[-1])
        except Exception:
            return {"ok": False, "diverges": False, "detail": f"PoC probe produced no parseable output: {raw[-300:]}"}

        status_diverges = data["true_status"] != data["false_status"]
        len_diff = abs(data["true_len"] - data["false_len"])
        len_diverges = len_diff > 5 and len_diff > 0.02 * max(data["false_len"], 1)
        diverges = status_diverges or len_diverges
        detail = (
            f"TRUE payload (' OR '1'='1) -> status={data['true_status']}, len={data['true_len']}; "
            f"FALSE payload (' OR '1'='2) -> status={data['false_status']}, len={data['false_len']}. "
            f"{'Responses diverge — consistent with real injection.' if diverges else 'Responses did not diverge on status/length (inconclusive, not a refutation).'}"
        )
        return {"ok": True, "diverges": diverges, "detail": detail, **data}

    # ----------------------------------------------------------------
    # Parsers
    # ----------------------------------------------------------------
    def parse_wget_spider_output(self, raw: str, base: Optional[str] = None) -> list:
        """wget -nv prints one line per fetched URL: '<ts> URL:<url> [...] -> "<file>" [n]'."""
        if not raw:
            return []
        urls = re.findall(r"URL:(\S+)", raw)
        paths = []
        for u in urls:
            if base and u.startswith(base):
                u = u[len(base):] or "/"
            paths.append({"path": u})
        return paths

    def parse_ffuf_terminal_output(self, raw: str) -> list:
        ansi_escape = re.compile(r'\r?\x1b\[[0-9;]*[A-Za-z]|\x1b\[[0-9]*K')
        clean = ansi_escape.sub('', raw or '')
        results = []
        pattern = re.compile(
            r'(\S+)?\s+\[Status:\s*(\d+),\s*Size:\s*(\d+),\s*Words:\s*(\d+),\s*Lines:\s*(\d+),\s*Duration:\s*(\S+)\]'
        )
        for match in pattern.finditer(clean):
            path, status, size, words, lines, duration = match.groups()
            results.append({
                "path": path.strip() if path else "/",
                "status": int(status),
                "size": int(size),
                "words": int(words),
                "lines": int(lines),
                "duration": duration,
            })
        return results

    def _sqlmap_timing_ms(self, raw: str, title: Optional[str]) -> Optional[int]:
        """Best-effort response timing (FR04-05): sqlmap's own stdout
        doesn't print a per-request latency number directly, but every
        line is timestamped and sqlmap logs 'testing '<title>'' right
        before it probes a technique, then logs '...appears to be
        '<title>' injectable' / 'is vulnerable' right after that technique
        is confirmed. The gap between those two timestamps (seconds,
        reported here in ms) is a real, meaningful proxy for response
        time — especially for time-based blind, where that gap directly
        reflects the injected delay (e.g. a SLEEP/heavy-query payload)."""
        if not title or not raw:
            return None
        ts_re = re.compile(r"^\[(\d{2}):(\d{2}):(\d{2})\]")
        escaped = re.escape(title)
        testing_re = re.compile(rf"testing '{escaped}'")
        confirmed_re = re.compile(rf"'{escaped}'.*(?:appears to be|is vulnerable|injectable)")
        testing_ts = None
        for line in raw.splitlines():
            m = ts_re.match(line)
            if not m:
                continue
            ts = int(m.group(1)) * 3600 + int(m.group(2)) * 60 + int(m.group(3))
            if testing_ts is None:
                if testing_re.search(line):
                    testing_ts = ts
                continue
            if confirmed_re.search(line):
                delta = ts - testing_ts
                return delta * 1000 if delta >= 0 else None
        return None

    def _sqlmap_param_block(self, raw: str, param: str) -> Optional[str]:
        """Best-effort 'response excerpt' (FR04-05): sqlmap's text output
        never includes the raw target HTTP response body, so the most
        honest stand-in available is the slice of sqlmap's OWN output
        that documents this exact parameter's injection point (its
        Type/Title/Payload lines) — not a generic tail of the whole run,
        which could belong to a different parameter entirely."""
        m = re.search(rf"Parameter:\s*{re.escape(param)}\b.*?(?:\n---|\Z)", raw, re.DOTALL)
        if not m:
            return None
        block = m.group(0).strip()
        return block[:1500]

    def parse_sqlmap_output(self, raw: str) -> list:
        """Recognizes a confirmed vulnerability from sqlmap's fresh "is
        vulnerable" discovery output AND from a resumed cached session
        (which prints "Parameter: ... / Type: ..." without ever printing
        "is vulnerable" again).

        Each returned finding is a structured record (FR04-05): besides
        the original parameter/type/dbms, it now also carries the actual
        `payload` string sqlmap used for that technique, a best-effort
        `response_excerpt` and `response_time_ms` (see the two helpers
        above for exactly what's realistically parseable out of sqlmap's
        text output and what isn't), and `classification` — deliberately
        just a copy of `type` (e.g. "boolean-based blind", "UNION
        query"), since sqlmap's Type already IS the standard SQLi
        classification taxonomy; this avoids inventing a second,
        divergent taxonomy field for no reason while still giving
        FR04-05's "vulnerability classification" its own named field for
        callers/reports that look it up by that name."""
        if not raw:
            return []
        lower = raw.lower()
        vulnerable = "is vulnerable" in lower
        resumed = "resumed the following injection point" in lower or ("parameter:" in lower and "type:" in lower)
        if not (vulnerable or resumed):
            return []

        dbms_match = re.search(r"back-end DBMS:\s*(.+)", raw, re.IGNORECASE)
        dbms = dbms_match.group(1).strip() if dbms_match else None

        lines = raw.splitlines()
        findings = []
        current_param = None
        block_cache: dict = {}

        def _block_for(param: str) -> Optional[str]:
            if param not in block_cache:
                block_cache[param] = self._sqlmap_param_block(raw, param)
            return block_cache[param]

        i = 0
        while i < len(lines):
            line = lines[i].strip()
            if line.startswith("Parameter:"):
                current_param = line.split("Parameter:")[1].strip().split(" ")[0]
            elif line.startswith("Type:") and current_param:
                current_type = line.split("Type:")[1].strip()
                title = None
                payload = None
                # Title:/Payload: for this Type immediately follow it,
                # within the same bullet — look ahead a few lines only,
                # stopping at the next Type/Parameter/--- boundary.
                j = i + 1
                while j < len(lines) and j < i + 5:
                    nxt = lines[j].strip()
                    if nxt.startswith("Title:"):
                        title = nxt.split("Title:", 1)[1].strip()
                    elif nxt.startswith("Payload:"):
                        payload = nxt.split("Payload:", 1)[1].strip()
                        break
                    elif nxt.startswith("Type:") or nxt.startswith("Parameter:") or nxt == "---":
                        break
                    j += 1
                findings.append({
                    "parameter": current_param,
                    "type": current_type,
                    "dbms": dbms,
                    "payload": payload,
                    "classification": current_type,
                    "response_time_ms": self._sqlmap_timing_ms(raw, title),
                    "response_excerpt": _block_for(current_param),
                })
            i += 1

        if not findings and current_param:
            findings.append({
                "parameter": current_param, "type": None, "dbms": dbms,
                "payload": None, "classification": None,
                "response_time_ms": None, "response_excerpt": _block_for(current_param),
            })

        return findings

    def parse_nuclei_output(self, raw: str) -> list:
        """nuclei -jsonl prints one JSON object per line per match."""
        findings = []
        for line in (raw or "").splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            info = obj.get("info", {}) or {}
            findings.append({
                "vuln_type": info.get("name") or obj.get("template-id") or "unknown",
                "severity": (info.get("severity") or "info").lower(),
                "target_endpoint": obj.get("matched-at") or obj.get("host") or "",
                "evidence": obj.get("extracted-results") or obj.get("matcher-name") or "",
                "source_tool": "nuclei",
            })
        return findings

    def parse_dalfox_output(self, raw: str) -> list:
        """dalfox --format json prints a JSON array of findings — but
        prints a single empty object, `[{}]`, when nothing was found
        (verified live: not a real finding with blank fields, dalfox's
        own way of saying "no results"). Only dicts with an actual
        `poc`/`param` get treated as findings."""
        try:
            items = json.loads(raw or "[]")
        except json.JSONDecodeError:
            return []
        if not isinstance(items, list):
            return []
        findings = []
        for item in items:
            if not isinstance(item, dict) or not (item.get("poc") or item.get("param")):
                continue
            findings.append({
                "vuln_type": "XSS",
                "severity": (item.get("severity") or "medium").lower(),
                "target_endpoint": item.get("poc") or item.get("data") or "",
                "parameter": item.get("param"),
                "evidence": item.get("evidence") or item.get("poc") or "",
                "source_tool": "dalfox",
            })
        return findings

    # ----------------------------------------------------------------
    # Neo4j storage
    # ----------------------------------------------------------------
    async def _store_spidered_paths(self, target, results):
        q = """
        MERGE (h:Host {ip: $target, scanned_by: $username})
        WITH h UNWIND $results AS r
        MERGE (p:DiscoveredPath {path: r.path, host: $target})
        SET p.source = 'wget'
        MERGE (h)-[:HAS_PATH]->(p)
        """
        await self._run_query(q, {"target": target, "results": results, "username": self.username})

    async def _store_directorydiscovery(self, target: str, results: list):
        q = """
        MERGE (h:Host {ip: $target, scanned_by: $username})
        WITH h UNWIND $results AS r
        MERGE (p:DiscoveredPath {path: r.path, host: $target})
        SET p.status = r.status, p.size = r.size, p.words = r.words,
            p.lines = r.lines, p.duration = r.duration, p.source = 'ffuf'
        MERGE (h)-[:HAS_PATH]->(p)
        """
        await self._run_query(q, {"target": target, "results": results, "username": self.username})
        print(f"[Neo4j] Stored {len(results)} discovered paths for {target}")

    async def _store_sqli_findings(self, target, findings):
        """FR04-05: persists the structured record parse_sqlmap_output()
        now returns — payload, response_excerpt, response_time_ms and
        classification — as properties on the same :SQLiVulnerability
        node, alongside the original type/dbms. All four are optional on
        the finding dict (coalesce keeps a missing one from clobbering
        whatever a previous run already stored, same as `exploited`)
        since older/degraded sqlmap output may not yield all of them."""
        q = """
        MERGE (h:Host {ip: $target, scanned_by: $username})
        WITH h UNWIND $findings AS f
        MERGE (v:SQLiVulnerability {parameter: f.parameter, host: $target})
        SET v.type = f.type, v.dbms = f.dbms, v.exploited = coalesce(f.exploited, false),
            v.payload = coalesce(f.payload, v.payload),
            v.response_excerpt = coalesce(f.response_excerpt, v.response_excerpt),
            v.response_time_ms = coalesce(f.response_time_ms, v.response_time_ms),
            v.classification = coalesce(f.classification, v.classification)
        MERGE (h)-[:HAS_VULNERABILITY]->(v)
        """
        await self._run_query(q, {"target": target, "findings": findings, "username": self.username})

    async def _store_generic_finding(self, target: str, findings: list):
        """Generalized counterpart to _store_sqli_findings for every
        non-SQLi vulnerability category (XSS, auth, access control,
        business logic, CORS, SSRF, misconfiguration, ...) — one shared
        node label so Agents/report.py can render all of them, not just
        SQLi, without a new query/render path per category."""
        q = """
        MERGE (h:Host {ip: $target, scanned_by: $username})
        WITH h UNWIND $findings AS f
        MERGE (v:Vulnerability {category: f.category, vuln_type: f.vuln_type,
                                 target_endpoint: f.target_endpoint, host: $target})
        SET v.parameter = f.parameter, v.evidence = f.evidence, v.severity = f.severity,
            v.exploited = coalesce(f.exploited, false), v.source_tool = f.source_tool
        MERGE (h)-[:HAS_VULNERABILITY]->(v)
        """
        await self._run_query(q, {"target": target, "findings": findings, "username": self.username})

    async def _run_query(self, query, params):
        try:
            async with self.driver.session() as session:
                await session.run(query, **params)
        except Exception as e:
            print(f"[Neo4j] {e}")
