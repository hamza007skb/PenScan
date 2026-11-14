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
"""
import re
from typing import List, Optional

from neo4j import AsyncGraphDatabase

from config import settings


class ExecutionAgent:
    def __init__(self, orchestrator,
                 uri: str = settings.NEO4J_URI,
                 user: str = settings.NEO4J_USER,
                 password: str = settings.NEO4J_PASSWORD):
        self.orchestrator = orchestrator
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

    def parse_sqlmap_output(self, raw: str) -> list:
        """Recognizes a confirmed vulnerability from sqlmap's fresh "is
        vulnerable" discovery output AND from a resumed cached session
        (which prints "Parameter: ... / Type: ..." without ever printing
        "is vulnerable" again)."""
        if not raw:
            return []
        lower = raw.lower()
        vulnerable = "is vulnerable" in lower
        resumed = "resumed the following injection point" in lower or ("parameter:" in lower and "type:" in lower)
        if not (vulnerable or resumed):
            return []

        dbms_match = re.search(r"back-end DBMS:\s*(.+)", raw, re.IGNORECASE)
        dbms = dbms_match.group(1).strip() if dbms_match else None

        findings = []
        current_param = None
        for line in raw.splitlines():
            line = line.strip()
            if line.startswith("Parameter:"):
                current_param = line.split("Parameter:")[1].strip().split(" ")[0]
            elif line.startswith("Type:") and current_param:
                current_type = line.split("Type:")[1].strip()
                findings.append({"parameter": current_param, "type": current_type, "dbms": dbms})

        if not findings and current_param:
            findings.append({"parameter": current_param, "type": None, "dbms": dbms})

        return findings

    # ----------------------------------------------------------------
    # Neo4j storage
    # ----------------------------------------------------------------
    async def _store_spidered_paths(self, target, results):
        q = """
        MERGE (h:Host {ip: $target})
        WITH h UNWIND $results AS r
        MERGE (p:DiscoveredPath {path: r.path, host: $target})
        SET p.source = 'wget'
        MERGE (h)-[:HAS_PATH]->(p)
        """
        await self._run_query(q, {"target": target, "results": results})

    async def _store_directorydiscovery(self, target: str, results: list):
        q = """
        MERGE (h:Host {ip: $target})
        WITH h UNWIND $results AS r
        MERGE (p:DiscoveredPath {path: r.path, host: $target})
        SET p.status = r.status, p.size = r.size, p.words = r.words,
            p.lines = r.lines, p.duration = r.duration, p.source = 'ffuf'
        MERGE (h)-[:HAS_PATH]->(p)
        """
        await self._run_query(q, {"target": target, "results": results})
        print(f"[Neo4j] Stored {len(results)} discovered paths for {target}")

    async def _store_sqli_findings(self, target, findings):
        q = """
        MERGE (h:Host {ip: $target})
        WITH h UNWIND $findings AS f
        MERGE (v:SQLiVulnerability {parameter: f.parameter, host: $target})
        SET v.type = f.type, v.dbms = f.dbms, v.exploited = coalesce(f.exploited, false)
        MERGE (h)-[:HAS_VULNERABILITY]->(v)
        """
        await self._run_query(q, {"target": target, "findings": findings})

    async def _run_query(self, query, params):
        try:
            async with self.driver.session() as session:
                await session.run(query, **params)
        except Exception as e:
            print(f"[Neo4j] {e}")
