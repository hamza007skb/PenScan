"""
The missing piece: aggregates everything a run produced — Neo4j recon and
vulnerability data plus the History/*.json step records — into an actual
report. Runs as the graph's last node on every exit path (success, "no web
service", fatal error, max-iterations-hit) so a run always leaves behind a
report, even a partial one, instead of just scattered JSON files and
stdout.
"""
import datetime
import glob
import json
import os

from neo4j import AsyncGraphDatabase

from config import settings


class ReportAgent:
    def __init__(self, llm):
        self.llm = llm
        self.driver = AsyncGraphDatabase.driver(
            settings.NEO4J_URI, auth=(settings.NEO4J_USER, settings.NEO4J_PASSWORD)
        )

    async def run(self, state):
        target = state.get("target", "unknown")
        print(f"\n[Report] Generating report for {target}...")

        hosts = await self._fetch_hosts(target)
        paths = await self._fetch_paths(target)
        vulns = await self._fetch_vulnerabilities(target)
        history = self._load_history(target)

        summary = await self._write_summary(target, hosts, vulns)

        os.makedirs(settings.REPORT_DIR, exist_ok=True)
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        base = f"{settings.REPORT_DIR}/report_{target}_{ts}"

        data = {
            "target": target,
            "generated_at": ts,
            "summary": summary,
            "hosts": hosts,
            "discovered_paths": paths,
            "vulnerabilities": vulns,
            "steps_executed": history,
            "final_message": state.get("message"),
            "final_error": state.get("error"),
        }

        with open(f"{base}.json", "w") as f:
            json.dump(data, f, indent=2, default=str)

        with open(f"{base}.md", "w") as f:
            f.write(self._render_markdown(data))

        print(f"[Report] Written to {base}.md")

        return {
            **state,
            "done": True,
            "report_path": f"{base}.md",
            "message": state.get("message") or f"Report written to {base}.md",
        }

    async def _fetch_hosts(self, target):
        q = """
        MATCH (h:Host {ip: $target})-[:HAS_PORT]->(p:Port)-[:RUNS]->(s:Service)
        RETURN p.number AS port, p.protocol AS protocol, s.name AS service,
               s.product AS product, s.version AS version
        ORDER BY p.number
        """
        try:
            async with self.driver.session() as session:
                res = await session.run(q, target=target)
                return [dict(r) async for r in res]
        except Exception as e:
            print(f"[Report] host query failed: {e}")
            return []

    async def _fetch_paths(self, target):
        q = """
        MATCH (h:Host {ip: $target})-[:HAS_PATH]->(p:DiscoveredPath)
        RETURN p.path AS path, p.source AS source
        """
        try:
            async with self.driver.session() as session:
                res = await session.run(q, target=target)
                return [dict(r) async for r in res]
        except Exception as e:
            print(f"[Report] path query failed: {e}")
            return []

    async def _fetch_vulnerabilities(self, target):
        q = """
        MATCH (h:Host {ip: $target})-[:HAS_VULNERABILITY]->(v:SQLiVulnerability)
        RETURN v.parameter AS parameter, v.type AS type, v.dbms AS dbms,
               v.exploited AS exploited
        """
        try:
            async with self.driver.session() as session:
                res = await session.run(q, target=target)
                return [dict(r) async for r in res]
        except Exception as e:
            print(f"[Report] vulnerability query failed: {e}")
            return []

    def _load_history(self, target):
        records = []
        for path in sorted(glob.glob(f"{settings.HISTORY_DIR}/*_{target}_*.json")):
            try:
                with open(path) as f:
                    data = json.load(f)
                records.append({
                    "technique": data.get("technique"),
                    "command": data.get("command"),
                    "result_excerpt": (data.get("result") or "")[:500],
                })
            except Exception:
                continue
        return records

    async def _write_summary(self, target, hosts, vulns):
        if vulns:
            fallback = f"{len(vulns)} vulnerability finding(s) on {target}: " + ", ".join(
                f"{v.get('parameter')} ({v.get('type') or 'sqli'}, "
                f"{'exploited' if v.get('exploited') else 'confirmed, not exploited'})"
                for v in vulns
            )
        elif hosts:
            fallback = f"No vulnerabilities confirmed on {target}. {len(hosts)} open port(s) discovered."
        else:
            fallback = f"No open services or vulnerabilities found on {target}."

        prompt = f"""
Write a 3-5 sentence executive summary for a penetration test report.
Target: {target}
Open ports/services: {json.dumps(hosts)}
Vulnerabilities found: {json.dumps(vulns)}
Plain text only.
"""
        try:
            res = await self.llm.ainvoke([{"role": "user", "content": prompt}])
            text = res.content.strip()
            return text or fallback
        except Exception as e:
            print(f"[Report] LLM summary failed, using fallback: {e}")
            return fallback

    def _render_markdown(self, data):
        lines = [
            f"# Pentest Report — {data['target']}",
            f"_Generated: {data['generated_at']}_",
            "",
            "## Executive Summary",
            data["summary"],
            "",
            "## Discovered Services",
        ]
        if data["hosts"]:
            lines.append("| Port | Protocol | Service | Product | Version |")
            lines.append("|---|---|---|---|---|")
            for h in data["hosts"]:
                lines.append(
                    f"| {h.get('port')} | {h.get('protocol')} | {h.get('service')} | "
                    f"{h.get('product') or ''} | {h.get('version') or ''} |"
                )
        else:
            lines.append("_None discovered._")

        lines += ["", "## Discovered Paths"]
        if data["discovered_paths"]:
            for p in data["discovered_paths"]:
                lines.append(f"- `{p.get('path')}` (source: {p.get('source') or 'unknown'})")
        else:
            lines.append("_None discovered._")

        lines += ["", "## Vulnerabilities"]
        if data["vulnerabilities"]:
            for v in data["vulnerabilities"]:
                status = "EXPLOITED" if v.get("exploited") else "confirmed (not exploited)"
                lines.append(
                    f"- **SQL Injection** — parameter `{v.get('parameter')}`, "
                    f"type: {v.get('type') or 'unknown'}, dbms: {v.get('dbms') or 'unknown'} — **{status}**"
                )
        else:
            lines.append("_None confirmed._")

        lines += ["", "## Steps Executed"]
        if data["steps_executed"]:
            for s in data["steps_executed"]:
                lines.append(f"- **{s.get('technique')}** — `{' '.join(s.get('command') or [])}`")
        else:
            lines.append("_None recorded._")

        if data.get("final_error"):
            lines += ["", "## Errors", data["final_error"]]

        return "\n".join(lines) + "\n"
