"""
One aggregated read for the frontend's dashboard landing page — docker
status, host/vulnerability counts, and the most recent report — instead
of the frontend firing several separate requests on load. Purely a
convenience composition over server/routers/docker.py and neo4j.py's own
existing queries plus reports.py's listing; nothing new is written
anywhere, no new logic beyond combining reads that already exist.
"""
import os
import re

from fastapi import APIRouter
from neo4j import AsyncGraphDatabase

import evaluator
from Agents.docker_cmds import DockerAgent
from server.config import settings

router = APIRouter(prefix="/api/overview", tags=["overview"])

_FILENAME_RE = re.compile(r"^report_(?P<target>.+)_(?P<timestamp>\d{8}_\d{6})\.(?P<ext>md|json)$")


# Shared, long-lived driver — see server/routers/neo4j.py's _driver() for
# why a fresh driver per request is a real problem, not just inefficient
# (confirmed live: it tripped Neo4j's own connection-rate lockout).
_driver_instance = None


def _driver():
    global _driver_instance
    if _driver_instance is None:
        _driver_instance = AsyncGraphDatabase.driver(
            settings.NEO4J_URI,
            auth=(settings.NEO4J_USER, settings.NEO4J_PASSWORD),
        )
    return _driver_instance


@router.get("")
async def get_overview(target: str | None = None):
    kali_running = False
    try:
        kali_running = await DockerAgent().is_kali_running()
    except Exception:
        pass

    host_count = 0
    vuln_by_severity: dict[str, int] = {}
    vuln_total = 0
    exploited_count = 0
    path_count = 0

    host_filter = "{ip: $target}" if target else ""
    params = {"target": target} if target else {}
    driver = _driver()
    try:
        async with driver.session() as session:
            res = await session.run(f"MATCH (h:Host {host_filter}) RETURN count(h) AS c", params)
            rec = await res.single()
            host_count = rec["c"] if rec else 0

            res = await session.run(f"MATCH (h:Host {host_filter})-[:HAS_PATH]->(p) RETURN count(p) AS c", params)
            rec = await res.single()
            path_count = rec["c"] if rec else 0

            res = await session.run(
                f"""
                MATCH (h:Host {host_filter})-[:HAS_VULNERABILITY]->(v)
                WHERE v:SQLiVulnerability OR v:Vulnerability
                RETURN coalesce(v.severity, 'high') AS severity, count(v) AS c
                """,
                params,
            )
            async for row in res:
                vuln_by_severity[row["severity"] or "unknown"] = row["c"]
            vuln_total = sum(vuln_by_severity.values())

            res = await session.run(
                f"""
                MATCH (h:Host {host_filter})-[:HAS_VULNERABILITY]->(v)
                WHERE (v:SQLiVulnerability OR v:Vulnerability) AND v.exploited = true
                RETURN count(v) AS c
                """,
                params,
            )
            rec = await res.single()
            exploited_count = rec["c"] if rec else 0
    except Exception:
        pass

    latest_report = None
    report_dir = settings.REPORT_DIR
    if os.path.isdir(report_dir):
        entries = []
        for filename in os.listdir(report_dir):
            if not filename.endswith(".md"):
                continue
            match = _FILENAME_RE.match(filename)
            if not match:
                continue
            if target and match.group("target") != target:
                continue
            entries.append({
                "filename": filename,
                "target": match.group("target"),
                "timestamp": match.group("timestamp"),
            })
        entries.sort(key=lambda e: e["timestamp"], reverse=True)
        latest_report = entries[0] if entries else None

    # FR07-07: "a summary of engagement results including ... Evaluator
    # accuracy metrics" — real held-out test-set numbers from
    # evaluator_train.py's run, not a live/self-reported figure.
    try:
        evaluator_metrics = evaluator.get_model_metrics()
    except Exception:
        evaluator_metrics = {}

    return {
        "kali_running": kali_running,
        "host_count": host_count,
        "discovered_path_count": path_count,
        "vulnerability_count": vuln_total,
        "exploited_count": exploited_count,
        "vulnerability_by_severity": vuln_by_severity,
        "latest_report": latest_report,
        "evaluator_metrics": evaluator_metrics,
    }
