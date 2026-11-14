"""
Read-only views over the exact Neo4j schema already written by
Agents/Recon/network_scan.py (_store_hosts) and Agents/execution.py
(_store_spidered_paths, _store_sqli_findings):

    (:Host {ip, status})-[:HAS_PORT]->(:Port {number, protocol})
                                            -[:RUNS]->(:Service {name, product, version})
    (:Host)-[:HAS_PATH]->(:DiscoveredPath {path, host, source})
    (:Host)-[:HAS_VULNERABILITY]->(:SQLiVulnerability {parameter, host, type, dbms, exploited})

These are new SELECT-only queries written for display purposes; nothing
here writes to the graph or changes what the agents already persist.
"""

from typing import Optional

from fastapi import APIRouter, HTTPException
from neo4j import AsyncGraphDatabase

from server.config import settings

router = APIRouter(prefix="/api/neo4j", tags=["neo4j"])


def _driver():
    return AsyncGraphDatabase.driver(
        settings.NEO4J_URI,
        auth=(settings.NEO4J_USER, settings.NEO4J_PASSWORD),
    )


@router.get("/hosts")
async def get_hosts():
    """Hosts with their ports and the service running on each port."""
    query = """
    MATCH (h:Host)
    OPTIONAL MATCH (h)-[:HAS_PORT]->(port:Port)-[:RUNS]->(s:Service)
    RETURN h.ip AS ip, h.status AS status,
           collect({number: port.number, protocol: port.protocol,
                     service: s.name, product: s.product, version: s.version}) AS ports
    """
    driver = _driver()
    try:
        async with driver.session() as session:
            result = await session.run(query)
            records = await result.data()
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    finally:
        await driver.close()
    return records


@router.get("/paths")
async def get_paths(target: Optional[str] = None):
    """Discovered paths, optionally filtered to one target host."""
    if target:
        query = """
        MATCH (h:Host {ip: $target})-[:HAS_PATH]->(p:DiscoveredPath)
        RETURN h.ip AS host, p.path AS path, p.source AS source
        """
        params = {"target": target}
    else:
        query = """
        MATCH (h:Host)-[:HAS_PATH]->(p:DiscoveredPath)
        RETURN h.ip AS host, p.path AS path, p.source AS source
        """
        params = {}

    driver = _driver()
    try:
        async with driver.session() as session:
            result = await session.run(query, params)
            records = await result.data()
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    finally:
        await driver.close()
    return records


@router.get("/vulnerabilities")
async def get_vulnerabilities(target: Optional[str] = None):
    """SQLi findings written by Agents/execution.py's _store_sqli_findings."""
    if target:
        query = """
        MATCH (h:Host {ip: $target})-[:HAS_VULNERABILITY]->(v:SQLiVulnerability)
        RETURN h.ip AS host, v.parameter AS parameter, v.type AS type,
               v.dbms AS dbms, v.exploited AS exploited
        """
        params = {"target": target}
    else:
        query = """
        MATCH (h:Host)-[:HAS_VULNERABILITY]->(v:SQLiVulnerability)
        RETURN h.ip AS host, v.parameter AS parameter, v.type AS type,
               v.dbms AS dbms, v.exploited AS exploited
        """
        params = {}

    driver = _driver()
    try:
        async with driver.session() as session:
            result = await session.run(query, params)
            records = await result.data()
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    finally:
        await driver.close()
    return records
