"""
Read-only views over the exact Neo4j schema already written by
Agents/Recon/network_scan.py (_store_hosts) and Agents/execution.py
(_store_spidered_paths, _store_sqli_findings):

    (:Host {ip, status, scanned_by})-[:HAS_PORT]->(:Port {number, protocol})
                                            -[:RUNS]->(:Service {name, product, version})
    (:Host)-[:HAS_PATH]->(:DiscoveredPath {path, host, source})
    (:Host)-[:HAS_VULNERABILITY]->(:SQLiVulnerability {parameter, host, type, dbms, exploited})

These are new SELECT-only queries written for display purposes; nothing
here writes to the graph or changes what the agents already persist.

Per-user scoping: every Host node now carries `scanned_by` (the account
that ran the scan which created it — see network_scan.py/execution.py/
coded_tools.py), so a Host for the same target scanned by two different
accounts is actually two separate nodes. Every endpoint below filters to
the CALLING account's own `scanned_by` unless they're admin (who sees
everything unfiltered, or one specific account's via `as_user` — same
admin-drill-down pattern as server/routers/{reports,history,
engagements_router,targets}.py). Without this, the Recon/Graph panels
showed every account's scan results mixed together — a real gap, since
nothing here ever checked who was asking."""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from neo4j import AsyncGraphDatabase

import auth
from server.config import settings
from server.deps import require_auth

router = APIRouter(prefix="/api/neo4j", tags=["neo4j"])


def _resolve_scope_user(username: str, as_user: Optional[str]) -> Optional[str]:
    """None means "no scanned_by filter at all" — only ever returned for
    an admin with no `as_user`, i.e. the deliberate "show everything"
    case. Every other caller (normal user, or admin drilling into one
    specific account) gets back a real username to filter by."""
    is_admin = auth.get_user_role(username) == "admin"
    if as_user and not is_admin:
        raise HTTPException(status_code=403, detail="as_user is admin-only.")
    if as_user:
        return as_user
    if is_admin:
        return None
    return username


def _host_map_filter(target: Optional[str], scope_user: Optional[str]) -> tuple[str, dict]:
    """Builds the inline `{ip: $target, scanned_by: $scope_user}`-style
    map filter for a Host pattern, including only the keys that actually
    apply. `target=None` means "any host"; `scope_user=None` means "any
    scanned_by" (admin's unfiltered view)."""
    parts = []
    params: dict = {}
    if target:
        parts.append("ip: $target")
        params["target"] = target
    if scope_user is not None:
        parts.append("scanned_by: $scope_user")
        params["scope_user"] = scope_user
    filt = "{" + ", ".join(parts) + "}" if parts else ""
    return filt, params

# A fresh AsyncGraphDatabase.driver() per request (the original pattern
# here) does a full Bolt handshake + authentication on every single call.
# Harmless occasionally, but GraphPanel.tsx's live-updates mode polls this
# router every 3 seconds — sustained over minutes, that's enough rapid
# repeated authentication to trip Neo4j's own connection-rate safeguards
# and lock out *everyone*, including requests with the correct password
# (verified live: cypher-shell with the right password got rejected too,
# until `docker restart neo4j` cleared it). One shared, long-lived driver
# is the documented-correct usage — drivers are meant to be created once
# and reused, not per-request.
_driver_instance = None


def _driver():
    global _driver_instance
    if _driver_instance is None:
        _driver_instance = AsyncGraphDatabase.driver(
            settings.NEO4J_URI,
            auth=(settings.NEO4J_USER, settings.NEO4J_PASSWORD),
        )
    return _driver_instance


# The curated CVE knowledge graph lives in its own separate Neo4j instance
# (see Agents/coded_tools.py's _kg_driver for why) — a second lazy
# singleton, same pattern as _driver() above, just pointed at
# NEO4J_KG_URI instead of NEO4J_URI.
_kg_driver_instance = None


def _kg_driver():
    global _kg_driver_instance
    if _kg_driver_instance is None:
        _kg_driver_instance = AsyncGraphDatabase.driver(
            settings.NEO4J_KG_URI,
            auth=(settings.NEO4J_KG_USER, settings.NEO4J_KG_PASSWORD),
        )
    return _kg_driver_instance


@router.get("/hosts")
async def get_hosts(username: str = Depends(require_auth), as_user: Optional[str] = None):
    """Hosts with their ports and the service running on each port —
    only the calling account's own (admin sees everyone's, or one
    account's via `as_user`)."""
    scope_user = _resolve_scope_user(username, as_user)
    host_filter, params = _host_map_filter(None, scope_user)
    query = f"""
    MATCH (h:Host {host_filter})
    OPTIONAL MATCH (h)-[:HAS_PORT]->(port:Port)-[:RUNS]->(s:Service)
    RETURN h.ip AS ip, h.status AS status, h.scanned_by AS scanned_by,
           collect({{number: port.number, protocol: port.protocol,
                     service: s.name, product: s.product, version: s.version}}) AS ports
    """
    driver = _driver()
    try:
        async with driver.session() as session:
            result = await session.run(query, params)
            records = await result.data()
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    return records


@router.get("/paths")
async def get_paths(target: Optional[str] = None, username: str = Depends(require_auth), as_user: Optional[str] = None):
    """Discovered paths, optionally filtered to one target host — only
    the calling account's own (admin sees everyone's, or one account's
    via `as_user`)."""
    scope_user = _resolve_scope_user(username, as_user)
    host_filter, params = _host_map_filter(target, scope_user)
    query = f"""
    MATCH (h:Host {host_filter})-[:HAS_PATH]->(p:DiscoveredPath)
    RETURN h.ip AS host, p.path AS path, p.source AS source
    """

    driver = _driver()
    try:
        async with driver.session() as session:
            result = await session.run(query, params)
            records = await result.data()
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    return records


@router.get("/vulnerabilities")
async def get_vulnerabilities(target: Optional[str] = None, username: str = Depends(require_auth), as_user: Optional[str] = None):
    """Both vulnerability node types: SQLiVulnerability (sqli_scan/
    sqli_exploit) and the generalized Vulnerability label (store_finding/
    nuclei_scan/dalfox_scan — every non-SQLi category). Only the calling
    account's own (admin sees everyone's, or one account's via
    `as_user`)."""
    scope_user = _resolve_scope_user(username, as_user)
    host_filter, params = _host_map_filter(target, scope_user)
    query = f"""
    MATCH (h:Host {host_filter})-[:HAS_VULNERABILITY]->(v)
    WHERE v:SQLiVulnerability OR v:Vulnerability
    RETURN h.ip AS host, labels(v) AS labels, v.parameter AS parameter, v.type AS type,
           v.dbms AS dbms, v.category AS category, v.vuln_type AS vuln_type,
           v.target_endpoint AS target_endpoint, v.evidence AS evidence,
           v.severity AS severity, v.exploited AS exploited
    """

    driver = _driver()
    try:
        async with driver.session() as session:
            result = await session.run(query, params)
            records = await result.data()
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    return records


@router.get("/graph")
async def get_graph(target: Optional[str] = None, username: str = Depends(require_auth), as_user: Optional[str] = None):
    """Every node+relationship for a target in a generic, label-agnostic
    shape — {"nodes":[{id,label,type,properties}], "edges":[{source,
    target,type}]} — so a future node type (e.g. a coverage-tracking
    node) doesn't need a new endpoint shape, and GraphPanel.tsx can
    render whatever comes back without knowing the schema in advance.
    Uses a variable-length path match (not nested OPTIONAL MATCHes) so
    each relationship's own start/end node ids are available directly —
    no fragile re-linking across traversal depths needed. Only the
    calling account's own Host (admin sees everyone's, or one account's
    via `as_user`).

    The curated CVE knowledge graph used to be reachable here too, as a
    `target == "__cve__"` sentinel running a different query against this
    same database — that's gone now (see GET /knowledge-graph below). It
    lives in a physically separate Neo4j instance, so there's nothing left
    for a traversal from a Host here to accidentally leak into."""
    scope_user = _resolve_scope_user(username, as_user)
    host_filter, params = _host_map_filter(target, scope_user)
    query = f"""
    MATCH (h:Host {host_filter})
    OPTIONAL MATCH p = (h)-[*0..2]->(n)
    RETURN collect(p) AS paths
    """

    driver = _driver()
    nodes: dict = {}
    edges: dict = {}
    # A directory-discovery tool (ffuf/directory_discovery) can legitimately
    # find thousands of DiscoveredPath nodes for one host — useful data for
    # the report, but a force-directed graph of 4000+ nodes renders as an
    # unreadable blob and makes the whole panel unusable. Cap how many of
    # THIS type render here; nothing else is capped, and query_knowledge_
    # graph / the generated report still include every path found.
    _DISCOVERED_PATH_CAP = 60
    _discovered_path_count = 0

    def _add_node(n) -> bool:
        """Returns False if this node was dropped (over the DiscoveredPath
        cap) so the caller can skip edges that would dangle."""
        nonlocal _discovered_path_count
        node_id = n.element_id
        if node_id in nodes:
            return True
        label = next(iter(n.labels), "Node")
        if label == "DiscoveredPath":
            if _discovered_path_count >= _DISCOVERED_PATH_CAP:
                return False
            _discovered_path_count += 1
        props = dict(n)
        display = props.get("ip") or props.get("path") or props.get("vuln_type") \
            or props.get("name") or props.get("number") or node_id
        nodes[node_id] = {"id": node_id, "label": f"{label}: {display}", "type": label, "properties": props}
        return True

    try:
        async with driver.session() as session:
            result = await session.run(query, params)
            record = await result.single()
            for path in (record["paths"] or []) if record else []:
                if path is None:
                    continue
                kept = {n.element_id: _add_node(n) for n in path.nodes}
                for rel in path.relationships:
                    edge_id = rel.element_id
                    if edge_id in edges:
                        continue
                    src, dst = rel.start_node.element_id, rel.end_node.element_id
                    if not kept.get(src, src in nodes) or not kept.get(dst, dst in nodes):
                        continue  # one end was dropped by the cap — skip the dangling edge
                    edges[edge_id] = {"source": src, "target": dst, "type": rel.type}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    truncated = _discovered_path_count >= _DISCOVERED_PATH_CAP
    return {"nodes": list(nodes.values()), "edges": list(edges.values()), "truncated": truncated}


@router.get("/knowledge-graph")
async def get_knowledge_graph():
    """The curated, static CVE reference graph — CVE / AttackPattern /
    WeaknessCategory / Impact / Software — read from its own separate
    Neo4j instance (NEO4J_KG_URI). No target param: unlike /graph, there
    is nothing per-engagement in this instance to filter, and nothing
    else in it that a traversal could leak (that's the whole point of
    keeping it in a separate instance from the working graph)."""
    query = """
    MATCH (c:CVE)
    OPTIONAL MATCH p = (c)-[:USES|LEADS_TO|AFFECTS|RELATED_TO*1..2]->(n)
    RETURN collect(p) AS paths
    """
    driver = _kg_driver()
    nodes: dict = {}
    edges: dict = {}

    def _add_node(n):
        node_id = n.element_id
        if node_id in nodes:
            return
        label = next(iter(n.labels), "Node")
        props = dict(n)
        display = props.get("name") or props.get("number") or node_id
        nodes[node_id] = {"id": node_id, "label": f"{label}: {display}", "type": label, "properties": props}

    try:
        async with driver.session() as session:
            result = await session.run(query)
            record = await result.single()
            for path in (record["paths"] or []) if record else []:
                if path is None:
                    continue
                for n in path.nodes:
                    _add_node(n)
                for rel in path.relationships:
                    edge_id = rel.element_id
                    if edge_id in edges:
                        continue
                    edges[edge_id] = {
                        "source": rel.start_node.element_id,
                        "target": rel.end_node.element_id,
                        "type": rel.type,
                    }
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    return {"nodes": list(nodes.values()), "edges": list(edges.values()), "truncated": False}
