"""
nmap XML parsing + Neo4j host/port/service storage. Used by
Agents/coded_tools.py's nmap_scan tool, which calls _parse_nmap_xml() and
_store_hosts() directly — the nmap command itself is fixed/trusted
(`-p- -sV -oX -`), not LLM-planned, so there's no "ask an LLM which nmap
flags to use" step here anymore.
"""
import xml.etree.ElementTree as ET
from typing import List, Optional
import re

from neo4j import AsyncGraphDatabase
from pydantic import BaseModel

from config import settings


class PortModel(BaseModel):
    """Port information extracted from Nmap"""

    portid: int
    protocol: str
    service_name: str = "unknown"
    product: Optional[str] = ""
    version: Optional[str] = ""


class HostModel(BaseModel):
    """Host representation"""

    ip: str
    status: str
    ports: List[PortModel]


class ReconAgent:
    def __init__(
        self,
        target: str,
        llm,
        uri: str = settings.NEO4J_URI,
        user: str = settings.NEO4J_USER,
        password: str = settings.NEO4J_PASSWORD,
    ):
        self.llm = llm
        self.target = target
        self.driver = AsyncGraphDatabase.driver(uri, auth=(user, password))

    # -----------------------------
    # Parse Nmap XML
    # -----------------------------

    def _parse_nmap_xml(self, xml_string: str) -> List[HostModel]:
        if not xml_string or not xml_string.strip().startswith("<?xml"):
            raise ValueError("Invalid XML returned from nmap")

        try:
            root = ET.fromstring(xml_string)
        except ET.ParseError as e:
            raise ValueError(f"Nmap XML parsing failed: {e}")

        hosts: List[HostModel] = []

        for host in root.findall("host"):
            address_node = host.find("address[@addrtype='ipv4']")
            status_node = host.find("status")

            if address_node is None or status_node is None:
                continue

            ip = address_node.get("addr")
            status = status_node.get("state")

            ports: List[PortModel] = []

            for port in host.findall(".//port"):
                service = port.find("service")

                ports.append(
                    PortModel(
                        portid=int(port.get("portid")),
                        protocol=port.get("protocol"),
                        service_name=service.get("name") if service is not None else "unknown",
                        product=service.get("product") if service is not None else "",
                        version=service.get("version") if service is not None else "",
                    )
                )

            hosts.append(HostModel(ip=ip, status=status, ports=ports))

        return hosts

    # -----------------------------
    # Store Results in Neo4j
    # -----------------------------

    async def generate_cypher(self, hosts: List[HostModel]):
        query = """
    // 1. Ensure the Host exists — keyed by the target string (e.g.
    // "juice-shop"), the same identity Agents/execution.py's
    // _store_sqli_findings / _store_directorydiscovery /
    // _store_spidered_paths use for MERGE (h:Host {ip: $target}). Keying
    // this one by the nmap-resolved IP instead created a SECOND,
    // disconnected Host node for the same target, so Agents/report.py's
    // host/path/vulnerability queries (all keyed by target) could never
    // see the ports/services data — the resolved IP is kept as its own
    // property instead.
    MERGE (h:Host {ip: $target})
    SET h.status = $status, h.resolved_ip = $resolved_ip

    // 2. Carry the Host 'h' and the ports list into the UNWIND
    WITH h, $ports AS ports
    UNWIND ports AS p

    // 3. Ensure the Port exists
    MERGE (port:Port {number: p.portid, protocol: p.protocol})

    // 4. Create the relationship between Host and Port
    MERGE (h)-[:HAS_PORT]->(port)

    // 5. Ensure the Service exists
    WITH h, port, p
    MERGE (s:Service {name: p.service_name})
    SET s.product = coalesce(p.product, "unknown"),
        s.version = coalesce(p.version, "unknown")

    // 6. Create the relationship between Port and Service
    MERGE (port)-[:RUNS]->(s)
    """
        return query.strip()

    def clean_cypher(self, query: str) -> str:
        query = query.strip()
        query = re.sub(r"```cypher", "", query, flags=re.IGNORECASE)
        query = re.sub(r"```", "", query)
        return query.strip()

    def validate_cypher(self, query: str) -> str:
        banned = ["DELETE", "DETACH", "DROP", "REMOVE", "CALL", "LOAD CSV"]
        upper_query = query.upper()
        for word in banned:
            if word in upper_query:
                raise ValueError(f"Dangerous Cypher detected: {word}")
        return query

    async def _store_hosts(self, hosts: List[HostModel]):
        query = await self.generate_cypher(hosts)
        query = self.clean_cypher(query)
        query = self.validate_cypher(query)

        async with self.driver.session() as session:
            for host in hosts:
                await session.run(
                    query,
                    target=self.target,
                    resolved_ip=host.ip,
                    status=host.status,
                    ports=[p.model_dump() for p in host.ports],
                )

    async def close(self):
        await self.driver.close()
