"""
nmap XML parsing + Neo4j host/port/service storage. Used by
Agents/coded_tools.py's nmap_scan tool, which calls _parse_nmap_xml() and
_store_hosts() directly — the nmap command itself is fixed/trusted
(`-p- -sV -oX -`), not LLM-planned, so there's no "ask an LLM which nmap
flags to use" step here anymore.

FR03-02 (UDP): nmap's XML already tags each <port> with
protocol="tcp"/"udp", _parse_nmap_xml carries that through onto
PortModel.protocol, and generate_cypher's MERGE keys :Port nodes on
(number, protocol) together — so a UDP port and a TCP port that happen
to share a number are already two distinct nodes, never conflated. That
part of storage needed no change here; what was missing was a
deliberate, explicit way for a caller to *ask* for a UDP scan in the
first place, which lives in Agents/coded_tools.py's nmap_scan tool (not
this file) — see that file's module docstring/this module's user-facing
report for the exact wiring needed.

FR03-03 (banners): -sV's product/version on :Service is nmap's own
fingerprint *guess*. A banner grab is the literal bytes a service hands
back unprompted (or in reply to an empty probe) — a different,
complementary signal, often more precise/revealing than the guess. See
banner_grab.py for the actual socket work; _grab_banners() below wires
it into the parse -> store pipeline, run from _store_hosts() so no
change to the existing _parse_nmap_xml()/_store_hosts() call sites in
coded_tools.py is required to pick it up.
"""
import asyncio
import xml.etree.ElementTree as ET
from typing import List, Optional
import re

from neo4j import AsyncGraphDatabase
from pydantic import BaseModel

from config import settings
from Agents.Recon.banner_grab import grab_banner

# Per-port banner-grab timeout (seconds) and max concurrent probes, so a
# scan with many open ports can't turn into a long serial stall — all
# probes for a given _store_hosts() call run concurrently, bounded by
# this semaphore, each individually bounded by BANNER_TIMEOUT_SECONDS.
# Concurrency is deliberately modest (unlike a pure-socket/thread
# approach) since each probe spawns its own `docker exec` + python3
# process — see banner_grab.py's module docstring for why that's
# necessary here.
BANNER_TIMEOUT_SECONDS = 2.5
BANNER_MAX_CONCURRENCY = 8


class PortModel(BaseModel):
    """Port information extracted from Nmap"""

    portid: int
    protocol: str
    state: str = "unknown"
    service_name: str = "unknown"
    product: Optional[str] = ""
    version: Optional[str] = ""
    banner: Optional[str] = None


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
        username: Optional[str] = None,
    ):
        self.llm = llm
        self.target = target
        # Whoever is running THIS scan — stamped onto every Host node this
        # agent writes (see generate_cypher's MERGE key) so one account's
        # recon data never shows up for another's Recon/Graph panel.
        # None (CLI/background use with no logged-in user) merges onto a
        # Host node with no `scanned_by` property at all, same as every
        # node written before this existed.
        self.username = username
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
                state_node = port.find("state")

                ports.append(
                    PortModel(
                        portid=int(port.get("portid")),
                        protocol=port.get("protocol"),
                        state=state_node.get("state") if state_node is not None else "unknown",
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
    MERGE (h:Host {ip: $target, scanned_by: $username})
    SET h.status = $status, h.resolved_ip = $resolved_ip

    // 2. Carry the Host 'h' and the ports list into the UNWIND
    WITH h, $ports AS ports
    UNWIND ports AS p

    // 3. Ensure the Port exists — keyed on (number, protocol) together,
    // so e.g. 53/tcp and 53/udp are always two distinct :Port nodes,
    // never merged into one.
    MERGE (port:Port {number: p.portid, protocol: p.protocol})
    SET port.state = coalesce(p.state, "unknown"),
        port.banner = p.banner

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

    # -----------------------------
    # Banner grabbing (FR03-03)
    # -----------------------------

    async def _grab_banners(self, hosts: List[HostModel]) -> None:
        """Mutates each open port's `banner` field in place with a raw
        banner read (see banner_grab.py — it actually runs inside the
        `kali` container, not from this process, since that's the only
        place in this lab's topology that can reach dvwa/juice-shop/
        vulnerable-host). Only attempted for ports nmap reported as
        "open" — a closed/filtered port has nothing listening to
        answer, so probing it would just burn the full timeout for a
        guaranteed-empty result. Runs every probe concurrently (bounded
        by BANNER_MAX_CONCURRENCY); each probe is individually capped
        at BANNER_TIMEOUT_SECONDS, so a single unresponsive port can't
        stall the others or hang the overall scan.
        """
        semaphore = asyncio.Semaphore(BANNER_MAX_CONCURRENCY)

        async def _probe(ip: str, p: PortModel) -> None:
            async with semaphore:
                try:
                    p.banner = await grab_banner(ip, p.portid, p.protocol, BANNER_TIMEOUT_SECONDS)
                except Exception:
                    # Defensive only — grab_banner already swallows its
                    # own failures and returns None.
                    p.banner = None

        tasks = [
            _probe(host.ip, port)
            for host in hosts
            for port in host.ports
            if port.state == "open"
        ]
        if tasks:
            await asyncio.gather(*tasks)

    async def _store_hosts(self, hosts: List[HostModel]):
        await self._grab_banners(hosts)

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
                    username=self.username,
                )

    async def close(self):
        await self.driver.close()
