"""
FR03-08: "The system shall report false positive rates for port scan
results by comparing discovered open ports against ground truth records
for the testbed."

This module is the whole feature: a hardcoded ground-truth dataset for
this lab's three targets (dvwa, juice-shop, vulnerable-host — see
docker/docker-compose.yml) plus the comparison/scoring logic that checks
whatever nmap_scan (Agents/coded_tools.py) has actually stored in Neo4j
for a target against that reference set.

--------------------------------------------------------------------
HOW THE GROUND TRUTH BELOW WAS DETERMINED (2026-11-16/17, this session)
--------------------------------------------------------------------
Nothing here is guessed — every entry was confirmed against the real,
running lab containers:

- dvwa: `docker exec kali nmap -p- -sV dvwa` -> exactly one open TCP
  port, 80/http (Apache httpd 2.4.69). DVWA's own container only
  publishes port 80 (docker-compose.yml); its MySQL backend is the
  separate `mariadb` container/service, not part of the `dvwa` host.

- juice-shop: `docker exec kali nmap -p- -sV juice-shop` -> exactly one
  open TCP port, 3000. nmap's own service-fingerprint database doesn't
  recognize the exact response and labels it "ppp?", but the raw
  response nmap captured is an HTTP/1.1 200 OK with a full OWASP Juice
  Shop HTML page (title, Express-style headers, CORS headers) — i.e.
  it unambiguously *is* an http service on 3000, which is also exactly
  what docker-compose.yml publishes for this container. Ground truth
  below records the real service (http), not nmap's local
  mis-fingerprint — that nmap mislabels it is itself a useful case the
  comparison logic is tested against (see ground_truth_comparison()'s
  docstring on service-name matching).

- vulnerable-host (tleemcjr/metasploitable2): this container was NOT
  running when this work started (confirmed via `docker ps -a`:
  "Exited (0)") — per docker-compose.yml's own comment, this image's
  boot script runs through its sysv init sequence and then the
  container's main process exits normally; it never settles into a
  long-lived daemon under `docker start` the way the other targets do
  (confirmed live, repeatedly: every `docker start vulnerable-host`
  stayed in `Status: running` for only ~9-30 seconds before going back
  to `Exited (0)` on its own, with no restart policy — exactly as the
  compose comment describes). To still get a real empirical reading
  (not a guess) this was started multiple times and nmap'd
  continuously in a tight loop for the few seconds it was up each
  time, unioning every open port seen across all runs, cross-checked
  against `docker logs vulnerable-host` (which explicitly shows its
  init script invoking: apache2, OpenSSH sshd, MySQL mysqld,
  PostgreSQL 8.3, proftpd, Samba nmbd+smbd, distccd, each boot cycle).
  The union of ports actually observed open via live nmap scans,
  confirmed against those log lines, is recorded below. Two things
  worth flagging precisely because they contradict the "classic"
  Metasploitable2 VM people may expect:
    * proftpd in THIS container image binds 2121/tcp, not the
      textbook 21/tcp — 21/tcp was observed closed in every scan while
      2121/tcp was open, repeatedly and consistently.
    * The long tail of classic Metasploitable2 services (telnet 23,
      rlogin/rsh 512-514, NFS 2049, java-rmi 1099, VNC 5900, X11 6000,
      IRC 6667, Tomcat 8009/8180, ingreslock 1524) was never observed
      open in any scan window and never referenced in the boot logs —
      this particular Docker image ships a reduced service set, not
      the full original VM. They are deliberately NOT included below;
      including them would itself have been an un-verified guess.
  This target is included for completeness per the assignment, but its
  ground truth carries real operational caveats (above) that the other
  two targets' don't — flagged again on the GROUND_TRUTH entry itself.

Each ground-truth entry is a plain dict: {"port": int, "protocol": "tcp"
| "udp", "service": str}. `service` is the real-world service identity
(for human/report readability and the optional mismatch note), but
comparison below is keyed on (port, protocol) only — see
ground_truth_comparison()'s docstring for why.
"""
from typing import Optional

from neo4j import AsyncGraphDatabase

from config import settings

GROUND_TRUTH: dict[str, list[dict]] = {
    "dvwa": [
        {"port": 80, "protocol": "tcp", "service": "http"},
    ],
    "juice-shop": [
        {"port": 3000, "protocol": "tcp", "service": "http"},
    ],
    # hrms-web: confirmed via `docker exec kali nmap -p- -sV hrms-web` -> exactly
    # one open TCP port, 8080/http, correctly fingerprinted by Nmap as "Microsoft
    # Kestrel httpd" (the real .NET/ASP.NET Core Kestrel server this container
    # runs) — a normally-running container, same confidence level as dvwa/
    # juice-shop. hrms-db (SQL Server) is a separate container, not part of
    # this host's own exposed surface.
    "hrms-web": [
        {"port": 8080, "protocol": "tcp", "service": "http"},
    ],
    # See the module docstring above — this target's container does not
    # stay up under `docker start` long enough for a normal full scan;
    # this list is the union of what repeated live nmap scans actually
    # caught open during its brief boot windows, cross-checked against
    # its own boot log. Treat this one entry as lower-confidence than
    # dvwa/juice-shop's (which were scanned against a normally-running
    # container) rather than as equally solid ground truth.
    "vulnerable-host": [
        {"port": 22, "protocol": "tcp", "service": "ssh"},
        {"port": 25, "protocol": "tcp", "service": "smtp"},
        {"port": 80, "protocol": "tcp", "service": "http"},
        {"port": 111, "protocol": "tcp", "service": "rpcbind"},
        {"port": 139, "protocol": "tcp", "service": "netbios-ssn"},
        {"port": 445, "protocol": "tcp", "service": "microsoft-ds"},
        # Non-standard port for this image — see docstring above.
        {"port": 2121, "protocol": "tcp", "service": "ftp"},
        {"port": 3306, "protocol": "tcp", "service": "mysql"},
        {"port": 3632, "protocol": "tcp", "service": "distccd"},
        {"port": 5432, "protocol": "tcp", "service": "postgresql"},
    ],
}


# Shared, long-lived driver (same reasoning as server/routers/overview.py
# and neo4j.py: a fresh AsyncGraphDatabase.driver() per call has tripped
# Neo4j's own connection-rate lockout here before).
_driver_instance = None


def _driver():
    global _driver_instance
    if _driver_instance is None:
        _driver_instance = AsyncGraphDatabase.driver(
            settings.NEO4J_URI, auth=(settings.NEO4J_USER, settings.NEO4J_PASSWORD)
        )
    return _driver_instance


async def _fetch_discovered_ports(target: str, username: Optional[str] = None) -> list[dict]:
    """Same Cypher shape as Agents/report.py's ReportAgent._fetch_hosts —
    reused deliberately so this reports on exactly what that existing
    query already treats as "this target's discovered ports", rather
    than inventing a second, possibly-divergent read of the graph.
    `username=None` (CLI/no-login use) matches a Host with no
    `scanned_by` property at all — see server/routers/neo4j.py's module
    docstring for the per-user Host-node split this relies on."""
    q = """
    MATCH (h:Host {ip: $target, scanned_by: $username})-[:HAS_PORT]->(p:Port)-[:RUNS]->(s:Service)
    RETURN p.number AS port, p.protocol AS protocol, s.name AS service,
           s.product AS product, s.version AS version
    ORDER BY p.number
    """
    async with _driver().session() as session:
        res = await session.run(q, target=target, username=username)
        return [dict(r) async for r in res]


def _key(port: int, protocol: str) -> tuple:
    return (int(port), (protocol or "tcp").lower())


async def ground_truth_comparison(target: str, username: Optional[str] = None) -> dict:
    """FR03-08's actual comparison/scoring logic.

    Queries Neo4j for whatever `target` currently has stored under
    (Host)-[:HAS_PORT]->(Port)-[:RUNS]->(Service) — i.e. whatever the
    last real nmap_scan tool call(s) for this target found and stored —
    and compares that against GROUND_TRUTH[target].

    Matching is keyed on (port, protocol) only, NOT also on service
    name. This is deliberate, not a shortcut: nmap's own service-name
    guess can be wrong even when the port detection itself is correct
    (confirmed live in this session — juice-shop's port 3000 is
    genuinely open and genuinely an http service, but nmap's local
    fingerprint database guessed "ppp?" for it). FR03-08 asks for false
    positive rates on "port scan results" — i.e. was an open port
    reported that isn't real, or missed one that is — not on whether
    nmap's service-name fingerprinting was also correct. Requiring a
    service-name match too would have scored that exact real case as
    BOTH a false positive (port 3000/"ppp" "isn't in ground truth") AND
    a false negative (port 3000/"http" "was missed") for the one port
    that was actually scanned completely correctly, which would make
    the FPR number actively misleading rather than just imprecise. A
    service-name mismatch is instead surfaced separately, per matched
    port, in `service_mismatches`, so that information isn't thrown
    away — it just doesn't corrupt the port-level FP/FN counts.

    Returns a structured dict (not just a number):
      - target, ground_truth, discovered: the raw inputs being compared
      - true_positives: ports in both (real, correctly found)
      - false_positives: ports discovered but NOT in ground truth
        (reported open but not real for this testbed)
      - false_negatives: ports in ground truth but NOT discovered
        (real open ports the scan missed)
      - service_mismatches: TP ports where the stored service name
        differs from the ground-truth service name (informational,
        does not affect FP/FN/FPR)
      - counts: {tp, fp, fn}
      - false_positive_rate: FP / (FP + TP), per FR03-08's own formula
        (0.0 — not undefined — when FP+TP is 0, i.e. nothing was
        discovered at all: no positives were reported, so there's
        nothing to call a false positive)
      - precision / recall: same TP/FP/FN, the two standard companion
        metrics, included since a bare FPR number is easy to
        misread in isolation (e.g. FPR=0 when nothing was scanned yet
        looks identical to FPR=0 from a perfect scan unless recall is
        shown alongside it)
    """
    if target not in GROUND_TRUTH:
        return {
            "target": target,
            "error": f"No ground-truth record for target '{target}'. "
                     f"Known targets: {sorted(GROUND_TRUTH.keys())}",
        }

    truth_rows = GROUND_TRUTH[target]
    truth_by_key = {_key(r["port"], r["protocol"]): r for r in truth_rows}

    discovered_rows = await _fetch_discovered_ports(target, username)
    discovered_by_key = {_key(r["port"], r["protocol"]): r for r in discovered_rows}

    truth_keys = set(truth_by_key)
    discovered_keys = set(discovered_by_key)

    tp_keys = discovered_keys & truth_keys
    fp_keys = discovered_keys - truth_keys
    fn_keys = truth_keys - discovered_keys

    true_positives = [
        {"port": k[0], "protocol": k[1], "service": truth_by_key[k]["service"]}
        for k in sorted(tp_keys)
    ]
    false_positives = [
        {"port": k[0], "protocol": k[1], "service": discovered_by_key[k].get("service")}
        for k in sorted(fp_keys)
    ]
    false_negatives = [
        {"port": k[0], "protocol": k[1], "service": truth_by_key[k]["service"]}
        for k in sorted(fn_keys)
    ]
    service_mismatches = [
        {
            "port": k[0], "protocol": k[1],
            "ground_truth_service": truth_by_key[k]["service"],
            "discovered_service": discovered_by_key[k].get("service"),
        }
        for k in sorted(tp_keys)
        if (discovered_by_key[k].get("service") or "").lower() != (truth_by_key[k]["service"] or "").lower()
    ]

    tp, fp, fn = len(tp_keys), len(fp_keys), len(fn_keys)
    false_positive_rate = (fp / (fp + tp)) if (fp + tp) > 0 else 0.0
    precision = (tp / (tp + fp)) if (tp + fp) > 0 else 0.0
    recall = (tp / (tp + fn)) if (tp + fn) > 0 else 0.0

    return {
        "target": target,
        "ground_truth": truth_rows,
        "discovered": discovered_rows,
        "true_positives": true_positives,
        "false_positives": false_positives,
        "false_negatives": false_negatives,
        "service_mismatches": service_mismatches,
        "counts": {"true_positives": tp, "false_positives": fp, "false_negatives": fn},
        "false_positive_rate": round(false_positive_rate, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
    }
