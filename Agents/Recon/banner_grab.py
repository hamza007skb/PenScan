"""
FR03-03: raw service-banner grabbing.

nmap's -sV already guesses a service's name/product/version from a mix of
signatures and heuristics and that guess is stored on the :Service node
(see network_scan.py's PortModel/generate_cypher). A banner grab is a
different, complementary signal: the literal bytes a service sends back
on connect (or in reply to an empty probe), stored verbatim. SSH/FTP/SMTP
servers routinely reveal exact daemon versions, internal hostnames, or
other details in their raw banner that -sV's fingerprint matching misses
or abbreviates.

Deliberately dependency-free in the "new CLI tool" sense that matters
here: no nmap --script banner.nse, no netcat/ncat, nothing beyond
stdlib `socket` doing the actual probe. Every call is bounded by a
short timeout and every failure (closed port, no banner offered,
connection refused, host unreachable, garbage bytes) is swallowed and
reported as "no banner" — a missing banner is the normal case for most
services, not an error worth surfacing to the caller.

Network-topology note (confirmed live, not theoretical): the backend
process that owns a ReconAgent runs as a plain host process (`uvicorn
server.main:app`), *not* inside the docker-compose "labnet" network that
dvwa/juice-shop/vulnerable-host/mariadb/kali/neo4j all share. From that
host process, "dvwa" doesn't resolve (no DNS entry) and even dvwa's raw
container IP (confirmed via `docker inspect`, e.g. 172.18.0.7) is
unreachable — Docker Desktop's VM isolates the bridge network from the
macOS host entirely; only each service's explicitly published port
(e.g. dvwa's 8081->80) is reachable from the host, and nmap's own
full-port-range scan already happens *inside* `kali` for the exact same
reason (see Agents/docker_cmds.py's run_in_kali / coded_tools.py's
`_run`). A banner probe issued directly from grab_banner_sync() on the
host would therefore silently find nothing for almost every port, every
time — not a real "no banner offered", just an unreachable network.
grab_banner() below is the one actually wired into ReconAgent: it runs
the identical probe logic *inside* the `kali` container via `docker
exec` (the same mechanism every other tool in this project already
uses to reach lab targets), so it sees the same network dvwa/nmap sees.
grab_banner_sync() is kept for the case where this code is ever called
from something that already lives on the labnet network (e.g. a future
in-container backend, or tests run via `docker exec kali python3`
directly) and as the single source of truth the inline probe script
below mirrors.
"""
import asyncio
import base64
import socket
from typing import Optional


def grab_banner_sync(ip: str, port: int, protocol: str = "tcp", timeout: float = 2.5) -> Optional[str]:
    """Best-effort raw banner read against ip:port. Blocking — call via a
    thread executor from async code (see ReconAgent._grab_banners), never
    directly on an event loop thread, so one slow/filtered port can't
    stall anything else.

    TCP: connect, then a single recv — this is enough for the common
    "server speaks first" protocols (SSH, FTP, SMTP, POP3, IMAP, many
    custom TCP services) that announce themselves unprompted.

    UDP: connectionless, so there is no "connect" to react to. Sends one
    empty datagram and listens briefly for *any* reply. Most UDP
    services (DNS, SNMP, NTP...) only answer well-formed protocol
    requests and will legitimately say nothing to an empty probe — that
    is expected, not a bug, and just results in no banner rather than an
    error.
    """
    protocol = (protocol or "tcp").lower()
    try:
        if protocol == "udp":
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                sock.settimeout(timeout)
                sock.sendto(b"", (ip, port))
                data, _ = sock.recvfrom(4096)
            finally:
                sock.close()
        else:
            sock = socket.create_connection((ip, port), timeout=timeout)
            try:
                sock.settimeout(timeout)
                data = sock.recv(4096)
            finally:
                sock.close()
    except Exception:
        # Closed/filtered port, refused connection, timeout (no banner
        # offered), DNS/host issue, etc. — all treated the same: no
        # banner. This is the expected outcome far more often than not.
        return None

    if not data:
        return None

    text = data.decode("utf-8", errors="replace").strip()
    # Strip raw NUL/control noise some services send but keep it short —
    # this is a stored graph property, not a terminal dump.
    text = text.replace("\x00", "")
    return text[:500] or None


# Mirrors grab_banner_sync()'s logic exactly, run via `python3 -c` inside
# the Kali container so it probes from the same network namespace nmap
# itself scans from. Reads ip/port/protocol/timeout from argv (never
# interpolated into the script source) and writes the raw response
# bytes to stdout as base64 — base64, not text, so arbitrary/binary
# banner bytes can never be misread as extra stdout framing or corrupt
# the subprocess pipe.
_BANNER_PROBE_SCRIPT = """
import socket, base64, sys
ip, port, protocol, timeout = sys.argv[1], int(sys.argv[2]), sys.argv[3], float(sys.argv[4])
data = b""
try:
    if protocol == "udp":
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        s.sendto(b"", (ip, port))
        data, _ = s.recvfrom(4096)
    else:
        s = socket.create_connection((ip, port), timeout=timeout)
        s.settimeout(timeout)
        data = s.recv(4096)
    s.close()
except Exception:
    data = b""
sys.stdout.write(base64.b64encode(data).decode("ascii"))
"""


async def grab_banner(
    ip: str,
    port: int,
    protocol: str = "tcp",
    timeout: float = 2.5,
    kali_container: str = "kali",
) -> Optional[str]:
    """Async, non-blocking counterpart to grab_banner_sync() that runs
    the probe inside the `kali` container (see module docstring for
    why). Safe to call concurrently for many ports — each spawns its
    own short-lived `docker exec` + python3 process and is independently
    bounded by `timeout` (plus a small fixed allowance for docker/python
    startup overhead), so one unresponsive port can't stall the others
    or hang the caller.
    """
    command = [
        "docker", "exec", kali_container,
        "python3", "-c", _BANNER_PROBE_SCRIPT,
        ip, str(port), (protocol or "tcp").lower(), str(timeout),
    ]
    try:
        process = await asyncio.create_subprocess_exec(
            *command,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
        )
    except Exception:
        # docker binary missing, kali container gone, etc. — treat the
        # same as "no banner" rather than raising into the scan.
        return None

    try:
        stdout, _ = await asyncio.wait_for(process.communicate(), timeout=timeout + 5)
    except asyncio.TimeoutError:
        process.kill()
        try:
            await asyncio.wait_for(process.wait(), timeout=5)
        except Exception:
            pass
        return None
    except Exception:
        return None

    if not stdout:
        return None

    try:
        data = base64.b64decode(stdout.strip())
    except Exception:
        return None

    if not data:
        return None

    text = data.decode("utf-8", errors="replace").strip().replace("\x00", "")
    return text[:500] or None
