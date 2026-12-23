"""
Target/engagement scope validation — FR02 (Target Configuration & Scope
Management), FR03-07/FR04-06 ("only act against allowlisted hosts/
endpoints"), and FR06-01/02 ("evaluate every proposed action against the
engagement allowlist... block and log a reason"). This is a DIFFERENT
concern from scripts/allowlist.json, which bounds what FLAGS a tool may be
given (-sS, --dump-all, ...), not WHO it's allowed to point those flags at.

Reads scope from the ACTIVE engagement (engagements.py) — the real,
saved, editable-from-a-dashboard scope FR02 describes — falling back to
config.py's static ALLOWED_TARGET_HOSTS/CIDRS only if no engagement
exists at all (shouldn't normally happen: engagements.ensure_default_
engagement() seeds one on startup), so this never silently has nothing
to check against.
"""
import ipaddress
from typing import Optional
from urllib.parse import urlparse

import engagements
from config import settings


def _extract_host(target_or_url: str) -> str:
    """Accepts a bare hostname ('juice-shop'), a host:port pair, or a full
    URL ('http://juice-shop:3000/rest/...') and returns just the host."""
    value = (target_or_url or "").strip()
    if "://" in value:
        return urlparse(value).hostname or ""
    return value.split("/")[0].split(":")[0]


def _active_scope(username: Optional[str] = None) -> tuple[set[str], list[str]]:
    active = engagements.get_active_engagement(username)
    if active:
        return {h.lower() for h in active.get("allowed_hosts", [])}, active.get("allowed_cidrs", [])
    return settings.ALLOWED_TARGET_HOSTS, settings.ALLOWED_TARGET_CIDRS


def is_in_scope(target_or_url: str, username: Optional[str] = None) -> bool:
    host = _extract_host(target_or_url)
    if not host:
        return False
    hosts, cidrs = _active_scope(username)
    if host.lower() in hosts:
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    for cidr in cidrs:
        try:
            if ip in ipaddress.ip_network(cidr):
                return True
        except ValueError:
            continue
    return False


def scope_violation(target_or_url: str, username: Optional[str] = None) -> Optional[str]:
    """Returns a human-readable refusal reason if `target_or_url` is out
    of scope for `username`'s own active engagement (falling back to no
    particular user's, e.g. for CLI/background use, if omitted), or None
    if it's fine to proceed. Callers use this as a gate before any
    network action, and log the reason when it fires (FR08-02)."""
    if is_in_scope(target_or_url, username):
        return None
    host = _extract_host(target_or_url) or target_or_url
    hosts, cidrs = _active_scope(username)
    return (
        f"'{host}' is not in the active engagement's allowed scope "
        f"(hosts: {', '.join(sorted(hosts))}; CIDRs: {', '.join(cidrs)})"
    )
