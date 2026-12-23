"""
FR02 Target Configuration & Scope Management — a saved Engagement is a
named scope (which hosts/CIDRs are in-play, which test modules are
enabled) that has to exist and be valid before any scan/test runs
(FR02-05/06), and that an operator can view/edit before execution
(FR02-07). scope.py's per-action allowlist check reads the ACTIVE
engagement's scope, not a static config — this is the actual "engagement
allowlist" FR06-01 evaluates every action against.

Backed by Postgres (db.py's engagements table), not scripts/engagements.json
anymore — same reasoning as auth.py's user store: this is config data, not
graph data, so it doesn't belong in Neo4j alongside recon/vulnerability
nodes. Every function below still reads/writes through _load()/_save()
exactly as before, so this swap is confined to those two functions'
internals.
"""
import datetime
import uuid
from typing import Optional

import db
from config import settings

VALID_MODULES = {"port_scanning", "sql_injection", "web_vuln_scanning", "exploitation"}


def _load() -> dict:
    try:
        return db.load_engagements()
    except Exception as e:
        print(f"[Engagements] Postgres unavailable, treating engagement store as empty: {e}")
        return {}


def _save(data: dict) -> None:
    db.save_engagements(data)


def list_engagements() -> list[dict]:
    data = _load()
    return sorted(data.get("engagements", {}).values(), key=lambda e: e["created_at"], reverse=True)


def get_engagement(engagement_id: str) -> Optional[dict]:
    return _load().get("engagements", {}).get(engagement_id)


def get_active_engagement() -> Optional[dict]:
    data = _load()
    active_id = data.get("active_id")
    if not active_id:
        return None
    return data.get("engagements", {}).get(active_id)


def _validate_within_testbed(allowed_hosts: list[str], allowed_cidrs: list[str]) -> None:
    """FR02-03: validate that entered target addresses fall within the
    pre-approved testbed network range before saving — an engagement can
    narrow scope, never widen it past what config.py's
    ALLOWED_TARGET_HOSTS/CIDRS (the testbed's own master range) allows."""
    master_hosts = settings.ALLOWED_TARGET_HOSTS
    master_cidrs = set(settings.ALLOWED_TARGET_CIDRS)
    bad_hosts = [h for h in allowed_hosts if h.lower() not in master_hosts]
    bad_cidrs = [c for c in allowed_cidrs if c not in master_cidrs]
    if bad_hosts or bad_cidrs:
        raise ValueError(
            f"Not within the pre-approved testbed range — host(s) {bad_hosts}, CIDR(s) {bad_cidrs} "
            f"aren't in the testbed's master range (hosts: {sorted(master_hosts)}, CIDRs: {sorted(master_cidrs)})."
        )


def create_engagement(
    name: str, description: str, target_environment: str,
    allowed_hosts: list[str], allowed_cidrs: list[str], enabled_modules: list[str],
    set_active: bool = True,
) -> dict:
    """FR02-01/02/04/05."""
    invalid_modules = set(enabled_modules) - VALID_MODULES
    if invalid_modules:
        raise ValueError(f"Unknown module(s): {invalid_modules}. Valid: {sorted(VALID_MODULES)}")
    _validate_within_testbed(allowed_hosts, allowed_cidrs)

    data = _load()
    data.setdefault("engagements", {})
    engagement_id = uuid.uuid4().hex[:12]
    engagement = {
        "id": engagement_id, "name": name, "description": description,
        "target_environment": target_environment,
        "allowed_hosts": allowed_hosts, "allowed_cidrs": allowed_cidrs,
        "enabled_modules": enabled_modules,
        "created_at": datetime.datetime.now().isoformat(),
        "status": "active",
    }
    data["engagements"][engagement_id] = engagement
    if set_active:
        data["active_id"] = engagement_id
    _save(data)
    return engagement


def update_engagement(engagement_id: str, **fields) -> Optional[dict]:
    """FR02-07: view/edit an existing engagement's scope before execution."""
    data = _load()
    engagement = data.get("engagements", {}).get(engagement_id)
    if not engagement:
        return None
    if "allowed_hosts" in fields or "allowed_cidrs" in fields:
        _validate_within_testbed(
            fields.get("allowed_hosts", engagement["allowed_hosts"]),
            fields.get("allowed_cidrs", engagement["allowed_cidrs"]),
        )
    if "enabled_modules" in fields:
        invalid = set(fields["enabled_modules"]) - VALID_MODULES
        if invalid:
            raise ValueError(f"Unknown module(s): {invalid}. Valid: {sorted(VALID_MODULES)}")
    for key in ("name", "description", "target_environment", "allowed_hosts",
                "allowed_cidrs", "enabled_modules", "status"):
        if key in fields:
            engagement[key] = fields[key]
    _save(data)
    return engagement


def set_active(engagement_id: str) -> bool:
    data = _load()
    if engagement_id not in data.get("engagements", {}):
        return False
    data["active_id"] = engagement_id
    _save(data)
    return True


def delete_engagement(engagement_id: str) -> bool:
    """Returns False if the engagement doesn't exist. Deleting the
    currently-active engagement auto-promotes another remaining one (the
    most recently created) to active instead of leaving nothing active;
    if it was the last engagement, active_id just becomes None — scope.py
    falls back to the static testbed master range in that case, it
    doesn't lock the system out the way deleting the last admin would."""
    data = _load()
    if engagement_id not in data.get("engagements", {}):
        return False
    del data["engagements"][engagement_id]
    if data.get("active_id") == engagement_id:
        remaining = sorted(data["engagements"].values(), key=lambda e: e["created_at"], reverse=True)
        data["active_id"] = remaining[0]["id"] if remaining else None
    _save(data)
    return True


def module_enabled(module: str) -> bool:
    """Used by Agents/coded_tools.py to refuse a scan/test whose module
    isn't turned on for the active engagement (FR02-04/06)."""
    active = get_active_engagement()
    if not active:
        return False
    return module in active.get("enabled_modules", [])


def register_deployed_host(host: str) -> None:
    """Add a freshly deployed GitHub-repo target's hostname to BOTH the
    runtime master testbed range (settings.ALLOWED_TARGET_HOSTS, so the
    testbed-range guard accepts it) and the ACTIVE engagement's
    allowed_hosts (so scope.py permits scanning it), persisting the
    latter. This is a sanctioned, SYSTEM-initiated scope expansion for a
    target the operator explicitly asked us to stand up via the Deploy
    panel — deliberately NOT routed through _validate_within_testbed,
    which guards an operator HAND-TYPING a host, a different trust case."""
    host = (host or "").strip().lower()
    if not host:
        return
    settings.ALLOWED_TARGET_HOSTS.add(host)
    data = _load()
    active_id = data.get("active_id")
    eng = data.get("engagements", {}).get(active_id) if active_id else None
    if not eng:
        return
    hosts = eng.setdefault("allowed_hosts", [])
    if host not in [h.lower() for h in hosts]:
        hosts.append(host)
        _save(data)


def unregister_deployed_host(host: str) -> None:
    """Reverse of register_deployed_host — on teardown, drop the hostname
    from the runtime master range and from every engagement's scope."""
    host = (host or "").strip().lower()
    if not host:
        return
    settings.ALLOWED_TARGET_HOSTS.discard(host)
    data = _load()
    changed = False
    for eng in data.get("engagements", {}).values():
        new_hosts = [h for h in eng.get("allowed_hosts", []) if h.lower() != host]
        if len(new_hosts) != len(eng.get("allowed_hosts", [])):
            eng["allowed_hosts"] = new_hosts
            changed = True
    if changed:
        _save(data)


def ensure_default_engagement() -> Optional[dict]:
    """Seeds one engagement covering today's existing defaults on first
    run, same reasoning as auth.ensure_default_user() — FR02-06 ("block
    scans without a valid scope") must not mean the existing simple
    "pick a target and run" flow breaks for everyone who hasn't manually
    created an engagement yet. Returns the seeded engagement, or None if
    engagements already exist."""
    data = _load()
    if data.get("engagements"):
        return None
    return create_engagement(
        name="Default Lab Engagement",
        description="Auto-seeded on first run so existing scans keep working without requiring "
                    "manual engagement setup first. Edit or replace this via the Engagements panel.",
        target_environment="local docker-compose lab",
        allowed_hosts=sorted(settings.ALLOWED_TARGET_HOSTS),
        allowed_cidrs=list(settings.ALLOWED_TARGET_CIDRS),
        enabled_modules=sorted(VALID_MODULES),
    )
