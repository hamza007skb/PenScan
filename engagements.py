"""
FR02 Target Configuration & Scope Management — a saved Engagement is a
named scope (which hosts/CIDRs are in-play, which test modules are
enabled) that has to exist and be valid before any scan/test runs
(FR02-05/06), and that an operator can view/edit before execution
(FR02-07). scope.py's per-action allowlist check reads the ACTIVE
engagement's scope, not a static config — this is the actual "engagement
allowlist" FR06-01 evaluates every action against.

A plain JSON-file store (scripts/engagements.json), same reasoning as
auth.py's user store: this is config data, not graph data, so it doesn't
belong in Neo4j alongside recon/vulnerability nodes.
"""
import datetime
import json
import os
import uuid
from typing import Optional

from config import settings

VALID_MODULES = {"port_scanning", "sql_injection"}


def _load() -> dict:
    if os.path.exists(settings.ENGAGEMENTS_PATH):
        try:
            with open(settings.ENGAGEMENTS_PATH) as f:
                return json.load(f)
        except Exception:
            return {}
    return {}


def _save(data: dict) -> None:
    os.makedirs(os.path.dirname(settings.ENGAGEMENTS_PATH) or ".", exist_ok=True)
    with open(settings.ENGAGEMENTS_PATH, "w") as f:
        json.dump(data, f, indent=2)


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


def module_enabled(module: str) -> bool:
    """Used by Agents/coded_tools.py to refuse a scan/test whose module
    isn't turned on for the active engagement (FR02-04/06)."""
    active = get_active_engagement()
    if not active:
        return False
    return module in active.get("enabled_modules", [])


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
