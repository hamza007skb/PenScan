"""
FR02 Target Configuration & Scope Management — a saved Engagement is a
named scope (which hosts/CIDRs are in-play, which test modules are
enabled) that has to exist and be valid before any scan/test runs
(FR02-05/06), and that an operator can view/edit before execution
(FR02-07). scope.py's per-action allowlist check reads the CALLING
USER's active engagement, not a global config — this is the actual
"engagement allowlist" FR06-01 evaluates every action against.

Per-user ownership: every engagement has an `owner` (None for the
auto-seeded default, which every account starts out pointed at), and
which engagement is "active" is tracked per-user (db.py's
users.active_engagement_id), not a single value shared by everyone — a
normal user's own scan is scoped by their own active engagement,
independent of anyone else's.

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


def list_engagements(username: Optional[str] = None, is_admin: bool = False) -> list[dict]:
    """Admin (or no username given — internal/CLI use) sees every
    engagement; a normal user only sees their own plus the ownerless
    auto-seeded default everyone starts on."""
    data = _load()
    engs = sorted(data.get("engagements", {}).values(), key=lambda e: e["created_at"], reverse=True)
    if is_admin or username is None:
        return engs
    return [e for e in engs if e.get("owner") in (None, username)]


def get_engagement(engagement_id: str) -> Optional[dict]:
    return _load().get("engagements", {}).get(engagement_id)


def _resolve_active_engagement_id(username: Optional[str]) -> Optional[str]:
    data = _load()
    engs = data.get("engagements", {})
    if not engs:
        return None
    if username:
        active_id = db.get_user_active_engagement_id(username)
        if active_id and active_id in engs:
            return active_id
    # No specific active engagement set for this user (or no username
    # given at all — CLI/background use) — fall back to the oldest/
    # default one, the same one every fresh account starts pointed at.
    return sorted(engs.values(), key=lambda e: e["created_at"])[0]["id"]


def get_active_engagement(username: Optional[str] = None) -> Optional[dict]:
    engagement_id = _resolve_active_engagement_id(username)
    if not engagement_id:
        return None
    return _load().get("engagements", {}).get(engagement_id)


def is_active_for(engagement_id: str, username: Optional[str] = None) -> bool:
    """Whether `engagement_id` is THIS viewer's own resolved active
    engagement — the only correct source of truth for an "active" badge
    in the UI now that activeness is per-user, not a stored field on the
    engagement row itself (the old `status` field is a separate,
    unrelated lifecycle label and was never toggled by activate/
    set_active — using it for "is this active" was the bug that made
    every engagement look active at once)."""
    return _resolve_active_engagement_id(username) == engagement_id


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
    owner: Optional[str] = None, set_active: bool = True,
) -> dict:
    """FR02-01/02/04/05. `owner=None` is reserved for the auto-seeded
    default engagement — every real, operator-created one has an owner,
    the account that created it, and only that account (or an admin) can
    edit/delete/activate it (server/routers/engagements_router.py)."""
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
        "status": "active", "owner": owner,
    }
    data["engagements"][engagement_id] = engagement
    _save(data)
    if set_active and owner:
        db.set_user_active_engagement_id(owner, engagement_id)
    return engagement


def update_engagement(engagement_id: str, **fields) -> Optional[dict]:
    """FR02-07: view/edit an existing engagement's scope before execution.
    Ownership itself is immutable here — ownership checks happen at the
    router level before this is even called."""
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


def set_active(engagement_id: str, username: str) -> bool:
    if engagement_id not in _load().get("engagements", {}):
        return False
    db.set_user_active_engagement_id(username, engagement_id)
    return True


def delete_engagement(engagement_id: str) -> bool:
    """Returns False if the engagement doesn't exist. Any account whose
    active engagement was this one falls back to the default the next
    time get_active_engagement() resolves for them (_resolve_active_
    engagement_id's fallback) — nobody is left permanently pointed at a
    row that no longer exists."""
    data = _load()
    if engagement_id not in data.get("engagements", {}):
        return False
    del data["engagements"][engagement_id]
    _save(data)
    db.clear_active_engagement_everywhere(engagement_id)
    return True


def module_enabled(module: str, username: Optional[str] = None) -> bool:
    """Used by Agents/coded_tools.py to refuse a scan/test whose module
    isn't turned on for the CALLING USER's active engagement (FR02-04/06)."""
    active = get_active_engagement(username)
    if not active:
        return False
    return module in active.get("enabled_modules", [])


def register_deployed_host(host: str, username: Optional[str] = None) -> None:
    """Add a freshly deployed GitHub-repo target's hostname to BOTH the
    runtime master testbed range (settings.ALLOWED_TARGET_HOSTS, so the
    testbed-range guard accepts it) and the DEPLOYING USER's active
    engagement's allowed_hosts (so scope.py permits scanning it for the
    person who actually deployed it), persisting the latter. This is a
    sanctioned, SYSTEM-initiated scope expansion for a target the
    operator explicitly asked us to stand up via the Deploy panel —
    deliberately NOT routed through _validate_within_testbed, which
    guards an operator HAND-TYPING a host, a different trust case."""
    host = (host or "").strip().lower()
    if not host:
        return
    settings.ALLOWED_TARGET_HOSTS.add(host)
    data = _load()
    engagement_id = _resolve_active_engagement_id(username)
    eng = data.get("engagements", {}).get(engagement_id) if engagement_id else None
    if not eng:
        return
    hosts = eng.setdefault("allowed_hosts", [])
    if host not in [h.lower() for h in hosts]:
        hosts.append(host)
        _save(data)


def unregister_deployed_host(host: str) -> None:
    """Reverse of register_deployed_host — on teardown, drop the hostname
    from the runtime master range and from every engagement's scope
    (not just the deploying user's — once it's gone, it's gone for
    everyone who had it in scope)."""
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
    """Seeds one ownerless engagement covering today's existing defaults
    on first run, same reasoning as auth.ensure_default_user() — FR02-06
    ("block scans without a valid scope") must not mean the existing
    simple "pick a target and run" flow breaks for everyone who hasn't
    manually created an engagement yet. Every account (new or existing)
    falls back to this one until they create/activate their own
    (_resolve_active_engagement_id's fallback). Returns the seeded
    engagement, or None if engagements already exist."""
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
        owner=None, set_active=False,
    )
