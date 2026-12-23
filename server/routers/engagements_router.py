"""
FR02 Target Configuration & Scope Management — HTTP surface over
engagements.py. Named engagements_router.py (not engagements.py) to avoid
shadowing the root-level engagements.py module this file imports.
"""
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

import auth
import engagements
from config import settings
from server.deps import require_auth

router = APIRouter(prefix="/api/engagements", tags=["engagements"])


def _is_admin(username: str) -> bool:
    return auth.get_user_role(username) == "admin"


def _require_owner_or_admin(engagement: dict, username: str) -> None:
    """Editing/deleting an engagement: owner-or-admin only. The ownerless
    auto-seeded default has no owner, so nobody but admin may edit or
    delete THAT ROW — but *activating* it (selecting it as your own
    active engagement) is a non-destructive action every account may do;
    see _require_activatable below, used by POST /activate instead of
    this stricter check."""
    if _is_admin(username):
        return
    if engagement.get("owner") != username:
        raise HTTPException(status_code=403, detail="Not your engagement.")


def _require_activatable(engagement: dict, username: str) -> None:
    """Any account may set the ownerless shared default as their own
    active engagement, or their own owned one; admin may activate any.
    Activating never modifies the engagement row itself (only the
    caller's own users.active_engagement_id), so this is intentionally
    looser than _require_owner_or_admin above."""
    if _is_admin(username):
        return
    owner = engagement.get("owner")
    if owner is not None and owner != username:
        raise HTTPException(status_code=403, detail="Not your engagement.")


class CreateEngagementRequest(BaseModel):
    name: str
    description: str = ""
    target_environment: str = ""
    allowed_hosts: list[str]
    allowed_cidrs: list[str] = []
    enabled_modules: list[str]


class UpdateEngagementRequest(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    target_environment: Optional[str] = None
    allowed_hosts: Optional[list[str]] = None
    allowed_cidrs: Optional[list[str]] = None
    enabled_modules: Optional[list[str]] = None
    status: Optional[str] = None


def _with_is_active(eng: dict, username: str) -> dict:
    """Attaches `is_active`, computed fresh per request relative to the
    CALLING user — not the stored `status` field, which is an unrelated
    lifecycle label set once at creation and never toggled by activate/
    set_active. Exactly one engagement in a given response ever comes
    back is_active=true for that caller: their own single resolved
    active engagement (engagements.is_active_for)."""
    return {**eng, "is_active": engagements.is_active_for(eng["id"], username)}


@router.get("")
async def list_engagements(username: str = Depends(require_auth), as_user: Optional[str] = None):
    """FR02-07 (list half): view existing engagements — a normal user
    sees only their own (plus the ownerless default everyone starts on);
    admin sees every engagement, with its owner, so they can tell whose
    is whose. Exactly one of these comes back `is_active: true` — the
    caller's own resolved active engagement, never more than one.
    `as_user` (admin-only — see server/routers/users.py's per-user
    drill-down) narrows that view to one specific account's own
    engagements, with is_active resolved for THAT account too."""
    if as_user and not _is_admin(username):
        raise HTTPException(status_code=403, detail="as_user is admin-only.")
    if as_user:
        engs = engagements.list_engagements(as_user, is_admin=False)
        return [_with_is_active(e, as_user) for e in engs]
    engs = engagements.list_engagements(username, is_admin=_is_admin(username))
    return [_with_is_active(e, username) for e in engs]


@router.get("/valid-scope")
async def valid_scope():
    """The testbed's own master range (config.py) — what any engagement's
    allowed_hosts/allowed_cidrs is allowed to be drawn from (FR02-03).
    Lets the frontend offer only valid choices instead of letting the
    operator type something create_engagement will just reject."""
    return {
        "hosts": sorted(settings.ALLOWED_TARGET_HOSTS),
        "cidrs": settings.ALLOWED_TARGET_CIDRS,
        "modules": sorted(engagements.VALID_MODULES),
    }


@router.get("/active")
async def get_active(username: str = Depends(require_auth)):
    """Resolves THIS caller's own active engagement, not a global one."""
    active = engagements.get_active_engagement(username)
    if not active:
        raise HTTPException(status_code=404, detail="No active engagement.")
    return _with_is_active(active, username)


@router.get("/{engagement_id}")
async def get_one(engagement_id: str, username: str = Depends(require_auth)):
    eng = engagements.get_engagement(engagement_id)
    if not eng:
        raise HTTPException(status_code=404, detail="Engagement not found.")
    # The ownerless default is viewable by everyone (it's in everyone's
    # list); an owned one is owner-or-admin only.
    if eng.get("owner"):
        _require_owner_or_admin(eng, username)
    return _with_is_active(eng, username)


@router.post("")
async def create(payload: CreateEngagementRequest, username: str = Depends(require_auth)):
    """FR02-01/02/04/05. Any authenticated user creates and owns their
    own engagement — no admin step needed. Newly created engagements
    become that user's active one immediately (create_engagement's
    default set_active=True), replacing whatever they had active
    before — never a second one alongside it."""
    try:
        created = engagements.create_engagement(**payload.model_dump(), owner=username)
        return _with_is_active(created, username)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.patch("/{engagement_id}")
async def update(engagement_id: str, payload: UpdateEngagementRequest, username: str = Depends(require_auth)):
    """FR02-07 (edit half). Owner-or-admin only."""
    eng = engagements.get_engagement(engagement_id)
    if not eng:
        raise HTTPException(status_code=404, detail="Engagement not found.")
    _require_owner_or_admin(eng, username)
    fields = {k: v for k, v in payload.model_dump().items() if v is not None}
    try:
        updated = engagements.update_engagement(engagement_id, **fields)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if not updated:
        raise HTTPException(status_code=404, detail="Engagement not found.")
    return _with_is_active(updated, username)


@router.post("/{engagement_id}/activate")
async def activate(engagement_id: str, username: str = Depends(require_auth)):
    """Sets THIS caller's own active engagement, not a global one
    (engagements.set_active writes to users.active_engagement_id for
    `username` — overwriting whichever one they had before, so exactly
    one engagement is ever active for a given account at a time).
    Anyone may activate their own engagement or the shared default;
    only admin may activate someone else's."""
    eng = engagements.get_engagement(engagement_id)
    if not eng:
        raise HTTPException(status_code=404, detail="Engagement not found.")
    _require_activatable(eng, username)
    ok = engagements.set_active(engagement_id, username)
    if not ok:
        raise HTTPException(status_code=404, detail="Engagement not found.")
    return {"ok": True}


@router.delete("/{engagement_id}")
async def delete(engagement_id: str, username: str = Depends(require_auth)):
    """Owner-or-admin only. Any account whose active engagement was this
    one falls back to the default on their next scan (see engagements.
    delete_engagement)."""
    eng = engagements.get_engagement(engagement_id)
    if not eng:
        raise HTTPException(status_code=404, detail="Engagement not found.")
    _require_owner_or_admin(eng, username)
    ok = engagements.delete_engagement(engagement_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Engagement not found.")
    return {"ok": True}
