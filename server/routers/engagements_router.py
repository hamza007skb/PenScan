"""
FR02 Target Configuration & Scope Management — HTTP surface over
engagements.py. Named engagements_router.py (not engagements.py) to avoid
shadowing the root-level engagements.py module this file imports.
"""
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

import engagements
from config import settings
from server.deps import require_admin

router = APIRouter(prefix="/api/engagements", tags=["engagements"])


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


@router.get("")
async def list_engagements():
    """FR02-07 (list half): view existing engagements."""
    return engagements.list_engagements()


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
async def get_active():
    active = engagements.get_active_engagement()
    if not active:
        raise HTTPException(status_code=404, detail="No active engagement.")
    return active


@router.get("/{engagement_id}")
async def get_one(engagement_id: str):
    eng = engagements.get_engagement(engagement_id)
    if not eng:
        raise HTTPException(status_code=404, detail="Engagement not found.")
    return eng


@router.post("", dependencies=[Depends(require_admin)])
async def create(payload: CreateEngagementRequest):
    """FR02-01/02/04/05. Admin-only — scope changes affect every user."""
    try:
        return engagements.create_engagement(**payload.model_dump())
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.patch("/{engagement_id}", dependencies=[Depends(require_admin)])
async def update(engagement_id: str, payload: UpdateEngagementRequest):
    """FR02-07 (edit half). Admin-only, same reasoning as POST above."""
    fields = {k: v for k, v in payload.model_dump().items() if v is not None}
    try:
        updated = engagements.update_engagement(engagement_id, **fields)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if not updated:
        raise HTTPException(status_code=404, detail="Engagement not found.")
    return updated


@router.post("/{engagement_id}/activate", dependencies=[Depends(require_admin)])
async def activate(engagement_id: str):
    """Admin-only, same reasoning as POST/PATCH above."""
    ok = engagements.set_active(engagement_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Engagement not found.")
    return {"ok": True}


@router.delete("/{engagement_id}", dependencies=[Depends(require_admin)])
async def delete(engagement_id: str):
    """Admin-only, same reasoning as POST/PATCH/activate above — scope
    changes affect every user. If this was the active engagement, another
    one is auto-promoted (see engagements.delete_engagement)."""
    ok = engagements.delete_engagement(engagement_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Engagement not found.")
    return {"ok": True}
