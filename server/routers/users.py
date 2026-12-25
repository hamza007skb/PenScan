"""
Admin-side user management — create/list/edit-role/reset-password/delete
operator accounts. Mounted in server/main.py behind
`Depends(server.deps.require_admin)` at the router level (not per-route),
since nothing here should ever be reachable by a `role="user"` account.
"""
from typing import Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

import auth

router = APIRouter(prefix="/api/users", tags=["users"])


class CreateUserRequest(BaseModel):
    username: str
    password: str
    role: str = "user"
    email: Optional[str] = None


class UpdateUserRequest(BaseModel):
    role: Optional[str] = None
    password: Optional[str] = None


@router.get("")
async def list_users():
    return auth.list_users()


@router.post("")
async def create_user(payload: CreateUserRequest):
    if payload.role not in auth.VALID_ROLES:
        raise HTTPException(status_code=400, detail=f"role must be one of {auth.VALID_ROLES}.")
    if not payload.username or not payload.password:
        raise HTTPException(status_code=400, detail="username and password are required.")
    weakness = auth.validate_password_strength(payload.password)
    if weakness:
        raise HTTPException(status_code=400, detail=weakness)
    if not auth.create_user(payload.username, payload.password, role=payload.role, email=payload.email):
        raise HTTPException(status_code=409, detail=f"User '{payload.username}' already exists.")
    return {"ok": True, "username": payload.username, "role": payload.role}


@router.patch("/{username}")
async def update_user(username: str, payload: UpdateUserRequest):
    if not auth.user_exists(username):
        raise HTTPException(status_code=404, detail=f"User '{username}' not found.")
    if payload.role is not None:
        if payload.role not in auth.VALID_ROLES:
            raise HTTPException(status_code=400, detail=f"role must be one of {auth.VALID_ROLES}.")
        if not auth.update_user_role(username, payload.role):
            raise HTTPException(
                status_code=409,
                detail="Refused: this would leave the system with no admin account.",
            )
    if payload.password is not None:
        if not payload.password:
            raise HTTPException(status_code=400, detail="password cannot be empty.")
        weakness = auth.validate_password_strength(payload.password)
        if weakness:
            raise HTTPException(status_code=400, detail=weakness)
        auth.set_password(username, payload.password)
    return {"ok": True}


@router.delete("/{username}")
async def delete_user(username: str):
    if not auth.user_exists(username):
        raise HTTPException(status_code=404, detail=f"User '{username}' not found.")
    if not auth.delete_user(username):
        raise HTTPException(
            status_code=409,
            detail="Refused: this is the last remaining admin account.",
        )
    return {"ok": True}
