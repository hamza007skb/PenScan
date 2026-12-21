"""
FR01 User Authentication & Dashboard — login/logout, backed by auth.py
(credential verification against stored records) and sessions.py (the
live session token). This router is deliberately NOT behind
server/deps.py's require_auth — you can't need a token to get one.
"""
from typing import Optional

from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel

import auth
import sessions
from server.deps import extract_token

router = APIRouter(prefix="/api/auth", tags=["auth"])


class LoginRequest(BaseModel):
    username: str
    password: str


@router.post("/login")
async def login(payload: LoginRequest):
    """FR01-01/02: validate credentials against stored records, error on
    invalid input."""
    if not auth.verify_credentials(payload.username, payload.password):
        raise HTTPException(status_code=401, detail="Invalid username or password.")
    token = sessions.create_session(payload.username)
    return {"token": token, "username": payload.username, "role": auth.get_user_role(payload.username)}


@router.post("/logout")
async def logout(authorization: Optional[str] = Header(default=None)):
    """FR01-05: terminates the active session."""
    token = extract_token(authorization)
    if token:
        sessions.destroy_session(token)
    return {"ok": True}


@router.get("/me")
async def me(authorization: Optional[str] = Header(default=None)):
    """Lets the frontend check "am I still logged in" (e.g. after an idle
    timeout — NFR02-04) without hitting a protected route first."""
    token = extract_token(authorization)
    username = sessions.validate_session(token)
    if not username:
        raise HTTPException(status_code=401, detail="Not authenticated.")
    return {"username": username, "role": auth.get_user_role(username)}
