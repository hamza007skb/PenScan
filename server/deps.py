"""
FR01-06: "restrict access to all system modules to authenticated users
only." server/main.py attaches `require_auth` as a dependency to every
router except auth.py's own (login has to be reachable without a token
yet) and the bare health check.

RBAC: `require_role`/`require_admin` build on `require_auth` rather than
replacing it, so a route that needs admin still benefits from the same
token-extraction/session-validation logic — only the extra role check is
new. Looked up fresh from auth.py on every request (not cached on the
session at login time) so an admin changing someone's role takes effect
on their very next request, not only after they log in again.
"""
from typing import Optional

from fastapi import Depends, Header, HTTPException, Query

import auth
import sessions


def extract_token(authorization: Optional[str]) -> Optional[str]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    return authorization[len("Bearer "):]


async def require_auth(
    authorization: Optional[str] = Header(default=None),
    token: Optional[str] = Query(default=None),
) -> str:
    """Returns the logged-in username, or raises 401.

    `token` as a query param is a fallback for EventSource/SSE
    connections — the browser's EventSource API can't set a custom
    Authorization header, so the two streaming routes (run/stream,
    run-parallel/stream) append it to the URL instead; every other
    route uses the header."""
    actual_token = extract_token(authorization) or token
    username = sessions.validate_session(actual_token)
    if not username:
        raise HTTPException(status_code=401, detail="Not authenticated.")
    return username


def require_role(role: str):
    """Dependency factory — `Depends(require_role("admin"))` on a route
    (or `require_admin` below for the common case) only lets that role
    through, after `require_auth` already confirmed the session is live."""
    async def checker(username: str = Depends(require_auth)) -> str:
        if auth.get_user_role(username) != role:
            raise HTTPException(status_code=403, detail=f"'{role}' role required for this action.")
        return username
    return checker


require_admin = require_role("admin")
