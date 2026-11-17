"""
FR01-06: "restrict access to all system modules to authenticated users
only." server/main.py attaches `require_auth` as a dependency to every
router except auth.py's own (login has to be reachable without a token
yet) and the bare health check.
"""
from typing import Optional

from fastapi import Header, HTTPException, Query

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
