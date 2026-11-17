"""
The logged-in-session half of auth.py — issues an opaque token on login,
validates it on every protected request, and enforces NFR02-04 ("log out
any session idle for more than 30 minutes").

A plain module-level dict, not a JWT/database-backed session store — same
reasoning as approval.py/killswitch.py: this process is the only place
that needs to know about current sessions, and a signed-token scheme
would be real complexity this single-process lab tool doesn't need.
"""
import datetime
import secrets
from typing import Optional

from config import settings

# token -> {"username": str, "created_at": datetime, "last_seen": datetime}
_sessions: dict[str, dict] = {}


def create_session(username: str) -> str:
    token = secrets.token_urlsafe(32)
    now = datetime.datetime.now()
    _sessions[token] = {"username": username, "created_at": now, "last_seen": now}
    return token


def _is_expired(record: dict) -> bool:
    idle_for = datetime.datetime.now() - record["last_seen"]
    return idle_for.total_seconds() > settings.SESSION_IDLE_TIMEOUT_SECONDS


def validate_session(token: Optional[str]) -> Optional[str]:
    """Returns the username if `token` is a live, non-idle-expired
    session, touching its last_seen on success (so a session that's
    actively being used doesn't age out mid-use). Returns None otherwise
    — including silently removing an idle-expired session, FR01-05's
    "logout terminates the session" applying just as well to an idle
    timeout as to an explicit click."""
    if not token:
        return None
    record = _sessions.get(token)
    if not record:
        return None
    if _is_expired(record):
        del _sessions[token]
        return None
    record["last_seen"] = datetime.datetime.now()
    return record["username"]


def destroy_session(token: str) -> bool:
    return _sessions.pop(token, None) is not None
