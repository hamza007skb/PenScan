"""
FR01 User Authentication — username/password login, validated against
stored records. NFR02-03: passwords are stored as a bcrypt hash, never
plaintext.

A plain JSON-file user store (scripts/users.json), not a database table —
consistent with this project's existing lightweight config pattern
(scripts/allowlist.json) and appropriate for a single/small-operator lab
tool, not a multi-tenant production system. See sessions.py for the
logged-in-session half of auth.
"""
import json
import os
from typing import Optional

import bcrypt

from config import settings

USERS_PATH = os.getenv("USERS_PATH", "scripts/users.json")


def _load_users() -> dict:
    if os.path.exists(USERS_PATH):
        try:
            with open(USERS_PATH) as f:
                return json.load(f)
        except Exception:
            return {}
    return {}


def _save_users(users: dict) -> None:
    os.makedirs(os.path.dirname(USERS_PATH) or ".", exist_ok=True)
    with open(USERS_PATH, "w") as f:
        json.dump(users, f, indent=2)


def create_user(username: str, password: str) -> bool:
    """Returns False if the username already exists."""
    users = _load_users()
    if username in users:
        return False
    hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
    users[username] = {"password_hash": hashed}
    _save_users(users)
    return True


def verify_credentials(username: str, password: str) -> bool:
    """FR01-02: validate against stored records."""
    users = _load_users()
    record = users.get(username)
    if not record:
        return False
    try:
        return bcrypt.checkpw(password.encode(), record["password_hash"].encode())
    except Exception:
        return False


def user_exists(username: str) -> bool:
    return username in _load_users()


def ensure_default_user() -> Optional[str]:
    """Seeds one default operator account on first run so the app isn't
    locked out of the box — the existing simple "just run against a
    target" flow has to keep working without forcing a setup step first
    (don't make the project harder to use than it already was). Returns
    the plaintext password ONLY the first time it's generated, so it can
    be printed once for the operator to change; returns None if a user
    already exists."""
    users = _load_users()
    if users:
        return None
    default_username = settings.DEFAULT_ADMIN_USERNAME
    default_password = settings.DEFAULT_ADMIN_PASSWORD
    create_user(default_username, default_password)
    return default_password
