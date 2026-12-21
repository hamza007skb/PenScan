"""
FR01 User Authentication — username/password login, validated against
stored records. NFR02-03: passwords are stored as a bcrypt hash, never
plaintext.

A plain JSON-file user store (scripts/users.json), not a database table —
consistent with this project's existing lightweight config pattern
(scripts/allowlist.json) and appropriate for a single/small-operator lab
tool, not a multi-tenant production system. See sessions.py for the
logged-in-session half of auth.

Multi-user RBAC: every record carries a `role` of "admin" or "user".
A record with no `role` key (every account created before this field
existed) is treated as "admin" — the one account that existed before
multi-user support *was* the admin, so that's the correct backward-
compat default, not an arbitrary one.
"""
import datetime
import json
import os
from typing import Optional

import bcrypt

from config import settings

USERS_PATH = os.getenv("USERS_PATH", "scripts/users.json")
VALID_ROLES = ("admin", "user")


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


def create_user(username: str, password: str, role: str = "user") -> bool:
    """Returns False if the username already exists."""
    if role not in VALID_ROLES:
        raise ValueError(f"role must be one of {VALID_ROLES}, got {role!r}")
    users = _load_users()
    if username in users:
        return False
    hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
    users[username] = {
        "password_hash": hashed,
        "role": role,
        "created_at": datetime.datetime.now().isoformat(),
    }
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


def get_user_role(username: str) -> Optional[str]:
    record = _load_users().get(username)
    if not record:
        return None
    return record.get("role", "admin")  # see module docstring: no-role == pre-RBAC admin


def list_users() -> list[dict]:
    """Username/role/created_at only — never the password hash."""
    return [
        {"username": u, "role": r.get("role", "admin"), "created_at": r.get("created_at")}
        for u, r in _load_users().items()
    ]


def _admin_count(users: dict) -> int:
    return sum(1 for r in users.values() if r.get("role", "admin") == "admin")


def update_user_role(username: str, role: str) -> bool:
    """Returns False if the user doesn't exist, or if this would demote
    the last remaining admin (nobody should be able to lock every admin
    out of user management)."""
    if role not in VALID_ROLES:
        raise ValueError(f"role must be one of {VALID_ROLES}, got {role!r}")
    users = _load_users()
    if username not in users:
        return False
    if users[username].get("role", "admin") == "admin" and role != "admin" and _admin_count(users) <= 1:
        return False
    users[username]["role"] = role
    _save_users(users)
    return True


def set_password(username: str, new_password: str) -> bool:
    users = _load_users()
    if username not in users:
        return False
    users[username]["password_hash"] = bcrypt.hashpw(new_password.encode(), bcrypt.gensalt()).decode()
    _save_users(users)
    return True


def delete_user(username: str) -> bool:
    """Returns False if the user doesn't exist, or if they're the last
    remaining admin — same lockout guard as update_user_role."""
    users = _load_users()
    if username not in users:
        return False
    if users[username].get("role", "admin") == "admin" and _admin_count(users) <= 1:
        return False
    del users[username]
    _save_users(users)
    return True


def set_github_token(username: str, access_token: str, github_username: Optional[str] = None) -> bool:
    """Stores the OAuth access token on the user's own record (see
    server/routers/github_oauth.py) — same file-permission trust model
    as the bcrypt hash already stored here, not a separate secrets store;
    this is a small/single-operator lab tool, not a multi-tenant product
    (see module docstring)."""
    users = _load_users()
    if username not in users:
        return False
    users[username]["github_token"] = access_token
    users[username]["github_username"] = github_username
    _save_users(users)
    return True


def get_github_token(username: str) -> Optional[str]:
    return _load_users().get(username, {}).get("github_token")


def get_github_connection(username: str) -> dict:
    record = _load_users().get(username, {})
    return {"connected": bool(record.get("github_token")), "github_username": record.get("github_username")}


def clear_github_token(username: str) -> bool:
    users = _load_users()
    if username not in users:
        return False
    users[username].pop("github_token", None)
    users[username].pop("github_username", None)
    _save_users(users)
    return True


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
    create_user(default_username, default_password, role="admin")
    return default_password
