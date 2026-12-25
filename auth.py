"""
FR01 User Authentication — username/password login, validated against
stored records, plus Google/GitHub sign-in (server/routers/auth.py) and a
forgot-password flow (password_reset.py + email_service.py). NFR02-03:
passwords are stored as a bcrypt hash, never plaintext.

Backed by Postgres (db.py's users table), not scripts/users.json anymore —
every function below still reads/writes through _load_users()/
_save_users() exactly as before, so this swap is confined to those two
functions' internals. See sessions.py for the logged-in-session half of
auth.

Multi-user RBAC: every record carries a `role` of "admin" or "user".
A record with no `role` key (every account created before this field
existed) is treated as "admin" — the one account that existed before
multi-user support *was* the admin, so that's the correct backward-
compat default, not an arbitrary one.
"""
import datetime
import re
import secrets
from typing import Optional

import bcrypt

import db
from config import settings

VALID_ROLES = ("admin", "user")
VALID_AUTH_PROVIDERS = ("local", "google", "github")

_PASSWORD_RULES: list[tuple[re.Pattern, str]] = [
    (re.compile(r".{8,}"), "at least 8 characters"),
    (re.compile(r"[A-Z]"), "an uppercase letter"),
    (re.compile(r"[a-z]"), "a lowercase letter"),
    (re.compile(r"\d"), "a digit"),
    (re.compile(r"[^A-Za-z0-9]"), "a special character"),
]


def validate_password_strength(password: str) -> Optional[str]:
    """Returns a human-readable reason the password is too weak, or None
    if it passes every rule. Checked server-side on every path that sets
    a password (signup, admin-set, self-service reset) — the frontend's
    own live checklist is a UX convenience, not the real enforcement."""
    missing = [desc for pattern, desc in _PASSWORD_RULES if not pattern.search(password or "")]
    if missing:
        return "Password must have " + ", ".join(missing) + "."
    return None


def _unusable_password_hash() -> str:
    """A real bcrypt hash of a random string nobody will ever type — used
    for a Google/GitHub-created account so `password_hash` never has to
    become nullable, while verify_credentials() still correctly refuses
    every password for that account (it was never issued one) unless
    they later set one via /reset-password."""
    return bcrypt.hashpw(secrets.token_urlsafe(32).encode(), bcrypt.gensalt()).decode()


def _load_users() -> dict:
    try:
        return db.load_users()
    except Exception as e:
        print(f"[Auth] Postgres unavailable, treating user store as empty: {e}")
        return {}


def _save_users(users: dict) -> None:
    db.save_users(users)


def create_user(
    username: str, password: Optional[str] = None, role: str = "user",
    email: Optional[str] = None, auth_provider: str = "local",
) -> bool:
    """Returns False if the username already exists. `password=None` is
    only valid for a non-local `auth_provider` (Google/GitHub sign-in
    creating the account on first login) — it gets a real but unusable
    hash instead (see _unusable_password_hash); a local signup always
    needs a real password, already validated by the caller."""
    if role not in VALID_ROLES:
        raise ValueError(f"role must be one of {VALID_ROLES}, got {role!r}")
    if auth_provider not in VALID_AUTH_PROVIDERS:
        raise ValueError(f"auth_provider must be one of {VALID_AUTH_PROVIDERS}, got {auth_provider!r}")
    if password is None and auth_provider == "local":
        raise ValueError("a local account needs a real password")
    users = _load_users()
    if username in users:
        return False
    hashed = _unusable_password_hash() if password is None else bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
    users[username] = {
        "password_hash": hashed,
        "role": role,
        "created_at": datetime.datetime.now().isoformat(),
        "email": email,
        "auth_provider": auth_provider,
    }
    _save_users(users)
    return True


def find_username_by_email(email: str) -> Optional[str]:
    """Used by both the OAuth callbacks (find-or-create by email) and
    /forgot-password (look up who to email a reset link to)."""
    if not email:
        return None
    email_lower = email.lower()
    for username, record in _load_users().items():
        if (record.get("email") or "").lower() == email_lower:
            return username
    return None


def get_user_email(username: str) -> Optional[str]:
    return _load_users().get(username, {}).get("email")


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
    """Username/role/created_at/email/auth_provider only — never the
    password hash."""
    return [
        {"username": u, "role": r.get("role", "admin"), "created_at": r.get("created_at"),
         "email": r.get("email"), "auth_provider": r.get("auth_provider") or "local"}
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
