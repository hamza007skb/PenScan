"""
One-time 6-digit email codes — used by both signup verification and
forgot-password. A plain module-level dict, not a database table, same
reasoning as sessions.py/password_reset.py: this process is the only
place that needs to know about a pending code.

Keyed by (purpose, email) so the same email can have an independent
signup-verification code and a password-reset code outstanding at once
without colliding.
"""
import datetime
import secrets
from typing import Optional

from config import settings

# (purpose, email) -> {"code": str, "created_at": datetime, "attempts": int}
_pending_otps: dict[tuple[str, str], dict] = {}

# A wrong code 6 times in a row burns it — same spirit as a bank OTP,
# so the 6-digit space can't just be brute-forced online.
_MAX_ATTEMPTS = 6


def _key(purpose: str, email: str) -> tuple[str, str]:
    return (purpose, email.strip().lower())


def create_otp(purpose: str, email: str) -> str:
    """A fresh code always replaces any earlier pending one for the same
    (purpose, email) — requesting a new one invalidates the last."""
    code = f"{secrets.randbelow(1_000_000):06d}"
    _pending_otps[_key(purpose, email)] = {
        "code": code, "created_at": datetime.datetime.now(), "attempts": 0,
    }
    return code


def _is_expired(record: dict) -> bool:
    age = datetime.datetime.now() - record["created_at"]
    return age.total_seconds() > settings.OTP_TTL_SECONDS


def verify_otp(purpose: str, email: str, code: str) -> bool:
    """Consumes the pending code on a correct match (or once attempts
    are exhausted) so it can't be replayed; leaves it in place on a
    wrong-but-not-yet-exhausted guess, so the real code the user is
    about to re-type still works."""
    key = _key(purpose, email)
    record = _pending_otps.get(key)
    if not record or _is_expired(record):
        _pending_otps.pop(key, None)
        return False
    if record["code"] != (code or "").strip():
        record["attempts"] += 1
        if record["attempts"] >= _MAX_ATTEMPTS:
            _pending_otps.pop(key, None)
        return False
    _pending_otps.pop(key, None)
    return True


def has_pending_otp(purpose: str, email: str) -> bool:
    record = _pending_otps.get(_key(purpose, email))
    return bool(record and not _is_expired(record))
