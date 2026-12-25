"""
Account data that isn't a real account yet — same "a plain in-memory
dict is enough for this single-process lab tool" reasoning as
sessions.py/otp.py:

- A local signup (server/routers/auth.py's POST /signup) stages
  {username, password, email} here, under the email, until the operator
  types back the OTP that was just sent to that same email (POST
  /signup/verify) — only then does auth.create_user() ever run. This
  means an email typo or an abandoned signup never leaves a half-made
  account behind; worst case, this dict entry just expires.
- A brand-new Google/GitHub sign-in (an email with no existing local
  account) stages {email, provider, display_name} here, under a random
  setup token, instead of creating the account immediately — the
  operator still has to choose their own username (POST
  /oauth/complete-signup) before the account is real. Identity is
  already verified by the OAuth provider at this point, so no password
  is asked for.
"""
import datetime
from typing import Optional

from config import settings

# email (lowercased) -> {"username": str, "password": str, "created_at": datetime}
_pending_local_signups: dict[str, dict] = {}

# setup_token -> {"email": str, "provider": str, "display_name": str|None, "created_at": datetime}
_pending_oauth_signups: dict[str, dict] = {}


def _norm(email: str) -> str:
    return email.strip().lower()


def stage_local_signup(email: str, username: str, password: str) -> None:
    _pending_local_signups[_norm(email)] = {
        "username": username, "password": password, "created_at": datetime.datetime.now(),
    }


def _is_expired(record: dict, ttl_seconds: int) -> bool:
    age = datetime.datetime.now() - record["created_at"]
    return age.total_seconds() > ttl_seconds


def pop_local_signup(email: str) -> Optional[dict]:
    """Returns {username, password} and discards the staged record —
    called only after otp.verify_otp() already confirmed the code, so
    this never has to re-check expiry itself (the OTP's own expiry is
    the real deadline)."""
    record = _pending_local_signups.pop(_norm(email), None)
    if not record:
        return None
    return {"username": record["username"], "password": record["password"]}


def stage_oauth_signup(setup_token: str, email: str, provider: str, display_name: Optional[str]) -> None:
    _pending_oauth_signups[setup_token] = {
        "email": email, "provider": provider, "display_name": display_name,
        "created_at": datetime.datetime.now(),
    }


def pop_oauth_signup(setup_token: str) -> Optional[dict]:
    record = _pending_oauth_signups.pop(setup_token, None)
    if not record:
        return None
    if _is_expired(record, settings.OAUTH_SIGNUP_TTL_SECONDS):
        return None
    return record
