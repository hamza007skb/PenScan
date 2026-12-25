"""
FR01 User Authentication & Dashboard — login/logout, OTP-verified signup,
OTP-based forgot/reset-password, and "Sign in with Google" — backed by
auth.py (credential verification + account records), sessions.py (the
live session token), otp.py (one-time 6-digit email codes),
pending_signup.py (accounts/OAuth identities staged but not yet real),
and email_service.py (the actual emails). "Sign in with GitHub" lives in
server/routers/github_oauth.py instead — it shares that file's existing
OAuth round-trip and pending-state store with the (separate-purpose)
"connect my GitHub for deploys" flow, branching on which one a given
request is for; it calls back into this file's _login_or_stage_oauth()
for the actual find-or-stage logic, shared with Google's own callback.

This router is deliberately NOT behind server/deps.py's require_auth —
you can't need a token to get one. /google/login and /google/callback are
real BROWSER NAVIGATIONS (the user clicks a link, Google itself redirects
the browser back), same reasoning as github_oauth.py's own /login and
/callback.
"""
import secrets
import time
from typing import Optional

import httpx
from fastapi import APIRouter, Header, HTTPException, Query
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, EmailStr

import auth
import email_service
import otp
import pending_signup
import sessions
from config import settings
from server.deps import extract_token

router = APIRouter(prefix="/api/auth", tags=["auth"])


class LoginRequest(BaseModel):
    username: str
    password: str


class SignupRequest(BaseModel):
    username: str
    password: str
    email: EmailStr


class VerifySignupRequest(BaseModel):
    email: EmailStr
    otp: str


class ResendSignupOtpRequest(BaseModel):
    email: EmailStr


class ForgotPasswordRequest(BaseModel):
    email: EmailStr


class ResetPasswordRequest(BaseModel):
    email: EmailStr
    otp: str
    new_password: str


class CompleteOAuthSignupRequest(BaseModel):
    setup_token: str
    username: str


@router.post("/signup")
async def signup(payload: SignupRequest):
    """Step 1 of 2: validates everything BUT doesn't create the account
    yet — stages it (pending_signup.py) and emails a 6-digit code to
    prove the address is real and theirs. /signup/verify is what
    actually calls auth.create_user()."""
    if not payload.username or not payload.password:
        raise HTTPException(status_code=400, detail="username and password are required.")
    weakness = auth.validate_password_strength(payload.password)
    if weakness:
        raise HTTPException(status_code=400, detail=weakness)
    if auth.user_exists(payload.username):
        raise HTTPException(status_code=409, detail=f"Username '{payload.username}' is already taken.")
    if auth.find_username_by_email(payload.email):
        raise HTTPException(status_code=409, detail="An account with this email already exists.")
    pending_signup.stage_local_signup(payload.email, payload.username, payload.password)
    code = otp.create_otp("signup", payload.email)
    email_service.send_otp_email(payload.email, code, "signup")
    return {"ok": True, "message": "We've sent a verification code to your email."}


@router.post("/signup/resend")
async def resend_signup_otp(payload: ResendSignupOtpRequest):
    code = otp.create_otp("signup", payload.email)
    email_service.send_otp_email(payload.email, code, "signup")
    return {"ok": True, "message": "A new code has been sent."}


@router.post("/signup/verify")
async def verify_signup(payload: VerifySignupRequest):
    """Step 2 of 2: the code just emailed by /signup proves the address
    is real — only now does the account actually get created."""
    if not otp.verify_otp("signup", payload.email, payload.otp):
        raise HTTPException(status_code=400, detail="That code is incorrect or has expired.")
    staged = pending_signup.pop_local_signup(payload.email)
    if not staged:
        raise HTTPException(status_code=400, detail="This signup has expired — start again.")
    if not auth.create_user(staged["username"], staged["password"], role="user",
                             email=payload.email, auth_provider="local"):
        raise HTTPException(status_code=409, detail=f"Username '{staged['username']}' is already taken.")
    token = sessions.create_session(staged["username"])
    return {"token": token, "username": staged["username"], "role": "user"}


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


@router.post("/forgot-password")
async def forgot_password(payload: ForgotPasswordRequest):
    """Always returns the same generic response whether or not the email
    is actually on file — telling the caller "no account with that
    email" here would let anyone enumerate which emails are registered,
    just by watching which addresses get a different response."""
    username = auth.find_username_by_email(payload.email)
    if username:
        code = otp.create_otp("password-reset", payload.email)
        email_service.send_otp_email(payload.email, code, "password-reset")
    return {"ok": True, "message": "If an account exists for that email, a code has been sent."}


@router.post("/reset-password")
async def reset_password(payload: ResetPasswordRequest):
    # Validate the password BEFORE consuming the code — consuming it is
    # what invalidates it, so a rejected password must never burn an
    # otherwise-still-valid code the operator will want to retry.
    weakness = auth.validate_password_strength(payload.new_password)
    if weakness:
        raise HTTPException(status_code=400, detail=weakness)
    if not otp.verify_otp("password-reset", payload.email, payload.otp):
        raise HTTPException(status_code=400, detail="That code is incorrect or has expired.")
    username = auth.find_username_by_email(payload.email)
    if not username:
        raise HTTPException(status_code=400, detail="That code is incorrect or has expired.")
    auth.set_password(username, payload.new_password)
    return {"ok": True}


@router.post("/oauth/complete-signup")
async def complete_oauth_signup(payload: CompleteOAuthSignupRequest):
    """The second half of a brand-new Google/GitHub sign-in — see
    _login_or_stage_oauth() below. No password: the provider already
    proved who they are, this call only has to pick a username."""
    staged = pending_signup.pop_oauth_signup(payload.setup_token)
    if not staged:
        raise HTTPException(status_code=400, detail="This sign-up has expired — sign in again to restart it.")
    if not payload.username or not payload.username.strip():
        raise HTTPException(status_code=400, detail="Choose a username.")
    if auth.user_exists(payload.username):
        raise HTTPException(status_code=409, detail=f"Username '{payload.username}' is already taken.")
    auth.create_user(payload.username, password=None, role="user",
                      email=staged["email"], auth_provider=staged["provider"])
    token = sessions.create_session(payload.username)
    return {"token": token, "username": payload.username, "role": "user"}


# --- Sign in with Google ---

_GOOGLE_AUTHORIZE_URL = "https://accounts.google.com/o/oauth2/v2/auth"
_GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
_GOOGLE_USERINFO_URL = "https://www.googleapis.com/oauth2/v2/userinfo"

# CSRF `state` store for the OAuth round-trip, same pattern as
# github_oauth.py's own _pending_states — a plain in-memory dict is
# enough for this single-process lab tool.
_STATE_TTL_SECONDS = 600
_pending_google_states: dict[str, float] = {}


def _prune_expired_google_states() -> None:
    now = time.time()
    for s, created_at in list(_pending_google_states.items()):
        if now - created_at > _STATE_TTL_SECONDS:
            _pending_google_states.pop(s, None)


@router.get("/google/login")
async def google_login():
    """Redirects the browser to Google's own consent page. No auth
    dependency — this IS how you log in, you don't need to be logged in
    already (unlike github_oauth.py's /login, which connects an ALREADY
    logged-in account's GitHub for deploys)."""
    if not settings.GOOGLE_CLIENT_ID or not settings.GOOGLE_CLIENT_SECRET:
        raise HTTPException(
            status_code=503,
            detail="Google sign-in is not configured — set GOOGLE_CLIENT_ID/GOOGLE_CLIENT_SECRET "
                   "in .env (register an OAuth Client at console.cloud.google.com first).",
        )
    _prune_expired_google_states()
    state = secrets.token_urlsafe(24)
    _pending_google_states[state] = time.time()
    authorize_url = (
        f"{_GOOGLE_AUTHORIZE_URL}"
        f"?client_id={settings.GOOGLE_CLIENT_ID}"
        f"&redirect_uri={settings.GOOGLE_OAUTH_CALLBACK_URL}"
        "&response_type=code"
        "&scope=openid%20email%20profile"
        f"&state={state}"
    )
    return RedirectResponse(authorize_url)


@router.get("/google/callback")
async def google_callback(code: str = Query(...), state: str = Query(...)):
    """Google redirects here after the user approves. Exchanges `code`
    for an access token, fetches the account's email, and either logs in
    the existing local account that email belongs to, or stages a new
    one and sends the browser on to "choose a username" instead of
    creating it outright — see _login_or_stage_oauth()."""
    _prune_expired_google_states()
    if state not in _pending_google_states:
        return RedirectResponse(f"{settings.FRONTEND_URL}/?auth_error=invalid_or_expired_state")
    _pending_google_states.pop(state, None)

    async with httpx.AsyncClient(timeout=15) as client:
        token_resp = await client.post(
            _GOOGLE_TOKEN_URL,
            data={
                "client_id": settings.GOOGLE_CLIENT_ID,
                "client_secret": settings.GOOGLE_CLIENT_SECRET,
                "code": code,
                "redirect_uri": settings.GOOGLE_OAUTH_CALLBACK_URL,
                "grant_type": "authorization_code",
            },
        )
        token_data = token_resp.json()
        access_token = token_data.get("access_token")
        if not access_token:
            error_desc = token_data.get("error_description", "no access_token in Google's response")
            return RedirectResponse(f"{settings.FRONTEND_URL}/?auth_error={error_desc}")

        userinfo_resp = await client.get(
            _GOOGLE_USERINFO_URL, headers={"Authorization": f"Bearer {access_token}"},
        )
        if userinfo_resp.status_code != 200:
            return RedirectResponse(f"{settings.FRONTEND_URL}/?auth_error=could_not_fetch_profile")
        profile = userinfo_resp.json()
        email = profile.get("email")
        if not email:
            return RedirectResponse(f"{settings.FRONTEND_URL}/?auth_error=google_account_has_no_email")

    return _login_or_stage_oauth(email, profile.get("name"), "google")


def _login_or_stage_oauth(email: str, display_name: Optional[str], provider: str) -> RedirectResponse:
    """Shared by Google's callback above and GitHub's sign-in branch in
    github_oauth.py. An existing local account matched by email logs
    straight in (however it was originally created) — a session token
    goes back in the URL exactly as before. A brand-new email does NOT
    get an account created on the spot: it's staged under a fresh setup
    token, and the browser is sent to a "choose a username" step
    (POST /oauth/complete-signup actually creates it) — the user never
    gets a system-generated username they didn't pick, and is never
    asked for a password the OAuth provider already made unnecessary."""
    existing = auth.find_username_by_email(email)
    if existing:
        session_token = sessions.create_session(existing)
        return RedirectResponse(f"{settings.FRONTEND_URL}/?auth_token={session_token}")

    setup_token = secrets.token_urlsafe(24)
    pending_signup.stage_oauth_signup(setup_token, email, provider, display_name)
    suggested = (display_name or email.split("@")[0]).strip().lower().replace(" ", "_")
    suggested = "".join(c for c in suggested if c.isalnum() or c == "_") or "user"
    return RedirectResponse(
        f"{settings.FRONTEND_URL}/?oauth_setup_token={setup_token}&oauth_suggested_username={suggested}"
    )
