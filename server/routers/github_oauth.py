"""
GitHub OAuth App login — lets any authenticated user's deploy flow
(targets.py -> Agents/deploy.py) clone PRIVATE repos of THEIR OWN, not
just public ones, by attaching their own real access token instead of a
bare git URL.

This is a real "Login with GitHub" flow, not a pasted personal-access-
token field: GET /login redirects to GitHub's own authorize page, GET
/callback exchanges the returned code for an access token server-side
and stores it on the connecting user's own user record
(auth.py:set_github_token) — every user connects their own account, this
isn't shared/admin-only.

Not mounted behind a router-level `dependencies=` in server/main.py like
most routers — /login and /callback are full BROWSER NAVIGATIONS (the
user clicks a link, GitHub itself redirects the browser back), so they
can't carry an Authorization header the way a fetch() call can. /login
instead takes `require_auth` as a per-route dependency that reads the
session token from the `?token=` query param (require_auth already
supports this, same mechanism the SSE routes use); /callback has no auth
dependency at all by design — that's standard OAuth, the `state` param
IS its security boundary, not a session token. /status and /token (DELETE)
are normal fetch() calls from the SPA, so they use `require_auth`
normally via the Authorization header.
"""
import secrets
import time

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import RedirectResponse

import auth
from config import settings
from server.deps import require_auth

router = APIRouter(prefix="/api/github", tags=["github"])

# CSRF `state` store for the OAuth round-trip — same "a plain in-memory
# dict is enough for this single-process lab tool" reasoning as
# sessions.py/approval.py. Keyed by state token -> {username, created_at}.
_STATE_TTL_SECONDS = 600
_pending_states: dict[str, dict] = {}


def _prune_expired_states() -> None:
    now = time.time()
    expired = [s for s, rec in _pending_states.items() if now - rec["created_at"] > _STATE_TTL_SECONDS]
    for s in expired:
        _pending_states.pop(s, None)


@router.get("/login")
async def github_login(username: str = Depends(require_auth)):
    """Redirects the browser to GitHub's own authorize page. `username`
    comes from the caller's own session (via the `?token=` query param
    require_admin falls back to), never a caller-supplied value — so
    there's no way to connect a token to an account that isn't your own."""
    if not settings.GITHUB_CLIENT_ID or not settings.GITHUB_CLIENT_SECRET:
        raise HTTPException(
            status_code=503,
            detail="GitHub OAuth is not configured — set GITHUB_CLIENT_ID/GITHUB_CLIENT_SECRET "
                   "in .env (register an OAuth App at github.com/settings/developers first).",
        )
    _prune_expired_states()
    state = secrets.token_urlsafe(24)
    _pending_states[state] = {"username": username, "created_at": time.time()}
    authorize_url = (
        "https://github.com/login/oauth/authorize"
        f"?client_id={settings.GITHUB_CLIENT_ID}"
        f"&redirect_uri={settings.GITHUB_OAUTH_CALLBACK_URL}"
        "&scope=repo"
        f"&state={state}"
    )
    return RedirectResponse(authorize_url)


@router.get("/callback")
async def github_callback(code: str = Query(...), state: str = Query(...)):
    """GitHub redirects here after the user approves the OAuth App.
    Exchanges `code` for a real access token, stores it, bounces the
    browser back to the frontend — never exposes the token to the
    frontend directly, it stays server-side in users.json. No auth
    dependency: see module docstring for why that's correct here."""
    _prune_expired_states()
    pending = _pending_states.pop(state, None)
    if not pending:
        return RedirectResponse(f"{settings.FRONTEND_URL}/?github_error=invalid_or_expired_state")

    async with httpx.AsyncClient(timeout=15) as client:
        token_resp = await client.post(
            "https://github.com/login/oauth/access_token",
            headers={"Accept": "application/json"},
            data={
                "client_id": settings.GITHUB_CLIENT_ID,
                "client_secret": settings.GITHUB_CLIENT_SECRET,
                "code": code,
                "redirect_uri": settings.GITHUB_OAUTH_CALLBACK_URL,
            },
        )
        token_data = token_resp.json()
        access_token = token_data.get("access_token")
        if not access_token:
            error_desc = token_data.get("error_description", "no access_token in GitHub's response")
            return RedirectResponse(f"{settings.FRONTEND_URL}/?github_error={error_desc}")

        user_resp = await client.get(
            "https://api.github.com/user",
            headers={"Authorization": f"Bearer {access_token}", "Accept": "application/vnd.github+json"},
        )
        github_username = user_resp.json().get("login") if user_resp.status_code == 200 else None

    auth.set_github_token(pending["username"], access_token, github_username)
    return RedirectResponse(f"{settings.FRONTEND_URL}/?github_connected=1")


@router.get("/status")
async def github_status(username: str = Depends(require_auth)):
    """Whether the logged-in user currently has a GitHub token on file,
    and which GitHub account it belongs to."""
    return auth.get_github_connection(username)


@router.delete("/token")
async def github_disconnect(username: str = Depends(require_auth)):
    auth.clear_github_token(username)
    return {"ok": True}
