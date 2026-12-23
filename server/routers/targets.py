"""
GitHub-repo deployment surface — stand up any public GitHub repo as a live,
in-scope, black-box-pentestable target. Wraps Agents/deploy.py's DeployAgent.

A deploy (clone -> analyze -> build -> run -> health-check) can take minutes,
so POST /deploy kicks it off as a background task and returns immediately;
the UI polls GET /{slug}/status for progress + a live log, then the new
target appears in GET /api/targets and becomes selectable in the Run panel.
"""
import asyncio
import re
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

import auth
from Agents.deploy import (
    DeployAgent, FIXED_TARGETS, get_target, is_target_running, list_targets,
    schedule_idle_stop, start_target, status as deploy_status, stop_target,
)
from server.deps import require_auth

router = APIRouter(prefix="/api/targets", tags=["targets"])

_agent = DeployAgent()
_GITHUB_RE = re.compile(r"^https?://(www\.)?github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/?$")


def _require_owner_or_admin(record: dict, username: str) -> None:
    """Own deploy or admin only — stamped at deploy time (Agents/deploy.py's
    `owner` field); anything deployed before that column existed has
    `owner=None` and is admin-only to see/manage at all."""
    if auth.get_user_role(username) == "admin":
        return
    if record.get("owner") != username:
        raise HTTPException(status_code=403, detail="Not your deployed target.")


def _check_target_access(name: str, username: str) -> None:
    """Fixed lab targets (dvwa/juice-shop/vulnerable-host) are shared
    infra — every account can start/stop/view them. A deployed
    GitHub-repo target belongs to whoever deployed it; only they (or
    admin) may touch it. No-op if `name` isn't a deployed target at all
    (the caller's own 404 handles that)."""
    if name in FIXED_TARGETS:
        return
    rec = get_target(name)
    if rec:
        _require_owner_or_admin(rec, username)


class DeployRequest(BaseModel):
    repo_url: str
    branch: Optional[str] = None
    env: Optional[dict] = None
    port: Optional[int] = None


@router.get("")
async def list_all(username: str = Depends(require_auth), as_user: Optional[str] = None):
    """Every deployed target (persisted) plus any in-flight deploy —
    filtered to the caller's own (admin sees everyone's). A deployed
    GitHub-repo target is no longer shared just because it exists;
    unlike a fixed lab target (GET /fixed, always shared), this is
    something a specific account stood up with their own GitHub token
    and owns. `as_user` (admin-only — see server/routers/users.py's
    per-user drill-down) narrows that view to one specific account's
    own deployed targets."""
    is_admin = auth.get_user_role(username) == "admin"
    if as_user and not is_admin:
        raise HTTPException(status_code=403, detail="as_user is admin-only.")
    if as_user:
        return [t for t in list_targets() if t.get("owner") == as_user]
    if is_admin:
        return list_targets()
    return [t for t in list_targets() if t.get("owner") == username]


@router.get("/fixed")
async def list_fixed():
    """The fixed docker-compose lab targets (dvwa/juice-shop/vulnerable-host)
    with their live running state, so the dashboard can show a Start/Stop
    button per target — registered ahead of GET /{slug} below so "fixed"
    isn't swallowed as a slug."""
    return [
        {"name": name, "container": info["container"], "running": await is_target_running(name)}
        for name, info in FIXED_TARGETS.items()
    ]


@router.post("/deploy")
async def deploy(payload: DeployRequest, username: str = Depends(require_auth)):
    """Start a background deploy of `repo_url`. Returns the slug + initial
    status immediately; poll /{slug}/status for progress.

    Any authenticated user can deploy — they own what they deploy (can
    tear it down themselves, see DELETE /{slug} below) and it's built
    with THEIR OWN GitHub token if they've connected one
    (server/routers/github_oauth.py), which is what makes a private
    repo_url work here too, not just a public one."""
    url = payload.repo_url.strip()
    if not _GITHUB_RE.match(url):
        raise HTTPException(
            status_code=400,
            detail="repo_url must be a valid GitHub repo URL, e.g. https://github.com/owner/name "
                   "(private repos work too, once GitHub is connected).",
        )
    from Agents.deploy import _slugify, _STATUS, _load_targets
    slug = _slugify(url)
    existing = _load_targets().get("targets", {}).get(slug)
    if slug in _STATUS and _STATUS[slug].get("status") == "deploying":
        raise HTTPException(status_code=409, detail=f"'{slug}' is already being deployed.")
    if existing and existing.get("status") == "running":
        raise HTTPException(status_code=409,
                            detail=f"'{slug}' is already deployed and running. Tear it down first to re-deploy.")
    github_token = auth.get_github_token(username)
    # fire-and-forget; status is tracked in Agents.deploy._STATUS
    asyncio.create_task(_agent.deploy(url, payload.branch, payload.env, payload.port, github_token, username))
    return {"slug": slug, "status": "deploying",
            "message": f"Deploying {url} as '{slug}'. Poll /api/targets/{slug}/status for progress."}


@router.post("/{name}/start")
async def start(name: str, username: str = Depends(require_auth)):
    """Manual Run button — bring a target (fixed lab or deployed) up to
    look at it in a browser, independent of running a pentest against it.
    Arms the same idle-auto-stop a real run would, so a manually-started
    target doesn't sit running forever either. Fixed lab targets are
    shared — any account can start/stop those; a deployed GitHub-repo
    target is owner-or-admin only (_check_target_access)."""
    _check_target_access(name, username)
    started = await start_target(name)
    if not started:
        raise HTTPException(status_code=404, detail=f"'{name}' isn't a target this app manages.")
    schedule_idle_stop(name)
    return {"name": name, "status": "running"}


@router.post("/{name}/stop")
async def stop(name: str, username: str = Depends(require_auth)):
    """Manual Stop button — stops immediately, no idle wait."""
    _check_target_access(name, username)
    stopped = await stop_target(name)
    if not stopped:
        raise HTTPException(status_code=404, detail=f"'{name}' isn't a target this app manages.")
    return {"name": name, "status": "stopped"}


@router.get("/{name}/running")
async def running(name: str, username: str = Depends(require_auth)):
    """Live docker state (not the persisted deploy-time `status` field,
    which goes stale the moment something's idle-auto-stopped or manually
    stopped) — the Deploy panel polls this to show the Run/Stop button's
    real current state."""
    _check_target_access(name, username)
    live = await is_target_running(name)
    if live is None:
        raise HTTPException(status_code=404, detail=f"'{name}' isn't a target this app manages.")
    return {"name": name, "running": live}


@router.get("/{slug}/status")
async def get_status(slug: str, username: str = Depends(require_auth)):
    _check_target_access(slug, username)
    st = deploy_status(slug)
    if not st:
        raise HTTPException(status_code=404, detail=f"No target or deploy named '{slug}'.")
    return st


@router.get("/{slug}/logs")
async def get_logs(slug: str, username: str = Depends(require_auth)):
    """Container logs (for debugging a build that started but misbehaves)."""
    _check_target_access(slug, username)
    try:
        out = await _agent.logs(slug)
    except Exception as e:
        raise HTTPException(status_code=404, detail=f"No logs for '{slug}': {e}")
    return {"slug": slug, "logs": out}


@router.get("/{slug}")
async def get_one(slug: str, username: str = Depends(require_auth)):
    rec = get_target(slug)
    if not rec:
        raise HTTPException(status_code=404, detail=f"No target named '{slug}'.")
    _require_owner_or_admin(rec, username)
    return rec


@router.delete("/{slug}")
async def teardown(slug: str, username: str = Depends(require_auth)):
    """Stop + remove the container, image, clone and scope entry.
    Owner-or-admin only."""
    rec = get_target(slug)
    if not rec:
        raise HTTPException(status_code=404, detail=f"No target named '{slug}'.")
    _require_owner_or_admin(rec, username)
    return await _agent.teardown(slug)
