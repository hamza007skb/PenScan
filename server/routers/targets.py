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
from Agents.deploy import DeployAgent, list_targets, get_target, status as deploy_status
from server.deps import require_admin

router = APIRouter(prefix="/api/targets", tags=["targets"])

_agent = DeployAgent()
_GITHUB_RE = re.compile(r"^https?://(www\.)?github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/?$")


class DeployRequest(BaseModel):
    repo_url: str
    branch: Optional[str] = None
    env: Optional[dict] = None
    port: Optional[int] = None


@router.get("")
async def list_all():
    """Every deployed target (persisted) plus any in-flight deploy."""
    return list_targets()


@router.post("/deploy")
async def deploy(payload: DeployRequest, username: str = Depends(require_admin)):
    """Start a background deploy of `repo_url`. Returns the slug + initial
    status immediately; poll /{slug}/status for progress.

    Admin-only: this builds and runs an arbitrary repo's Docker image —
    the single highest-risk action in the app, not something a plain
    "run a pentest" user account should be able to trigger. If the admin
    has connected GitHub (server/routers/github_oauth.py), their token is
    used automatically, which is what makes a private repo_url work here
    too, not just a public one."""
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
    asyncio.create_task(_agent.deploy(url, payload.branch, payload.env, payload.port, github_token))
    return {"slug": slug, "status": "deploying",
            "message": f"Deploying {url} as '{slug}'. Poll /api/targets/{slug}/status for progress."}


@router.get("/{slug}/status")
async def get_status(slug: str):
    st = deploy_status(slug)
    if not st:
        raise HTTPException(status_code=404, detail=f"No target or deploy named '{slug}'.")
    return st


@router.get("/{slug}/logs")
async def get_logs(slug: str):
    """Container logs (for debugging a build that started but misbehaves)."""
    try:
        out = await _agent.logs(slug)
    except Exception as e:
        raise HTTPException(status_code=404, detail=f"No logs for '{slug}': {e}")
    return {"slug": slug, "logs": out}


@router.get("/{slug}")
async def get_one(slug: str):
    rec = get_target(slug)
    if not rec:
        raise HTTPException(status_code=404, detail=f"No target named '{slug}'.")
    return rec


@router.delete("/{slug}", dependencies=[Depends(require_admin)])
async def teardown(slug: str):
    """Stop + remove the container, image, clone and scope entry.
    Admin-only, same reasoning as POST /deploy above."""
    return await _agent.teardown(slug)
