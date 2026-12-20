"""
FastAPI app exposing the existing PenScan pipeline over HTTP.

Run from inside FinalYearProject/ (so Agents/docker_cmds.py's relative
`working_dir="../FinalYearProject/docker"` keeps resolving exactly as it
does today):

    cd FYP_Practical/FinalYearProject
    pip install -r server/requirements.txt
    uvicorn server.main:app --reload --port 8000

Then open http://localhost:8000/docs for the auto-generated Swagger UI.
"""

from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware

import auth
import engagements
from config import settings
from server.deps import require_auth
from server.routers import (
    allowlist, auth as auth_router, docker, engagements_router, graph,
    ground_truth, history, neo4j, overview, rag, reports, targets,
)


@asynccontextmanager
async def _lifespan(_app: FastAPI):
    """First-run bootstrapping so the app isn't unusable out of the box:
    one default operator account (auth.py) and one engagement covering
    today's existing lab targets (engagements.py). Both are no-ops once
    real ones exist."""
    password = auth.ensure_default_user()
    if password:
        print(f"[Auth] No users existed — seeded default account "
              f"'{settings.DEFAULT_ADMIN_USERNAME}' / '{password}'. "
              f"Change this before exposing the app beyond localhost.")
    engagements.ensure_default_engagement()
    # Re-add any previously deployed GitHub-repo targets' hostnames to the
    # runtime scope so the Safety Gate keeps permitting them after a restart.
    try:
        from Agents.deploy import restore_deployed_scope
        restore_deployed_scope()
    except Exception as exc:
        print(f"[Deploy] restore_deployed_scope skipped: {exc}")
    yield


app = FastAPI(
    title="PenScan API",
    description="HTTP interface over the existing autonomous pentest agent pipeline. "
                 "Every endpoint calls existing agent/graph/retriever code as-is.",
    version="1.0.0",
    lifespan=_lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],  # Vite dev server
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# FR01-06: "restrict access to all system modules to authenticated users
# only" — every router below requires a valid session except auth.router
# itself (you can't need a token to get one) and the bare health check.
_protected = [Depends(require_auth)]
app.include_router(auth_router.router)
app.include_router(graph.router, dependencies=_protected)
app.include_router(docker.router, dependencies=_protected)
app.include_router(neo4j.router, dependencies=_protected)
app.include_router(history.router, dependencies=_protected)
app.include_router(rag.router, dependencies=_protected)
app.include_router(allowlist.router, dependencies=_protected)
app.include_router(reports.router, dependencies=_protected)
app.include_router(overview.router, dependencies=_protected)
app.include_router(engagements_router.router, dependencies=_protected)
app.include_router(ground_truth.router, dependencies=_protected)
app.include_router(targets.router, dependencies=_protected)


@app.get("/api/health")
async def health():
    return {"status": "ok"}
