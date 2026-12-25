"""
FastAPI app exposing the existing PenScan pipeline over HTTP.

Run from inside FinalYearProject/ (so Agents/docker_cmds.py's relative
`working_dir="../FinalYearProject/docker"` keeps resolving exactly as it
does today):

    cd FYP_Practical/FinalYearProject
    pip install -r server/requirements.txt
    PYTHONUNBUFFERED=1 uvicorn server.main:app --reload --port 8000

Then open http://localhost:8000/docs for the auto-generated Swagger UI.

`PYTHONUNBUFFERED=1` matters when stdout is redirected to a log file
(e.g. `... > backend.log 2>&1 &`): Python fully-buffers stdout in that
case, so `print()` calls in Agents/orchestrator.py and docker_cmds.py
(which is where every tool-install/docker-exec step logs its progress)
can sit unflushed for minutes — a long-running step then LOOKS hung in
the log when it is actually progressing normally. Confirmed directly:
identical runs showed no output past "Checking Kali container..." for
3+ minutes without this flag, and full step-by-step progress within
seconds with it. uvloop vs the stdlib asyncio loop was not the cause —
both behave identically once output is unbuffered.
"""

import asyncio
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware

import auth
import engagements
from config import settings
from server.deps import require_admin, require_auth
from server.routers import (
    allowlist, auth as auth_router, docker, engagements_router, github_oauth, graph,
    ground_truth, history, neo4j, overview, rag, reports, targets, users,
)


@asynccontextmanager
async def _lifespan(_app: FastAPI):
    """First-run bootstrapping so the app isn't unusable out of the box:
    one default operator account (auth.py) and one engagement covering
    today's existing lab targets (engagements.py). Both are no-ops once
    real ones exist. Infra comes up FIRST, before any of that — auth/
    engagements/allowlist/deployed-targets are all Postgres-backed now
    (db.py), so the database itself has to actually be reachable before
    anything tries to read or seed it."""
    # Bring up the whole lab infra (docker-compose.yml: Kali, both Neo4j
    # instances, MinIO, Milvus, Postgres) automatically on backend startup,
    # rather than waiting for the first pentest run to trigger it lazily
    # (which is still what OrchestratorAgent.ensure_lab_ready does today,
    # as a cheap no-op once everything's already up). A deploy's own
    # build/health-check previously had no such guarantee and could
    # misreport a perfectly working target as "unreachable" purely because
    # Kali itself hadn't been started yet.
    try:
        from Agents.orchestrator import OrchestratorAgent
        await OrchestratorAgent().ensure_lab_ready({})
    except Exception as exc:
        print(f"[Startup] ensure_lab_ready skipped: {exc}")

    # Postgres takes a few seconds to accept connections after `docker
    # start`/`docker compose up`, even once the container itself is
    # "running" — retry instead of letting the very first real query
    # (inside ensure_default_user below) be the thing that fails.
    import db
    for attempt in range(10):
        try:
            db.get_engine()
            break
        except Exception as exc:
            if attempt == 9:
                print(f"[Startup] Postgres still unreachable after 10 attempts: {exc}")
            else:
                await asyncio.sleep(2)

    password = auth.ensure_default_user()
    if password:
        print(f"[Auth] No users existed — seeded default account "
              f"'{settings.DEFAULT_ADMIN_USERNAME}' / '{password}'. "
              f"Change this before exposing the app beyond localhost.")
    engagements.ensure_default_engagement()
    # Re-add any previously deployed GitHub-repo targets' hostnames to the
    # runtime scope so the Safety Gate keeps permitting them after a restart,
    # and start each one's own container back up (outside docker-compose,
    # so nothing else does this for them).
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
    # settings.FRONTEND_URL is already the one place that knows where the
    # frontend actually lives (OAuth redirects use it too) — the Vite dev
    # server's own origin is always included as well so local development
    # keeps working unchanged when FRONTEND_URL is pointed at a real
    # production domain instead.
    allow_origins=list({settings.FRONTEND_URL, "http://localhost:5173", "http://127.0.0.1:5173"}),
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
# Admin-only: nothing a role="user" account should ever reach.
app.include_router(users.router, dependencies=[Depends(require_admin)])
# No router-level dependency here — github_oauth.py's own routes each
# declare the right per-route dependency (its module docstring explains
# why /login needs one shape and /callback needs none at all).
app.include_router(github_oauth.router)


@app.get("/api/health")
async def health():
    return {"status": "ok"}
