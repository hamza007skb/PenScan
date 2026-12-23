"""
Wraps Agents/docker_cmds.py's DockerAgent and Agents/orchestrator.py's
OrchestratorAgent exactly as they exist — no changes to either file.
"""

from fastapi import APIRouter, HTTPException

from Agents.docker_cmds import DockerAgent
from Agents.orchestrator import OrchestratorAgent
from server.models import DockerStartResponse, DockerStatusResponse

router = APIRouter(prefix="/api/docker", tags=["docker"])


@router.get("/status", response_model=DockerStatusResponse)
async def docker_status():
    """DockerAgent.is_kali_running() as-is."""
    agent = DockerAgent()
    running = await agent.is_kali_running()
    return DockerStatusResponse(kali_running=running)


@router.post("/start", response_model=DockerStartResponse)
async def docker_start():
    """OrchestratorAgent.ensure_lab_ready(state) as-is."""
    orchestrator = OrchestratorAgent()
    try:
        result_state = await orchestrator.ensure_lab_ready({})
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    return DockerStartResponse(docker_status=result_state.get("docker_status", "UNKNOWN"))


@router.get("/containers")
async def docker_containers():
    """Health overview of every container `docker ps -a` knows about —
    infra, fixed lab targets, and deployed GitHub-repo targets alike, in
    one place instead of three separate checks. Purely informational
    (no ownership concept for infra containers), so it's open to any
    authenticated account, not admin-gated."""
    agent = DockerAgent()
    return await agent.list_containers()
