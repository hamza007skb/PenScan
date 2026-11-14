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

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from server.routers import allowlist, docker, graph, history, neo4j, rag, reports

app = FastAPI(
    title="PenScan API",
    description="HTTP interface over the existing autonomous pentest agent pipeline. "
                 "Every endpoint calls existing agent/graph/retriever code as-is.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],  # Vite dev server
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(graph.router)
app.include_router(docker.router)
app.include_router(neo4j.router)
app.include_router(history.router)
app.include_router(rag.router)
app.include_router(allowlist.router)
app.include_router(reports.router)


@app.get("/api/health")
async def health():
    return {"status": "ok"}
