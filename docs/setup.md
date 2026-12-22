# Setup

## Prerequisites

- Python 3 with a virtualenv (`.venv/`)
- Node.js (frontend uses Vite + React + TypeScript)
- Docker + Docker Compose (the lab: DVWA, OWASP Juice Shop, Metasploitable2,
  a custom HRMS testbed, Neo4j ×2, MinIO, Milvus, a Kali Linux tools container)
- An OpenAI API key, or a locally running Ollama instance, for the LLM backend

## Backend

```bash
cd FYP_Phase2
pip install -r server/requirements.txt
PYTHONUNBUFFERED=1 uvicorn server.main:app --reload --port 8000
```

`PYTHONUNBUFFERED=1` matters whenever stdout is redirected to a log file
(`... > backend.log 2>&1 &`): Python fully buffers stdout in that case, so the
agent's own progress `print()` calls can sit unflushed for minutes, making a
long-running step look hung in the log when it's actually progressing
normally. Without it, a step that takes a few minutes (a real nmap/sqlmap/
nuclei chain) can look identical to a genuine stuck process.

Swagger UI is then available at `http://localhost:8000/docs`.

On first launch, if no users exist yet, a default admin account is seeded —
check the backend's startup log for the generated username/password and
change it before exposing the app beyond localhost.

## Frontend

```bash
cd frontend
npm install
npm run dev
```

Vite serves the dashboard at `http://localhost:5173` by default, configured
to talk to the backend at `http://localhost:8000`.

## Docker lab

The lab targets are started/stopped through the Docker panel in the
dashboard, or directly via `docker start <container>` / `docker compose`
from `docker/` once the images have been built the first time. See
[architecture.md](architecture.md) §13 for what each container is and
[data-model.md](data-model.md) for how discovered hosts/services/findings end
up represented once a scan runs against one of them.

## Environment variables (`config.py`)

All of these have working defaults for local development; only the ones
under "LLM / secrets" need to actually be set before a real run.

**LLM / secrets**
- `LLM_PROVIDER` — `openai` (default) or `ollama`
- `OPENAI_API_KEY`, `OPENAI_MODEL` (default `gpt-4o-mini`)
- `OLLAMA_MODEL` (default `llama3.1`), `OLLAMA_BASE_URL`
- `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET` — only needed to enable the
  "Connect GitHub" private-repo deploy flow (empty by default, so the button
  just reports "not configured" on a fresh checkout)

**Knowledge graph / data stores**
- `NEO4J_URI` / `NEO4J_USER` / `NEO4J_PASSWORD` — the live per-engagement
  working graph (default `neo4j://127.0.0.1:7687`)
- `NEO4J_KG_URI` / `NEO4J_KG_USER` / `NEO4J_KG_PASSWORD` — the curated CVE
  knowledge graph, a separate instance (default `neo4j://127.0.0.1:7688`)
- `ENABLE_CVE_KNOWLEDGE_GRAPH` — `true`/`false`; with it off, the agent's
  CVE-matching tools are left out of its toolbox entirely (used for the A/B
  comparison in [evaluation.md](evaluation.md))
- `MILVUS_HOST` / `MILVUS_PORT` — RAG vector store
- `HISTORY_DIR` (default `History`), `REPORT_DIR`, `ALLOWLIST_PATH`,
  `ENGAGEMENTS_PATH`

**Auth / safety**
- `DEFAULT_ADMIN_USERNAME` / `DEFAULT_ADMIN_PASSWORD` — the auto-seeded
  first-run account
- `SESSION_IDLE_TIMEOUT_SECONDS` (default 1800)
- `ALLOWED_TARGET_HOSTS` / `ALLOWED_TARGET_CIDRS` — the master testbed scope
  every engagement's own allowlist is validated against
- `APPROVAL_TIMEOUT_SECONDS` (default 600) — how long a pending exploitation
  approval waits before being auto-denied

**Report branding**
- `REPORT_ORG_NAME` (default `PenScan Security`), `REPORT_CONFIDENTIALITY`
  (default `CONFIDENTIAL — For Internal Use Only`)

**Tuning / timeouts**
- `MAX_LOOP_ITERATIONS`, `MAX_PARALLEL_AGENTS`, `MAX_PLANNING_ROUNDS`,
  `MAX_LOOP_ITERATIONS_PARALLEL`
- `TOOL_TIMEOUT_DEFAULT`, `TOOL_TIMEOUT_INSTALL`, `TOOL_TIMEOUT_SQLMAP_EXPLOIT`,
  `TOOL_TIMEOUT_PYTHON_SCRIPT`
