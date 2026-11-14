# PenScan API server

HTTP interface over the existing agent pipeline. **No agent/graph/RAG logic was
changed** — every endpoint imports and calls the existing classes/functions in
`Agents/`, `graph.py`, `nmap/`, `sqli/`, `fuff/`, and `scripts/allowlist.json`
exactly as they already exist.

## Run

```bash
cd FYP_Practical/FinalYearProject          # must run from here — docker_cmds.py
                                            # uses a relative path to docker/
source .venv/bin/activate                  # or create one: python3 -m venv .venv
pip install -r requirements.txt
pip install -r server/requirements.txt
uvicorn server.main:app --reload --port 8000
```

Open **http://localhost:8000/docs** for interactive Swagger UI covering every endpoint.

## What each endpoint needs running

| Endpoint | External dependency |
|---|---|
| `GET /api/health` | none |
| `GET /api/allowlist` | none — reads `scripts/allowlist.json` |
| `GET /api/history`, `GET /api/history/{filename}` | none — reads `History/*.json` |
| `GET /api/docker/status`, `POST /api/docker/start` | Docker daemon running |
| `GET /api/neo4j/hosts`, `/paths`, `/vulnerabilities` | Neo4j running at `neo4j://127.0.0.1:7687` (`neo4j`/`11223344`, same as `ReconAgent`/`ExecutionAgent`) |
| `POST /api/graph/run` | Ollama (`deepseek-llm:7b`), Neo4j, and the Docker lab (`docker compose up -d` in `docker/`) — this is exactly what `python main.py` already requires |
| `POST /api/rag/{nmap,sqli,fuff}/search` | Milvus (`localhost:19530`) + Ollama embeddings (`nomic-embed-text`) **and** `pip install langchain-community pymilvus` — these were never in the project's top-level `requirements.txt`, same gap that exists for running the standalone RAG scripts today |

Errors from the underlying agents/drivers are returned as HTTP 500 with the
original exception message — never silently swallowed.
