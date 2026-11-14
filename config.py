"""
Single source of truth for connection settings and autonomy safety limits,
shared by every Agents/*.py file and by server/*.py. Every default here
matches what used to be hardcoded separately in ExecutionAgent, ReconAgent
and server/config.py — this just stops them from being able to drift out
of sync with each other.
"""
import os

from dotenv import load_dotenv

# Loads FinalYearProject/.env if present (silently does nothing if it's
# missing) *before* the os.getenv() calls below run, so a key dropped into
# .env takes effect without exporting it into the shell manually.
load_dotenv()


class Settings:
    # --- Neo4j ---
    NEO4J_URI: str = os.getenv("NEO4J_URI", "neo4j://127.0.0.1:7687")
    NEO4J_USER: str = os.getenv("NEO4J_USER", "neo4j")
    NEO4J_PASSWORD: str = os.getenv("NEO4J_PASSWORD", "testpassword")

    # --- LLM provider: OpenAI only ---
    # See llm.py's get_llm() for the factory that reads these.
    OPENAI_API_KEY: str = os.getenv("OPENAI_API_KEY", "")
    OPENAI_MODEL: str = os.getenv("OPENAI_MODEL", "gpt-4o-mini")

    # --- Milvus (RAG retriever classes) ---
    MILVUS_HOST: str = os.getenv("MILVUS_HOST", "localhost")
    MILVUS_PORT: str = os.getenv("MILVUS_PORT", "19530")

    # --- Paths ---
    HISTORY_DIR: str = os.getenv("HISTORY_DIR", "History")
    REPORT_DIR: str = os.getenv("REPORT_DIR", "History/reports")
    ALLOWLIST_PATH: str = os.getenv("ALLOWLIST_PATH", "scripts/allowlist.json")

    # --- Autonomy safety limits ---
    # Hard cap on the agent's tool-call loop (agent.py derives its
    # recursion_limit from this) so a misbehaving LLM or a genuinely stuck
    # target can't spin the agent indefinitely.
    MAX_LOOP_ITERATIONS: int = int(os.getenv("MAX_LOOP_ITERATIONS", "10"))

    # --- Tool execution / install timeouts (seconds) ---
    TOOL_TIMEOUT_DEFAULT: int = int(os.getenv("TOOL_TIMEOUT_DEFAULT", "300"))
    TOOL_TIMEOUT_INSTALL: int = int(os.getenv("TOOL_TIMEOUT_INSTALL", "300"))
    # sqlmap --dump-all on a confirmed finding needs more room than a
    # plain discovery run — observed timing out at the old 600s default
    # mid-dump against a real target.
    TOOL_TIMEOUT_SQLMAP_EXPLOIT: int = int(os.getenv("TOOL_TIMEOUT_SQLMAP_EXPLOIT", "1500"))
    # Budget for an agent-written ad-hoc Python script (run_python_script) —
    # generous enough for a handful of HTTP requests, not for a long scan.
    TOOL_TIMEOUT_PYTHON_SCRIPT: int = int(os.getenv("TOOL_TIMEOUT_PYTHON_SCRIPT", "120"))

    # Ports treated as "web" even when nmap's service-name guess is vague
    # (e.g. "unknown", "ppp") — used to decide whether planning/execution
    # has anything in its toolkit to point at this target.
    WEB_PORT_HINTS = (80, 443, 3000, 8000, 8080, 8081, 8443)


settings = Settings()
