"""
Single source of truth for connection settings and autonomy safety limits,
shared by every Agents/*.py file and by server/*.py. Every default here
matches what used to be hardcoded separately in ExecutionAgent, ReconAgent
and server/config.py — this just stops them from being able to drift out
of sync with each other.
"""
import os

from dotenv import load_dotenv

def _parse_csv(raw: str) -> list[str]:
    return [p.strip() for p in raw.split(",") if p.strip()]

# Loads FinalYearProject/.env if present (silently does nothing if it's
# missing) *before* the os.getenv() calls below run, so a key dropped into
# .env takes effect without exporting it into the shell manually.
load_dotenv()


class Settings:
    # --- Neo4j (working graph: live per-engagement recon/exploit state) ---
    NEO4J_URI: str = os.getenv("NEO4J_URI", "neo4j://127.0.0.1:7687")
    NEO4J_USER: str = os.getenv("NEO4J_USER", "neo4j")
    NEO4J_PASSWORD: str = os.getenv("NEO4J_PASSWORD", "testpassword")

    # --- Neo4j (knowledge graph: separate instance for the curated CVE/
    # AttackPattern/WeaknessCategory/Impact/Software reference graph, kept
    # physically apart from the working graph above so a leak into one
    # can't pull in the other) ---
    NEO4J_KG_URI: str = os.getenv("NEO4J_KG_URI", "neo4j://127.0.0.1:7688")
    NEO4J_KG_USER: str = os.getenv("NEO4J_KG_USER", "neo4j")
    NEO4J_KG_PASSWORD: str = os.getenv("NEO4J_KG_PASSWORD", "testpassword")

    # --- Postgres (db.py) — operational state: engagements, users,
    # allowlist, deployed targets. The audit trail (History/*.json) and
    # generated reports stay plain files on purpose (FR08-05's tamper-
    # evident, append-only design) — this is only the mutable config/
    # current-state side that used to be scripts/*.json. ---
    # Port 5433, not Postgres's default 5432 — see docker-compose.yml's
    # postgres service for why (a pre-existing native Postgres already
    # owns 5432 on this machine).
    DATABASE_URL: str = os.getenv(
        "DATABASE_URL", "postgresql+psycopg2://penscan:penscan@127.0.0.1:5433/penscan"
    )

    # --- Embedding subprocess (match_technique_by_description) ---
    # sentence-transformers/torch need numpy<2, but this project's main
    # venv also has pandas/scikit-learn (the ML Evaluator), which need
    # numpy>=2 — and on this Intel Mac, PyTorch has no wheel past 2.2.2
    # (its last x86_64 macOS release) to bridge that gap. Rather than
    # fight that conflict in-process, the embedding call runs in its own
    # small venv (.venv-embeddings/, pinned numpy<2 + torch==2.2.2) via a
    # subprocess — same reasoning as _exec_python_in_kali shelling out to
    # a different environment instead of fighting for one shared runtime.
    EMBEDDING_PYTHON_PATH: str = os.getenv(
        "EMBEDDING_PYTHON_PATH",
        os.path.join(os.path.dirname(os.path.abspath(__file__)), ".venv-embeddings", "bin", "python3"),
    )

    # Evaluation toggle: with it off, build_coded_tools() leaves out
    # fingerprint_and_match_cve / attempt_cve_exploit / match_technique_by_
    # description entirely, so the agent has no path to the CVE knowledge
    # graph at all — the control condition for an A/B comparison against
    # the same targets with it on.
    ENABLE_CVE_KNOWLEDGE_GRAPH: bool = os.getenv("ENABLE_CVE_KNOWLEDGE_GRAPH", "true").lower() == "true"

    # --- LLM provider ---
    # FR05-07: support both a cloud-hosted API and a locally-deployed
    # open-source model as the planning backend. See llm.py's get_llm()
    # for the factory that switches on LLM_PROVIDER.
    LLM_PROVIDER: str = os.getenv("LLM_PROVIDER", "openai")  # "openai" | "ollama"
    OPENAI_API_KEY: str = os.getenv("OPENAI_API_KEY", "")
    OPENAI_MODEL: str = os.getenv("OPENAI_MODEL", "gpt-4o-mini")
    OLLAMA_MODEL: str = os.getenv("OLLAMA_MODEL", "llama3.1")
    OLLAMA_BASE_URL: str = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434")

    # --- Embeddings (llm.py's get_embeddings(), used by the RAG knowledge
    # bases) — defaults to OpenAI so RAG search works without a local
    # Ollama process; switch to "ollama" for a fully air-gapped setup.
    # Embedding spaces aren't interchangeable between providers/models —
    # switching this means re-ingesting the Milvus collections, not just
    # restarting.
    EMBEDDING_PROVIDER: str = os.getenv("EMBEDDING_PROVIDER", "openai")  # "openai" | "ollama"
    OPENAI_EMBEDDING_MODEL: str = os.getenv("OPENAI_EMBEDDING_MODEL", "text-embedding-3-small")
    OLLAMA_EMBEDDING_MODEL: str = os.getenv("OLLAMA_EMBEDDING_MODEL", "nomic-embed-text")

    # --- Milvus (RAG retriever classes) ---
    MILVUS_HOST: str = os.getenv("MILVUS_HOST", "localhost")
    MILVUS_PORT: str = os.getenv("MILVUS_PORT", "19530")

    # --- Paths ---
    HISTORY_DIR: str = os.getenv("HISTORY_DIR", "History")
    REPORT_DIR: str = os.getenv("REPORT_DIR", "History/reports")
    ALLOWLIST_PATH: str = os.getenv("ALLOWLIST_PATH", "scripts/allowlist.json")

    # --- Report branding (Agents/report.py) — the report was completely
    # unbranded before; these two are the only "identity" it has. ---
    REPORT_ORG_NAME: str = os.getenv("REPORT_ORG_NAME", "PenScan Security")
    REPORT_CONFIDENTIALITY: str = os.getenv("REPORT_CONFIDENTIALITY", "CONFIDENTIAL — For Internal Use Only")

    # --- Autonomy safety limits ---
    # Hard cap on the agent's tool-call loop (agent.py derives its
    # recursion_limit from this) so a misbehaving LLM or a genuinely stuck
    # target can't spin the agent indefinitely.
    MAX_LOOP_ITERATIONS: int = int(os.getenv("MAX_LOOP_ITERATIONS", "10"))

    # How long a pending exploit approval (sqli_exploit / exploit_finding,
    # via Agents/coded_tools.py:_request_approval) waits for the operator
    # to click approve/deny before auto-denying — so a run never hangs
    # forever waiting on a browser tab that's gone.
    APPROVAL_TIMEOUT_SECONDS: int = int(os.getenv("APPROVAL_TIMEOUT_SECONDS", "600"))

    # --- Parallel multi-agent run (agent.py:run_parallel_agents) ---
    # These are safety ceilings on an autonomous process, not a prescribed
    # agent count — the planning step decides how many assignments to run
    # (up to MAX_PARALLEL_AGENTS) and whether another round is warranted
    # (up to MAX_PLANNING_ROUNDS); it can legitimately decide to use fewer.
    MAX_PARALLEL_AGENTS: int = int(os.getenv("MAX_PARALLEL_AGENTS", "4"))
    MAX_PLANNING_ROUNDS: int = int(os.getenv("MAX_PLANNING_ROUNDS", "2"))
    # Smaller than MAX_LOOP_ITERATIONS since each assignment agent is
    # narrower-scoped than the single do-everything agent.
    MAX_LOOP_ITERATIONS_PARALLEL: int = int(os.getenv("MAX_LOOP_ITERATIONS_PARALLEL", "8"))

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

    # --- Engagement scope (scope.py) ---
    # FR02/FR03-07/FR04-06/FR06-01: the "engagement allowlist" a proposed
    # action's target is checked against — a different concern from
    # ALLOWLIST_PATH above (which bounds tool FLAGS, not targets). Defaults
    # cover this lab's own docker-compose services; override via env for a
    # different testbed. CIDR covers the Docker-assigned bridge network
    # range so a raw container IP (seen in practice, not just hostnames)
    # still resolves as in-scope.
    ALLOWED_TARGET_HOSTS: set[str] = {h.lower() for h in _parse_csv(os.getenv(
        "ALLOWED_TARGET_HOSTS", "dvwa,juice-shop,vulnerable-host,hrms-system,localhost,127.0.0.1"
    ))}
    ALLOWED_TARGET_CIDRS: list[str] = _parse_csv(os.getenv("ALLOWED_TARGET_CIDRS", "172.16.0.0/12"))

    # --- Auth (auth.py / sessions.py) ---
    # FR01 / NFR02-04. The default account is seeded once, on first run,
    # only if no users exist yet (auth.py:ensure_default_user) — change
    # this via env or create a real account before exposing this beyond
    # localhost.
    DEFAULT_ADMIN_USERNAME: str = os.getenv("DEFAULT_ADMIN_USERNAME", "admin")
    DEFAULT_ADMIN_PASSWORD: str = os.getenv("DEFAULT_ADMIN_PASSWORD", "changeme123")
    SESSION_IDLE_TIMEOUT_SECONDS: int = int(os.getenv("SESSION_IDLE_TIMEOUT_SECONDS", str(30 * 60)))

    # --- GitHub OAuth App (server/routers/github_oauth.py) — lets the
    # admin-gated deploy flow (targets.py/Agents/deploy.py) clone private
    # repos, not just public ones. Register a real OAuth App at
    # github.com/settings/developers (Homepage URL http://localhost:5173,
    # callback URL matching GITHUB_OAUTH_CALLBACK_URL below) and put its
    # Client ID/Secret in .env — empty by default, so the "Connect GitHub"
    # button just reports "not configured" instead of this being a silent
    # footgun on a fresh checkout.
    GITHUB_CLIENT_ID: str = os.getenv("GITHUB_CLIENT_ID", "")
    GITHUB_CLIENT_SECRET: str = os.getenv("GITHUB_CLIENT_SECRET", "")
    GITHUB_OAUTH_CALLBACK_URL: str = os.getenv(
        "GITHUB_OAUTH_CALLBACK_URL", "http://localhost:8000/api/github/callback"
    )
    # Where the browser lands after the OAuth round-trip completes.
    FRONTEND_URL: str = os.getenv("FRONTEND_URL", "http://localhost:5173")

    # --- Google OAuth App (server/routers/auth.py) — "Sign in with
    # Google" for login/signup, separate from the GitHub App above (that
    # one is about cloning private repos, this one is only about
    # identity). Register a real OAuth Client at
    # console.cloud.google.com (Authorized redirect URI matching
    # GOOGLE_OAUTH_CALLBACK_URL below) and put its Client ID/Secret in
    # .env — empty by default, so the "Sign in with Google" button just
    # reports "not configured" instead of this being a silent footgun on
    # a fresh checkout.
    GOOGLE_CLIENT_ID: str = os.getenv("GOOGLE_CLIENT_ID", "")
    GOOGLE_CLIENT_SECRET: str = os.getenv("GOOGLE_CLIENT_SECRET", "")
    GOOGLE_OAUTH_CALLBACK_URL: str = os.getenv(
        "GOOGLE_OAUTH_CALLBACK_URL", "http://localhost:8000/api/auth/google/callback"
    )

    # --- Outbound email (email_service.py) — forgot-password links today,
    # anything else that needs to reach a user's inbox later. Plain SMTP,
    # not a provider SDK, so any real mailbox (Gmail with an app password,
    # SendGrid/Mailgun's SMTP relay, a company mail server, ...) works
    # without a code change. SMTP_HOST empty by default: email_service.py
    # then prints the message (and the real reset link) to the server
    # console instead of actually sending it, so forgot-password is
    # testable on a fresh checkout with zero setup, and a real mailbox is
    # a config change away, not a code change.
    SMTP_HOST: str = os.getenv("SMTP_HOST", "")
    SMTP_PORT: int = int(os.getenv("SMTP_PORT", "587"))
    SMTP_USERNAME: str = os.getenv("SMTP_USERNAME", "")
    SMTP_PASSWORD: str = os.getenv("SMTP_PASSWORD", "")
    SMTP_USE_TLS: bool = os.getenv("SMTP_USE_TLS", "true").lower() == "true"
    SMTP_FROM_ADDRESS: str = os.getenv("SMTP_FROM_ADDRESS", "PenScan <noreply@penscan.local>")

    # How long a one-time email code (otp.py) stays valid — for both
    # signup verification and forgot-password — before it's rejected;
    # long enough to actually receive and type in the email, short
    # enough that a stale, unused code isn't a standing risk.
    OTP_TTL_SECONDS: int = int(os.getenv("OTP_TTL_SECONDS", str(10 * 60)))

    # How long a "choose a username" step stays open after a brand-new
    # Google/GitHub sign-in (server/routers/auth.py's
    # _pending_oauth_signups) before the operator has to start over.
    OAUTH_SIGNUP_TTL_SECONDS: int = int(os.getenv("OAUTH_SIGNUP_TTL_SECONDS", str(10 * 60)))

    # --- Engagements (engagements.py) ---
    ENGAGEMENTS_PATH: str = os.getenv("ENGAGEMENTS_PATH", "scripts/engagements.json")


settings = Settings()
