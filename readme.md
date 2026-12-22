# Comprehensive Project Review: PenScan — A Safety-Gated, AI-Driven Autonomous Penetration Testing System

**Full documentation index: [`docs/README.md`](docs/README.md)** — setup, architecture,
API reference, data model, security/safety design, evaluation results, and the full
project history all live there.

See [`docs/architecture.md`](docs/architecture.md) (component architecture) and
[`docs/data-flow.md`](docs/data-flow.md) (data flow) for the authoritative, detailed
reference — this document is a higher-level project review. See
[`docs/development-context.md`](docs/development-context.md) for a session-by-session
handover log of recent implementation work and open/known-incomplete items, and
[`docs/changelog.md`](docs/changelog.md) for the full chronological history.

---

## 1. Project Overview

### Project Title
**PenScan — A Safety-Gated, AI-Driven Autonomous Penetration Testing System**

### Purpose and Objective
To design and implement an autonomous, multi-agent AI system capable of performing
penetration testing against vulnerable web applications, while keeping a human operator
in the decision loop for every action with real impact — not a fully autonomous scanner
that acts without oversight. The system uses Large Language Models for dynamic planning
and tool selection, a hybrid rule-based + machine-learning Evaluator for confidence
scoring, and Docker-sandboxed security tools for execution.

### Problem Statement
Traditional penetration testing is labor-intensive and doesn't scale with how quickly
modern applications change. Fully automated scanners (Nmap, sqlmap) execute only what
they're told and can't reason about findings or adapt. Existing attempts at AI-driven
autonomous pentesting have shown promise but lack enforced safety controls, auditability,
and explainability. PenScan addresses this gap by combining LLM-driven reasoning with a
Safety Gate that makes human approval of real exploitation non-optional, and an
Evaluator that explains every confidence score rather than returning a black-box number.

### Target Users / Stakeholders
- **Cybersecurity researchers** and **penetration testers** seeking automation
- **Security operations teams** requiring continuous vulnerability assessment
- **Academic researchers** in AI-driven security automation
- **COMSATS University** — final year project evaluation committee

---

## 2. Project Scope

### What the System Does
- Authenticated, session-based access control (bcrypt-hashed credentials, 30-minute
  idle timeout) — nothing is reachable without logging in
- Named engagements (scopes): which hosts are in play, which modules are enabled,
  editable from the dashboard; nothing runs without a valid active engagement
- Dynamic, LLM-driven tool selection — no fixed step sequence — for a single-agent run,
  or a dynamic multi-agent black-box assessment where a planning LLM call decides at
  runtime how many agents run concurrently and what each investigates
- Port scanning (TCP + UDP), SQL-injection testing (detection, custom proof-of-concept,
  controlled exploitation), and broader web-vulnerability coverage (nuclei, dalfox,
  generic findings via `store_finding`/`exploit_finding`)
- A Safety Gate enforced at every tool call: per-engagement scope check, kill-switch
  check, and — for any real exploitation attempt — mandatory human approval (with the
  option to edit the proposed action before approving), regardless of any confidence
  score
- A hybrid Evaluator: rule-based heuristics blended with two LightGBM classifiers
  (payload text, network/port-scan flow features), both with SHAP explainability,
  trained on four real public datasets (documented in `evaluator_data/README.md`)
- A false-positive-rate measurement for port scanning against independently verified
  ground truth (`ground_truth.py`)
- Persistent storage of scan results, findings, and exploit proof as a Neo4j knowledge
  graph, including an explicit attack-path structure (`DiscoveredPath → Vulnerability →
  ExploitScript`)
- Live-streamed run output and approval cards in the dashboard (Server-Sent Events)
- Automated report generation in Markdown, JSON, **and PDF**, with a curated attack-path
  graph image embedded
- A full audit trail — every action, every Safety-Gate block, every approval decision,
  every LLM call — filterable and searchable from the dashboard
- Four target environments: OWASP Juice Shop, DVWA, Metasploitable 2, and a custom-built
  real-world ASP.NET Core / SQL Server HRMS application (not deliberately vulnerable —
  exercises the system against an authentic attack surface)

### Limitations (honestly stated, not aspirational)
- The network/port-scan LightGBM classifier is trained and evaluated offline against
  CIC-IDS2017 only — it is not currently wired to a live Nmap scan (which doesn't
  produce the flow-level features it needs); FR03-08's live false-positive measurement
  is handled separately and empirically by `ground_truth.py`
- The payload classifier does not generalize to scoring arbitrary exploit source code
  (verified directly, see `docs/architecture.md` §5) — this is why real exploitation always
  requires human approval rather than a confidence-based shortcut
- No integration with commercial vulnerability databases (CVE/NVD feeds)
- No adversarial machine learning or active-defense-evasion support, by design
  (NFR/constraint — see the FYP-2 report, Chapter 1)
- Deployed locally via Docker Compose; no cloud-native deployment configuration
- Limited to web-application vulnerabilities and network reconnaissance; does not cover
  mobile, binary, or cloud-infrastructure exploitation
- A single process-wide run lock means only one pipeline run (of either mode) is active
  at a time — no concurrent multi-engagement execution

---

## 3. System Architecture

### Overall Structure
PenScan is **not** a fixed-sequence state machine. An LLM-driven ReAct agent (or, for a
full assessment, a dynamically-sized set of concurrently running ReAct agents) chooses
freely from a tool list assembled fresh on every run. A Safety Gate (scope check,
kill-switch, mandatory human approval for real exploitation) sits in front of every
tool call, and a hybrid rule-based/ML Evaluator scores every finding. See
`docs/architecture.md` for the full component breakdown and `docs/data-flow.md` for
the data-flow diagrams.

### Frontend / Backend Breakdown

| Layer | Technology | Role |
|-------|-----------|------|
| **Frontend** | React, TypeScript, Tailwind CSS (Vite) | Login, dashboard, live run view, approval cards |
| **Backend Core** | Python 3.11+, FastAPI, Uvicorn | Auth, agent orchestration, SSE streaming |
| **LLM Framework** | LangChain, LangGraph (`create_react_agent`) | Dynamic tool-calling agent loop(s) |
| **LLM** | OpenAI API or a locally hosted Ollama model — switchable via `config.py`'s `LLM_PROVIDER` | Planning, tool selection, reasoning |
| **Machine Learning** | LightGBM, SHAP, scikit-learn, pandas | Evaluator confidence scoring + explainability |
| **Graph Database** | Neo4j | Knowledge graph: hosts, services, findings, exploit proof |
| **Vector Database** | Milvus | RAG tool-documentation retrieval (sqlmap/ffuf/nmap) |
| **Object Storage** | MinIO | Artifact storage |
| **Containerization** | Docker / Docker Compose | Four lab targets + Kali tools container + infra |
| **Reporting** | Markdown, WeasyPrint, NetworkX + Matplotlib | Markdown/JSON/PDF reports with a curated graph image |
| **Auth** | bcrypt | Password hashing |

### Database Design

**Neo4j Knowledge Graph Schema:**
```
(:Host {ip, status, resolved_ip})
    |
    |--[:HAS_PORT]->(:Port {number, protocol})
    |                   |
    |                   |--[:RUNS]->(:Service {name, product, version})
    |
    |--[:HAS_PATH]->(:DiscoveredPath {path, host, source})
    |                   |
    |                   |--[:LED_TO]->(:Vulnerability)          # best-effort attack-path link
    |
    |--[:HAS_VULNERABILITY]->(:Vulnerability | :SQLiVulnerability {
    |       category, vuln_type, target_endpoint, parameter,
    |       evidence, severity, exploited, exploit_script
    |   })
                            |
                            |--[:EXPLOITED_VIA]->(:ExploitScript {code, created_at})
```

**Milvus Vector Collections:** Three separate collections — `sqli_docs`, `ffuf_docs`,
`nmap_docs` — embedded documentation chunks for RAG retrieval during planning.

### External APIs / Integrations

| Service | Endpoint | Purpose |
|---------|----------|---------|
| OpenAI / Ollama | configured via `.env` | LLM inference |
| Neo4j | `bolt://localhost:7687` | Graph DB connection |
| MinIO | `http://localhost:9000` | S3 artifact storage |
| Milvus | `http://localhost:19530` | Vector DB |
| DVWA | `http://localhost:8081` | Target application |
| Juice Shop | `http://localhost:3000` | Target application |
| Metasploitable | `http://localhost:80` (SSH: 2222) | Target host |
| HRMS testbed | `http://localhost:8082` | Target application (custom-built, real multi-tenant app) |

---

## 4. Folder Structure Analysis

### Directory Hierarchy
```
FinalYearProject/
|
|-- agent.py                        [run_agent() + run_parallel_agents() — the two run modes]
|-- llm.py                          [get_llm(): OpenAI/Ollama switch]
|-- config.py                       [Settings: Neo4j, LLM, timeouts, scope, auth]
|-- llm_logging.py                  [Logs every LLM prompt/response]
|-- log_stream.py                   [PLAN_MARKER / APPROVAL_MARKER structured stdout events]
|
|-- approval.py                     [Safety Gate: pending-approval registry]
|-- killswitch.py                   [Process-wide kill-switch]
|-- scope.py                        [Scope check against the active engagement]
|-- engagements.py                  [Named scopes: hosts/CIDRs + enabled modules]
|-- auth.py                         [bcrypt-hashed user store]
|-- sessions.py                     [Session tokens + idle timeout]
|-- ground_truth.py                 [Empirical port-scan false-positive measurement]
|
|-- evaluator.py                    [Rule + LightGBM confidence scoring, SHAP]
|-- evaluator_features.py           [18 lexical features for the payload classifier]
|-- evaluator_train.py              [Offline training script]
|-- evaluator_data/                 [README.md: dataset provenance (not vendored)]
|-- ML/                             [Jupyter notebooks: EDA+training, testing+evaluation]
|
|-- Agents/
|   |-- coded_tools.py              [13 @tool functions — recon, SQLi, nuclei/dalfox, exploit, report]
|   |-- mcp_tools.py                [Loads external MCP server tools]
|   |-- docker_cmds.py              [Docker container lifecycle + on-the-fly tool install]
|   |-- orchestrator.py             [Runs a command, calls ensure_tool first]
|   |-- tools.py                   [TOOL_RECIPES / TOOL_TIMEOUTS registry]
|   |-- report.py                  [Markdown/JSON/PDF report + curated graph image]
|   |-- execution.py               [Parsing/storage helpers]
|   |-- Recon/
|       |-- network_scan.py        [Nmap XML parsing, Neo4j storage]
|       |-- banner_grab.py         [Raw service-banner capture]
|
|-- fuff/, nmap/, sqli/            [Three RAG modules: ingest/retrieval/eval per tool]
|
|-- server/                        [FastAPI backend]
|   |-- main.py                    [Mounts all routers]
|   |-- deps.py                    [Session-token dependency]
|   |-- routers/                   [auth, graph, engagements_router, overview, ground_truth,
|                                    docker, neo4j, history, reports, rag, allowlist]
|
|-- frontend/                      [React + TypeScript + Tailwind dashboard]
|   |-- src/components/            [LoginPage, Overview, Run, Engagements, Docker, Recon,
|                                    Graph, Reports, History, RAG, Allowlist panels]
|
|-- docker/                        [Infrastructure definitions]
|   |-- docker-compose.yml         [dvwa, juice-shop, vulnerable-host, hrms-web+hrms-db,
|                                    kali, neo4j, minio, milvus]
|   |-- kali-home/                 [Kali container home with scripts & output (gitignored)]
|
|-- scripts/
|   |-- allowlist.json             [Permitted tool flags & limits]
|   |-- users.json                 [bcrypt password hashes (gitignored)]
|   |-- engagements.json           [Named scopes (gitignored)]
|   |-- evaluator_models/          [Trained LightGBM models + metrics + confusion-matrix plots]
|
|-- History/                       [Per-step, per-approval-decision, per-LLM-call JSON records]
|   |-- llm_calls/                 [Every LLM prompt/response]
|   |-- reports/                   [Generated reports: md + json + pdf]
|-- requirements.txt                [Python dependencies]
```

### Role of Important Files
| File | Significance |
|------|-------------|
| `agent.py` | Both run modes: the single ReAct agent and the dynamic multi-agent planner/executor |
| `Agents/coded_tools.py` | Every pentest capability the agent(s) can call, plus the Safety Gate's scope/approval enforcement points |
| `approval.py` / `killswitch.py` / `scope.py` | The Safety Gate — the project's central safety mechanism |
| `evaluator.py` | Confidence scoring + SHAP explainability for every finding |
| `Agents/report.py` | Markdown/JSON/PDF report generation with a curated attack-path graph image |
| `docker/docker-compose.yml` | The full lab topology, now including the custom HRMS testbed |

### Code Organization Quality
- **Modular, single-responsibility files:** auth, sessions, engagements, scope,
  approval, and killswitch are each their own small module rather than one monolithic
  "safety" file
- **Dynamic over hardcoded:** tool dispatch, multi-agent decomposition, and the
  Safety Gate's rules all check *what an action actually does*, not a fixed
  name-to-behavior mapping — deliberately, so new tools/findings don't require
  restructuring the dispatch logic
- **Redundancy, same as before:** the three RAG ingest/retrieval implementations
  (sqlmap/ffuf/nmap) still follow near-identical patterns — a candidate for
  abstraction, not yet addressed
- **Documentation:** `docs/architecture.md`/`docs/data-flow.md` are the authoritative
  technical reference (see `docs/README.md` for the full index); `ML/` notebooks
  document the Evaluator with inline markdown explanation

---

## 5. Core Features Analysis

### Feature 1: Dynamic Tool-Calling Agent (Single and Parallel Modes)
A ReAct agent chooses freely from a tool list assembled fresh each run — no fixed
step sequence. For a full assessment, a planning LLM call decides at runtime how many
agents should run concurrently and what each should investigate, bounded by
`MAX_PARALLEL_AGENTS`, checked against a completeness checklist (not a tool-assignment
table) across rounds.

### Feature 2: Safety Gate & Human Approval Workflow
Every tool call is checked against kill-switch state, the active engagement's scope,
and module enablement before running. Any real exploitation attempt — SQL-injection
data extraction or an arbitrary demonstrated exploit — pauses the run and waits for an
explicit, editable human decision, unconditionally, regardless of any confidence score
(a deliberate, tested decision — see `docs/architecture.md` §5).

### Feature 3: Evaluator — Rule-Based + ML Confidence Scoring
A rule-based heuristic blended with one of two LightGBM classifiers (payload text,
network/port-scan flow features), both with SHAP explainability, trained on four real,
independently sourced public datasets. Reproducible end to end in `ML/`'s two notebooks.

### Feature 4: Knowledge Graph with an Explicit Attack-Path Structure
Scan results, findings, and — once a finding is actually exploited — the reproducible
proof script are stored in Neo4j, including `LED_TO`/`EXPLOITED_VIA` relationships that
make the graph a genuinely traversable attack path, not just a flat per-host list.

### Feature 5: Report Generation (Markdown, JSON, PDF)
One source of truth (`ReportAgent`) renders to all three formats, leading with
confirmed-and-exploited findings (proof script inline), then confirmed-only findings,
then coverage, then the full audit trail of steps executed — with a curated graph image
(host + services + vulnerabilities only, discovered paths deliberately excluded to keep
it readable) embedded in the PDF.

### Feature 6: Full Audit Trail
Every executed action, every Safety-Gate block (with its reason), every approval
decision (approved/denied/denied-by-timeout/modified), and every LLM prompt/response is
logged and filterable/searchable from the dashboard's History panel.

### Feature 7: Authenticated, Scoped Engagements
Nothing runs without logging in, and nothing runs without a named, validated engagement
(a scope narrower than or equal to the master testbed range) — editable from the
dashboard, not a config file edit.

---

## 6. Technical Evaluation

### Performance Considerations
- **LLM latency:** every planning/tool-selection decision is an LLM round-trip;
  the parallel mode amortizes this across concurrent agents rather than eliminating it
- **Docker overhead:** all tool execution goes through `docker exec` into the shared
  Kali container
- **Single run lock:** only one pipeline run (either mode) across the whole system at
  a time — intentional, not yet a scalability target
- **Resource requirements:** a configured LLM backend (cloud API or a locally hosted
  model), Neo4j, Milvus, MinIO, and now five target containers (DVWA, Juice Shop,
  Metasploitable2, HRMS web + its own SQL Server) simultaneously

---

## 7. Strengths of the Project

### Technical Strengths
- **Genuinely dynamic agent architecture:** tool choice and multi-agent decomposition
  are both runtime LLM decisions, not fixed mappings — verified not to require code
  changes when new tools (nuclei, dalfox, UDP scanning) were added
- **An actually-enforced Safety Gate:** not a design document — every real exploitation
  attempt is empirically verified to pause for human approval, with a tested-and-
  rejected confidence-threshold alternative documented rather than silently dropped
- **Explainable ML scoring:** SHAP feature importance on every Evaluator decision,
  reproducible in the `ML/` notebooks against the actual production models, including a
  leakage sanity-check
- **Knowledge graph as attack-path structure:** `ExploitScript`/`EXPLOITED_VIA`/`LED_TO`
  make the graph traversable, not just a flat store
- **Honest negative results:** the payload classifier's failure to generalize to
  exploit code, and the network classifier's "too clean" CIC-IDS2017 caveat, are both
  documented and shaped real design decisions rather than being glossed over

### Design Strengths
- **Layered safety, not a single check:** kill-switch, scope, module enablement, and
  approval are each independent, composable checks, not one monolithic gate
- **One tool pool for every agent:** a new coded tool reaches every agent (single or
  parallel) automatically, with no per-agent wiring
- **Modify-before-approve:** an operator can edit a proposed exploit's parameters
  before approving, re-validated against the same safety checks as the original

### Functional Strengths
- **End-to-end autonomy within a human-gated boundary:** from authentication through
  recon, dynamic planning, exploitation (with approval), and PDF reporting
- **Four target environments**, including one real-world custom-built application, not
  only textbook deliberately-vulnerable targets
- **Reproducible ML evaluation:** confusion matrices, ROC curves, and the exploit-code
  domain-mismatch test are all one notebook run away from being regenerated
