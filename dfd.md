# Data Flow Diagrams

Companion to `architecture.md` (component view). This document traces how data actually
moves through a run, from "operator logs in" to "report file (md/json/PDF) on disk,"
including the Safety Gate's approval loop and the two run modes
(`run_agent` / `run_parallel_agents`).

---

## Level 0 — Context diagram

```
                              ┌───────────────────────────┐
                 credentials  │                            │  report (md/json/pdf)
        ┌────────────────────▶       PENSCAN SYSTEM         ├───────────────────┐
        │  target + engagement│   (server + agent.py +      │                   │
        │                     │    Safety Gate + Evaluator) │                   ▼
┌───────┴───────┐             └──┬───────────┬─────┬────┬───┘           ┌──────────────┐
│ Operator       │                │           │     │    │               │  Operator    │
│ (Frontend UI)  │◀───────────────┘  tool      │ tool│approval│reasoning  │  (reads the  │
└───────────────┘   live log /       calls    │calls│request │ tokens    │   report)    │
     ▲              approval cards  ▼         ▼     ▼        ▼           └──────────────┘
     │ approve/deny/modify  ┌──────────┐ ┌─────────┐ ┌──────────────┐
     └───────────────────── │  Target   │ │  Neo4j  │ │ LLM provider  │
                            │ containers│ │(know-   │ │ (OpenAI API / │
                            │ (juice-   │ │ ledge   │ │  local Ollama)│
                            │ shop/dvwa/│ │ graph)  │ └──────────────┘
                            │ hrms-web/ │ └─────────┘
                            │ via Kali) │
                            └──────────┘
                                  ▲
                                  │ tool calls (stdio/HTTP)
                            ┌─────┴──────┐
                            │ External    │
                            │ MCP servers │  (any number, config-driven)
                            └────────────┘
```

**External entities**: Operator (via the frontend, authenticated), the target
containers (dvwa/juice-shop/vulnerable-host/hrms-web, all reached through the `kali`
container), the LLM provider (OpenAI or a local Ollama model), and any number of
external MCP servers.

**Data stores**: Neo4j (the knowledge graph), the filesystem (`History/*.json` step and
approval records, `History/llm_calls/*.json`, `History/reports/*.{md,json,pdf}`), and
`scripts/users.json` / `scripts/engagements.json` / `scripts/allowlist.json` /
`scripts/evaluator_models/` / `mcp_config.json` (config and trained-model stores).

---

## Level 1 — Inside the PenScan system

```
 [Operator]
     │ 0. credentials
     ▼
 ┌─────────────────────┐
 │ P0: Auth & session     │  auth.py (bcrypt check) → sessions.py (token, 30-min idle timeout)
 └──────────┬───────────┘
            │ 1. session token + target + engagement check
            ▼
 ┌─────────────────────┐
 │ P1: Lab bootstrap      │  OrchestratorAgent.ensure_lab_ready()
 │ (main.py / server)     │──────────────▶ [Target containers] (docker compose up -d if needed)
 └──────────┬───────────┘
            │ 2. "go" (lab ready) — refused here if no active engagement exists (FR02-06)
            ▼
 ┌─────────────────────────────────────────────────────────┐
 │ P2: Agent build            (agent.py)                      │
 │   - loads coded tools  ───────────────▶ [Agents/coded_tools.py]
 │   - loads mcp_config.json ────────────▶ [mcp_config.json] (D1)
 │   - connects configured MCP servers ──▶ [External MCP servers]
 │   - killswitch.reset()                                      │
 └──────────────────────────┬──────────────────────────────┘
                             │ 3. tool list (coded + MCP)
                             ▼
              ┌─────────────┴─────────────┐
              │  single-agent mode?         │  parallel mode?
              ▼                             ▼
    ┌───────────────────┐         ┌──────────────────────────┐
    │ P3a: run_agent()     │         │ P3b: run_parallel_agents() │
    │ one ReAct loop        │         │ recon → plan → N agents     │
    │ (see P4 below)         │         │ (see Level 2 below)           │
    └──────────┬───────────┘         └──────────────┬───────────────┘
               └──────────────────┬──────────────────┘
                                  │ 4. final message transcript(s)
                                  ▼
 ┌─────────────────────┐
 │ P5: Ensure report       │  if no "Report written to" in the transcript,
 │ (agent.py safety net)   │  call generate_report directly
 └──────────┬───────────┘
            │ 5. report_path (md + json + pdf)
            ▼
 ┌─────────────────────┐
 │ P6: Present result      │  server/routers/graph.py serializes messages,
 │ (SSE / CLI print)        │  tees stdout live, surfaces PLAN_MARKER/APPROVAL_MARKER events
 └──────────┬───────────┘
            │ 6. transcript + report_path + any approval_request events
            ▼
       [Operator] ──── approve/deny/modify ────▶ loops back into whichever
                                                    tool call is waiting (P4c)
```

### P4 — One ReAct agent's tool-call cycle (zoom-in; same shape for every agent,
### single-mode or one parallel assignment)

```
 LLM decides on a tool call
        │
        ▼
 ┌─────────────────────────┐
 │ a. Scope / module check   │  scope.py + engagements.py — refused + logged if out of scope
 └──────────┬───────────────┘   (FR06-01/02, FR02-04/06)
            │ in scope
            ▼
 ┌─────────────────────────┐        no, real exploitation?
 │ b. Kill-switch check       │────────────────┐
 └──────────┬───────────────┘                  ▼
            │ not active          ┌─────────────────────────────┐
            ▼                     │ P4c: Safety Gate approval       │
 ┌─────────────────────────┐      │  approval.py creates a pending  │
 │ OrchestratorAgent          │      │  request; APPROVAL_MARKER →     │
 │ .execute_command()          │      │  SSE event → [Operator]           │
 └──────────┬───────────────┘      │  awaits decision (bounded timeout)  │
            │ (tool doesn't need   └──────────────┬───────────────────────┘
            │  approval)                          │ approved / denied / modified
            ▼                                      ▼
 ┌─────────────────────────┐        ┌─────────────────────────┐
 │ DockerAgent.ensure_tool()│        │ (denied/timeout) → return │
 └──────────┬───────────────┘        │ "not attempted" to the LLM │
            │ installed, verified     └─────────────────────────┘
            ▼
 ┌─────────────────────────┐
 │ docker exec kali <cmd>    │────────▶ [Target container] (nmap/sqlmap/nuclei/dalfox/python3/...)
 └──────────┬───────────────┘
            │ d. stdout/stderr + exit code
            ▼
 ┌─────────────────────────┐
 │ parse (ReconAgent /       │
 │ ExecutionAgent helpers)   │
 └──────────┬───────────────┘
            │ e. structured finding(s)
            ▼
 ┌─────────────────────────┐        ┌─────────────────────────┐
 │ write to Neo4j             │◀─────│ Evaluator.score_*()        │ (D6 — scripts/evaluator_models/)
 │ (Host/Port/Service/        │      │ rule + LightGBM confidence, │
 │  Vulnerability/             │      │ SHAP top features           │
 │  ExploitScript/LED_TO)      │      └─────────────────────────┘
 └──────────┬───────────────┘
            │ f. human-readable summary string + write History/*.json (D3)
            ▼
     back to the ReAct loop (next LLM call)
```

### Level 2 — Inside `run_parallel_agents()`

```
 target
   │
   ▼
 ┌─────────────────────────┐
 │ Recon phase (deterministic) │  nmap_scan → (spider_site ‖ directory_discovery)
 └──────────┬───────────────┘
            │ recon_context (text summary)
            ▼
 ┌─────────────────────────────────────────┐
 │ Round loop (up to MAX_PLANNING_ROUNDS):     │
 │                                              │
 │  ┌─────────────────────────┐                 │
 │  │ Planner: one structured-   │──▶ [LLM provider] (with_structured_output)
 │  │ output LLM call, given       │
 │  │ recon_context + checklist     │
 │  │ + what prior rounds covered    │
 │  └──────────┬───────────────┘
 │             │ InvestigationPlan: N assignments (id, focus, covers)
 │             │ (PLAN_MARKER event → frontend planner log)
 │             ▼
 │  ┌─────────────────────────┐
 │  │ Bounded concurrent agents  │  Semaphore(MAX_PARALLEL_AGENTS)
 │  │ (one P4 cycle each,         │  — shares ONE tool pool, same
 │  │  PARALLEL_PREAMBLE)          │    scope/kill-switch/approval checks
 │  └──────────┬───────────────┘
 │             │ results per assignment (store_finding calls happen live, D2)
 │             ▼
 │  Coverage = union(covers so far) vs BLACKBOX_CHECKLIST
 │  remaining empty? ──yes──▶ break
 └─────────────┬────────────────────┘
               │ no → next round
               ▼ (loop)
 ┌─────────────────────────┐
 │ generate_report(target)    │  called ONCE, by the orchestrator — never by an
 └──────────┬───────────────┘  individual assignment agent
            │ report_path
            ▼
     back to P5 in the Level-1 diagram
```

### P6/P5 — Report generation (zoom-in)

```
 generate_report(target) called
        │
        ▼
 ┌─────────────────────────┐      ┌─────────────────────────┐
 │ ReportAgent.run()          │◀─────│ Neo4j: hosts, paths,       │ (D2)
 │                             │      │ vulnerabilities, exploit   │
 │                             │      │ scripts for target          │
 └──────────┬──────────────┘      └─────────────────────────┘
            │                     ┌─────────────────────────┐
            │◀─────────────────────│ History/*.json step        │ (D3)
            │                     │ + approval-decision records │
            ▼                     └─────────────────────────┘
 ┌─────────────────────────┐
 │ LLM: write executive        │──────▶ [LLM provider]
 │ summary                     │ (falls back to a deterministic
 └──────────┬──────────────┘  template if this call fails)
            ▼
 ┌─────────────────────────┐
 │ render Markdown              │
 │ (confirmed+exploited first,   │
 │  proof script inline; then     │
 │  confirmed-only; then coverage;│
 │  then steps executed)           │
 └──────────┬──────────────┘
            ▼
 ┌─────────────────────────┐        ┌─────────────────────────┐
 │ generate_pdf(): same content│◀─────│ curated graph image        │
 │ as styled HTML → WeasyPrint │      │ (host+services+vulns only, │
 └──────────┬──────────────┘      │  DiscoveredPath excluded)   │
            │                     └─────────────────────────┘
            ▼
 ┌─────────────────────────┐
 │ write report_<target>_      │ (D4)
 │ <ts>.{md,json,pdf}          │
 └──────────┬──────────────┘
            │ report_path
            ▼
     back to P5 in the Level-1 diagram
```

---

## Data stores

| ID | Store | Written by | Read by |
|---|---|---|---|
| D1 | `mcp_config.json` | the operator (hand-edited) | `Agents/mcp_tools.py` |
| D2 | Neo4j knowledge graph | `nmap_scan`, `spider_site`, `directory_discovery`, `sqli_scan`, `sqli_exploit`, `nuclei_scan`, `dalfox_scan`, `store_finding`, `exploit_finding` | `query_knowledge_graph`, `generate_report`, `ground_truth.py`, `server/routers/neo4j.py`, `server/routers/overview.py` |
| D3 | `History/*.json` + `History/llm_calls/*.json` | every coded tool after each shell command; `_write_blocked` on a Safety-Gate refusal; `_request_approval` on every decision; `llm_logging.py` on every LLM call | `generate_report`, `server/routers/history.py` |
| D4 | `History/reports/*.{md,json,pdf}` | `generate_report` (`Agents/report.py`) | the operator, `server/routers/reports.py` |
| D5 | `scripts/allowlist.json` | the operator (hand-edited) | `run_security_tool`, `sqli_scan`/`sqli_exploit`'s `extra_flags` check, `server/routers/allowlist.py` |
| D6 | `scripts/evaluator_models/` (trained `.txt` models + metrics + confusion-matrix plots) | `evaluator_train.py` (offline, manual) | `evaluator.py` at runtime; `server/routers/overview.py` for dashboard metrics |
| D7 | `scripts/users.json` | `auth.py` (default seed on first run) | `auth.py`'s login check |
| D8 | `scripts/engagements.json` | `engagements.py` (default seed + operator edits via the Engagements panel) | `scope.py`, every coded tool's scope/module check, `server/routers/engagements_router.py` |

## Data flow summary

| # | From | To | Data |
|---|---|---|---|
| 0 | Operator | Auth & session | credentials → session token |
| 1 | Operator | Lab bootstrap | target name + active-engagement check |
| 2 | Lab bootstrap | Agent build | "lab ready" signal |
| 3 | Agent build | run_agent / run_parallel_agents | merged tool list (coded + MCP `BaseTool` objects) |
| 4a | ReAct loop | LLM provider | message history + tool schemas (JSON) |
| 4b | LLM provider | ReAct loop | next action: tool call(s) or final text |
| 4c | Tool execution | Safety Gate | proposed action (target, category, script/flags) |
| 4d | Safety Gate | Operator | approval_request SSE event (card with exact proposed action) |
| 4e | Operator | Safety Gate | approve / deny / modify decision |
| 4f | Tool execution (approved) | Evaluator | finding/action → confidence score + SHAP features |
| 4g | Tool execution | ReAct loop | tool result text, fed back as a `ToolMessage` |
| 5 | ReAct loop(s) | Ensure-report step | final message transcript(s) |
| 6 | Ensure-report step | Present result | `report_path` (md/json/pdf) + transcript |
| 7 | Present result | Operator | live log stream (SSE) + approval cards + final transcript + report_path |
