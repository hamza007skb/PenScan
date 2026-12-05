# Architecture

## 1. Design philosophy

The system is **dynamic in two separate senses**, neither of which is a fixed pipeline
of named steps:

1. **Dynamic tool choice.** An agent picks freely from a tool list assembled fresh on
   every run — "recon → find vulnerabilities → exploit → report" is guidance in a system
   prompt, not a hardcoded sequence of graph nodes.
2. **Dynamic decomposition.** For a full black-box assessment, a planning LLM call
   decides *at runtime*, from the actual recon results, how many agents should run
   concurrently and what each should investigate — never a fixed category-to-agent or
   category-to-tool mapping written in code.

Sitting across both is a **Safety Gate that is not optional and not tool-specific**:
every proposed action is checked against the active engagement's scope before it can
run, and any action with real impact on the target — SQL-injection data extraction, or
an arbitrary demonstrated exploit — pauses the run and waits for an explicit, editable
human decision before anything happens for real. A kill-switch stops everything,
immediately, regardless of what any agent is doing.

The tool list every agent sees is the union of two independent, pluggable sources,
rebuilt fresh on every run:

1. **Coded tools** — Python functions wrapping this project's own capabilities (recon,
   SQL injection, broader web-vulnerability scanning, the knowledge graph, exploitation,
   reporting), plus generic "run any CLI tool" / "run arbitrary Python" escape hatches.
2. **MCP tools** — anything exposed by an external MCP server listed in
   `mcp_config.json`.

Neither source is special-cased in an agent loop itself — once loaded, an MCP tool and
a coded tool are indistinguishable `BaseTool` objects to the LLM. That's what makes the
tool set dynamic: extending it never means touching `agent.py`.

```
                     ┌─────────────────────────────┐
                     │   mcp_config.json (edit me)  │
                     └──────────────┬──────────────┘
                                    │ load_mcp_tools()
                                    ▼
┌─────────────────┐       ┌──────────────────┐        ┌───────────────────┐
│ coded_tools.py   │──────▶│   agent.py        │◀──── │ Safety Gate        │
│ (13 @tool funcs) │ build │ run_agent() /      │       │ approval.py        │
└─────────────────┘ Tools │ run_parallel_agents│       │ killswitch.py      │
                           └─────────┬─────────┘        │ scope.py           │
                                    │ ReAct loop(s): think → call tool → observe → repeat
                                    ▼
                         ┌──────────────────────┐
                         │   LLM (OpenAI /        │
                         │   local Ollama model)  │
                         └──────────────────────┘
```

## 2. Component map

```
FinalYearProject/
├── agent.py                   # run_agent() (single ReAct agent) AND
│                               # run_parallel_agents() (recon → LLM plan → N concurrent agents)
├── llm.py                     # get_llm(): switches OpenAI/Ollama via config.py's LLM_PROVIDER
├── config.py                  # single Settings source of truth (Neo4j, LLM, timeouts, scope, auth)
├── mcp_config.json             # user-editable list of external MCP servers
├── main.py                     # CLI entrypoint: ensure_lab_ready() then run_agent(target)
├── llm_logging.py               # FR08-04: logs every LLM prompt/response to History/llm_calls/
├── log_stream.py                 # PLAN_MARKER / APPROVAL_MARKER — structured events inside stdout
│
├── approval.py                  # Safety Gate: pending-approval registry (asyncio futures)
├── killswitch.py                  # process-wide kill-switch flag, checked before every shell call
├── scope.py                        # is_in_scope()/scope_violation() against the ACTIVE engagement
├── engagements.py                   # named scopes: allowed hosts/CIDRs + enabled modules (FR02)
├── auth.py                           # bcrypt-hashed user store + credential checks (FR01)
├── sessions.py                         # opaque session tokens + 30-min idle timeout (NFR02-04)
├── ground_truth.py                      # FR03-08: empirical port-scan FPR vs. verified ground truth
│
├── evaluator.py                   # FR07: rule-based + LightGBM confidence scoring, SHAP explainability
├── evaluator_features.py            # 18 lexical/statistical features for the payload classifier
├── evaluator_train.py                 # offline training script for both LightGBM models
├── evaluator_data/                      # README.md documents dataset provenance (not vendored in git)
├── ML/                                   # Jupyter notebooks: EDA+training, testing+evaluation
│
├── Agents/
│   ├── coded_tools.py          # the 13 @tool functions every agent can call (see §4)
│   ├── mcp_tools.py              # loads tools from mcp_config.json via langchain-mcp-adapters
│   ├── docker_cmds.py              # DockerAgent: docker exec + on-the-fly tool install
│   ├── orchestrator.py               # OrchestratorAgent: runs a command, calls ensure_tool first
│   ├── tools.py                        # TOOL_RECIPES / TOOL_TIMEOUTS registry (optional overrides)
│   ├── report.py                         # ReportAgent: Neo4j + History -> markdown/JSON/PDF report
│   ├── execution.py                        # parsing/storage helpers used by coded_tools.py
│   └── Recon/
│       ├── network_scan.py                   # ReconAgent: nmap XML parsing + Neo4j writes
│       └── banner_grab.py                      # raw service-banner capture per open port
│
├── server/                    # FastAPI wrapper — exposes agents + auth + Neo4j + History over HTTP
│   ├── main.py                  # mounts all routers; auth router is the only unprotected one
│   ├── deps.py                    # session-token dependency shared by every protected router
│   └── routers/
│       ├── auth.py                  # POST /api/auth/login, /logout
│       ├── graph.py                   # /api/graph/run(-parallel)/stream (SSE), /approve, /kill
│       ├── engagements_router.py        # CRUD + activate for named scopes
│       ├── overview.py                    # dashboard summary (engagement, approvals, severity, Evaluator metrics)
│       ├── ground_truth.py                  # GET /api/ground-truth/{target} — FR03-08's FPR comparison
│       ├── docker.py                          # /api/docker/status, /api/docker/start
│       ├── neo4j.py                             # read-only graph views: hosts, paths, vulnerabilities
│       ├── history.py                             # lists/reads History/*.json step + approval records
│       ├── reports.py                               # lists/reads History/reports/*.{md,json,pdf}
│       ├── rag.py                                     # wraps the sqlmap/ffuf/nmap RAG retrievers
│       └── allowlist.py                                 # read-only view of scripts/allowlist.json
│
├── frontend/                  # Vite + React + TS + Tailwind dashboard over the server API
│   └── src/components/          # LoginPage, Overview, Run, Engagements, Docker, Recon, Graph,
│                                   # Reports, History, RAG, Allowlist panels
│
├── docker/                    # docker-compose.yml: dvwa, juice-shop, vulnerable-host, a custom
│                               # ASP.NET Core/SQL Server HRMS testbed, kali, neo4j, minio, milvus
├── History/                   # per-step + per-approval-decision JSON records
│   ├── llm_calls/                # every LLM prompt/response (FR08-04)
│   └── reports/                   # generated reports: md + json + pdf, written by report.py
└── scripts/
    ├── allowlist.json            # nmap/sqlmap flag allowlist — bounds WHAT they can do
    ├── users.json                  # bcrypt password hashes (gitignored, not vendored)
    ├── engagements.json              # named scopes (gitignored contents vary per deployment)
    └── evaluator_models/                # trained LightGBM .txt models + metrics + confusion-matrix plots
```

## 3. The agent core (`agent.py`) — two run modes

**`run_agent(target)`** — the single-agent path. `build_agent()` calls
`build_coded_tools(llm)` and `await load_mcp_tools()`, concatenates the two lists, and
passes them to `langgraph.prebuilt.create_react_agent(llm, tools, prompt=SYSTEM_PROMPT)`.
A standard ReAct loop: the model either answers in plain text (loop ends) or emits one
or more tool calls, executed and fed back as `ToolMessage`s, repeating until the model
stops calling tools or `recursion_limit` is hit. Before anything runs, `killswitch.reset()`
clears any previous engagement's halt, and FR02-06 is enforced immediately —
`engagements.get_active_engagement()` must return a real scope or the run refuses to
start at all. `run_agent()` **always** returns a `report_path`: if the transcript never
shows "Report written to ...", or the whole `ainvoke()` call raised, it calls
`generate_report` directly as a fallback.

**`run_parallel_agents(target)`** — the dynamic multi-agent path used by the dashboard's
"Run" panel for a full black-box assessment:

1. **Recon phase (deterministic, zero LLM planning calls)** — `nmap_scan` first
   (sequential; later steps need the base URL it finds), then `spider_site` and
   `directory_discovery` concurrently. This is enumeration, not strategy — a human
   pentester maps the surface the same way regardless of target, so staying
   deterministic here doesn't conflict with leaving every later decision to the agents.
2. **Planning (one structured-output LLM call per round)** — `plan_investigation()`
   is given the recon summary and `BLACKBOX_CHECKLIST` (injection, broken auth, session
   management, broken access control, misconfiguration, business logic, client-side,
   SSRF — a completeness *reference*, never a tool/agent assignment table) and decides,
   itself, how many assignments to create (1 to `MAX_PARALLEL_AGENTS`) and what each
   should investigate, in free text with no tool named. A planning call that fails
   falls back to one broad assignment rather than stalling the whole run.
3. **Concurrent execution** — each assignment gets its own `create_react_agent` call,
   bounded by an `asyncio.Semaphore(MAX_PARALLEL_AGENTS)`, sharing the **one** tool pool
   built once for the whole call (so Neo4j driver / Kali connection counts don't scale
   with assignment count, and every agent's calls go through the exact same scope/
   allowlist/approval checks). `PARALLEL_PREAMBLE` tells each agent to call
   `store_finding` the moment it confirms something and to attempt exploitation
   (`sqli_exploit`/`exploit_finding`) before moving on, since both pause for approval
   anyway and a denial is a normal outcome, not a reason to skip trying.
4. **Coverage check, repeat or stop** — after a round, the union of `covers` across
   that round's assignments is checked against `BLACKBOX_CHECKLIST`; if everything is
   addressed, or `MAX_PLANNING_ROUNDS` is reached, the loop stops and
   `generate_report(target)` is called exactly once, by the orchestrator, not by any
   individual agent.

Neither mode prescribes a sequence of tool calls to the executing agent(s) — the system
prompt states the mission and lists what each tool category is for, but the agent
decides order, tools, flags, and when to stop. An earlier version of `SYSTEM_PROMPT` did
fix a tool sequence ("1. nmap_scan first. 2. spider_site... 6. generate_report.") —
every run called the same steps in the same order regardless of findings. That was a
hardcoded pipeline expressed in English instead of Python; the mechanism underneath was
always genuinely dynamic, the prompt just wasn't using that freedom.

## 4. Coded tools (`Agents/coded_tools.py`)

Built once per run inside `build_coded_tools(llm)`, so every tool call across every
agent in a run (including every parallel assignment) shares one `OrchestratorAgent`
(one tool-install cache, one Docker connection) and one `ReconAgent`/`ExecutionAgent`/
`ReportAgent` instance (one Neo4j driver each).

| Tool | What it does |
|---|---|
| `nmap_scan(target, flags=None, udp=False)` | TCP and UDP port scanning; `flags` is agent-chosen — stores hosts/ports/services + a raw banner per port in Neo4j |
| `spider_site(base_url, target, depth=2)` | recursive crawl + greps for `/api/...`/`/rest/...` strings to find an SPA's real API surface |
| `directory_discovery(base_url, target, wordlist, extensions=None)` | `ffuf`-based directory/file discovery |
| `sqli_scan(url, level=3, risk=2, extra_flags=None, post_data=None)` | `sqlmap` detection only (GET and POST body, never `--dump`); corroborated by a hand-written custom proof-of-concept payload pair, independent of sqlmap's own verdict |
| `sqli_exploit(url, extra_flags=None, post_data=None)` | `sqlmap --dump-all` — **pauses for operator approval, unconditionally, every time** — destructive-keyword-checked on both flags and POST data before and after any operator edit |
| `nuclei_scan(target_url, severity=None, tags=None)` | broad misconfiguration/CVE/exposure sweep via the nuclei template library |
| `dalfox_scan(target_url)` | reflected/DOM XSS detection |
| `store_finding(target, category, vuln_type, target_endpoint, ...)` | records any confirmed non-SQLi finding under a free-form category (no fixed list) — refuses a call that reads as "nothing found" |
| `exploit_finding(target, category, vuln_type, target_endpoint, parameter, code)` | real exploitation for any finding category — **pauses for approval every time**; replays an already-proven script automatically if one exists for this exact finding |
| `query_knowledge_graph(target)` | read-only dump of everything Neo4j knows about `target` so far |
| `generate_report(target)` | aggregates Neo4j + `History/*.json` into `History/reports/report_<target>_<ts>.{md,json,pdf}` |
| `run_security_tool(tool_name, arguments)` | the dynamic escape hatch — runs any named CLI tool, auto-installing it first; a regex backstop routes an exploit-attempt-shaped call through the approval gate |
| `run_python_script(code)` | writes and runs arbitrary Python inside Kali for custom probes a named tool can't express; a regex backstop (mutating HTTP verbs) routes an exploit-attempt-shaped script through the approval gate the same way |

`run_security_tool` and `run_python_script` are what make "any tool, any probe" true in
practice — neither is limited to the twelve named-and-fixed tools above.

Every shell command issued by any of these goes through
`OrchestratorAgent.execute_command()`, which: checks `killswitch.is_active()` first
(no new command starts once the switch is flipped); resolves the actual binary name;
calls `DockerAgent.ensure_tool(name)` (installs on the fly if `which` fails); runs it
inside the `kali` container with a per-tool timeout; and always returns a dict
(`docker_result`, `error`) — never raises — so one failed command can't crash the whole
run.

## 5. Safety Gate & human approval workflow

Three checks run **before** any tool call that touches the network, in a shared
`_scope_check`/`_module_check` pair every tool calls first:

1. **Kill-switch** (`killswitch.py`) — a single process-wide flag; `activate()` is
   checked inside the shared `_run` helper so no new shell/Python command starts once
   flipped, and `/api/graph/kill` additionally tells the Docker agent to kill known tool
   processes directly inside Kali, so something already running (a multi-minute sqlmap
   dump) is actually interrupted, not just prevented from starting again.
2. **Scope** (`scope.py`) — every target is checked against the **active engagement's**
   allowed hosts/CIDRs (FR06-01/02); a refusal is logged with its reason (FR08-02).
3. **Module enablement** (`engagements.py`) — a scan whose module (`port_scanning` /
   `sql_injection`) the active engagement hasn't turned on is refused the same way.

**Real exploitation is gated separately and unconditionally**, regardless of any
confidence score: `sqli_exploit` and `exploit_finding` both call a shared
`_request_approval()` helper that creates a pending request (`approval.py`), prints a
structured marker (`log_stream.APPROVAL_MARKER`) the backend's stdout tee turns into an
`approval_request` server-sent event on the run's existing stream, and `await`s the
decision with a bounded timeout (denied automatically if nobody answers, so a run can't
hang forever on a client that's gone). The frontend's Run panel renders this as an
approval card showing the exact proposed script/flags, with Approve / Deny / **Modify**
— an operator can edit the proposed parameters before approving, and the edited version
is re-validated against the same destructive-payload guard before it runs, so an edit
can't be used to smuggle past a check that would have stopped the original proposal.
Every decision — approved, denied, denied-by-timeout, approved-with-edits — is logged
(FR08-03).

**Why this doesn't use a confidence threshold, deliberately.** The Evaluator's payload
classifier (§6) was tested directly against real Python exploit scripts before any
confidence-based auto-approval was built — a genuine price-manipulation exploit scored
*lower* confidence than two benign scripts, because the model's lexical features
describe short attack-payload strings, not Python source code. Building an auto-approve
path on that signal would have made the system *less* likely to pause on a real attack
than on benign code. So both exploitation tools always pause for a human, unconditionally
— a stricter stance than the project's own originally-specified confidence-threshold
design, kept because it was tested and found wanting, not left unfinished.

## 6. Evaluator (`evaluator.py` / `evaluator_features.py` / `evaluator_train.py`)

Blends a rule-based heuristic (exploited status, high-severity category membership,
evidence length) with one of two offline-trained LightGBM classifiers:

- **Payload classifier** — 18 lexical/statistical features (`evaluator_features.py`:
  length, special-character ratios, quote/paren/percent counts, SQL/XSS keyword hits,
  Shannon entropy, ...) over a short attack-payload string. Trained on 117,856 rows
  combined from three real, independently sourced, publicly labelled datasets
  (deduplicated, stratified-capped, `source`-tagged). **Only ever run on an actual
  payload string** (e.g. `parse_sqlmap_output`'s `payload` field) — never on a
  human-readable `evidence` description, and never (by design, see §5) on generated
  source code.
- **Network/port-scan classifier** — 79 CIC-IDS2017-style numeric flow features.
  Trained on the CIC-IDS2017 Friday-afternoon PortScan slice (59,933 rows after
  dropping non-finite rows). Not currently wired to a live Nmap scan (which doesn't
  produce flow-level features) — trained and evaluated offline only; FR03-08's actual
  live port-scan false-positive measurement is `ground_truth.py` (§7), a separate,
  empirical mechanism.

Both: SHAP `TreeExplainer` values per prediction (FR07-03), blended 70% model / 30%
rule-based when a model score exists, mapped to a confirmed/probable/possible
three-tier classification (FR04-07) at fixed thresholds. `ML/` holds two Jupyter
notebooks that reproduce this end to end with EDA, training, confusion matrices, ROC
curves, a leakage sanity-check against the production models, and the real-payload-vs-
exploit-script test described in §5.

## 7. Ground truth / false-positive measurement (`ground_truth.py`)

A hardcoded, empirically verified ground-truth table (one entry per lab target:
dvwa/juice-shop/vulnerable-host/hrms-web) compared against whatever `nmap_scan` has
actually stored in Neo4j for that target. Matches on `(port, protocol)` only, deliberately not
also requiring the service-name guess to match (Nmap's own fingerprint database can
mislabel a correctly-detected port, which would otherwise double-count as both a false
positive and a false negative) — a service-name mismatch on an otherwise-correct match
is surfaced separately, informationally. Exposed read-only at
`GET /api/ground-truth/{target}`.

## 8. Knowledge graph (Neo4j)

```
(:Host {ip, status, resolved_ip})
  -[:HAS_PORT]->(:Port {number, protocol})
      -[:RUNS]->(:Service {name, product, version})
  -[:HAS_PATH]->(:DiscoveredPath {path, host, source})      # source: "wget" | "ffuf"
  -[:HAS_VULNERABILITY]->(:Vulnerability | :SQLiVulnerability {
        category, vuln_type, target_endpoint, parameter, evidence,
        severity, exploited, exploit_script
    })
      -[:EXPLOITED_VIA]->(:ExploitScript {code, created_at})   # the reproducible proof

(:DiscoveredPath) -[:LED_TO]-> (:Vulnerability)   # best-effort, when a successful
                                                    # exploit's endpoint matches a
                                                    # known crawled path
```

`Host.ip` is keyed by the **target string** (e.g. `"juice-shop"`), not the resolved IP,
so every write and every read agree on one identity for a target; the real IP Nmap
resolves is kept as `Host.resolved_ip`. The `ExploitScript`/`EXPLOITED_VIA`/`LED_TO`
additions make the graph genuinely traversable as an attack path
(Host → DiscoveredPath → Vulnerability → ExploitScript) — groundwork for a future
planning agent to walk the graph itself when deciding its next move, not yet a feature
in its own right.

## 9. Auth & engagements (FR01 / FR02)

`auth.py` checks credentials against a small bcrypt-hashed JSON user store (never
plaintext), seeding one default operator account on first run so the app never starts
locked out. `sessions.py` issues an opaque token on login and silently invalidates it
after 30 minutes of inactivity (NFR02-04) — the same effect as an explicit logout,
applied automatically. Every protected router (`server/deps.py`) requires a valid
session; only `/api/auth/login` is unprotected.

`engagements.py` is the real "engagement allowlist" FR06 checks every action against: a
named scope (target environment, allowed hosts/CIDRs, enabled modules) persisted to
`scripts/engagements.json`, with exactly one marked active. Creating or editing one
validates every host/CIDR against `config.py`'s master testbed range — an engagement can
narrow that range, never widen it. A default lab engagement is auto-seeded on first run
so a single-target workflow keeps working without forcing manual setup first.

## 10. MCP integration (`Agents/mcp_tools.py` + `mcp_config.json`)

```json
{
  "servers": {
    "my-server": {
      "enabled": true,
      "transport": "stdio",
      "command": "python3",
      "args": ["/path/to/server.py"]
    }
  }
}
```

`load_mcp_tools()` reads this file and, for every `"enabled": true` entry, opens a
`MultiServerMCPClient` and calls `get_tools()`, wrapping each remote tool as the same
`BaseTool` base class the coded tools use — `create_react_agent` treats them
identically. Each server connects independently; one being down or misconfigured prints
a warning and is skipped, never blocking the other servers' tools or the coded tools.

## 11. Dynamic tool installation (`Agents/docker_cmds.py` + `Agents/tools.py`)

`DockerAgent.ensure_tool(name)` tries, in order, stopping at the first success: a
curated recipe (`Agents/tools.py:TOOL_RECIPES`, for tools whose package name differs
from the binary name or need a `go install`/GitHub path), generic `apt`, generic `pip`,
generic `npm`, generic `gem`, generic `cargo`. This runs for **any** tool name, which is
what lets `run_security_tool("nikto", [...])` work without a code change.

## 12. Server + frontend

The FastAPI layer (`server/`) and React dashboard (`frontend/`) are a thin, additive
wrapper: they call `agent.run_agent()` / `agent.run_parallel_agents()` and read
Neo4j/`History/`/`scripts/*.json` as-is. `GET /api/graph/run/stream` and
`GET /api/graph/run-parallel/stream` tee `sys.stdout` into an `asyncio.Queue` so the
Run panel shows an agent's own `print()` output — including structured `PLAN_MARKER`
and `APPROVAL_MARKER` events, rendered as the planner's own log and the approval card
respectively — live, as it happens. The run itself is decoupled from the SSE
generator's lifecycle: closing the browser tab doesn't kill a run on the server. A
single process-wide `_run_lock` means only one pipeline run (of either kind) can be in
flight at a time.

## 13. Docker lab

`docker/docker-compose.yml` provisions: `dvwa`, `juice-shop`, `vulnerable-host`
(all with `restart: unless-stopped` where appropriate for the app's own behaviour), a
custom-built **HRMS testbed** (`hrms-web` + `hrms-db`, a real ASP.NET Core 10 / SQL
Server multi-tenant app with its own JWT auth, 2FA, and rate limiting — not a
deliberately-vulnerable target, exercising PenScan against an authentic attack surface),
`neo4j`, `minio`, `milvus`, and the `kali` tools container every pentest command
actually executes inside.

## 14. Extension points

| To add... | Do this | Code change? |
|---|---|---|
| An external MCP server's tools | Add an entry to `mcp_config.json` | **No** |
| Any CLI security tool, ad hoc | Nothing — any agent can already call `run_security_tool` | **No** |
| A new bespoke Python capability | Write one `@tool` function in `coded_tools.py` | Yes — one function |
| A new lab target | Add it to `docker-compose.yml` and `config.py`'s `ALLOWED_TARGET_HOSTS` | Config only |
| A different LLM backend | Edit `LLM_PROVIDER`/model in `.env` | **No** |
| A different safety limit/timeout | Edit `config.py` or set the matching env var | **No** |
