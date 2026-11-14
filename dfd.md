# Data Flow Diagrams

Companion to `architecture.md` (component view). This document traces how data actually
moves through a run, from "operator picks a target" to "report file on disk."

---

## Level 0 — Context diagram

```
                              ┌───────────────────────┐
                 target name  │                       │  report (md/json)
        ┌────────────────────▶      PENSCAN SYSTEM     ├───────────────────┐
        │                     │  (agent.py + tools)    │                   │
        │                     │                        │                   ▼
┌───────┴───────┐             └──┬───────────┬─────┬───┘           ┌──────────────┐
│ Operator /    │                │           │     │               │  Operator    │
│ Frontend UI   │◀───────────────┘  tool      │ tool│  reasoning    │  (reads the  │
│ (or main.py)  │   live log /       calls    │calls│  tokens       │   report)    │
└───────────────┘   final result    ▼         ▼     ▼               └──────────────┘
                     ┌──────────┐ ┌─────────┐ ┌──────────────┐
                     │  Target   │ │  Neo4j  │ │ LLM provider  │
                     │ containers│ │(know-   │ │ (OpenAI API)  │
                     │ (juice-   │ │ ledge   │ └──────────────┘
                     │ shop/dvwa/│ │ graph)  │
                     │ via Kali) │ └─────────┘
                     └──────────┘
                           ▲
                           │ tool calls (stdio/HTTP)
                     ┌─────┴──────┐
                     │ External    │
                     │ MCP servers │  (any number, config-driven)
                     └────────────┘
```

**External entities**: Operator (via the frontend or `main.py`), the target containers
(juice-shop/dvwa/vulnerable-host, reached through the `kali` container), the LLM
provider (OpenAI), and any number of external MCP servers.

**Data stores**: Neo4j (the knowledge graph), the filesystem (`History/*.json` step
records, `History/reports/*.{md,json}`), and `scripts/allowlist.json` /
`mcp_config.json` (read-only config).

---

## Level 1 — Inside the PenScan system

```
 [Operator]
     │ 1. target name
     ▼
 ┌─────────────────────┐
 │ P1: Lab bootstrap     │  OrchestratorAgent.ensure_lab_ready()
 │ (main.py / server)    │──────────────▶ [Target containers] (docker compose up -d if needed)
 └──────────┬───────────┘
            │ 2. "go" (lab ready)
            ▼
 ┌─────────────────────────────────────────────────────────┐
 │ P2: Agent build            (agent.py: build_agent())       │
 │   - loads coded tools  ───────────────▶ [Agents/coded_tools.py]
 │   - loads mcp_config.json ────────────▶ [mcp_config.json] (D1)
 │   - connects configured MCP servers ──▶ [External MCP servers]
 └──────────────────────────┬──────────────────────────────┘
                             │ 3. tool list (coded + MCP)
                             ▼
 ┌─────────────────────────────────────────────────────────┐
 │ P3: ReAct loop              (agent.py: run_agent())         │
 │                                                              │
 │   ┌──────────────┐   4. messages + tool schemas              │
 │   │ send to LLM   │──────────────────────────────▶ [LLM provider]
 │   └──────┬───────┘                                            │
 │          │ 5. tool_call(s) or final answer                    │
 │          ▼                                                    │
 │   ┌──────────────┐                                            │
 │   │ dispatch call │                                            │
 │   └──┬───────┬───┘                                            │
 │      │       │                                                │
 │  coded tool  MCP tool                                         │
 │      │       │                                                │
 │      ▼       ▼                                                │
 │  P4 (below) P5 (below)                                        │
 │      │       │                                                │
 │      └───┬───┘ 6. tool result (text)                          │
 │          ▼                                                    │
 │   fed back as a ToolMessage, loop to step 4                   │
 │   until the model stops calling tools or recursion_limit hit  │
 └──────────────────────────┬──────────────────────────────────┘
                             │ 7. message transcript
                             ▼
 ┌─────────────────────┐
 │ P6: Ensure report      │  if no "Report written to" in transcript,
 │ (agent.py safety net)  │  call generate_report directly
 └──────────┬───────────┘
            │ 8. report_path + transcript
            ▼
 ┌─────────────────────┐
 │ P7: Present result    │  server/routers/graph.py serializes messages,
 │ (SSE / CLI print)      │  tees stdout live; main.py just prints
 └──────────┬───────────┘
            │ 9. transcript + report_path
            ▼
       [Operator]
```

### P4 — Coded tool execution (zoom-in)

```
 tool call (e.g. sqli_scan(url))
        │
        ▼
 ┌─────────────────────────┐
 │ OrchestratorAgent         │
 │ .execute_command()        │
 └──────────┬───────────────┘
            │ a. resolve binary name
            ▼
 ┌─────────────────────────┐        b. "which <tool>" fails
 │ DockerAgent.ensure_tool()│──────────────────┐
 └──────────┬───────────────┘                  ▼
            │ (already present)      ┌──────────────────────┐
            │                        │ install_tool():        │
            │                        │ apt → go → github →    │
            │                        │ pip → npm → gem → cargo│
            │                        └──────────┬────────────┘
            │◀─────────────────────────────────┘ c. installed, verified
            ▼
 ┌─────────────────────────┐
 │ docker exec kali <cmd>    │────────▶ [Target container] (nmap/sqlmap/wget/ffuf/python3/...)
 └──────────┬───────────────┘
            │ d. stdout/stderr + exit code
            ▼
 ┌─────────────────────────┐
 │ parse (ReconAgent /       │
 │ ExecutionAgent helpers)   │
 └──────────┬───────────────┘
            │ e. structured finding(s)
            ▼
 ┌─────────────────────────┐
 │ write to Neo4j             │ (D2)
 │ (Host/Port/Service/        │
 │  DiscoveredPath/            │
 │  SQLiVulnerability)         │
 └──────────┬───────────────┘
            │ f. human-readable summary string
            ▼
     back to the ReAct loop (step 6 above)
```

### P5 — MCP tool execution (zoom-in)

```
 tool call (e.g. list_bonus_wordlists())
        │
        ▼
 ┌─────────────────────────────┐
 │ langchain_mcp_adapters         │
 │ BaseTool.ainvoke()              │
 └──────────────┬─────────────────┘
                │ MCP CallTool request (stdio / HTTP / SSE)
                ▼
 ┌─────────────────────────────┐
 │ External MCP server            │  (any process implementing the MCP spec)
 └──────────────┬─────────────────┘
                │ MCP CallTool response
                ▼
         back to the ReAct loop (step 6 above)
```

### P6/P7 — Report generation (zoom-in)

```
 generate_report(target) called
        │
        ▼
 ┌─────────────────────────┐      ┌─────────────────────────┐
 │ ReportAgent.run()          │◀─────│ Neo4j: hosts, paths,       │ (D2)
 │                             │      │ vulnerabilities for target │
 └──────────┬──────────────┘      └─────────────────────────┘
            │                     ┌─────────────────────────┐
            │◀─────────────────────│ History/*.json step        │ (D3)
            │                     │ records for target          │
            ▼                     └─────────────────────────┘
 ┌─────────────────────────┐
 │ LLM: write 3-5 sentence    │──────▶ [LLM provider]
 │ executive summary          │ (falls back to a deterministic
 └──────────┬──────────────┘  template if this call fails)
            ▼
 ┌─────────────────────────┐
 │ write report_<target>_      │ (D4)
 │ <ts>.md and .json           │
 └──────────┬──────────────┘
            │ report_path
            ▼
     back to P6 in the Level-1 diagram
```

---

## Data stores

| ID | Store | Written by | Read by |
|---|---|---|---|
| D1 | `mcp_config.json` | the operator (hand-edited) | `Agents/mcp_tools.py` |
| D2 | Neo4j knowledge graph | `nmap_scan`, `spider_site`, `directory_discovery`, `sqli_scan`, `sqli_exploit` | `query_knowledge_graph`, `generate_report`, `server/routers/neo4j.py` |
| D3 | `History/*.json` | every coded tool, after each shell command | `generate_report`, `server/routers/history.py` |
| D4 | `History/reports/*.{md,json}` | `generate_report` | the operator, `server/routers/reports.py` |
| D5 | `scripts/allowlist.json` | the operator (hand-edited) | `run_security_tool`, `server/routers/allowlist.py` |

## Data flow summary

| # | From | To | Data |
|---|---|---|---|
| 1 | Operator | Lab bootstrap | target name (string) |
| 2 | Lab bootstrap | Agent build | "lab ready" signal |
| 3 | Agent build | ReAct loop | merged tool list (coded + MCP `BaseTool` objects) |
| 4 | ReAct loop | LLM provider | message history + tool schemas (JSON) |
| 5 | LLM provider | ReAct loop | next action: tool call(s) or final text |
| 6 | Tool execution (coded or MCP) | ReAct loop | tool result text, fed back as a `ToolMessage` |
| 7 | ReAct loop | Ensure-report step | final message transcript |
| 8 | Ensure-report step | Present result | `report_path` (+ transcript) |
| 9 | Present result | Operator | live log stream (SSE) + final transcript + report_path |
