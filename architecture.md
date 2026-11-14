# Architecture

## 1. Design philosophy

The system is a **single LLM-driven agent that chooses freely from a dynamically
assembled tool list**, not a fixed pipeline of named steps. "Recon → find vulnerabilities
→ exploit → report" is guidance in a system prompt, not a hardcoded sequence of graph
nodes — the agent decides, call by call, what to run next based on what it has actually
observed so far.

The tool list it sees is the union of two independent, pluggable sources, rebuilt fresh
on every run:

1. **Coded tools** — Python functions wrapping this project's own capabilities (nmap,
   wget, ffuf, sqlmap, the Neo4j knowledge graph, report generation), plus a generic
   "run any CLI tool" escape hatch.
2. **MCP tools** — anything exposed by an external MCP server listed in
   `mcp_config.json`.

Neither source is special-cased in the agent loop itself — once loaded, an MCP tool and
a coded tool are indistinguishable `BaseTool` objects to the LLM. That's what makes the
tool set dynamic: extending it never means touching `agent.py`.

```
                     ┌─────────────────────────────┐
                     │   mcp_config.json (edit me)  │
                     └──────────────┬──────────────┘
                                    │ load_mcp_tools()
                                    ▼
┌────────────────┐        ┌──────────────────┐
│ coded_tools.py  │──────▶│   agent.py        │◀──── system prompt (mission + rules)
│ (8 @tool funcs) │ build │ create_react_agent│
└────────────────┘  Tools └─────────┬─────────┘
                                    │ ReAct loop: think → call tool → observe → repeat
                                    ▼
                         ┌──────────────────────┐
                         │      LLM (OpenAI)      │
                         └──────────────────────┘
```

## 2. Component map

```
FinalYearProject/
├── agent.py                 # the ReAct agent core — build_agent(), run_agent()
├── llm.py                   # get_llm(): ChatOpenAI, from .env's OPENAI_API_KEY/OPENAI_MODEL
├── config.py                # single Settings source of truth (Neo4j, timeouts, limits)
├── mcp_config.json           # user-editable list of external MCP servers
├── main.py                   # CLI entrypoint: ensure_lab_ready() then run_agent(target)
│
├── Agents/
│   ├── coded_tools.py        # the 8 @tool functions the agent can call
│   ├── mcp_tools.py           # loads tools from mcp_config.json via langchain-mcp-adapters
│   ├── docker_cmds.py         # DockerAgent: docker exec + on-the-fly tool install
│   ├── orchestrator.py        # OrchestratorAgent: runs a command, calls ensure_tool first
│   ├── tools.py                # TOOL_RECIPES / TOOL_TIMEOUTS registry (optional overrides)
│   ├── report.py               # ReportAgent: Neo4j + History -> markdown/json report
│   ├── Recon/network_scan.py    # ReconAgent: nmap XML parsing + Neo4j host/port/service writes
│   └── execution.py              # ExecutionAgent: parsing/storage helpers used by coded_tools.py
│
├── server/                    # FastAPI wrapper — exposes the agent + Neo4j + History over HTTP
│   ├── main.py                  # mounts all routers, CORS for the Vite dev server
│   └── routers/
│       ├── graph.py               # POST /api/graph/run, GET /api/graph/run/stream (SSE)
│       ├── docker.py              # /api/docker/status, /api/docker/start
│       ├── neo4j.py               # read-only views: hosts, paths, vulnerabilities
│       ├── history.py             # lists/reads History/*.json step records
│       ├── reports.py             # lists/reads History/reports/*.{md,json}
│       ├── rag.py                 # wraps the (still-disconnected) RAG retrievers
│       └── allowlist.py           # read-only view of scripts/allowlist.json
│
├── frontend/                  # Vite + React + TS + Tailwind dashboard over the server API
│   └── src/components/          # Run, Docker, Recon, Reports, History, RAG, Allowlist panels
│
├── docker/                    # docker-compose.yml: dvwa, juice-shop, vulnerable-host, kali,
│                               # neo4j, minio, milvus — the lab + infra containers
├── History/                   # per-step JSON run records, written by coded_tools.py
│   └── reports/                 # generated pentest reports (md + json), written by report.py
└── scripts/allowlist.json      # nmap/sqlmap flag allowlist — bounds WHAT they can do
                                # (no --os-shell/--script/etc), not how the agent tunes them
```

## 3. The agent core (`agent.py`)

- `build_agent()` calls `build_coded_tools(llm)` and `await load_mcp_tools()`, concatenates
  the two lists, and passes them to `langgraph.prebuilt.create_react_agent(llm, tools,
  prompt=SYSTEM_PROMPT)`. This is a standard ReAct loop: the model either answers in
  plain text (loop ends) or emits one or more tool calls, which LangGraph's `ToolNode`
  executes and feeds back as `ToolMessage`s, and the model is called again — repeating
  until it stops calling tools or `recursion_limit` is hit.
- `run_agent(target)` seeds the loop with one `HumanMessage("Target: <target>")`, enforces
  `recursion_limit = MAX_LOOP_ITERATIONS * 4 + 10` as a hard safety cap (independent of
  whatever the model decides), and **always** returns a `report_path`: if the transcript
  never contains "Report written to ...", or the whole `ainvoke()` call raised, it calls
  the `generate_report` tool directly as a fallback.
- Docker lab bootstrap (`OrchestratorAgent.ensure_lab_ready`) happens *before* the agent
  is invoked, in `main.py` / the server router — it's infrastructure setup, not a pentest
  decision, so it isn't a tool call the agent has to remember to make.
- **`SYSTEM_PROMPT` does not prescribe a sequence of tool calls.** An earlier version did
  ("1. nmap_scan first. 2. spider_site + directory_discovery. 3. sqli_scan, then
  sqli_exploit if VULNERABLE. ... 6. generate_report.") — which meant every run called
  the same five tools in the same order and never deviated, regardless of what it found.
  That's a hardcoded pipeline expressed in English instead of Python; the tool-calling
  mechanism underneath was always genuinely dynamic, but the prompt wasn't using that
  freedom. The current prompt states the mission (investigate across OWASP-Top-10-style
  categories, not just SQLi), lists what each tool category is for, and explicitly tells
  the model to write its own `run_python_script` probes when a named tool doesn't fit —
  the model decides the order, which tools, which flags, and when to stop.

## 4. Coded tools (`Agents/coded_tools.py`)

Each tool is a plain async function decorated with `@tool` (from `langchain_core.tools`),
built inside `build_coded_tools(llm)` so every tool call sharing a run reuses one
`OrchestratorAgent` (hence one tool-install cache and one Docker connection) and one
`ReconAgent`/`ExecutionAgent`/`ReportAgent` instance (hence one Neo4j driver each).

| Tool | What it does |
|---|---|
| `nmap_scan(target, flags=None)` | nmap; `flags` is agent-chosen (default `-p- -sV` if omitted), checked against the allowlist — parses + stores hosts/ports/services in Neo4j, suggests a base URL |
| `spider_site(base_url, target, depth=2)` | recursive `wget` crawl (agent-chosen depth) + greps downloaded JS/HTML for `/api/...`/`/rest/...` strings (catches an SPA's real API surface) |
| `directory_discovery(base_url, target, wordlist=..., extensions=None)` | `ffuf`; agent picks the wordlist (e.g. swap to `dirb/big.txt` for a deeper sweep) and optional extensions, stores discovered paths |
| `sqli_scan(url, level=3, risk=2, extra_flags=None)` | `sqlmap`; agent tunes level/risk and adds flags like `--dbms=mysql` — **discovery only**, stores a finding if confirmed |
| `sqli_exploit(url, extra_flags=None)` | `sqlmap --dump-all --exclude-sysdbs` (forced — that's the tool's job) plus agent-chosen `extra_flags` (e.g. `--technique=B`) — **exploitation only**, run after `sqli_scan` confirms; updates the finding's `exploited` flag honestly |
| `query_knowledge_graph(target)` | read-only dump of everything Neo4j knows about `target` so far |
| `generate_report(target)` | aggregates Neo4j + `History/*.json` into `History/reports/report_<target>_<ts>.{md,json}` |
| `run_security_tool(tool_name, arguments)` | **the dynamic escape hatch** — runs any named CLI tool with any arguments, auto-installing it first |
| `run_python_script(code)` | writes and runs an arbitrary Python script inside Kali (stdlib + `requests`, auto-installed on first use) — for custom HTTP probes/payloads/parsing the other tools can't express; always exits 0 with any traceback captured as output, so a failing script doesn't lose what it already printed |

`run_security_tool` and `run_python_script` are what make "any tool" true in practice,
not just the seven named-and-fixed ones above: neither is limited to a curated list —
see §6.

Every shell command any of these issues goes through
`OrchestratorAgent.execute_command()`, which:
1. resolves the actual binary name (handling `["bash", "-c", "<cmd>"]` wrapping),
2. calls `DockerAgent.ensure_tool(name)` — installs it on the fly if `which` fails,
3. runs it inside the `kali` container with a per-tool timeout
   (`Agents/tools.py:TOOL_TIMEOUTS`, default from `config.py:TOOL_TIMEOUT_DEFAULT`),
4. always returns a dict (`docker_result`, `error`) — never raises — so a single failed
   command can't crash the whole agent loop.

## 5. MCP integration (`Agents/mcp_tools.py` + `mcp_config.json`)

```json
{
  "servers": {
    "my-server": {
      "enabled": true,
      "transport": "stdio",
      "command": "python3",
      "args": ["/path/to/server.py"]
    },
    "my-http-server": {
      "enabled": true,
      "transport": "streamable_http",
      "url": "http://localhost:9000/mcp"
    }
  }
}
```

`load_mcp_tools()` reads this file, and for every `"enabled": true` entry opens a
`langchain_mcp_adapters.client.MultiServerMCPClient({name: config})` and calls
`get_tools()`, which does the MCP handshake (`ListTools`) and wraps each remote tool as a
`BaseTool` — same base class the coded tools use, so `create_react_agent` treats them
identically. Each server is connected **one at a time**, in its own try/except: one
server being down, misconfigured, or slow to respond prints a warning and is skipped —
it never prevents the other servers' tools, or the coded tools, from loading.

**Verified live**: a throwaway stdio MCP server (one trivial tool, `FastMCP`) was pointed
to from a test config; the agent's tool list grew by one automatically and the new tool
was called successfully through the exact same `tool.ainvoke(...)` path as a coded tool
— zero code changes, only a config file.

## 6. Dynamic tool installation (`Agents/docker_cmds.py` + `Agents/tools.py`)

`DockerAgent.ensure_tool(name)` is the mechanism behind "whatever tool is needed, it
should come on the go." It tries, in order, stopping at the first success (verified by
`which <name>` afterward):

1. **Curated recipe** (`Agents/tools.py:TOOL_RECIPES`) — for tools whose package name
   differs from the binary name, or that need a `go install`/GitHub-release path
   (e.g. `ffuf`).
2. **Generic apt** — `apt-get install -y <name>` under the tool's own name, if no
   curated recipe applies.
3. **Generic pip** — bootstraps `python3-pip` if needed, then `pip3 install
   --break-system-packages <name>`.
4. **Generic npm** — bootstraps `npm` if needed, then `npm install -g <name>`.
5. **Generic gem** — bootstraps `ruby` if needed, then `gem install <name>`.
6. **Generic cargo** — bootstraps `cargo` if needed, then `cargo install <name>`.

This runs for **any** tool name — not just ones in `TOOL_RECIPES` — which is what lets
`run_security_tool("nikto", [...])` or `run_security_tool("anything-not-yet-seen", [...])`
work without a code change. Verified live for a non-curated tool (`nikto`, via the
generic apt fallback) and a trivial sanity check (`echo`).

## 7. Knowledge graph (Neo4j)

```
(:Host {ip, status, resolved_ip})
  -[:HAS_PORT]->(:Port {number, protocol})
      -[:RUNS]->(:Service {name, product, version})
  -[:HAS_PATH]->(:DiscoveredPath {path, host, source})      # source: "wget" | "ffuf"
  -[:HAS_VULNERABILITY]->(:SQLiVulnerability {parameter, host, type, dbms, exploited})
```

`Host.ip` is keyed by the **target string** (e.g. `"juice-shop"`), not the resolved IP —
this is what lets every write (recon, spidering, directory discovery, sqli) and every
read (`query_knowledge_graph`, `generate_report`) agree on one identity for the same
target. The real IP nmap resolves is kept as `Host.resolved_ip`.

## 8. Safety / guardrails

- `scripts/allowlist.json` constrains which flags `run_security_tool` may pass to `nmap`
  and `sqlmap` specifically (named tools like `nmap_scan`/`sqli_scan` use their own fixed,
  already-reviewed commands and aren't subject to this check since the LLM doesn't
  construct their flags).
- A fixed denylist of destructive shell patterns (`rm -rf /`, `mkfs`, `dd if=`, fork
  bombs, `shutdown`/`reboot`, `chmod -R 777 /`, ...) is always checked in both
  `run_security_tool` and `run_python_script`'s raw code text, independent of the
  allowlist — but this is a regex sanity net, not a sandbox. Live testing while adding
  `run_python_script` found a real gap (the pattern required whitespace-or-end right
  after a bare `/`, which a Python string literal like `os.system("rm -rf /")` never
  has — it's followed by a quote); fixed, but a `subprocess.run(["rm","-rf","/"])`
  list-form call still isn't caught, and no regex-based check ever fully will be for
  arbitrary code. The actual containment is that `kali` is disposable lab
  infrastructure, not the host — not this denylist.
- `config.py:MAX_LOOP_ITERATIONS` (default 10) bounds `agent.py`'s `recursion_limit`,
  so the agent can't loop indefinitely regardless of what it decides.
- Every subprocess call has a timeout (`asyncio.wait_for`); a hung tool is killed and
  reported as an error, never left to hang the whole run.
- `run_agent()` never lets an exception escape without at least attempting a report —
  see `CHANGES.md` §4 for the bug this fixed.

## 9. Server + frontend

The FastAPI layer (`server/`) and React dashboard (`frontend/`) are a thin, additive
wrapper: they call `agent.run_agent()` and read Neo4j/`History/`/`scripts/allowlist.json`
as-is. `GET /api/graph/run/stream` tees `sys.stdout` into a `asyncio.Queue` so the
frontend's **Run** tab shows the agent's own `print()` output (tool calls, orchestrator
logs) live, exactly as `python main.py` would show in a terminal. The agent run itself is
decoupled from the SSE generator's lifecycle — closing the browser tab doesn't kill the
run on the server.

## 10. Extension points

| To add... | Do this | Code change? |
|---|---|---|
| An external MCP server's tools | Add an entry to `mcp_config.json` | **No** |
| Any CLI security tool, ad hoc | Nothing — the agent can already call `run_security_tool` | **No** |
| A new bespoke Python capability (new parsing/storage logic) | Write one `@tool` function in `coded_tools.py`, add it to the returned list | Yes — one function |
| A different OpenAI model | Edit `OPENAI_MODEL` in `.env` | **No** |
| A different safety limit/timeout | Edit `config.py` or set the matching env var | **No** |
