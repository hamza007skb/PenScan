# Chapter: Challenges During Implementation

This chapter documents the significant technical challenges encountered during the development of the autonomous AI-driven penetration testing system. Each challenge is analysed with its root cause, manifestation in the codebase, and the mitigation strategy employed.

---

## 4.1 LLM Hallucination and Output Instability

**Root Cause:** The system relied on a local LLM (deepseek-llm:7b via Ollama) to generate structured outputs — JSON commands, attack plans, and feedback decisions. Despite explicit system prompts instructing strict JSON-only output, the LLM consistently deviated from expected formats.

**Manifestations in Codebase:**

| Symptom | Location | Count of Guards |
|---------|----------|-----------------|
| LLM returned "SQL injection" instead of allowed value "sqli" | `Agents/plan.py:173-187` | field_validator normalizes variants |
| LLM wrapped JSON in markdown code fences (\`\`\`json ... \`\`\`) | `Agents/Recon/network_scan.py:101-110` | Regex extraction with `r"\{.*\}"` |
| LLM returned string arrays instead of step objects | `Agents/feedback.py:446-457` | `isinstance(step, dict)` validation |
| LLM produced invalid tool commands | `Agents/Recon/network_scan.py:119-122` | Pydantic `ReconCommand.model_validate_json()` |
| LLM returned non-JSON or malformed JSON | Throughout all agents | Regex fallback + try/except |
| LLM hallucinated technique names not in allowed set | `Agents/plan.py:240-244` | Hardcoded fallback plan |

The most significant example is in `Agents/plan.py:236-244`, where despite a detailed system prompt, the LLM so frequently returned invalid plans that a **deterministic fallback** was necessary:

```python
validated = PlanningOutput(attack_plan=AttackPlan(steps=[
    Step(technique="spidering", description="Crawl target for endpoints"),
    Step(technique="sqli", description="Test SQL injection on discovered endpoints")
]))
```

**Mitigation:** A three-layer defence was implemented:
1. Strict Pydantic models with `field_validator` for normalisation
2. Regex-based JSON extraction to strip surrounding garbage text
3. Hardcoded fallback plans when validation fails entirely

---

## 4.2 Cybersecurity Domain Knowledge Gap

**Root Cause:** Building an autonomous penetration testing agent required deep understanding of multiple cybersecurity domains that were unfamiliar at project outset.

**Areas Requiring Significant Learning:**

| Domain | Tools/Concepts | Code Reference |
|--------|---------------|----------------|
| Network Reconnaissance | Nmap, port scanning, service enumeration, XML output parsing | `Agents/Recon/network_scan.py:148-196` |
| Web Application Fuzzing | ffuf, wordlists, directory discovery, parameter fuzzing | `Agents/execution.py:896-898`, `execution.py:88-105` |
| SQL Injection | sqlmap, manual injection techniques, DBMS-specific payloads | `Agents/execution.py:909-925` |
| Web Spidering | gospider, endpoint discovery, JS file parsing | `Agents/execution.py:898` |
| Session Management | PHPSESSID extraction, cookie-based authentication, login workflows | `execution.py:287-290`, `Agents/execution.py:839-844` |
| Vulnerability Assessment | Attack planning, kill chain methodology, prioritisation | `Agents/plan.py:200-230` |
| Security Lab Setup | Docker Compose with Kali Linux, OWASP Juice Shop, DVWA, Metasploitable | `docker/docker-compose.yml` |
| Graph Databases for Security | Neo4j, Cypher query language, knowledge graph modelling | `Agents/Recon/network_scan.py:202-260` |

**Challenge Detail:** The system needed to generate correct command-line arguments for tools like Nmap (`-p-` for all ports, `-oX -` for XML output), sqlmap (`--dbms=sqlite`, `--batch`, `--level`, `--risk`), and ffuf (`-u`, `-w`, `-fc`, `-fs`). Incorrect flags would cause tool failures that the system had to self-correct. For example, the Nmap XML parser (`network_scan.py:148-196`) required understanding XML structure with `<host>`, `<address>`, `<port>`, and `<service>` elements — a non-trivial parsing task for someone new to the tool.

**Mitigation:** Extensive use of Pydantic validation models, command compilers with hardcoded templates (`execution.py:872-927`), and iterative testing against real lab environments.

---

## 4.3 Multi-Agent Orchestration Complexity

**Root Cause:** Coordinating six specialised agents (Orchestrator, Recon, Analysis, Planning, Execution, Feedback) through a LangGraph state machine presented significant architectural challenges.

**Pipeline Architecture:**

```
docker_check → recon_plan → execute → recon_parse → analysis → planning → execution → feedback → [loop or end]
```

**Specific Challenges:**

| Challenge | Code Location | Description |
|-----------|--------------|-------------|
| State merging across agents | `graph.py:242-264` | Each agent returns partial state updates that must be merged without overwriting previous keys |
| Conditional edge routing | `graph.py:287-309` | The `after_feedback` function must correctly decide to continue execution, modify the plan, or terminate |
| Step tracking across loops | `state.py:33-34` | `current_step` must persist and increment correctly across multiple execution→feedback iterations |
| Feedback decision handling | `Agents/feedback.py:355-468` | Three possible decisions (continue/modify/stop) each require different state mutations |
| Plan modification mid-pipeline | `Agents/feedback.py:446-463` | When the plan is modified, `current_step` resets to 0 and steps are replaced |
| Agent dependency ordering | `graph.py:277-284` | Strict sequential ordering required — recon must complete before analysis, analysis before planning, etc. |

The commented-out code in `graph.py:1-210` reveals six prior iterations of the graph architecture, showing how the orchestration evolved from a simple linear flow to a sophisticated loop with conditional edges.

**Mitigation:** LangGraph's `StateGraph` provides built-in state management and conditional edges. The `{**state, ...}` pattern ensures non-destructive updates. A clear entry point and single exit condition via `after_feedback` prevents infinite loops.

---

## 4.4 Docker Sandbox Execution

**Root Cause:** All penetration testing tools execute inside an isolated Kali Linux Docker container, requiring robust container lifecycle management and command relay.

**Challenges:**

| Challenge | Code Reference | Details |
|-----------|---------------|---------|
| Container readiness | `Agents/docker_cmds.py:38-45` | The container may not be running at startup — must inspect state and auto-start via Docker Compose |
| Dynamic tool installation | `Agents/docker_cmds.py:67-71` | Tools may not be pre-installed in the Kali image; `apt install` runs at runtime, which is slow and may fail |
| Command execution inside container | `Agents/docker_cmds.py:31-33` | `docker exec kali <command>` must forward exit codes and capture both stdout/stderr |
| Async subprocess management | `Agents/docker_cmds.py:13-26` | Using `asyncio.create_subprocess_exec` requires careful handling of pipes, timeouts, and memory for large outputs |
| Output truncation | `execution.py:262` | Long-running tools like sqlmap produce massive output; truncated to 800 chars for LLM consumption |
| ANSI escape code stripping | `execution.py:62-65`, `Agents/execution.py:405-407` | Terminal output contains colour codes that must be cleaned before parsing |
| Network configuration | `docker/docker-compose.yml:97-99` | Containers must share a Docker bridge network (`labnet`) for inter-container communication |
| Volume mounting for output | `docker/docker-compose.yml:45` | Kali's `/root` is mounted to `./kali-home` for persistent output storage |

**Error Propagation Example (`Agents/orchestrator.py:95-109`):**
```python
try:
    result = await self.docker_agent.run_in_kali(command)
    return {**state, "docker_result": result, "error": None}
except Exception as e:
    error_msg = str(e)
    return {**state, "docker_result": error_msg, "error": error_msg}
```

**Mitigation:** A dedicated `DockerAgent` class encapsulates all container interactions. The `OrchestratorAgent` adds error handling around every execution, ensuring that command failures propagate as structured state rather than unhandled exceptions.

---

## 4.5 LLM-Generated Command Validation

**Root Cause:** Allowing the LLM to generate arbitrary shell commands inside a Kali container presented both safety and correctness risks.

**Safety Concerns:**

| Issue | Code Reference | Mitigation |
|-------|---------------|------------|
| LLM could generate dangerous commands | `Agents/Recon/network_scan.py:27-31` | Pydantic validates that only `nmap` tool is allowed with `allowed_tools = {"nmap"}` |
| LLM could generate destructive Cypher queries | `Agents/Recon/network_scan.py:243-253` | Banned keyword detection: `DELETE`, `DETACH`, `DROP`, `REMOVE`, `CALL`, `LOAD CSV` |
| LLM could hallucinate invalid tool flags | `Agents/execution.py:914-918` | Command templates are hardcoded; LLM only selects the technique |
| LLM could skip required output formats | `Agents/Recon/network_scan.py:83-84` | System prompt enforces `-oX -` for XML stdout output |

**Command Generation Architecture:**
The system evolved from LLM-generating raw commands (dangerous and unreliable) to a two-tier system where the LLM selects a **technique** and a hardcoded **command compiler** generates the actual shell command (`Agents/execution.py:890-927`).

**Mitigation:** Command compilation uses predefined templates with parameter substitution rather than LLM-generated shell commands. Each generated action is validated against an allowed set before execution.

---

## 4.6 Parsing Diverse Tool Outputs

**Root Cause:** Different penetration testing tools produce output in wildly different formats: structured (Nmap XML), semi-structured (ffuf terminal output), verbose narrative (sqlmap), and raw HTTP responses (curl).

**Parsing Strategies by Tool:**

| Tool | Output Format | Parser Location | Complexity |
|------|---------------|-----------------|------------|
| Nmap | XML | `Agents/Recon/network_scan.py:148-196` | XML ElementTree parsing with nested host/port/service hierarchy |
| ffuf | Terminal with ANSI codes | `execution.py:88-105`, `Agents/execution.py:951-956` | Regex pattern matching `[Status:XXX, Size:XXX]` |
| sqlmap | Verbose text | `Agents/execution.py:958-965` | Keyword matching for "is vulnerable" and "Parameter:" |
| gospider | JSON lines | `Agents/execution.py:951-956` | JSON parsing of each line |
| curl | Raw HTTP response | `execution.py:287-290` | Header inspection for `Set-Cookie` |

**Challenge Detail:** ffuf output parsing (`execution.py:88-105`) required a complex regex to extract structured data from terminal-formatted lines:
```python
pattern = re.compile(
    r'(\S+)?\s+\[Status:\s*(\d+),\s*Size:\s*(\d+),\s*Words:\s*(\d+),\s*Lines:\s*(\d+),\s*Duration:\s*(\S+)\]'
)
```

This was fragile — any change in ffuf's output format would silently break parsing.

**Mitigation:** Multi-stage parsing with regex fallbacks, ANSI code stripping as a pre-processing step, and structured output formats (JSON for ffuf, XML for Nmap) preferred over terminal output where available.

---

## 4.7 Asynchronous Programming Complexity

**Root Cause:** The entire system is built on Python's `asyncio` for concurrent Docker execution, Neo4j database operations, and LLM API calls.

**Challenges:**

| Issue | Code Reference | Description |
|-------|---------------|-------------|
| Async subprocess management | `Agents/docker_cmds.py:13-26` | `create_subprocess_exec` with PIPE for stdout/stderr requires careful buffer management |
| Neo4j async driver | `Agents/execution.py:797-798` | Async sessions with context managers add complexity |
| Concurrent state mutations | `graph.py:242-264` | Multiple async nodes modify shared state — order must be guaranteed |
| Timeout management | `execution.py:237` | Long-running commands can hang indefinitely without timeout enforcement |
| Async event loop in tests | `main.py:22` | `asyncio.run()` blocks the main thread |

**Example of async error propagation:**
```python
async def run_host_command(self, command: list[str]) -> str:
    process = await asyncio.create_subprocess_exec(
        *command,
        cwd=self.working_dir,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE
    )
    stdout, stderr = await process.communicate()
    if process.returncode != 0:
        raise Exception(stderr.decode())
    return stdout.decode()
```

**Mitigation:** All I/O-bound operations use async/await consistently. The `asyncio.run()` entry point in `main.py` manages the top-level event loop. Docker commands use `create_subprocess_exec` rather than blocking `subprocess.run`.

---

## 4.8 State Management Across the Pipeline

**Root Cause:** With eight pipeline nodes each producing partial state updates, ensuring data integrity and preventing key overwrites was challenging.

**State Schema (`state.py:16-42`):**

```
target → command → docker_result → services → analysis → attack_plan → current_step → step_result → done → message
```

**Specific Issues:**

| Issue | Impact | Location |
|-------|--------|----------|
| `services` key missing after recon | Analysis agent received empty data | `Agents/Recon/network_scan.py:311-315` — critical fix: `"services": services` |
| `current_step` not incremented | Infinite loop on same step | `Agents/execution.py:866` |
| `attack_plan` format inconsistency | Steps could be strings or dicts | `graph.py:133-135` — `isinstance(steps[0], dict)` check |
| `docker_result` overwritten | Previous step results lost | `Agents/orchestrator.py:97-101` |
| `done` flag not set on error | Pipeline never terminates | `Agents/feedback.py:465-466` |

**Mitigation:** Every agent returns `{**state, ...}` to preserve existing keys while adding/overwriting specific fields. The `AgentState` TypedDict with `NotRequired` fields provides type hints while allowing optional keys.

---

## 4.9 Neo4j Graph Database Integration

**Root Cause:** Using Neo4j to store penetration testing results added complexity around query generation, security, and async operations.

**Challenges:**

| Challenge | Code Reference | Details |
|-----------|---------------|---------|
| LLM-generated Cypher queries | `Agents/Recon/network_scan.py:202-231` | Initial design allowed LLM to generate arbitrary Cypher queries |
| Query injection prevention | `Agents/Recon/network_scan.py:243-253` | Banned keyword list blocks destructive operations |
| Graph schema design | `Agents/Recon/network_scan.py:207-231` | Modelling Host→Port→Service, Host→DiscoveredPath, Host→SQLiVulnerability |
| Async connection lifecycle | `Agents/Recon/network_scan.py:66` | Driver created once but sessions managed per-operation |
| Connection error handling | `Agents/execution.py:997-1001` | Silent failure on connection errors |

**Cypher Injection Guard (`network_scan.py:243-253`):**
```python
banned = ["DELETE", "DETACH", "DROP", "REMOVE", "CALL", "LOAD CSV"]
upper_query = query.upper()
for word in banned:
    if word in upper_query:
        raise ValueError(f"Dangerous Cypher detected: {word}")
```

**Mitigation:** The LLM-generated Cypher approach was abandoned in favour of hardcoded parameterised queries. The `validate_cypher` function provides a safety net against destructive operations.

---

## 4.10 Testing and Validation Difficulties

**Root Cause:** The system's reliance on LLM outputs and live Docker containers made deterministic testing exceptionally difficult.

**Challenges:**

| Issue | Description |
|-------|-------------|
| Non-deterministic LLM outputs | Same input produces different JSON each time |
| Live Docker dependency | Tests require running containers with specific tooling |
| Long execution times | Full pipeline runs can take 10+ minutes |
| No unit test framework | No test files exist in the codebase |
| Environment-specific failures | Tests depend on network, Docker availability, LLM responsiveness |

**Evidence:** The absence of any `test_*.py` files in the repository confirms the testing challenge. Validation is handled entirely through runtime checks — Pydantic models, regex fallbacks, and try/except blocks serve as the primary quality assurance layer.

**Mitigation:** Runtime validation at every pipeline stage replaces traditional unit testing. Pydantic models validate data shapes, command validators check action structures, and fallback mechanisms handle LLM failures gracefully.

---

## 4.11 Feedback Loop and Termination Logic

**Root Cause:** Determining whether to continue execution, modify the attack plan, or terminate required nuanced decision-making that the LLM struggled with.

**The Feedback Decision (`Agents/feedback.py:355-468`):**

The FeedbackAgent must evaluate execution results and decide one of three actions:
1. **continue** — tool ran successfully, proceed to next step
2. **modify** — tool failed, update the attack plan
3. **stop** — critical error or successful exploitation, terminate

**Challenges:**

| Issue | Evidence |
|-------|----------|
| LLM classified 403/404 as failures | System prompt had to explicitly state "403 and 404 are NORMAL in pentesting" |
| LLM returned "modify" with empty steps | Added validation: `if not updated_steps: treat as continue` |
| LLM stopped prematurely | Added heuristic: stop only if `done=True` or all steps completed |
| LLM modified plan with invalid techniques | Added `valid_techniques` set check |

The `_has_ffuf_results` heuristic (`feedback.py:386-391`) shows the defensive approach — instead of trusting LLM judgement on ffuf output, the system performs its own regex check.

**Mitigation:** A hybrid approach where simple success/failure detection uses deterministic logic (regex patterns, keyword matching) and only complex decisions are delegated to the LLM, with multiple layers of validation on its output.

---

## 4.12 Configuration and Environment Management

**Root Cause:** The system depends on multiple configurable components — LLM model, Docker containers, Neo4j credentials, target applications — that must all align correctly.

**Configuration Surface:**

| Parameter | Location | Hardcoded Value |
|-----------|----------|-----------------|
| LLM Model | `main.py:6` | `deepseek-llm:7b` |
| LLM URL | `execution.py:17` | `http://localhost:11434/api/generate` |
| Target | `main.py:10` | `juice-shop` |
| Neo4j Credentials | `Agents/execution.py:795-796` | `neo4j / 11223344` |
| Docker Compose | `docker/docker-compose.yml` | Multi-service definition |
| Port Mappings | `docker/docker-compose.yml:9,34,53,66` | 8081, 3000, 2222, 7474, 7687 |
| Wordlist Paths | `Agents/execution.py:898` | `/usr/share/wordlists/dirb/common.txt` |

**Challenges:**
- Hardcoded Neo4j credentials (`neo4j / 11223344`) pose a security risk if committed
- Target name must match Docker Compose service name for DNS resolution
- Port discovery between containers relies on Docker's internal DNS (`http://juice-shop:3000`)
- The LLM model name must match what is available in Ollama

**Mitigation:** Configuration is centralised in `main.py` and each agent's constructor, making it visible if not easily configurable. The `_get_base_url` method (`Agents/execution.py:874-885`) dynamically discovers web ports from scan results.

---

## 4.13 Summary

The implementation challenges span five categories:

| Category | Key Challenges | Primary Mitigations |
|----------|---------------|-------------------|
| **LLM Reliability** | Hallucination, format instability, invalid outputs | Pydantic validation, regex extraction, fallback plans |
| **Cybersecurity Knowledge** | Tool expertise, attack methodology, lab setup | Hardcoded command templates, iterative learning |
| **System Architecture** | Multi-agent orchestration, state management, async complexity | LangGraph state machine, careful state merging |
| **Environment** | Docker sandbox, tool installation, network configuration | Encapsulated DockerAgent, error propagation |
| **Data Processing** | Diverse tool outputs, Neo4j integration, parsing fragility | Format-specific parsers, parameterised Cypher queries |

The commented-out code blocks throughout the project — over 700 lines in `execution.py` alone — document the iterative evolution of solutions to these challenges. Each commented section represents a failed approach that informed the final architecture.
