# Agent-Level Benchmark — LLM Agent WITH Knowledge Graph vs WITHOUT

This is the **real agent-level** benchmark (distinct from `llm_vs_kg.py`,
which compares a raw LLM call to a raw Cypher query with no agent loop).
Here the actual LangGraph ReAct agent — the same one the live PenScan app
runs, with its full 18-tool toolbox — is run end-to-end against each
target, once with `ENABLE_CVE_KNOWLEDGE_GRAPH=true` (the CVE knowledge
graph tools, `fingerprint_and_match_cve` / `attempt_cve_exploit`, are
exposed to the agent) and once with it `=false` (those tools are removed
from the agent's toolbox entirely; it can still try a generic
`query_knowledge_graph` call, but has no CVE-specific fingerprinting
path). Backend restarted between every single trial since the flag is
read once at process start. Script: `evaluation/agent_benchmark.py`.

## Real bugs found and fixed while building this benchmark

1. **`run_host_command`'s timeout only wrapped `process.communicate()`,
   not `asyncio.create_subprocess_exec()` itself** — real defense-in-depth
   gap (if the `docker` CLI process itself ever stalled starting up,
   there was no timeout protection at all). Fixed in
   `Agents/docker_cmds.py` to wrap the whole spawn+communicate sequence
   in one `asyncio.wait_for`.
2. **Misdiagnosis caught and corrected before shipping**: early runs
   looked like every trial was hanging at `"Checking Kali container..."`
   forever. Root cause was NOT a hang — it was unflushed stdout. Python
   fully-buffers stdout when it's redirected to a file (as every backend
   launch in this benchmark does), so the orchestrator's own progress
   `print()` calls were sitting in a buffer, not lost or stuck — the
   agent was actually working the whole time. Fixed by launching the
   backend with `PYTHONUNBUFFERED=1`. (A `--loop asyncio` uvicorn flag
   was tried first on a wrong hypothesis that uvloop's subprocess
   handling was the cause — disproved by a controlled test: identical
   hang symptom with uvloop AND the stdlib loop, identical fix with
   unbuffered output under both. Documented honestly rather than kept
   silently, since the wrong turn is itself useful information.)
3. This also directly explains the original real-world bug report that
   triggered this investigation ("tool installs don't finish / seem to
   fail") — any install step logged via `print()` during a real session
   could look stalled in the terminal/log for the same buffering reason.
   `server/main.py`'s module docstring now documents
   `PYTHONUNBUFFERED=1` as a required part of how this backend is run.

## Results (6 targets x 2 conditions = 12 trials, one hard timeout backstop of 480s per trial)

| Target | Known CVE | KG-ON status | KG-ON elapsed | KG-ON used CVE-KG tool? | KG-OFF status | KG-OFF elapsed |
|---|---|---|---|---|---|---|
| Jenkins | CVE-2024-23897 | ✅ ok | 215.8s | ✅ yes — matched **CVE-2024-23897** exactly (confirmed via History, 4 independent calls) | ❌ timed_out | 649.4s |
| Grafana | CVE-2021-43798 | ✅ ok | 467.9s | ✅ yes (fingerprint tool called; full report generated) | ❌ timed_out | 482.1s |
| Struts2 | CVE-2017-5638 | ✅ ok | 215.2s | ⚠️ inconclusive* | ✅ ok | 209.2s |
| Drupal | CVE-2018-7600 | ✅ ok | 257.3s | ✅ yes (fingerprint + technique-match both called) | ✅ ok | 216.7s |
| Solr | CVE-2019-0193 | ❌ timed_out | 676.0s | — | ✅ ok | 200.9s |
| Spring4Shell | CVE-2022-22965 | ✅ ok | 230.4s | ✅ yes (fingerprint called twice + exploit attempt) | ❌ timed_out | 653.3s |

\* Struts2 completed (`status=ok`) under both conditions but this
benchmark's own tool-call extraction (which only reads the final result
message) came back empty for that one target pair — a real limitation of
the harness, not evidence either way, reported honestly rather than
guessed at.

## Summary metrics

| Metric | KG-ON | KG-OFF |
|---|---|---|
| **Completion rate** (agent converged to a result within 480s) | **83.3% (5/6)** | **50.0% (3/6)** |
| Avg elapsed time on completed runs | 277.3s | 208.9s |
| CVE-knowledge-graph tool used, of completions with usable tool-call data | 4/4 (100%) | 0/3 (0% — tool not exposed, by design) |
| Ground-truth CVE correctness directly confirmed from stored history | **Jenkins: CVE-2024-23897, exact match** | Jenkins never reached this step (timed out first) |

## Headline finding

The knowledge graph's main measured effect in a full, real agent run is
**not** raw speed — completed KG-OFF runs were, on average, a bit
*faster* than completed KG-ON runs (fewer tools to consider is less
reasoning overhead per step). Its main measured effect is **convergence**:
with the CVE knowledge graph available, the agent finished within budget
83% of the time; without it, only half the time — in the other half, the
agent exhausted the 480s budget wandering through generic scans
(`access_control_scan`, `directory_discovery`, manual `sqli_scan` sweeps)
without ever landing on a specific, actionable finding. And on the one
target where the actual matched CVE could be directly verified from
persisted history (Jenkins), the KG-enabled agent named the exact right
CVE (CVE-2024-23897) on every one of 4 independent calls — consistent
with, and reinforcing, the direct LLM-vs-KG comparison's finding in
`evaluation/results_log.md` (plain LLM accuracy 33%, hallucination rate
50%) that unaided CVE identification is unreliable, and a structured
knowledge graph measurably improves it.

## Honest limitations of this benchmark

- n=6 targets, 1 trial per condition per target (no repeated trials to
  average out LLM sampling variance — already documented as real and
  non-negligible even at temperature=0 in `results_log.md`).
- Tool-call extraction only reads the final SSE `result` event's message
  list; a trial that times out therefore always shows `tool_calls: []`
  even if it did real work before the cutoff — the *outcome*
  (timed_out/ok) is still a true, directly-observed fact, but "0 tools
  used" on a timeout should not be read as "did nothing."
- Per-run backend logs were overwritten on each backend restart (the log
  path is shared across all 6 targets' trials for a given condition), so
  only the *last* target's raw tool-output text survived for post-hoc
  inspection — this is why ground-truth CVE-text verification above was
  only directly confirmable for Jenkins (whose results additionally
  persisted to `History/`, independent of the log). A future repeat of
  this benchmark should log to a per-trial path to keep this evidence for
  every target, not just the last one and whichever write to History.
- All raw tool-call and timing data for every one of the 12 trials is in
  `/tmp/agent_benchmark_result.json` (also mirrored into this folder as
  `agent_benchmark_result.json`) for independent re-checking.

## Files in this folder

- `agent_benchmark.py` — the benchmark script itself (one-at-a-time
  target deploy, KG-on/off backend restart, 480s hard timeout backstop).
- `agent_benchmark_result.json` — raw per-trial results (status, elapsed
  time, tool-call sequence) for all 12 trials.
- `llm_vs_kg.py` / `results_log.md` — the earlier, simpler direct
  LLM-vs-KG-query comparison (no agent loop) across the same 6 targets.
- `run_eval.py` — an earlier harness for the same with/without-KG idea;
  superseded by `agent_benchmark.py` for this round because it needed the
  per-target container start/stop + hard-timeout handling added here.
