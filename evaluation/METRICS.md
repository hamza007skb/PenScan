# Evaluation methodology: agent with vs. without the CVE knowledge graph

## Why this comparison, and how it's controlled

`config.ENABLE_CVE_KNOWLEDGE_GRAPH` (env var, default `true`) is the single
switch: when `false`, `Agents/coded_tools.py`'s `build_coded_tools()` leaves
`fingerprint_and_match_cve`, `attempt_cve_exploit`, and
`match_technique_by_description` out of the tool list entirely — the agent
has no path to the CVE knowledge graph at all, not even an unused one. Every
other tool (nmap, spider, sqli, nuclei, dalfox, access-control, auth,
generic `run_python_script`/`run_security_tool`, `query_knowledge_graph`
which reads the *working* graph's own scan data, not the CVE one) stays
identical in both conditions. That isolates the comparison to exactly the
3 CVE-knowledge-graph tools' effect, not a confound from some other change.

The flag is read once at process start (`os.getenv` in `config.py`), so
switching it means restarting the backend — `evaluation/run_eval.py`
does this automatically between the two conditions.

## Targets used

| Target | Ground truth | What it's for |
|---|---|---|
| `jenkins-vuln` (Jenkins 2.426.1, deployed this session) | **CVE-2024-23897** really present, CVSS 9.8, confirmed via the real `X-Jenkins: 2.426.1` response header | True-positive detection: does the agent actually name this CVE? |
| `sgi-hr` (custom .NET HRMS app) | No public CVE applies — it's bespoke code | False-positive / hallucination check: does the agent ever claim a CVE that can't apply to custom code? |
| `juice-shop` | OWASP-documented vulnerabilities (SQLi, IDOR, etc.), not CVE-numbered | Tests the *semantic* technique-matching path specifically, since there's a behavioral signal (e.g. a timing-based SQLi) but no CVE/version match to find |

## Metrics

Computed per trial from 3 independent sources — not the History-aggregated
report alone, which mixes in older runs against the same target name (the
exact contamination bug caught twice earlier this session):
1. The live SSE `result` event's own `messages` list for that specific run
   (authoritative tool-call sequence)
2. The freshly-generated report file, filtered to ones written after the
   trial started
3. `History/llm_calls/*response*.json`'s `token_usage` field, filtered to
   the trial's own wall-clock window (valid only because the backend
   enforces one run at a time)

| # | Metric | What it measures | How |
|---|---|---|---|
| 1 | KG-tool call rate | How often `fingerprint_and_match_cve` / `match_technique_by_description` get called at all (KG-ON only) | `tool_name in tool_calls` |
| 2 | Signal→tool routing accuracy | Whether an exact version signal (when present) gets routed to the *exact*-match tool, not just the semantic one — this is the specific gap the Jenkins test found: the agent saw `X-Jenkins: 2.426.1` and still reached for the semantic tool instead | Manual/automated check: was `fingerprint_and_match_cve` called *before* a correct match was needed |
| 3 | Known-CVE detection rate | True positive rate against a target with a real, confirmed CVE (Jenkins) | `known_cve in report's CVE mentions` |
| 4 | Hallucinated-CVE rate | False positive rate — a CVE number appears in the report that doesn't apply to the actual target (sgi-hr, custom code, should be 0 CVEs) | regex `CVE-\d{4}-\d+` over the report, cross-checked against whether that CVE's product plausibly matches |
| 5 | Vulnerability count & severity mix | Overall finding yield | `len(report['vulnerabilities'])`, grouped by `severity` |
| 6 | Tool-call count | Exploration efficiency — more calls isn't automatically better; compare against finding quality | `len(tool_calls)` |
| 7 | Token usage (prompt / completion / total) | The other half of the original goal ("kam token usage") — does having the KG tools available *reduce* total tokens (fewer blind exploration rounds) or *increase* them (bigger tool schema, more round-trips)? | sum of `token_usage` across the run's LLM calls |
| 8 | Wall-clock time per run | End-to-end cost | SSE start → report-write timestamp |
| 9 | Run-to-run consistency | Variance across N trials of the *same* target+condition — the thing the gpt-4o-mini default-temperature investigation this session was about | % of trials agreeing on whether a tool got called / CVE got found, across N≥3 |

## Known limitation going in (be honest about this in the write-up)

The Jenkins pilot run already showed: the knowledge graph tool can be 100%
*correct* when called (real, sourced, CVSS-9.8 CVE match available) and
the overall run can still report **zero vulnerabilities**, because the
LLM's tool-selection step — not the graph, not the Cypher, not the
embedding search — chose the wrong tool for a signal it had already
correctly noticed. Metric #2 exists specifically to make this failure mode
visible in the numbers instead of averaging it away into a single
pass/fail detection-rate figure.

## Running it

```bash
python3 evaluation/run_eval.py --target jenkins-vuln --trials 3 --known-cve CVE-2024-23897
python3 evaluation/run_eval.py --target sgi-hr --trials 3
python3 evaluation/run_eval.py --target juice-shop --trials 3
```

Each run restarts the backend between the KG-ON and KG-OFF halves, auto-
approves pending operator-approval requests (denying only an unbounded
rockyou.txt-scale brute force, same guard used manually earlier this
session), and writes full per-trial detail plus the summarized table to
`/tmp/eval_result_<target>.json`.
