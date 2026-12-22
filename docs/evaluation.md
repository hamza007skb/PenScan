# Evaluation

Three separate evaluations, at three different levels of the system. Full
raw data, scripts, and honest limitations for each live in `../evaluation/`
— this page summarizes results.

## 1. Evaluator classifier performance

The Evaluator blends a rule-based score with one of two LightGBM
gradient-boosted tree classifiers (200 estimators, max depth 7, learning
rate 0.08) depending on whether an attack-payload string is present. Trained
by `../evaluator_train.py` on four real, independently sourced, publicly
labelled datasets rather than synthetic data — three payload-text datasets
(YangYang-Research/web-attack-detection, shengqin/web-attacks,
zrmarine/sql_injection; Hugging Face) combined into a 117,856-row training
table for the payload classifier, and a separate CIC-IDS2017 port-scan slice
(59,933 rows after cleaning) for the network-flow classifier.

| Metric | Payload classifier |
|---|---|
| Accuracy | 98.97% |
| Precision | 98.78% |
| Recall | 98.73% |
| F1 score | 0.988 |
| ROC-AUC | 0.999 |

Classification is three-tier (confirmed / probable / possible) at fixed
thresholds of 0.75 and 0.45; anything below 0.45 is flagged as needing human
validation. SHAP TreeExplainer values are computed per prediction for
explainability.

## 2. CVE knowledge graph vs. plain LLM (no agent loop)

A direct, isolated comparison: for six real, Docker-deployed, version-
confirmed services, the same product/version signal was given to (a) the CVE
knowledge graph's matching logic and (b) the same LLM asked to name a CVE
from its own memory, with no tools and no agent loop at all.
(`../evaluation/llm_vs_kg.py`, `../evaluation/results_log.md`)

| Metric | Value |
|---|---|
| Knowledge-graph accuracy | 100% (6/6) |
| Plain-LLM accuracy | 33% (2/6) |
| Plain-LLM hallucination rate (confidently named a wrong, real CVE) | 50% (3/6) |
| Plain-LLM honest-abstention rate | 17% (1/6) |

The same LLM also gave two different CVE numbers for the identical prompt at
temperature=0 across two separate calls on one target (Apache Struts) — a
real, non-negligible reproducibility limitation of the LLM baseline itself,
reported honestly rather than smoothed over.

## 3. Agent-level: full pipeline with vs. without the CVE knowledge graph

The direct comparison above can't show whether the knowledge graph changes
the *production agent's* end-to-end behaviour. This evaluation runs the real
LangGraph ReAct agent (all 18 tools) through the full
recon → exploit-attempt → report pipeline on the same six targets, once with
`ENABLE_CVE_KNOWLEDGE_GRAPH=true` and once `=false`, with a 480-second hard
timeout per trial as a backstop against a genuinely stuck run.
(`../evaluation/agent_benchmark.py`, `../evaluation/agent_benchmark_results.md`)

| Metric | KG-on | KG-off |
|---|---|---|
| Completion rate (converged within 480s) | 83.3% (5/6) | 50.0% (3/6) |
| Avg elapsed time on completed runs | 277.3s | 208.9s |
| CVE-KG tool used, of completions with usable tool-call data | 4/4 (100%) | 0/3 (0% — not exposed, by design) |

**Headline finding:** the knowledge graph's measured benefit here is
*convergence*, not raw speed — completed KG-off runs were on average a
little faster (less reasoning overhead per step with fewer tools to weigh).
Without the knowledge graph, the agent spent the other half of its failed
runs wandering through generic scans without ever landing on a specific,
actionable finding. On the one target where the matched CVE could be
independently verified from persisted history (Jenkins), the knowledge-
graph-enabled agent named the exact correct CVE on every one of four
independent calls.

Known limitations of this run (n=6, one trial per condition, a shared
backend log overwritten per restart) are documented in full in
`../evaluation/agent_benchmark_results.md`, along with a concrete
recommendation to repeat it with multiple trials and per-trial log paths.
