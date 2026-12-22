# PenScan Documentation

Everything about PenScan lives here. Start with the root [`readme.md`](../readme.md)
for the project overview, then come back to whichever of these covers what you need.

## Getting started

- **[setup.md](setup.md)** — install dependencies, required environment variables,
  start the backend/frontend, bring up the Docker lab.

## How it works

- **[architecture.md](architecture.md)** — the authoritative component-by-component
  reference: the agent core, coded tools, Safety Gate, Evaluator, knowledge graph,
  auth/engagements, dynamic tool installation, server/frontend, the Docker lab.
- **[data-flow.md](data-flow.md)** — data-flow diagrams (context diagram, the
  ReAct tool-call cycle, parallel-agent fan-out, report generation) — the
  companion view to `architecture.md`'s component view.
- **[data-model.md](data-model.md)** — the real Neo4j graph schema (the live
  working graph and the separate CVE knowledge graph) and the non-graph JSON
  stores that round out the Data Layer.
- **[api-reference.md](api-reference.md)** — every REST endpoint, grouped by
  router, with which ones are admin-only.
- **[security-and-safety.md](security-and-safety.md)** — the Safety Gate's
  checks, the human-approval workflow, destructive-action backstops, RBAC, and
  the GitHub-token redaction fix — the safety design pulled into one place.

## Results

- **[evaluation.md](evaluation.md)** — Evaluator classifier metrics, the
  CVE-knowledge-graph-vs-LLM comparison, and the agent-level benchmark, with
  links to the full raw results in `../evaluation/`.
- **[proof-of-work.md](proof-of-work.md)** — a complete, real, end-to-end
  pentest run and its generated report, kept verbatim as evidence.

## Project history

- **[changelog.md](changelog.md)** — the full chronological account of what
  was built, in what order, and why, including bugs found and fixed along the
  way.
- **[development-context.md](development-context.md)** — a shorter,
  session-by-session handover log of recent work and open/known-incomplete
  items; the first thing to read when picking the project back up.
- **[challenges.md](challenges.md)** — the implementation challenges actually
  encountered (LLM instability, sandboxing, async complexity, Neo4j
  integration, and more) and how each was addressed.
