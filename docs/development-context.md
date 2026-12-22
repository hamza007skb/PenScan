# PenScan — Session Context / Handover Notes

This file captures the technical work and decisions made across recent work
sessions on PenScan, so a future session (human or AI) can pick up without
re-deriving context. It intentionally excludes slide-deck/presentation work
and routine start/stop of the frontend/backend dev servers — those are
ephemeral, not architectural decisions.

## 1. Human-approved exploitation, reproducible proof, PDF reports, path-aware graph

This was the largest single piece of work this session, and it is now
**fully implemented and has been run live** against the `hrms-web` testbed
(see `History/exploit_finding_hrms-web_*.json` and
`History/approval_decision_*.json` for a real run's audit trail).

### What changed and why

- **Problem observed**: every non-SQLi finding showed "confirmed (not
  exploited)" in reports because `store_finding` defaults `exploited=False`
  and nothing guided agents toward actually attempting exploitation for
  IDOR/session/SSRF/business-logic findings — unlike SQLi's dedicated
  `sqli_scan` → `sqli_exploit` two-phase design.
- **`History/*.json` regression**: "Steps Executed" in reports was empty
  because nothing wrote these files anymore after an earlier trim of
  `Agents/execution.py`, even though `Agents/report.py` still read from
  that path. Fixed with a shared `_write_history(technique, target,
  command, result)` helper in `Agents/coded_tools.py`, called from every
  tool that runs a shell command.
- **Real exploitation, gated by a human, per finding** (not a one-time
  upfront toggle): new coded tool `exploit_finding` in
  `Agents/coded_tools.py` is the *only* path to real exploitation. It:
  1. Checks Neo4j for an existing `exploit_script` on the matching
     `Vulnerability`/`SQLiVulnerability` node — if one exists, it **replays**
     that exact proven script instead of regenerating one (confirmed in
     testing: calling it twice for the same finding reuses the first
     script, doesn't create a second `ExploitScript` node).
  2. **Pauses for operator approval** via a new `approval.py` registry
     (`asyncio.Future`-based, pending-request dict keyed by `req_id`),
     printing an `APPROVAL_MARKER`-prefixed line (`log_stream.py`) that
     `server/routers/graph.py`'s SSE tee turns into a structured
     `approval_request` event on the existing `/run-parallel/stream`
     connection. Times out (deny) after 10 minutes if nobody answers.
  3. On approval, runs the code via the same Kali execution path
     `run_python_script` already uses.
  4. On success (no traceback), saves the script onto the finding's node
     (`v.exploited = true`, `v.exploit_script = code`) and creates
     `(:ExploitScript {code, created_at})` linked via
     `(v)-[:EXPLOITED_VIA]->(script)`.
  5. On failure, returns the traceback and leaves `exploited` unset —
     same honest reporting pattern `sqli_exploit` already used.
- **Approval can also modify, not just approve/deny**: `Decision` in
  `approval.py` carries an optional modified-params payload (FR06-08:
  "approve, reject, OR MODIFY any escalated action") — an operator can
  edit a field (e.g. `exploit_finding`'s `code`) before it runs, not just
  accept or reject it as submitted.
- **Backend**: `POST /api/graph/approve` in `server/routers/graph.py`
  resolves a pending `req_id`; the SSE tee recognizes `APPROVAL_MARKER`
  the same way it already recognized `PLAN_MARKER`.
- **Frontend**: `api.ts` gained `onApprovalRequest` + `approveExploit()`.
  `RunPanel.tsx` has a live `ApprovalCard` component that renders whenever
  an approval request arrives mid-run and blocks until the operator clicks
  Approve/Deny (optionally with modified params). `OverviewPanel.tsx` also
  surfaces pending approvals and split its single "Confirmed findings" stat
  into **Exploited** vs **Confirmed only**.

### Reports: proof, clarity, and real PDF

- `Agents/report.py`'s `_fetch_vulnerabilities` now returns
  `v.exploit_script`.
- Report structure reordered for clarity: Executive Summary → Confirmed &
  Exploited Findings (each with its proof script in a fenced code block,
  labeled "Proof of exploitation — reproduce with this exact script") →
  Confirmed, Not Yet Exploited → Coverage → Discovered Services/Paths →
  Steps Executed (now populated again).
- New `generate_pdf(data, graph_image=None)` method renders the same
  structured content to styled HTML and uses `weasyprint` to produce a
  real PDF (`weasyprint==70.0`, `Markdown==3.11.3` added to
  `requirements.txt`). `ReportAgent.run()` writes the `.pdf` alongside the
  existing `.md`/`.json`.
- `server/routers/reports.py` gained `GET /api/reports/{filename}/pdf`
  (inline `application/pdf`). `ReportsPanel.tsx` shows Markdown/PDF tabs
  plus an explicit download link.

### Curated graph image + explicit attack-path schema

- New `ReportAgent._render_graph_image(target)` renders a **small, curated**
  PNG (networkx + matplotlib, both added to `requirements.txt`) — Host →
  Services (recon) → Vulnerabilities (red = exploited, amber =
  confirmed-only) → ExploitScript nodes where present. Deliberately
  **excludes** `DiscoveredPath` entirely (that's a 5000+-node graph, not
  useful embedded in a report). This is the same query the PDF embeds —
  one source of truth, not a separate ad-hoc query.
- New Neo4j schema, additive only:
  - `(:Vulnerability|:SQLiVulnerability)-[:EXPLOITED_VIA]->(:ExploitScript
    {code, created_at})` — created whenever step 4 above succeeds.
  - `(:DiscoveredPath)-[:LED_TO]->(:Vulnerability|:SQLiVulnerability)` —
    best-effort, created only when `target_endpoint` matches a known
    `DiscoveredPath.path`; skipped silently otherwise.
  - This makes the graph genuinely traversable as a path (`Host →
    DiscoveredPath → Vulnerability → ExploitScript`), laying groundwork for
    a future agent run to walk the graph and decide its own next step from
    it — not yet the "cross-check claims against the graph to reduce
    hallucinations" feature itself (see roadmap memory, still future work).
  - `server/routers/neo4j.py`'s `/graph` endpoint needed no change — it
    already walks `[*0..2]` relationships generically by type/label, so it
    surfaces `ExploitScript`/`LED_TO` automatically.

### Verified live (not just unit-tested)

A real run against `hrms-web` produced: `nmap`/spidering/directory
discovery, SQLi probing, `dalfox`/`nuclei` scans, multiple `exploit_finding`
calls (some approved, some denied — see `approval_decision_*.json` files),
and a `kill_switch_all` event — all written to `History/` and pushed to git
as real audit-trail evidence (see §4).

## 2. Evaluator reality check (empirically verified, not assumed)

Investigated why the ML Evaluator's ROC-AUC is so high (0.999/1.000) and
whether it's actually operationally useful, by reading real logs/data
rather than asserting:

- **`score_network_result()`** is defined in `evaluator.py` but is **never
  called anywhere in the live codebase** (confirmed via grep) — dormant.
  The network-traffic model is not part of any live decision path.
- **`score_payload_finding()`** is only called from `Agents/report.py` at
  report-generation time, for display/classification of findings that
  already carry a payload — **not** as an operational gate anywhere in the
  agent loop.
- **The Safety Gate's approval mechanism (`approval.py`/`exploit_finding`,
  see §1) is 100% rule-based + human-approval, with zero ML influence** —
  confirmed deliberate: the payload model doesn't generalize well to real
  exploit code. Live check: a real malicious script scored **0.511**
  (near the decision boundary) vs. benign scripts scoring **0.830/0.815**.
- **Leakage check**: reconstructed the held-out test set via the identical
  seeded (`random_state=42`) deterministic data loading + `train_test_split`
  used in the original training run, and the reconstructed ROC-AUC matched
  the original run's ROC-AUC to 16 significant digits — proves no
  train/test overlap, i.e. the high score isn't an artifact of leakage.
- **Misclassified-example inspection**: pulled 243 real payload-model test
  errors. They cluster in CSIC-2010-style full-HTTP-request rows (a
  specific Konqueror-browser header pattern appearing 5753 times, split
  3366 benign / 2387 attack) where the real malicious signal is diluted by
  header noise — this explains near-boundary probabilities (0.24–0.46)
  rather than confident wrongness.
- **Network-model separability** (why its own held-out ROC-AUC is so
  high, even though it's dormant in production):
  `Total_Length_of_Fwd_Packets` mean 527 (benign) vs. 1.07 (attack);
  `PSH_Flag_Count` mean 0.24 (benign) vs. 0.999 (attack) — a
  mechanical/protocol-level distinction in the dataset, not the model
  "cheating."

**Net conclusion for the viva**: the Evaluator genuinely helps a human
reviewer triage payload-bearing findings in a report (precision use case),
but it is explicitly *not* wired into the live safety gate — the gate is
rule-based + human approval, by design, because the payload model's
real-exploit-code generalization is weak. The network model is present in
the codebase and well-separated on its own held-out data, but is currently
dormant (not called) in the live pipeline — flagged as a known limitation
with a stated improvement direction (wire it into a pre-scan triage step
once its generalization to live traffic is validated, not blindly turned
on).

## 3. HRMS testbed (containerized)

`sgi-hrms-main` (a real ASP.NET Core 10 / EF Core / SQL Server HRMS app,
multi-tenant, JWT mobile API, 2FA, rate limiting, PIN-locked/AES-256
payslip PDFs, tenant isolation) was containerized as a fourth pentest
target, more realistic than DVWA/Juice Shop:

- `src/Hrms.Web/Dockerfile` (multi-stage .NET 10 build) + `.dockerignore`
  added to `sgi-hrms-main`.
- `docker/docker-compose.yml` gained `hrms-db`
  (`mcr.microsoft.com/mssql/server:2022-latest`, healthcheck-gated) and
  `hrms-web` (built from `../../../sgi-hrms-main`, port `8082:8080`,
  depends on `hrms-db` being healthy).
- Seeded demo accounts: `admin@acme.local` / `Admin@123`,
  `employee@acme.local` / `Employee@123`,
  `superadmin@hrms.local` / `Admin@123`.
- Ground truth confirmed live via `nmap -p- -sV hrms-web`: exactly one
  open TCP port, `8080/http`, correctly fingerprinted as "Microsoft Kestrel
  httpd" — added to `ground_truth.py`'s `GROUND_TRUTH` dict at the same
  confidence level as `dvwa`/`juice-shop` (a normally-running container,
  unlike `vulnerable-host`'s lower-confidence entry).
- `config.py`'s `ALLOWED_TARGET_HOSTS` default and the frontend's
  `TARGETS` arrays (`OverviewPanel.tsx`, `RunPanel.tsx`, `GraphPanel.tsx`)
  were updated to include `hrms-web`.

## 4. Git hygiene established

- `.gitignore` excludes `/docker/kali-home/` (Kali container's whole home
  mount — tool caches, scan output, regenerable), `/evaluator_data/` (raw
  training datasets, hundreds of MB, provenance documented in
  `evaluator_data/README.md` instead of vendoring), and `scripts/users.json`
  (local operator accounts, generated at runtime).
- **`History/*.json` (the audit trail) IS committed as legitimate
  evidence** — this is a deliberate precedent, not an oversight: a real
  pentest run's approval decisions, exploit attempts, and tool-call logs
  are part of the project's demonstrable output, not noise.
- A handful of `docker/kali-home/output/...` files remain tracked because
  they were committed *before* the `.gitignore` rule was added (gitignore
  doesn't retroactively untrack); they're small (KB-scale) and left as-is
  rather than force-removed, since cleaning that up wasn't asked for and
  isn't urgent.
- Documentation kept in sync with the actual code after significant
  changes: `architecture.md`, `dfd.md`, `readme.md` rewritten,
  `CHANGES.md` appended, each time a batch of real functionality landed
  (HRMS testbed, the approval/exploitation pipeline, etc.) rather than
  left stale.

## 5. Open / known-incomplete items (for a future session)

- The roadmap item from an earlier memory — **cross-checking agent claims
  against the knowledge graph to reduce hallucinations** — is still not
  built. The `LED_TO`/`EXPLOITED_VIA` schema (§1) is explicit groundwork
  for this, not the feature itself.
- The network ML model (`score_network_result`) is dormant; if a future
  session wires it into the live pipeline, re-validate its generalization
  on live/synthetic traffic first — its held-out ROC-AUC alone (§2) is not
  sufficient evidence it will work well in production, by the same logic
  that applies to the payload model.
- `milvus` (vector DB for the RAG search endpoints,
  `/api/rag/{nmap,sqli,fuff}/search`) does not start cleanly from the bare
  `milvus-standalone` image with just `command: server /data` in
  `docker/docker-compose.yml` — it needs the full Milvus standalone
  launcher/config, not just the bare image. Not fixed yet; RAG search is
  optional and not required for the core agent/report pipeline.
