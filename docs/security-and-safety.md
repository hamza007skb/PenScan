# Security & Safety Design

This pulls together everything that keeps PenScan from doing something it
shouldn't — scattered across `architecture.md` and several implementation
sections — into one place.

## The Safety Gate

Not a single module: a set of choke points enforced at the lowest common
layer shared by every tool call. Three checks run before any execution:

1. **`killswitch.is_active()`** — enforced inside the shared `_run` helper,
   so once the kill switch is flipped, no new shell/Python command can start
   at all. Stopping work already in progress is handled separately: the
   `/api/graph/kill` endpoint tells the Docker agent to kill every tool
   process inside the Kali container directly, since a flag alone can't stop
   an already-running, multi-minute sqlmap dump.
2. **`scope.scope_violation()`** — checks the target of every proposed
   action against the active engagement's allowlist. A target outside scope
   is rejected immediately and logged.
3. **`engagements.module_enabled()`** — refuses to start a scan whose module
   isn't enabled for the active engagement.

## Human approval for real actions

Every tool that takes a genuinely mutating action (`sqli_exploit`'s
`--dump-all`, `exploit_finding`'s arbitrary payload script) goes through a
shared `_request_approval` helper: it creates the request, streams it to the
frontend as an `approval_request` Server-Sent Event, and waits on the
decision with a timeout (`APPROVAL_TIMEOUT_SECONDS`, default 600s) — an
unanswered request is auto-denied rather than left hanging. The operator sees
the actual payload or script (not just a description) and can approve, deny,
or edit the parameters before approving (the edited version is still checked
against the destructive-payload guard).

**This is unconditional, by design, not by the originally specified
confidence-threshold scheme.** Before building that scheme, the team tested
whether the Evaluator's payload classifier could reliably score real
malicious Python exploit code. It couldn't: a real malicious
price-manipulation exploit scored 0.511, two non-malicious samples scored
0.830 and 0.815 — all three above the Evaluator's own 0.45 low-confidence
threshold, meaning the malicious one would have cleared the bar for
auto-approval anyway, just narrowly. The classifier's lexical features
(SQL/XSS keyword counts, quotation ratio) simply don't describe Python
source code the way they describe short attack-payload strings. Every
exploitation action requires human approval unconditionally instead.

## Destructive-action backstops

- SQL injection: destructive payloads (`DROP`/`DELETE`/`TRUNCATE`, etc.) are
  checked in three separate places — a fixed destructive-pattern denylist, the
  per-tool allowed-flag list (`scripts/allowlist.json`), and a keyword check
  that also runs over POST-body content, since a destructive keyword can
  arrive inside a POST parameter's value just as easily as inside a flag.
- Generic escape hatches: an agent can, in principle, perform real
  exploitation through `run_python_script` or `run_security_tool` instead of
  through the dedicated `exploit_finding`/`sqli_exploit` tools — confirmed
  live during development, when an agent wrote and ran a basket-price-
  manipulation POST request directly through `run_python_script` with zero
  approval. A regex-based backstop now detects mutating HTTP calls
  (POST/PUT/PATCH/DELETE) inside a submitted script, or a target-shaped
  argument to a generic security-tool invocation, and routes it through the
  same approval gate. This is intentionally pattern-matching, not a sandbox
  limitation — a disguised script could in principle evade a regex, which is
  why a real sandboxed-execution boundary (network-egress control scoped to
  the engagement allowlist) is listed as future work.

## Role-based access control (RBAC)

Every user record carries a role of `admin` or `user`. `require_role(role)`
layers on top of the existing session check (`require_auth`), so a route can
be restricted to one role without duplicating session-validation logic;
`require_admin = require_role("admin")` is the concrete instance used
throughout the backend. The auto-seeded first-run account is the system's
one admin, and the last remaining admin can never be demoted or deleted — the
system can never end up with zero administrators. Target deployment,
engagement creation/editing/activation, and user management are admin-only;
everything else (running the agent, approving your own run's steps, viewing
reports/history/graph) is open to both roles.

## GitHub OAuth token handling

The private-repo deploy flow (`server/routers/github_oauth.py`) exchanges a
GitHub authorization code for an access token server-side and stores it on
the admin's own user record — the token itself is never sent to the
frontend, which only ever sees a connected/not-connected status. A real
leak risk was found and fixed before it was ever exercised against a real
account: the authenticated clone URL embeds the token
(`https://x-access-token:<token>@github.com/...`), and that token would leak
into a log file or an API error response if it ever surfaced in a raised
exception, a subprocess timeout message, or captured stdout/stderr. The
shared subprocess helper now accepts an explicit `redact` parameter that
scrubs the token from all three surfaces before anything is raised or
returned, closing the leak by construction rather than by trusting every call
site to remember to scrub it individually.

## Audit logging

Every tool invocation writes a timestamped JSON record (technique, target,
command, result excerpt) to `History/`; every Safety-Gate block and every
approval decision (approved/rejected/timed-out/approved-with-edits) is
logged the same way, with enough detail to reconstruct the full sequence of
events after the fact. See [data-model.md](data-model.md) for where this
sits relative to the graph stores.
