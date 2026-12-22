# API Reference

All routes are served by the FastAPI backend (`server/main.py`) under the
prefixes shown. Every router except `auth` requires an authenticated session
(`require_auth`); routes marked **admin-only** additionally require the
calling user's role to be `admin` (`require_admin` — see
[security-and-safety.md](security-and-safety.md)). `users` is gated
admin-only at the router level, not per-route.

## `/api/auth`
- `POST /login` — authenticate, start a session
- `POST /logout` — end the current session
- `GET /me` — the current user's identity and role

## `/api/graph` — running the agent
- `POST /run` — run the agent once, synchronously
- `GET /run/stream` — run the agent against a target, streaming progress and
  tool calls as Server-Sent Events (what the Run panel and the evaluation
  scripts both consume)
- `GET /run-parallel/stream` — the parallel multi-agent variant, streamed the
  same way
- `POST /approve` — resolve a pending approval request (approve/deny/modify)
- `GET /pending-approvals` — list requests currently awaiting a decision
- `POST /kill` — the kill switch: stop all ongoing tool processes immediately

## `/api/targets` — deploying pentest targets
- `GET /` — every deployed target (persisted) plus any in-flight deploy
- `POST /deploy` — **admin-only.** Build and run a GitHub repo as a Docker
  target; the single highest-risk action in the app. Uses the admin's
  connected GitHub token automatically if one exists, which is what makes a
  private `repo_url` work.
- `GET /{slug}/status`, `GET /{slug}/logs`, `GET /{slug}` — progress and
  detail for one deploy
- `DELETE /{slug}` — **admin-only.** Tear down a deployed target.

## `/api/engagements` — scope management
- `GET /`, `GET /valid-scope`, `GET /active`, `GET /{engagement_id}` — read
  access, open to both roles
- `POST /` — **admin-only.** Create an engagement.
- `PATCH /{engagement_id}` — **admin-only.** Edit scope/modules.
- `POST /{engagement_id}/activate` — **admin-only.** Make it the active
  engagement.

## `/api/users` — admin-only, whole router
- `GET /` — list users (username/role/created_at only, never the password hash)
- `POST /` — create a user with a role
- `PATCH /{username}` — change role and/or reset password
- `DELETE /{username}` — remove a user (refuses to remove the last admin)

## `/api/github` — GitHub OAuth App ("Connect GitHub")
- `GET /login` — admin-only; redirects to GitHub's consent screen
- `GET /callback` — the OAuth redirect target; deliberately has **no**
  session-auth dependency of its own, because the CSRF `state` parameter is
  the security boundary here, not a bearer token — GitHub's redirect reaches
  this endpoint directly, not the admin's logged-in browser session
- `GET /status` — `{connected, github_username}`
- `DELETE /token` — disconnect

## `/api/docker`
- `GET /status`, `POST /start` — lab container status and startup

## `/api/neo4j` — reading the knowledge graph
- `GET /hosts`, `GET /paths`, `GET /vulnerabilities`, `GET /graph` — the live
  per-engagement working graph
- `GET /knowledge-graph` — the separate curated CVE knowledge graph

## `/api/history` — the audit trail
- `GET /` — search/list logged tool invocations
- `GET /export` — export a bundle
- `GET /{filename:path}` — one specific history record

## `/api/reports`
- `GET /` — list generated reports
- `GET /{filename}` — the Markdown report
- `GET /{filename}/pdf` — the VAPT-format PDF (served inline, viewable and
  downloadable)

## `/api/rag` — semantic search over tool-documentation knowledge bases
- `POST /nmap/search`, `POST /sqli/search`, `POST /fuff/search`

## `/api/allowlist`
- `GET /` — the per-tool allowed-flag list (`scripts/allowlist.json`) that
  bounds what a tool invocation may be given, independent of engagement scope

## `/api/overview`
- `GET /` — the dashboard's summary feed: engagement status, pending
  approvals, lab status, findings split by exploited/confirmed, severity
  breakdown, latest report, Evaluator metrics

## `/api/ground-truth`
- `GET /`, `GET /{target}` — the labelled ground-truth data used to measure
  false-positive/detection accuracy independently of the Evaluator itself
