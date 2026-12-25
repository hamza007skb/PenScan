// Thin typed client over the server/ FastAPI endpoints. One function per
// endpoint — no logic beyond fetch + JSON, mirrors server/models.py exactly.

const API_BASE = import.meta.env.VITE_API_BASE ?? 'http://localhost:8000'

// --- auth token (FR01-06: every protected route needs this) ---

const TOKEN_KEY = 'penscan_token'

export function getToken(): string | null {
  try {
    return localStorage.getItem(TOKEN_KEY)
  } catch {
    return null
  }
}

export function setToken(token: string): void {
  try {
    localStorage.setItem(TOKEN_KEY, token)
  } catch {
    /* private-window/storage-blocked — session just won't persist across reloads */
  }
}

export function clearToken(): void {
  try {
    localStorage.removeItem(TOKEN_KEY)
  } catch {
    /* ignore */
  }
}

// App.tsx listens for this to drop back to the login screen the moment
// any request comes back 401 — e.g. the NFR02-04 idle timeout firing
// server-side while the tab was just sitting open.
const UNAUTHORIZED_EVENT = 'penscan:unauthorized'

export function onUnauthorized(handler: () => void): () => void {
  window.addEventListener(UNAUTHORIZED_EVENT, handler)
  return () => window.removeEventListener(UNAUTHORIZED_EVENT, handler)
}

export class ApiError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const token = getToken()
  const res = await fetch(`${API_BASE}${path}`, {
    headers: {
      'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    ...init,
  })
  if (res.status === 401) {
    clearToken()
    window.dispatchEvent(new Event(UNAUTHORIZED_EVENT))
  }
  if (!res.ok) {
    let detail = res.statusText
    try {
      const body = await res.json()
      detail = body.detail ?? JSON.stringify(body)
    } catch {
      /* ignore non-JSON error body */
    }
    throw new ApiError(res.status, detail)
  }
  return res.json() as Promise<T>
}

// --- auth endpoints ---

export type Role = 'admin' | 'user'

export async function login(username: string, password: string): Promise<{ token: string; username: string; role: Role }> {
  const res = await request<{ token: string; username: string; role: Role }>('/api/auth/login', {
    method: 'POST',
    body: JSON.stringify({ username, password }),
  })
  setToken(res.token)
  return res
}

// Step 1 of 2 — doesn't log anyone in yet, just stages the account and
// emails a 6-digit code; signupVerify() below is what actually creates
// it and returns a session.
export function signup(username: string, password: string, email: string) {
  return request<{ ok: true; message: string }>('/api/auth/signup', {
    method: 'POST',
    body: JSON.stringify({ username, password, email }),
  })
}

export function resendSignupOtp(email: string) {
  return request<{ ok: true; message: string }>('/api/auth/signup/resend', {
    method: 'POST',
    body: JSON.stringify({ email }),
  })
}

export async function signupVerify(email: string, otp: string): Promise<{ token: string; username: string; role: Role }> {
  const res = await request<{ token: string; username: string; role: Role }>('/api/auth/signup/verify', {
    method: 'POST',
    body: JSON.stringify({ email, otp }),
  })
  setToken(res.token)
  return res
}

export async function logout(): Promise<void> {
  try {
    await request('/api/auth/logout', { method: 'POST' })
  } finally {
    clearToken()
  }
}

export function checkSession() {
  return request<{ username: string; role: Role }>('/api/auth/me')
}

// Step 1 of 2 — emails a 6-digit code (not a link); resetPassword()
// below takes that code directly, no separate landing page involved.
export function forgotPassword(email: string) {
  return request<{ ok: true; message: string }>('/api/auth/forgot-password', {
    method: 'POST',
    body: JSON.stringify({ email }),
  })
}

export function resetPassword(email: string, otp: string, newPassword: string) {
  return request<{ ok: true }>('/api/auth/reset-password', {
    method: 'POST',
    body: JSON.stringify({ email, otp, new_password: newPassword }),
  })
}

export async function completeOAuthSignup(setupToken: string, username: string): Promise<{ token: string; username: string; role: Role }> {
  const res = await request<{ token: string; username: string; role: Role }>('/api/auth/oauth/complete-signup', {
    method: 'POST',
    body: JSON.stringify({ setup_token: setupToken, username }),
  })
  setToken(res.token)
  return res
}

// Full-page navigations — same reasoning as githubLoginUrl() below:
// these aren't fetch() calls, the browser is sent straight to the
// backend, which redirects to the provider and back.
export function googleLoginUrl(): string {
  return `${API_BASE}/api/auth/google/login`
}

export function githubSigninUrl(): string {
  return `${API_BASE}/api/github/signin`
}

// --- user management (admin-only) ---

export interface UserRecord {
  username: string
  role: Role
  created_at: string | null
  email?: string | null
  auth_provider?: 'local' | 'google' | 'github'
}

export function listUsers() {
  return request<UserRecord[]>('/api/users')
}

export function createUser(username: string, password: string, role: Role) {
  return request<{ ok: true; username: string; role: Role }>('/api/users', {
    method: 'POST',
    body: JSON.stringify({ username, password, role }),
  })
}

export function updateUser(username: string, fields: { role?: Role; password?: string }) {
  return request<{ ok: true }>(`/api/users/${encodeURIComponent(username)}`, {
    method: 'PATCH',
    body: JSON.stringify(fields),
  })
}

export function deleteUser(username: string) {
  return request<{ ok: true }>(`/api/users/${encodeURIComponent(username)}`, { method: 'DELETE' })
}

// --- GitHub OAuth connection (admin-only) ---

export function getGithubStatus() {
  return request<{ connected: boolean; github_username: string | null }>('/api/github/status')
}

export function githubLoginUrl(): string {
  const token = getToken()
  return `${API_BASE}/api/github/login?token=${encodeURIComponent(token || '')}`
}

export function disconnectGithub() {
  return request<{ ok: true }>('/api/github/token', { method: 'DELETE' })
}

// --- graph (the dynamic tool-calling agent run) ---

export interface AgentMessage {
  role: string // "human" | "ai" | "tool" | "system"
  content: string
  tool_calls?: { name: string; args: Record<string, unknown> }[]
  tool_name?: string
}

export interface RunGraphResult {
  target?: string
  messages?: AgentMessage[]
  report_path?: string
  done?: boolean
  error?: string
}

export function runGraph(target: string) {
  return request<RunGraphResult>('/api/graph/run', {
    method: 'POST',
    body: JSON.stringify({ target }),
  })
}

export interface ApprovalRequest {
  req_id: string
  category: string
  vuln_type: string
  target_endpoint: string
  parameter?: string | null
  // FR06-08: what's actually being proposed (e.g. {"code": "..."} or
  // {"extra_flags": [...]}) — shown so the operator can see-and-edit it,
  // not just approve/deny a description with no content to inspect.
  proposed?: Record<string, unknown> | null
}

export interface GraphStreamHandlers {
  onLog: (text: string) => void
  onResult: (payload: RunGraphResult) => void
  onError: (message: string) => void
  onDone: () => void
  onApprovalRequest?: (req: ApprovalRequest) => void
}

/**
 * Streams GET /api/graph/run/stream via SSE: forwards every print() line
 * the pipeline already emits (graph.py / Agents/*.py), live, as it happens.
 * Returns a cleanup function to close the connection early (e.g. on unmount).
 */
export function streamGraphRun(target: string, handlers: GraphStreamHandlers): () => void {
  // EventSource can't set an Authorization header, so the token rides as
  // a query param here — server/deps.py's require_auth accepts either.
  const token = getToken()
  const url = `${API_BASE}/api/graph/run/stream?target=${encodeURIComponent(target)}${token ? `&token=${encodeURIComponent(token)}` : ''}`
  const source = new EventSource(url)

  source.onmessage = (event) => {
    try {
      const data = JSON.parse(event.data) as { type: string; text?: string; payload?: unknown } & Partial<ApprovalRequest>
      switch (data.type) {
        case 'log':
          if (data.text !== undefined) handlers.onLog(data.text)
          break
        case 'result':
          handlers.onResult(data.payload as RunGraphResult)
          break
        case 'error':
          handlers.onError(String(data.payload))
          break
        case 'approval_request':
          if (data.req_id) handlers.onApprovalRequest?.(data as unknown as ApprovalRequest)
          break
        case 'done':
          // Close explicitly on the server's own end-of-stream signal so the
          // browser never treats the connection close as an error and
          // auto-reconnects (which would restart the whole pipeline run).
          source.close()
          handlers.onDone()
          break
      }
    } catch {
      // ignore a malformed event rather than tearing down the stream
    }
  }

  source.onerror = () => {
    // A genuine network/connection error (not the server's own "done" event).
    source.close()
    handlers.onError('Connection to the pipeline stream was lost.')
    handlers.onDone()
  }

  return () => source.close()
}

// --- graph (parallel, agent-planned run) ---

export interface ParallelAssignment {
  id: string
  focus: string
  covers: string[]
}

export interface ParallelAgentResult {
  id: string
  focus: string
  covers: string[]
  messages: AgentMessage[]
  error?: string | null
}

export interface ParallelRound {
  round: number
  assignments: ParallelAssignment[]
  results: ParallelAgentResult[]
}

export interface ChecklistItem {
  id: string
  name: string
  description: string
}

export interface ParallelRunResult {
  target?: string
  recon_context?: string
  rounds?: ParallelRound[]
  coverage?: { covered: string[]; checklist: ChecklistItem[] } | null
  report_path?: string | null
  // FR02-06: set instead of running anything when no active engagement
  // exists yet — distinct from the SSE "error" event, since this is a
  // normal "result" payload the run never actually started producing.
  error?: string | null
}

export interface ParallelStreamHandlers {
  onLog: (source: string, text: string) => void
  onPlan: (round: number, assignments: ParallelAssignment[]) => void
  onResult: (payload: ParallelRunResult) => void
  onError: (message: string) => void
  onDone: () => void
  onApprovalRequest?: (req: ApprovalRequest) => void
}

/**
 * Streams GET /api/graph/run-parallel/stream via SSE. Unlike
 * streamGraphRun, the set of sources (panels) is NOT known ahead of
 * time — it's produced at runtime by the planning step, so callers
 * should build their panel list from onPlan events rather than a fixed
 * list.
 */
export function streamGraphRunParallel(target: string, handlers: ParallelStreamHandlers): () => void {
  const token = getToken()
  const url = `${API_BASE}/api/graph/run-parallel/stream?target=${encodeURIComponent(target)}${token ? `&token=${encodeURIComponent(token)}` : ''}`
  const source = new EventSource(url)

  source.onmessage = (event) => {
    try {
      const data = JSON.parse(event.data) as {
        type: string; text?: string; source?: string; payload?: unknown
        round?: number; assignments?: ParallelAssignment[]
      } & Partial<ApprovalRequest>
      switch (data.type) {
        case 'log':
          if (data.text !== undefined) handlers.onLog(data.source ?? 'system', data.text)
          break
        case 'plan':
          if (data.round !== undefined && data.assignments) handlers.onPlan(data.round, data.assignments)
          break
        case 'result':
          handlers.onResult(data.payload as ParallelRunResult)
          break
        case 'error':
          handlers.onError(String(data.payload))
          break
        case 'approval_request':
          if (data.req_id) handlers.onApprovalRequest?.(data as unknown as ApprovalRequest)
          break
        case 'done':
          source.close()
          handlers.onDone()
          break
      }
    } catch {
      // ignore a malformed event rather than tearing down the stream
    }
  }

  source.onerror = () => {
    source.close()
    handlers.onError('Connection to the pipeline stream was lost.')
    handlers.onDone()
  }

  return () => source.close()
}

// `modifiedParams` (FR06-08) lets the operator approve with an edited
// parameter instead of only ever the agent's original proposal verbatim.
export function approveExploit(reqId: string, approved: boolean, modifiedParams?: Record<string, unknown>) {
  const qs = `req_id=${encodeURIComponent(reqId)}&approved=${approved}`
  return request<{ ok: boolean }>(`/api/graph/approve?${qs}`, {
    method: 'POST',
    body: modifiedParams ? JSON.stringify(modifiedParams) : undefined,
  })
}

// FR01-07 / FR06-09 / NFR06-01: immediately halts all active testing.
export function activateKillSwitch() {
  return request<{ ok: boolean; activated_at: string }>('/api/graph/kill', { method: 'POST' })
}

// FR01-04: the dashboard's "pending approvals" view.
export function getPendingApprovals() {
  return request<ApprovalRequest[]>('/api/graph/pending-approvals')
}

// --- overview ---

export interface EvaluatorModelMetrics {
  metrics: {
    accuracy: number
    precision: number
    recall: number
    f1: number
    roc_auc: number
    test_rows: number
    train_rows: number
  }
  feature_importance: [string, number][]
  dataset_sources?: string[]
  dataset_rows_by_source?: Record<string, number>
}

export interface OverviewData {
  kali_running: boolean
  host_count: number
  discovered_path_count: number
  vulnerability_count: number
  exploited_count: number
  vulnerability_by_severity: Record<string, number>
  latest_report: { filename: string; target: string; timestamp: string } | null
  // FR07-07: real held-out test-set metrics from evaluator_train.py.
  evaluator_metrics?: { payload?: EvaluatorModelMetrics; network?: EvaluatorModelMetrics }
}

export function getOverview(target?: string) {
  const qs = target ? `?target=${encodeURIComponent(target)}` : ''
  return request<OverviewData>(`/api/overview${qs}`)
}

// --- docker ---

export function getDockerStatus() {
  return request<{ kali_running: boolean }>('/api/docker/status')
}

export function startDockerLab() {
  return request<{ docker_status: string }>('/api/docker/start', { method: 'POST' })
}

export interface ContainerInfo {
  name: string
  status: string // docker ps's human-readable status, e.g. "Up 2 hours" / "Exited (0) 3 minutes ago"
  state: string // "running" | "exited" | "created" | "restarting" | ...
  image: string
}

export function getDockerContainers() {
  return request<ContainerInfo[]>('/api/docker/containers')
}

// --- neo4j ---

export interface HostRecord {
  ip: string
  status: string | null
  scanned_by?: string | null // who ran the scan that found this host — null for data from before per-user scoping existed
  ports: { number: number | null; protocol: string | null; service: string | null; product: string | null; version: string | null }[]
}

export interface PathRecord {
  host: string
  path: string
  source: string | null
}

export interface VulnerabilityRecord {
  host: string
  // SQLiVulnerability-specific fields (present when labels includes it)
  parameter?: string | null
  type?: string | null
  dbms?: string | null
  // Generalized Vulnerability fields (store_finding / nuclei_scan / dalfox_scan)
  category?: string | null
  vuln_type?: string | null
  target_endpoint?: string | null
  evidence?: string | null
  severity?: string | null
  exploited?: boolean | null
}

function asUserQs(target?: string, asUser?: string): string {
  const params = new URLSearchParams()
  if (target) params.set('target', target)
  if (asUser) params.set('as_user', asUser)
  const qs = params.toString()
  return qs ? `?${qs}` : ''
}

export function getHosts(asUser?: string) {
  return request<HostRecord[]>(`/api/neo4j/hosts${asUserQs(undefined, asUser)}`)
}

export function getPaths(target?: string, asUser?: string) {
  return request<PathRecord[]>(`/api/neo4j/paths${asUserQs(target, asUser)}`)
}

export function getVulnerabilities(target?: string, asUser?: string) {
  return request<VulnerabilityRecord[]>(`/api/neo4j/vulnerabilities${asUserQs(target, asUser)}`)
}

export interface GraphNode {
  id: string
  label: string
  type: string
  properties: Record<string, unknown>
}

export interface GraphEdge {
  source: string
  target: string
  type: string
}

export interface GraphData {
  nodes: GraphNode[]
  edges: GraphEdge[]
  truncated?: boolean
}

export function getGraph(target?: string) {
  const qs = target ? `?target=${encodeURIComponent(target)}` : ''
  return request<GraphData>(`/api/neo4j/graph${qs}`)
}

// The curated CVE reference graph lives in its own separate Neo4j
// instance (see Agents/coded_tools.py's _kg_driver) — a distinct
// endpoint, not just another `target` on /api/neo4j/graph, so the UI can
// treat it as a different kind of view rather than one more target.
export function getKnowledgeGraph() {
  return request<GraphData>('/api/neo4j/knowledge-graph')
}

// --- history ---

export interface HistoryEntry {
  filename: string
  technique: string | null
  target: string | null
  timestamp: string | null
  username?: string | null
}

export interface HistoryFilters {
  technique?: string
  target?: string
  dateFrom?: string // YYYYMMDD
  dateTo?: string // YYYYMMDD
  q?: string
  asUser?: string // admin-only — view one specific account's own history
}

function historyQueryString(filters?: HistoryFilters): string {
  if (!filters) return ''
  const params = new URLSearchParams()
  if (filters.technique) params.set('technique', filters.technique)
  if (filters.target) params.set('target', filters.target)
  if (filters.dateFrom) params.set('date_from', filters.dateFrom)
  if (filters.dateTo) params.set('date_to', filters.dateTo)
  if (filters.q) params.set('q', filters.q)
  if (filters.asUser) params.set('as_user', filters.asUser)
  const qs = params.toString()
  return qs ? `?${qs}` : ''
}

// FR08-06: filter/search by date range, action type, and component.
export function listHistory(filters?: HistoryFilters) {
  return request<HistoryEntry[]>(`/api/history${historyQueryString(filters)}`)
}

// Appends the auth token as a query param to a URL that will be used in
// an <a href>/<iframe src> rather than fetched via request() — neither
// can set an Authorization header, so this is the same fallback the SSE
// streams use, applied to plain links/downloads too.
function withTokenParam(url: string): string {
  const token = getToken()
  if (!token) return url
  return `${url}${url.includes('?') ? '&' : '?'}token=${encodeURIComponent(token)}`
}

// FR08-07: export matching entries as a downloadable zip.
export function getHistoryExportUrl(filters?: HistoryFilters): string {
  return withTokenParam(`${API_BASE}/api/history/export${historyQueryString(filters)}`)
}

export function getHistoryFile(filename: string) {
  return request<unknown>(`/api/history/${encodeURIComponent(filename)}`)
}

// --- rag ---

export interface RagResult {
  query: string
  context: string
  documents: string[]
}

export function searchRag(tool: 'nmap' | 'sqli' | 'fuff', query: string, category?: string) {
  return request<RagResult>(`/api/rag/${tool}/search`, {
    method: 'POST',
    body: JSON.stringify({ query, category }),
  })
}

// --- engagements (FR02) ---

export interface Engagement {
  id: string
  name: string
  description: string
  target_environment: string
  allowed_hosts: string[]
  allowed_cidrs: string[]
  enabled_modules: string[]
  created_at: string
  status: string
  owner: string | null // null = the auto-seeded default, shared by everyone
  is_active: boolean // true for at most one engagement per viewer — their own resolved active one
}

export interface ValidScope {
  hosts: string[]
  cidrs: string[]
  modules: string[]
}

export function listEngagements(asUser?: string) {
  return request<Engagement[]>(`/api/engagements${asUser ? `?as_user=${encodeURIComponent(asUser)}` : ''}`)
}

export function getActiveEngagement() {
  return request<Engagement>('/api/engagements/active')
}

export function getValidScope() {
  return request<ValidScope>('/api/engagements/valid-scope')
}

export function createEngagement(payload: {
  name: string
  description?: string
  target_environment?: string
  allowed_hosts: string[]
  allowed_cidrs?: string[]
  enabled_modules: string[]
}) {
  return request<Engagement>('/api/engagements', { method: 'POST', body: JSON.stringify(payload) })
}

export function updateEngagement(id: string, payload: Partial<Omit<Engagement, 'id' | 'created_at'>>) {
  return request<Engagement>(`/api/engagements/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    body: JSON.stringify(payload),
  })
}

export function activateEngagement(id: string) {
  return request<{ ok: boolean }>(`/api/engagements/${encodeURIComponent(id)}/activate`, { method: 'POST' })
}

export function deleteEngagement(id: string) {
  return request<{ ok: boolean }>(`/api/engagements/${encodeURIComponent(id)}`, { method: 'DELETE' })
}

// --- allowlist ---

export interface BinaryAllowlistEntry {
  allowed_flags: string[]
  max_args: number
}

export interface ToolCatalogEntry {
  binary: string | null
  note?: string
}

export interface AllowlistConfig {
  _comment?: string
  _tool_catalog?: Record<string, ToolCatalogEntry>
  [binary: string]: BinaryAllowlistEntry | string | Record<string, ToolCatalogEntry> | undefined
}

export function getAllowlist() {
  return request<AllowlistConfig>('/api/allowlist')
}

export function updateAllowlistBinary(binary: string, entry: BinaryAllowlistEntry) {
  return request<{ ok: boolean } & BinaryAllowlistEntry>(`/api/allowlist/${encodeURIComponent(binary)}`, {
    method: 'PATCH',
    body: JSON.stringify(entry),
  })
}

// --- reports ---

export interface ReportEntry {
  filename: string
  target: string | null
  timestamp: string | null
}

export function listReports(asUser?: string) {
  return request<ReportEntry[]>(`/api/reports${asUser ? `?as_user=${encodeURIComponent(asUser)}` : ''}`)
}

export async function getReportMarkdown(filename: string): Promise<string> {
  // A plain fetch() here — like request()'s — needs the auth header now
  // that reports.router sits behind require_auth; this previously used
  // a bare fetch with no header at all, which would have 401'd for
  // every report once auth was added if left as-is.
  const token = getToken()
  const res = await fetch(`${API_BASE}/api/reports/${encodeURIComponent(filename)}`, {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  })
  if (res.status === 401) {
    clearToken()
    window.dispatchEvent(new Event(UNAUTHORIZED_EVENT))
  }
  if (!res.ok) throw new ApiError(res.status, res.statusText)
  return res.text()
}

// filename is the .md report's name; the PDF is the same report rendered
// as a file browsers can display inline (<iframe>) or download directly.
export function getReportPdfUrl(filename: string): string {
  return withTokenParam(`${API_BASE}/api/reports/${encodeURIComponent(filename)}/pdf`)
}

// --- deployed GitHub-repo targets (server/routers/targets.py) ---

export interface DeployedTarget {
  slug: string
  repo_url?: string
  branch?: string | null
  hostname?: string
  port?: number
  container_name?: string | null
  build_method?: string
  status: string // deploying | running | unreachable | failed | removed
  step?: string
  error?: string | null
  created_at?: string
  log?: string[]
  owner?: string | null // who deployed it — null for anything deployed before this existed
}

export function listTargets(asUser?: string) {
  return request<DeployedTarget[]>(`/api/targets${asUser ? `?as_user=${encodeURIComponent(asUser)}` : ''}`)
}

export function deployTarget(repoUrl: string, branch?: string) {
  return request<{ slug: string; status: string; message: string }>('/api/targets/deploy', {
    method: 'POST',
    body: JSON.stringify({ repo_url: repoUrl, branch: branch || null }),
  })
}

export function getTargetStatus(slug: string) {
  return request<DeployedTarget>(`/api/targets/${encodeURIComponent(slug)}/status`)
}

export function getTargetLogs(slug: string) {
  return request<{ slug: string; logs: string }>(`/api/targets/${encodeURIComponent(slug)}/logs`)
}

export function deleteTarget(slug: string) {
  return request<{ slug: string; status: string }>(`/api/targets/${encodeURIComponent(slug)}`, {
    method: 'DELETE',
  })
}

export interface FixedTarget {
  name: string
  container: string
  running: boolean
}

export function listFixedTargets() {
  return request<FixedTarget[]>('/api/targets/fixed')
}

export function startTarget(name: string) {
  return request<{ name: string; status: string }>(`/api/targets/${encodeURIComponent(name)}/start`, {
    method: 'POST',
  })
}

export function stopTarget(name: string) {
  return request<{ name: string; status: string }>(`/api/targets/${encodeURIComponent(name)}/stop`, {
    method: 'POST',
  })
}

export function getTargetRunning(name: string) {
  return request<{ name: string; running: boolean }>(`/api/targets/${encodeURIComponent(name)}/running`)
}
