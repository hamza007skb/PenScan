// Thin typed client over the server/ FastAPI endpoints. One function per
// endpoint — no logic beyond fetch + JSON, mirrors server/models.py exactly.

const API_BASE = import.meta.env.VITE_API_BASE ?? 'http://localhost:8000'

export class ApiError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: { 'Content-Type': 'application/json' },
    ...init,
  })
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

export interface GraphStreamHandlers {
  onLog: (text: string) => void
  onResult: (payload: RunGraphResult) => void
  onError: (message: string) => void
  onDone: () => void
}

/**
 * Streams GET /api/graph/run/stream via SSE: forwards every print() line
 * the pipeline already emits (graph.py / Agents/*.py), live, as it happens.
 * Returns a cleanup function to close the connection early (e.g. on unmount).
 */
export function streamGraphRun(target: string, handlers: GraphStreamHandlers): () => void {
  const url = `${API_BASE}/api/graph/run/stream?target=${encodeURIComponent(target)}`
  const source = new EventSource(url)

  source.onmessage = (event) => {
    try {
      const data = JSON.parse(event.data) as { type: string; text?: string; payload?: unknown }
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

// --- docker ---

export function getDockerStatus() {
  return request<{ kali_running: boolean }>('/api/docker/status')
}

export function startDockerLab() {
  return request<{ docker_status: string }>('/api/docker/start', { method: 'POST' })
}

// --- neo4j ---

export interface HostRecord {
  ip: string
  status: string | null
  ports: { number: number | null; protocol: string | null; service: string | null; product: string | null; version: string | null }[]
}

export interface PathRecord {
  host: string
  path: string
  source: string | null
}

export interface VulnerabilityRecord {
  host: string
  parameter: string
  type?: string | null
  dbms?: string | null
  exploited?: boolean | null
}

export function getHosts() {
  return request<HostRecord[]>('/api/neo4j/hosts')
}

export function getPaths(target?: string) {
  const qs = target ? `?target=${encodeURIComponent(target)}` : ''
  return request<PathRecord[]>(`/api/neo4j/paths${qs}`)
}

export function getVulnerabilities(target?: string) {
  const qs = target ? `?target=${encodeURIComponent(target)}` : ''
  return request<VulnerabilityRecord[]>(`/api/neo4j/vulnerabilities${qs}`)
}

// --- history ---

export interface HistoryEntry {
  filename: string
  technique: string | null
  target: string | null
  timestamp: string | null
}

export function listHistory() {
  return request<HistoryEntry[]>('/api/history')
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

// --- allowlist ---

export interface AllowlistConfig {
  [tool: string]: { allowed_flags: string[]; max_args: number }
}

export function getAllowlist() {
  return request<AllowlistConfig>('/api/allowlist')
}

// --- reports ---

export interface ReportEntry {
  filename: string
  target: string | null
  timestamp: string | null
}

export function listReports() {
  return request<ReportEntry[]>('/api/reports')
}

export async function getReportMarkdown(filename: string): Promise<string> {
  const res = await fetch(`${API_BASE}/api/reports/${encodeURIComponent(filename)}`)
  if (!res.ok) throw new ApiError(res.status, res.statusText)
  return res.text()
}
