import { useEffect, useRef, useState } from 'react'
import {
  streamGraphRun, streamGraphRunParallel, approveExploit, listTargets,
  type RunGraphResult, type ParallelRunResult, type ParallelAssignment, type ApprovalRequest,
} from '../lib/api'
import { Panel, ErrorBox, LogStreamBox, Button, Badge } from './Panel'
import { BoltIcon, SquareIcon, ShieldIcon } from './icons'

/** The actual safety gate a human relies on: the run is genuinely paused
 * server-side (Agents/coded_tools.py's _request_approval) until this
 * resolves one way or the other, so this card isn't cosmetic — nothing
 * happens against the target until Approve/Deny is clicked. */
// FR06-08: the proposed content's one editable field, named per shape —
// exploit_finding/run_python_script propose {code}, sqli_exploit/
// run_security_tool propose {extra_flags}/{arguments} (string arrays,
// edited here as one flag/arg per line).
function editableField(proposed?: Record<string, unknown> | null): { key: string; text: string } | null {
  if (!proposed) return null
  if (typeof proposed.code === 'string') return { key: 'code', text: proposed.code }
  if (Array.isArray(proposed.extra_flags)) return { key: 'extra_flags', text: (proposed.extra_flags as string[]).join('\n') }
  if (Array.isArray(proposed.arguments)) return { key: 'arguments', text: (proposed.arguments as string[]).join('\n') }
  return null
}

function ApprovalItem({
  req, onDecide,
}: { req: ApprovalRequest; onDecide: (reqId: string, approved: boolean, modifiedParams?: Record<string, unknown>) => void }) {
  const field = editableField(req.proposed)
  const [editing, setEditing] = useState(false)
  const [text, setText] = useState(field?.text ?? '')

  function approve(withEdit: boolean) {
    if (withEdit && field) {
      const value = field.key === 'code' ? text : text.split('\n').map((s) => s.trim()).filter(Boolean)
      onDecide(req.req_id, true, { [field.key]: value })
    } else {
      onDecide(req.req_id, true)
    }
  }

  return (
    <div className="flex flex-col gap-3 rounded-xl border border-amber-500/30 bg-amber-500/[0.06] p-4">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div className="flex items-start gap-3">
          <span className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-amber-500/30 bg-amber-500/10 text-amber-300">
            <ShieldIcon className="h-5 w-5" />
          </span>
          <div className="text-sm">
            <div className="font-semibold text-amber-200">Approval needed before exploitation</div>
            <div className="mt-1 text-slate-300">
              <span className="font-mono text-amber-300">{req.category}</span> — {req.vuln_type}
            </div>
            <div className="mt-0.5 font-mono text-xs text-slate-400">
              {req.target_endpoint}
              {req.parameter ? ` (param: ${req.parameter})` : ''}
            </div>
            <div className="mt-1 text-xs text-slate-500">
              The agent is paused and will not act against the target until you decide.
            </div>
          </div>
        </div>
        <div className="flex shrink-0 gap-2">
          <Button variant="secondary" onClick={() => onDecide(req.req_id, false)}>
            Deny
          </Button>
          {field && (
            <Button variant="secondary" onClick={() => setEditing((v) => !v)}>
              {editing ? 'Hide edit' : 'Edit before approving'}
            </Button>
          )}
          <Button variant="primary" onClick={() => approve(false)}>
            Approve as proposed
          </Button>
        </div>
      </div>

      {editing && field && (
        <div className="rounded-lg border border-white/10 bg-black/30 p-3">
          <div className="mb-1 text-xs font-medium text-slate-400">
            Editing <code className="font-mono text-amber-300">{field.key}</code>
            {field.key !== 'code' && ' (one per line)'}
          </div>
          <textarea
            value={text}
            onChange={(e) => setText(e.target.value)}
            rows={field.key === 'code' ? 10 : 4}
            className="w-full rounded-md border border-white/10 bg-black/40 p-2 font-mono text-xs text-slate-200"
          />
          <div className="mt-2 flex justify-end">
            <Button variant="primary" onClick={() => approve(true)}>
              Approve with edits
            </Button>
          </div>
        </div>
      )}
    </div>
  )
}

function ApprovalCard({
  requests, onDecide,
}: { requests: ApprovalRequest[]; onDecide: (reqId: string, approved: boolean, modifiedParams?: Record<string, unknown>) => void }) {
  if (requests.length === 0) return null
  return (
    <div className="mt-4 space-y-3">
      {requests.map((req) => (
        <ApprovalItem key={req.req_id} req={req} onDecide={onDecide} />
      ))}
    </div>
  )
}

// Matches the target names used as service names in docker-compose.yml
// (hrms-web deliberately excluded: its build context doesn't exist on this
// machine, so it was never actually a reachable target — see
// Agents/docker_cmds.py's start_lab(). The real HRMS target, hrms-system,
// is an AI-deployed one and already appears dynamically below.)
const TARGETS = ['dvwa', 'juice-shop', 'vulnerable-host'] as const
type Mode = 'single' | 'parallel'

export function RunPanel() {
  const [target, setTarget] = useState<string>(TARGETS[0])
  // Deployed GitHub-repo targets (server/routers/targets.py) are added to
  // the selector dynamically — a repo stood up via the Deploy panel becomes
  // pentestable here the moment it's running, without any code change.
  const [deployedTargets, setDeployedTargets] = useState<string[]>([])
  const [mode, setMode] = useState<Mode>('single')
  const [running, setRunning] = useState(false)
  const [logLines, setLogLines] = useState<string[]>([])
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<RunGraphResult | null>(null)

  // Parallel-mode state. The set of sources/panels is NOT known ahead of
  // time — it's decided at runtime by the planning step — so it starts
  // empty and grows from "plan" events, never a hardcoded list.
  const [sources, setSources] = useState<string[]>([])
  const [logsBySource, setLogsBySource] = useState<Record<string, string[]>>({})
  const [parallelResult, setParallelResult] = useState<ParallelRunResult | null>(null)
  const bufferBySourceRef = useRef<Record<string, string>>({})

  // Pending approvals, keyed by req_id — more than one can theoretically be
  // in flight in parallel mode (several assignment agents running at once).
  const [pendingApprovals, setPendingApprovals] = useState<ApprovalRequest[]>([])

  function handleApprovalRequest(req: ApprovalRequest) {
    setPendingApprovals((prev) => (prev.some((r) => r.req_id === req.req_id) ? prev : [...prev, req]))
  }

  function handleApprovalDecision(reqId: string, approved: boolean, modifiedParams?: Record<string, unknown>) {
    setPendingApprovals((prev) => prev.filter((r) => r.req_id !== reqId))
    approveExploit(reqId, approved, modifiedParams).catch((err) => setError(String(err)))
  }

  const stopRef = useRef<() => void>(() => {})
  const bufferRef = useRef('') // accumulates partial writes (print() emits text then "\n" as two writes)

  useEffect(() => () => stopRef.current(), []) // close the stream if the panel unmounts mid-run

  // Pull in any running GitHub-repo targets so they appear in the selector.
  useEffect(() => {
    listTargets()
      .then((ts) => setDeployedTargets(ts.filter((t) => t.status === 'running').map((t) => t.hostname || t.slug)))
      .catch(() => {})
  }, [])

  function resetState() {
    setRunning(true)
    setError(null)
    setResult(null)
    setParallelResult(null)
    setLogLines([])
    setSources([])
    setLogsBySource({})
    setPendingApprovals([])
    bufferRef.current = ''
    bufferBySourceRef.current = {}
  }

  function addAssignmentPanels(round: number, assignments: ParallelAssignment[]) {
    setSources((prev) => {
      const ids = assignments.map((a) => a.id)
      const next = [...prev]
      for (const id of ids) if (!next.includes(id)) next.push(id)
      return next
    })
    // The backend now also prints this same decision as plain log lines
    // (agent.py's planner phase), but mirror it here too so the planner's
    // own panel never sits empty even for an instant between the "plan"
    // event and the matching log lines arriving.
    const planLines = [
      `Round ${round}: created ${assignments.length} assignment(s).`,
      ...assignments.flatMap((a) => [`  - ${a.id}: ${a.focus}`, `    covers: ${a.covers.join(', ') || '(none)'}`]),
    ]
    setLogsBySource((prev) => ({ ...prev, planner: [...(prev.planner ?? []), ...planLines] }))
  }

  function handleRunSingle() {
    resetState()
    stopRef.current = streamGraphRun(target, {
      onLog: (text) => {
        bufferRef.current += text
        const parts = bufferRef.current.split('\n')
        bufferRef.current = parts.pop() ?? '' // keep the trailing partial line buffered
        if (parts.length > 0) setLogLines((prev) => [...prev, ...parts])
      },
      onResult: (payload) => setResult(payload),
      onError: (message) => setError(message),
      onApprovalRequest: handleApprovalRequest,
      onDone: () => {
        if (bufferRef.current) {
          setLogLines((prev) => [...prev, bufferRef.current])
          bufferRef.current = ''
        }
        setRunning(false)
      },
    })
  }

  function handleRunParallel() {
    resetState()
    setSources(['recon', 'planner'])
    stopRef.current = streamGraphRunParallel(target, {
      onPlan: (round, assignments) => addAssignmentPanels(round, assignments),
      onLog: (source, text) => {
        const buf = bufferBySourceRef.current
        buf[source] = (buf[source] ?? '') + text
        const parts = buf[source].split('\n')
        buf[source] = parts.pop() ?? ''
        if (parts.length > 0) {
          setLogsBySource((prev) => ({ ...prev, [source]: [...(prev[source] ?? []), ...parts] }))
        }
        setSources((prev) => (prev.includes(source) ? prev : [...prev, source]))
      },
      onResult: (payload) => setParallelResult(payload),
      onError: (message) => setError(message),
      onApprovalRequest: handleApprovalRequest,
      onDone: () => {
        const buf = bufferBySourceRef.current
        setLogsBySource((prev) => {
          const next = { ...prev }
          for (const [source, partial] of Object.entries(buf)) {
            if (partial) next[source] = [...(next[source] ?? []), partial]
          }
          return next
        })
        bufferBySourceRef.current = {}
        setRunning(false)
      },
    })
  }

  function handleRun() {
    if (mode === 'single') handleRunSingle()
    else handleRunParallel()
  }

  function handleStop() {
    stopRef.current()
    setRunning(false)
  }

  return (
    <Panel
      title="Run agent"
      icon={<BoltIcon className="h-5 w-5" />}
      subtitle="Single agent: one tool-calling LLM agent (agent.py) picks freely from every coded tool and any connected MCP server's tools, in a loop, until it calls generate_report. Parallel scan: a deterministic recon phase, then an LLM planning step decides at runtime how many agents to run concurrently and what each investigates against the standard black-box checklist — streamed live below."
    >
      <div className="flex flex-wrap items-center gap-3">
        <select
          value={target}
          onChange={(e) => setTarget(e.target.value)}
          disabled={running}
          className="rounded-lg border border-white/10 bg-slate-900 px-3 py-2 text-sm text-slate-100 disabled:opacity-50"
        >
          <optgroup label="Lab targets">
            {TARGETS.map((t) => (
              <option key={t} value={t}>
                {t}
              </option>
            ))}
          </optgroup>
          {deployedTargets.length > 0 && (
            <optgroup label="Deployed from GitHub">
              {deployedTargets.map((t) => (
                <option key={t} value={t}>
                  {t}
                </option>
              ))}
            </optgroup>
          )}
        </select>

        <div className="flex rounded-lg border border-white/10 bg-white/[0.02] p-1 text-sm">
          <button
            onClick={() => setMode('single')}
            disabled={running}
            className={`rounded-md px-3 py-1.5 transition-colors ${mode === 'single' ? 'bg-purple-600 text-white' : 'text-slate-300 hover:bg-white/5'}`}
          >
            Single agent
          </button>
          <button
            onClick={() => setMode('parallel')}
            disabled={running}
            className={`rounded-md px-3 py-1.5 transition-colors ${mode === 'parallel' ? 'bg-purple-600 text-white' : 'text-slate-300 hover:bg-white/5'}`}
          >
            Parallel scan
          </button>
        </div>

        {!running ? (
          <Button onClick={handleRun}>
            <BoltIcon className="h-4 w-4" />
            Start pipeline
          </Button>
        ) : (
          <Button onClick={handleStop} variant="danger">
            <SquareIcon className="h-4 w-4" />
            Stop watching (run keeps going on the server)
          </Button>
        )}
      </div>

      <ApprovalCard requests={pendingApprovals} onDecide={handleApprovalDecision} />

      {mode === 'single' ? (
        <div className="mt-4">
          <LogStreamBox title="Terminal output" lines={logLines} running={running} />
        </div>
      ) : (
        <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-2">
          {sources.length === 0 && (
            <div className="text-sm text-slate-500">
              {running ? 'Waiting for the planning step to decide how many agents to run...' : 'No run yet.'}
            </div>
          )}
          {sources.map((s) => (
            <LogStreamBox key={s} title={s} lines={logsBySource[s] ?? []} running={running} />
          ))}
        </div>
      )}

      {error && (
        <div className="mt-4">
          <ErrorBox message={error} />
        </div>
      )}

      {parallelResult && (
        <div className="mt-4 space-y-3 text-sm">
          <Field label="target" value={parallelResult.target} />
          {parallelResult.error && <ErrorBox message={parallelResult.error} />}
          {parallelResult.report_path && <Field label="report" value={parallelResult.report_path} />}
          {parallelResult.coverage && (
            <div>
              <div className="font-medium text-slate-300">Checklist coverage</div>
              <div className="mt-2 flex flex-wrap gap-2">
                {parallelResult.coverage.checklist.map((c) => {
                  const covered = parallelResult.coverage!.covered.includes(c.id)
                  return (
                    <Badge key={c.id} tone={covered ? 'ok' : 'neutral'}>
                      {c.name}
                    </Badge>
                  )
                })}
              </div>
            </div>
          )}
          <details>
            <summary className="cursor-pointer text-slate-400">Full raw result</summary>
            <pre className="mt-2 max-h-96 overflow-auto rounded-md bg-black/40 p-3 text-xs text-slate-300">
              {JSON.stringify(parallelResult, null, 2)}
            </pre>
          </details>
        </div>
      )}

      {result && (
        <div className="mt-4 space-y-3 text-sm">
          <Field label="target" value={result.target} />
          <Field label="done" value={String(result.done)} />
          {result.report_path && <Field label="report" value={result.report_path} />}
          {result.error && <ErrorBox message={result.error} />}
          {result.messages && result.messages.length > 0 && (
            <div>
              <div className="font-medium text-slate-300">Agent transcript</div>
              <ul className="mt-1 space-y-2">
                {result.messages.map((m, i) => (
                  <li key={i} className="rounded-md border border-white/5 bg-black/30 p-2">
                    <div className="mb-1 text-xs font-mono text-slate-500">
                      {m.role}
                      {m.tool_name ? ` (${m.tool_name})` : ''}
                    </div>
                    {m.tool_calls && m.tool_calls.length > 0 && (
                      <div className="mb-1 space-y-1">
                        {m.tool_calls.map((tc, j) => (
                          <div key={j} className="text-xs text-purple-300">
                            → {tc.name}({JSON.stringify(tc.args)})
                          </div>
                        ))}
                      </div>
                    )}
                    {m.content && (
                      <pre className="whitespace-pre-wrap text-xs text-slate-300">{m.content}</pre>
                    )}
                  </li>
                ))}
              </ul>
            </div>
          )}
          <details>
            <summary className="cursor-pointer text-slate-400">Full raw result</summary>
            <pre className="mt-2 max-h-96 overflow-auto rounded-md bg-black/40 p-3 text-xs text-slate-300">
              {JSON.stringify(result, null, 2)}
            </pre>
          </details>
        </div>
      )}
    </Panel>
  )
}

function Field({ label, value }: { label: string; value?: string | null }) {
  if (value === undefined || value === null) return null
  return (
    <div className="flex gap-2">
      <span className="font-mono text-slate-500">{label}:</span>
      <span className="text-slate-200">{value}</span>
    </div>
  )
}
