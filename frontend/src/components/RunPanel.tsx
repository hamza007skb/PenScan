import { useEffect, useRef, useState } from 'react'
import { streamGraphRun, type RunGraphResult } from '../lib/api'
import { Panel, ErrorBox, Spinner } from './Panel'

// Matches the target names used as service names in docker-compose.yml
const TARGETS = ['dvwa', 'juice-shop', 'vulnerable-host'] as const

export function RunPanel() {
  const [target, setTarget] = useState<string>(TARGETS[0])
  const [running, setRunning] = useState(false)
  const [logLines, setLogLines] = useState<string[]>([])
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<RunGraphResult | null>(null)

  const stopRef = useRef<() => void>(() => {})
  const bufferRef = useRef('') // accumulates partial writes (print() emits text then "\n" as two writes)
  const logBoxRef = useRef<HTMLPreElement>(null)

  useEffect(() => () => stopRef.current(), []) // close the stream if the panel unmounts mid-run

  useEffect(() => {
    // auto-scroll the terminal box to the latest line
    logBoxRef.current?.scrollTo({ top: logBoxRef.current.scrollHeight })
  }, [logLines])

  function handleRun() {
    setRunning(true)
    setError(null)
    setResult(null)
    setLogLines([])
    bufferRef.current = ''

    stopRef.current = streamGraphRun(target, {
      onLog: (text) => {
        bufferRef.current += text
        const parts = bufferRef.current.split('\n')
        bufferRef.current = parts.pop() ?? '' // keep the trailing partial line buffered
        if (parts.length > 0) {
          setLogLines((prev) => [...prev, ...parts])
        }
      },
      onResult: (payload) => setResult(payload),
      onError: (message) => setError(message),
      onDone: () => {
        if (bufferRef.current) {
          setLogLines((prev) => [...prev, bufferRef.current])
          bufferRef.current = ''
        }
        setRunning(false)
      },
    })
  }

  function handleStop() {
    stopRef.current()
    setRunning(false)
  }

  return (
    <Panel
      title="Run agent"
      subtitle="Runs the dynamic multi-agent core (agent.py): a tool-calling LLM agent picks freely from coded tools (nmap/wget/ffuf/sqlmap/knowledge-graph) and any connected MCP server's tools, in a loop, until it calls generate_report — streamed live below."
    >
      <div className="flex flex-wrap items-center gap-3">
        <select
          value={target}
          onChange={(e) => setTarget(e.target.value)}
          disabled={running}
          className="rounded-md border border-white/10 bg-slate-900 px-3 py-2 text-sm text-slate-100 disabled:opacity-50"
        >
          {TARGETS.map((t) => (
            <option key={t} value={t}>
              {t}
            </option>
          ))}
        </select>
        {!running ? (
          <button
            onClick={handleRun}
            className="flex items-center gap-2 rounded-md bg-purple-600 px-4 py-2 text-sm font-medium text-white hover:bg-purple-500"
          >
            Start pipeline
          </button>
        ) : (
          <button
            onClick={handleStop}
            className="flex items-center gap-2 rounded-md bg-red-600/80 px-4 py-2 text-sm font-medium text-white hover:bg-red-600"
          >
            <Spinner />
            Stop watching (run keeps going on the server)
          </button>
        )}
        {logLines.length > 0 && (
          <button
            onClick={() => setLogLines([])}
            className="text-xs text-slate-500 underline hover:text-slate-300"
          >
            clear terminal
          </button>
        )}
      </div>

      <div className="mt-4">
        <div className="mb-1 text-xs font-medium text-slate-400">Terminal output</div>
        <pre
          ref={logBoxRef}
          className="h-72 overflow-auto rounded-md border border-white/10 bg-black p-3 font-mono text-xs leading-relaxed text-emerald-300"
        >
          {logLines.length === 0
            ? running
              ? 'Connecting...\n'
              : 'No output yet — start the pipeline to see it here, live.\n'
            : logLines.join('\n')}
          {running && <span className="animate-pulse">▊</span>}
        </pre>
      </div>

      {error && (
        <div className="mt-4">
          <ErrorBox message={error} />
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
