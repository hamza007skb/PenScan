import { useEffect, useState } from 'react'
import { getDockerStatus, startDockerLab, ApiError } from '../lib/api'
import { Panel, ErrorBox, Spinner } from './Panel'

export function DockerPanel() {
  const [running, setRunning] = useState<boolean | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function refresh() {
    try {
      const res = await getDockerStatus()
      setRunning(res.kali_running)
      setError(null)
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e))
    }
  }

  useEffect(() => {
    refresh()
  }, [])

  async function handleStart() {
    setLoading(true)
    setError(null)
    try {
      await startDockerLab()
      await refresh()
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e))
    } finally {
      setLoading(false)
    }
  }

  return (
    <Panel title="Docker / Kali lab" subtitle="DockerAgent.is_kali_running() and OrchestratorAgent.ensure_lab_ready().">
      <div className="flex items-center gap-3">
        <span
          className={`h-2.5 w-2.5 rounded-full ${
            running === null ? 'bg-slate-500' : running ? 'bg-emerald-400' : 'bg-red-400'
          }`}
        />
        <span className="text-sm text-slate-300">
          {running === null ? 'Checking...' : running ? 'Kali container running' : 'Kali container not running'}
        </span>
        <button onClick={refresh} className="text-xs text-slate-500 underline hover:text-slate-300">
          refresh
        </button>
      </div>
      <button
        onClick={handleStart}
        disabled={loading}
        className="mt-4 flex items-center gap-2 rounded-md border border-white/10 bg-white/5 px-4 py-2 text-sm text-slate-100 hover:bg-white/10 disabled:opacity-50"
      >
        {loading && <Spinner />}
        Start lab (docker compose up -d)
      </button>
      {error && (
        <div className="mt-4">
          <ErrorBox message={error} />
        </div>
      )}
    </Panel>
  )
}
