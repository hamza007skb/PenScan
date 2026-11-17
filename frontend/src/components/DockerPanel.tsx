import { useEffect, useState } from 'react'
import { getDockerStatus, startDockerLab, ApiError } from '../lib/api'
import { Panel, ErrorBox, Badge, Button } from './Panel'
import { ContainerIcon, RefreshIcon } from './icons'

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
    <Panel
      title="Docker / Kali lab"
      icon={<ContainerIcon className="h-5 w-5" />}
      subtitle="DockerAgent.is_kali_running() and OrchestratorAgent.ensure_lab_ready()."
      action={
        <button onClick={refresh} className="rounded-lg p-2 text-slate-400 hover:bg-white/5 hover:text-slate-100" title="refresh">
          <RefreshIcon className="h-4 w-4" />
        </button>
      }
    >
      <div className="flex flex-wrap items-center gap-3">
        <Badge tone={running === null ? 'neutral' : running ? 'ok' : 'danger'} pulse={running === true}>
          {running === null ? 'Checking...' : running ? 'Kali container running' : 'Kali container not running'}
        </Badge>
      </div>
      <Button onClick={handleStart} disabled={loading} variant="secondary" className="mt-4">
        {loading && <span className="h-3.5 w-3.5 animate-spin rounded-full border-2 border-slate-500 border-t-purple-400" />}
        Start lab (docker compose up -d)
      </Button>
      {error && (
        <div className="mt-4">
          <ErrorBox message={error} />
        </div>
      )}
    </Panel>
  )
}
