import { useEffect, useState } from 'react'
import {
  getDockerStatus, startDockerLab, listFixedTargets, startTarget, stopTarget,
  getDockerContainers,
  ApiError, type FixedTarget, type ContainerInfo,
} from '../lib/api'
import { Panel, ErrorBox, Badge, Button } from './Panel'
import { ContainerIcon, RefreshIcon, PlayIcon, SquareIcon } from './icons'

function containerTone(state: string): 'ok' | 'danger' | 'warn' | 'neutral' {
  if (state === 'running') return 'ok'
  if (state === 'exited' || state === 'dead') return 'danger'
  if (state === 'restarting' || state === 'paused') return 'warn'
  return 'neutral'
}

export function DockerPanel() {
  const [running, setRunning] = useState<boolean | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [targets, setTargets] = useState<FixedTarget[]>([])
  const [targetsError, setTargetsError] = useState<string | null>(null)
  const [busyTarget, setBusyTarget] = useState<string | null>(null)
  const [containers, setContainers] = useState<ContainerInfo[]>([])
  const [containersError, setContainersError] = useState<string | null>(null)

  async function refresh() {
    try {
      const res = await getDockerStatus()
      setRunning(res.kali_running)
      setError(null)
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e))
    }
  }

  async function refreshTargets() {
    try {
      setTargets(await listFixedTargets())
      setTargetsError(null)
    } catch (e) {
      setTargetsError(e instanceof ApiError ? e.message : String(e))
    }
  }

  async function refreshContainers() {
    try {
      setContainers(await getDockerContainers())
      setContainersError(null)
    } catch (e) {
      setContainersError(e instanceof ApiError ? e.message : String(e))
    }
  }

  useEffect(() => {
    refresh()
    refreshTargets()
    refreshContainers()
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

  async function handleTargetToggle(t: FixedTarget) {
    setBusyTarget(t.name)
    setTargetsError(null)
    try {
      if (t.running) await stopTarget(t.name)
      else await startTarget(t.name)
      await refreshTargets()
    } catch (e) {
      setTargetsError(e instanceof ApiError ? e.message : String(e))
    } finally {
      setBusyTarget(null)
    }
  }

  return (
    <Panel
      title="Docker / Kali lab"
      icon={<ContainerIcon className="h-5 w-5" />}
      subtitle="Checks whether the Kali container is running, and can bring the lab infrastructure up on demand."
      action={
        <button
          onClick={() => {
            refresh()
            refreshTargets()
            refreshContainers()
          }}
          className="rounded-lg p-2 text-slate-400 hover:bg-white/5 hover:text-slate-100"
          title="refresh"
        >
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
        Start lab infra (Kali, Neo4j, MinIO, Milvus)
      </Button>
      {error && (
        <div className="mt-4">
          <ErrorBox message={error} />
        </div>
      )}

      <div className="mt-6 border-t border-white/10 pt-4">
        <div className="mb-3 text-sm font-medium text-slate-300">
          Lab targets — start on demand, idle-stop automatically 10 minutes after use
        </div>
        <div className="space-y-2">
          {targets.map((t) => (
            <div
              key={t.name}
              className="flex items-center justify-between rounded-lg border border-white/10 bg-white/[0.03] px-3 py-2"
            >
              <div className="flex items-center gap-3">
                <Badge tone={t.running ? 'ok' : 'neutral'} pulse={t.running}>
                  {t.running ? 'Running' : 'Stopped'}
                </Badge>
                <span className="text-sm text-slate-200">{t.name}</span>
              </div>
              <Button
                onClick={() => handleTargetToggle(t)}
                disabled={busyTarget === t.name}
                variant={t.running ? 'danger' : 'primary'}
                className="flex items-center gap-1.5 !px-3 !py-1.5 text-xs"
              >
                {busyTarget === t.name ? (
                  <span className="h-3 w-3 animate-spin rounded-full border-2 border-white/40 border-t-white" />
                ) : t.running ? (
                  <SquareIcon className="h-3 w-3" />
                ) : (
                  <PlayIcon className="h-3 w-3" />
                )}
                {t.running ? 'Stop' : 'Run'}
              </Button>
            </div>
          ))}
          {targets.length === 0 && !targetsError && (
            <div className="text-sm text-slate-500">No fixed lab targets configured.</div>
          )}
        </div>
        {targetsError && (
          <div className="mt-3">
            <ErrorBox message={targetsError} />
          </div>
        )}
      </div>

      <div className="mt-6 border-t border-white/10 pt-4">
        <div className="mb-3 text-sm font-medium text-slate-300">Container health</div>
        {containers.length === 0 && !containersError ? (
          <div className="text-sm text-slate-500">No containers found.</div>
        ) : (
          <div className="overflow-hidden rounded-xl border border-white/10">
            <table className="w-full text-sm">
              <thead className="bg-white/[0.03] text-left text-xs uppercase tracking-wide text-slate-500">
                <tr>
                  <th className="px-4 py-2">Container</th>
                  <th className="px-4 py-2">State</th>
                  <th className="px-4 py-2">Status</th>
                  <th className="px-4 py-2">Image</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/5">
                {containers.map((c) => (
                  <tr key={c.name}>
                    <td className="px-4 py-2 font-mono text-xs text-slate-200">{c.name}</td>
                    <td className="px-4 py-2">
                      <Badge tone={containerTone(c.state)} pulse={c.state === 'running'}>{c.state}</Badge>
                    </td>
                    <td className="px-4 py-2 text-xs text-slate-400">{c.status}</td>
                    <td className="px-4 py-2 text-xs text-slate-600">{c.image}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {containersError && (
          <div className="mt-3">
            <ErrorBox message={containersError} />
          </div>
        )}
      </div>
    </Panel>
  )
}
