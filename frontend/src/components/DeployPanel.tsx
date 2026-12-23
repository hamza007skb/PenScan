import { useEffect, useRef, useState } from 'react'
import {
  listTargets, deployTarget, getTargetStatus, deleteTarget,
  getGithubStatus, githubLoginUrl, disconnectGithub,
  startTarget, stopTarget, getTargetRunning,
  ApiError, type DeployedTarget,
} from '../lib/api'
import { Panel, ErrorBox, Badge, Button, EmptyState, LogStreamBox } from './Panel'
import { RocketIcon, RefreshIcon, PlayIcon, SquareIcon } from './icons'

function statusTone(status: string): 'ok' | 'danger' | 'warn' | 'neutral' {
  if (status === 'running') return 'ok'
  if (status === 'failed') return 'danger'
  if (status === 'unreachable') return 'warn'
  return 'neutral'
}

export function DeployPanel({ currentUsername, isAdmin }: { currentUsername: string; isAdmin: boolean }) {
  const [repoUrl, setRepoUrl] = useState('')
  const [branch, setBranch] = useState('')
  const [deploying, setDeploying] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [activeSlug, setActiveSlug] = useState<string | null>(null)
  const [liveLog, setLiveLog] = useState<string[]>([])
  const [liveStatus, setLiveStatus] = useState<string>('')
  const [targets, setTargets] = useState<DeployedTarget[]>([])
  const [github, setGithub] = useState<{ connected: boolean; github_username: string | null } | null>(null)
  const [runningMap, setRunningMap] = useState<Record<string, boolean>>({})
  const [busySlug, setBusySlug] = useState<string | null>(null)
  const pollRef = useRef<ReturnType<typeof setInterval> | null>(null)

  function refreshGithub() {
    getGithubStatus().then(setGithub).catch(() => setGithub(null))
  }

  async function handleDisconnectGithub() {
    try {
      await disconnectGithub()
      refreshGithub()
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e))
    }
  }

  async function refreshList() {
    try {
      const list = await listTargets()
      setTargets(list)
      // Live docker state, not the deploy-time `status` field — it goes
      // stale the moment something's idle-auto-stopped or manually stopped.
      const entries = await Promise.all(
        list.map(async (t) => {
          try {
            return [t.slug, (await getTargetRunning(t.slug)).running] as const
          } catch {
            return [t.slug, false] as const
          }
        }),
      )
      setRunningMap(Object.fromEntries(entries))
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e))
    }
  }

  async function handleTargetToggle(slug: string) {
    setBusySlug(slug)
    try {
      if (runningMap[slug]) await stopTarget(slug)
      else await startTarget(slug)
      await refreshList()
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e))
    } finally {
      setBusySlug(null)
    }
  }

  useEffect(() => {
    refreshList()
    refreshGithub()
    return () => {
      if (pollRef.current) clearInterval(pollRef.current)
    }
  }, [])

  function startPolling(slug: string) {
    if (pollRef.current) clearInterval(pollRef.current)
    pollRef.current = setInterval(async () => {
      try {
        const st = await getTargetStatus(slug)
        setLiveStatus(st.status + (st.step ? ` — ${st.step}` : ''))
        if (st.log && st.log.length) setLiveLog(st.log)
        if (['running', 'unreachable', 'failed', 'removed'].includes(st.status)) {
          if (pollRef.current) clearInterval(pollRef.current)
          setDeploying(false)
          if (st.status === 'failed') setError(st.error || 'Deploy failed.')
          refreshList()
        }
      } catch {
        /* status not available yet — keep polling */
      }
    }, 2500)
  }

  async function handleDeploy() {
    const url = repoUrl.trim()
    if (!url) return
    setError(null)
    setDeploying(true)
    setLiveLog([])
    setLiveStatus('starting…')
    try {
      const res = await deployTarget(url, branch.trim() || undefined)
      setActiveSlug(res.slug)
      startPolling(res.slug)
    } catch (e) {
      setDeploying(false)
      setError(e instanceof ApiError ? e.message : String(e))
    }
  }

  async function handleTeardown(slug: string) {
    if (!window.confirm(`Tear down "${slug}"? This stops & removes the container, image, clone and scope entry.`)) return
    try {
      await deleteTarget(slug)
      if (slug === activeSlug) {
        setActiveSlug(null)
        setLiveLog([])
        setLiveStatus('')
      }
      await refreshList()
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e))
    }
  }

  return (
    <Panel
      title="Deploy from GitHub"
      icon={<RocketIcon className="h-5 w-5" />}
      subtitle="Clone any GitHub repo, auto-configure it (Dockerfile / compose / AI-generated), run it on the isolated lab network, and add it as a black-box pentest target."
      action={
        <button onClick={refreshList} className="rounded-lg p-2 text-slate-400 hover:bg-white/5 hover:text-slate-100" title="refresh">
          <RefreshIcon className="h-4 w-4" />
        </button>
      }
    >
      <div className="mb-5 rounded-xl border border-white/10 bg-black/20 p-4">
        <div className="mb-1 text-sm font-medium text-slate-200">Your GitHub connection</div>
        <p className="mb-3 text-[11px] text-slate-500">
          Connect your own GitHub account so repos you deploy can clone private ones, not just public. The
          token is stored server-side on your own user record — never sent to the browser.
        </p>
        {github?.connected ? (
          <div className="flex items-center justify-between">
            <Badge tone="ok">Connected as {github.github_username}</Badge>
            <Button variant="secondary" onClick={handleDisconnectGithub} className="text-xs">Disconnect</Button>
          </div>
        ) : (
          <div className="flex items-center justify-between">
            <Badge tone="neutral">Not connected — only public repos will work</Badge>
            <a href={githubLoginUrl()}>
              <Button variant="primary" className="text-xs">Connect GitHub</Button>
            </a>
          </div>
        )}
      </div>

      <div className="space-y-3">
        <div className="flex flex-col gap-3 sm:flex-row">
          <input
            value={repoUrl}
            onChange={(e) => setRepoUrl(e.target.value)}
            placeholder="https://github.com/owner/repo"
            className="flex-1 rounded-lg border border-white/10 bg-black/30 px-3 py-2 text-sm text-slate-100 placeholder-slate-600 outline-none focus:border-purple-400/50"
          />
          <input
            value={branch}
            onChange={(e) => setBranch(e.target.value)}
            placeholder="branch (optional)"
            className="w-full rounded-lg border border-white/10 bg-black/30 px-3 py-2 text-sm text-slate-100 placeholder-slate-600 outline-none focus:border-purple-400/50 sm:w-44"
          />
          <Button onClick={handleDeploy} disabled={deploying || !repoUrl.trim()}>
            {deploying && <span className="h-3.5 w-3.5 animate-spin rounded-full border-2 border-slate-500 border-t-purple-400" />}
            {deploying ? 'Deploying…' : 'Deploy & add target'}
          </Button>
        </div>
        <p className="text-[11px] text-slate-500">
          The repo is built and run in an isolated, resource-capped container on the lab network. Untrusted
          build/run code — only deploy repos you trust enough to execute.
        </p>
      </div>

      {error && (
        <div className="mt-4">
          <ErrorBox message={error} />
        </div>
      )}

      {activeSlug && (
        <div className="mt-5 space-y-2">
          <div className="flex items-center gap-2 text-sm">
            <span className="font-medium text-slate-200">{activeSlug}</span>
            <Badge tone={deploying ? 'neutral' : statusTone(liveStatus.split(' ')[0])} pulse={deploying}>
              {liveStatus || '…'}
            </Badge>
          </div>
          {liveLog.length > 0 && <LogStreamBox title="Deploy log" lines={liveLog} running={deploying} />}
        </div>
      )}

      <div className="mt-6">
        <h3 className="mb-3 text-xs font-semibold uppercase tracking-wider text-slate-500">Deployed targets</h3>
        {targets.length === 0 ? (
          <EmptyState message="No GitHub targets deployed yet. Paste a repo URL above to stand one up." />
        ) : (
          <div className="space-y-2">
            {targets.map((t) => (
              <div key={t.slug} className="flex flex-wrap items-center gap-3 rounded-lg border border-white/10 bg-black/20 px-4 py-3">
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2">
                    <span className="truncate text-sm font-medium text-slate-100">{t.slug}</span>
                    <Badge tone={statusTone(t.status)}>{t.status}</Badge>
                    {t.port && <span className="text-[11px] text-slate-500">:{t.port}</span>}
                    {t.build_method && <span className="text-[11px] text-slate-600">via {t.build_method}</span>}
                    {isAdmin && (
                      <span className="text-[11px] text-slate-600">deployed by {t.owner || 'unknown'}</span>
                    )}
                  </div>
                  {t.repo_url && <div className="truncate text-[11px] text-slate-500">{t.repo_url}</div>}
                  {t.error && <div className="mt-1 text-[11px] text-red-400">{t.error}</div>}
                  {t.status === 'running' && (
                    <div className="mt-1 text-[11px] text-emerald-400/80">
                      Reachable as <code className="text-emerald-300">{t.hostname || t.slug}</code> — now selectable in the Run panel.
                    </div>
                  )}
                  <div className="mt-1 text-[11px] text-slate-500">
                    Container is {runningMap[t.slug] ? 'running now' : 'stopped — starts on demand for the next run, or via Run below'}.
                  </div>
                </div>
                <Button
                  onClick={() => handleTargetToggle(t.slug)}
                  disabled={busySlug === t.slug}
                  variant={runningMap[t.slug] ? 'danger' : 'secondary'}
                  className="flex items-center gap-1.5 !px-3 !py-1.5 text-xs"
                >
                  {busySlug === t.slug ? (
                    <span className="h-3 w-3 animate-spin rounded-full border-2 border-white/40 border-t-white" />
                  ) : runningMap[t.slug] ? (
                    <SquareIcon className="h-3 w-3" />
                  ) : (
                    <PlayIcon className="h-3 w-3" />
                  )}
                  {runningMap[t.slug] ? 'Stop' : 'Run'}
                </Button>
                {(isAdmin || t.owner === currentUsername) && (
                  <button
                    onClick={() => handleTeardown(t.slug)}
                    className="rounded-lg border border-red-500/30 bg-red-600/10 px-3 py-1.5 text-xs font-medium text-red-300 transition-colors hover:bg-red-600/20"
                  >
                    Tear down
                  </button>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </Panel>
  )
}
