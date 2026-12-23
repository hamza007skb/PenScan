import { useEffect, useState } from 'react'
import {
  listEngagements, listReports, listHistory, listTargets, getHosts,
  type Engagement, type ReportEntry, type HistoryEntry, type DeployedTarget, type HostRecord,
  ApiError,
} from '../lib/api'
import { Panel, ErrorBox, EmptyState, Skeleton, Badge, Button } from './Panel'
import { UsersIcon, ShieldIcon, FileIcon, ClockIcon, RocketIcon, RadarIcon } from './icons'
import { formatTimestamp } from '../lib/utils'

// Admin drill-down: look at ONE specific account's own engagements,
// deployed targets, reports and history — each clearly separated into
// its own card and visually marked as belonging to that one account,
// rather than mixed into the admin's own everything-at-once views. Every
// fetch here uses the `as_user` admin override the backend endpoints
// gained for exactly this (server/routers/{engagements_router,targets,
// reports,history}.py) — the data returned is scoped exactly the way
// that account would see it themselves, nothing more.
export function UserInspectPanel({ username, onClose }: { username: string; onClose: () => void }) {
  const [engagements, setEngagements] = useState<Engagement[] | null>(null)
  const [targets, setTargets] = useState<DeployedTarget[] | null>(null)
  const [reports, setReports] = useState<ReportEntry[] | null>(null)
  const [history, setHistory] = useState<HistoryEntry[] | null>(null)
  const [hosts, setHosts] = useState<HostRecord[] | null>(null)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    setEngagements(null)
    setTargets(null)
    setReports(null)
    setHistory(null)
    setHosts(null)
    setError(null)
    Promise.all([
      listEngagements(username),
      listTargets(username),
      listReports(username),
      listHistory({ asUser: username }),
      getHosts(username),
    ])
      .then(([e, t, r, h, hs]) => {
        setEngagements(e)
        setTargets(t)
        setReports(r)
        setHistory(h)
        setHosts(hs)
      })
      .catch((e) => setError(e instanceof ApiError ? e.message : String(e)))
  }, [username])

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between rounded-xl border border-purple-400/30 bg-purple-500/[0.08] px-4 py-3">
        <div className="flex items-center gap-2">
          <UsersIcon className="h-4 w-4 text-purple-300" />
          <span className="text-sm text-slate-300">Inspecting account:</span>
          <Badge tone="info">{username}</Badge>
        </div>
        <Button variant="secondary" onClick={onClose} className="text-xs">
          Back to all users
        </Button>
      </div>

      {error && <ErrorBox message={error} />}

      <Panel
        title={`${username}'s recon data`}
        icon={<RadarIcon className="h-4 w-4" />}
        subtitle="Hosts this account scanned, with open ports/services — their own Recon panel data."
      >
        {hosts === null ? (
          <Skeleton className="h-16 w-full" />
        ) : hosts.length === 0 ? (
          <EmptyState message={`No hosts scanned by ${username}.`} />
        ) : (
          <div className="space-y-2">
            {hosts.map((h) => (
              <div key={h.ip} className="rounded-lg border border-white/10 bg-white/[0.02] px-3 py-2">
                <div className="flex items-center gap-2">
                  <span className="text-sm text-slate-200">{h.ip}</span>
                  <Badge tone={h.status === 'up' ? 'ok' : 'neutral'}>{h.status ?? '—'}</Badge>
                </div>
                <div className="mt-1 text-[11px] text-slate-500">
                  {h.ports.filter((p) => p.number).map((p) => `${p.number}/${p.protocol}`).join(', ') || 'no open ports recorded'}
                </div>
              </div>
            ))}
          </div>
        )}
      </Panel>

      <Panel
        title={`${username}'s engagements`}
        icon={<ShieldIcon className="h-4 w-4" />}
        subtitle="Scope this account owns or has activated — same filtered view they'd see themselves."
      >
        {engagements === null ? (
          <Skeleton className="h-16 w-full" />
        ) : engagements.length === 0 ? (
          <EmptyState message={`No engagements owned by ${username}.`} />
        ) : (
          <div className="space-y-2">
            {engagements.map((e) => (
              <div key={e.id} className="flex items-center justify-between rounded-lg border border-white/10 bg-white/[0.02] px-3 py-2">
                <div>
                  <span className="text-sm text-slate-200">{e.name}</span>
                  {e.is_active && <Badge tone="ok" >active</Badge>}
                  <div className="text-[11px] text-slate-500">{e.allowed_hosts.join(', ') || 'no hosts'}</div>
                </div>
                <span className="text-[11px] text-slate-600">{e.owner === null ? 'shared default' : 'own'}</span>
              </div>
            ))}
          </div>
        )}
      </Panel>

      <Panel
        title={`${username}'s deployed targets`}
        icon={<RocketIcon className="h-4 w-4" />}
        subtitle="GitHub repos this account deployed."
      >
        {targets === null ? (
          <Skeleton className="h-16 w-full" />
        ) : targets.length === 0 ? (
          <EmptyState message={`No targets deployed by ${username}.`} />
        ) : (
          <div className="space-y-2">
            {targets.map((t) => (
              <div key={t.slug} className="flex items-center justify-between rounded-lg border border-white/10 bg-white/[0.02] px-3 py-2">
                <span className="text-sm text-slate-200">{t.slug}</span>
                <Badge tone={t.status === 'running' ? 'ok' : t.status === 'failed' ? 'danger' : 'neutral'}>{t.status}</Badge>
              </div>
            ))}
          </div>
        )}
      </Panel>

      <Panel
        title={`${username}'s reports`}
        icon={<FileIcon className="h-4 w-4" />}
        subtitle="Pentest reports attributed to this account's own runs."
      >
        {reports === null ? (
          <Skeleton className="h-16 w-full" />
        ) : reports.length === 0 ? (
          <EmptyState message={`No reports attributed to ${username}.`} />
        ) : (
          <div className="space-y-1">
            {reports.map((r) => (
              <div key={r.filename} className="flex items-center justify-between rounded-lg border border-white/10 bg-white/[0.02] px-3 py-2 text-sm">
                <span className="text-slate-200">{r.target || r.filename}</span>
                <span className="text-[11px] text-slate-500">{formatTimestamp(r.timestamp)}</span>
              </div>
            ))}
          </div>
        )}
      </Panel>

      <Panel
        title={`${username}'s activity log`}
        icon={<ClockIcon className="h-4 w-4" />}
        subtitle="Activity log entries this account's own runs produced."
      >
        {history === null ? (
          <Skeleton className="h-16 w-full" />
        ) : history.length === 0 ? (
          <EmptyState message={`No activity logged for ${username}.`} />
        ) : (
          <div className="max-h-72 space-y-1 overflow-y-auto">
            {history.slice(0, 200).map((h) => (
              <div key={h.filename} className="flex items-center justify-between rounded-lg border border-white/10 bg-white/[0.02] px-3 py-1.5 text-xs">
                <span className="text-slate-300">{h.technique} — {h.target}</span>
                <span className="text-slate-600">{formatTimestamp(h.timestamp)}</span>
              </div>
            ))}
            {history.length > 200 && (
              <div className="pt-1 text-[11px] text-slate-600">...and {history.length - 200} more.</div>
            )}
          </div>
        )}
      </Panel>
    </div>
  )
}
