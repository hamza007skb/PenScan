import { useEffect, useState } from 'react'
import {
  getOverview, getActiveEngagement, getPendingApprovals, approveExploit, listHistory,
  type OverviewData, type Engagement, type ApprovalRequest, type HistoryEntry, ApiError,
} from '../lib/api'
import { Panel, Badge, StatCard, ErrorBox, EmptyState, Skeleton, Button } from './Panel'
import { LayoutIcon, ContainerIcon, RadarIcon, PathsIcon, AlertIcon, ShieldIcon, FileIcon, ClockIcon, RefreshIcon } from './icons'

const TARGETS = ['dvwa', 'juice-shop', 'vulnerable-host', 'hrms-web'] as const

// FR01-04: "the dashboard shall display the current engagement status,
// pending approvals, and recent activity" — polled every few seconds so
// a pending approval shows up here even if the operator isn't on the Run
// tab watching the live stream it actually came from.
function useDashboardFeed() {
  const [engagement, setEngagement] = useState<Engagement | null>(null)
  const [pending, setPending] = useState<ApprovalRequest[]>([])
  const [recent, setRecent] = useState<HistoryEntry[]>([])

  async function poll() {
    getActiveEngagement().then(setEngagement).catch(() => setEngagement(null))
    getPendingApprovals().then(setPending).catch(() => {})
    listHistory().then((entries) => setRecent(entries.slice(-8).reverse())).catch(() => {})
  }

  useEffect(() => {
    poll()
    const id = setInterval(poll, 5000)
    return () => clearInterval(id)
  }, [])

  return { engagement, pending, recent, refreshPending: () => getPendingApprovals().then(setPending).catch(() => {}) }
}

export function OverviewPanel({ onNavigateRun }: { onNavigateRun?: () => void }) {
  const [target, setTarget] = useState<string>(TARGETS[1])
  const [data, setData] = useState<OverviewData | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const { engagement, pending, recent, refreshPending } = useDashboardFeed()

  async function refresh() {
    setLoading(true)
    setError(null)
    try {
      setData(await getOverview(target))
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e))
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    refresh()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [target])

  async function handleDecision(reqId: string, approved: boolean) {
    await approveExploit(reqId, approved).catch(() => {})
    refreshPending()
  }

  const sev = data?.vulnerability_by_severity ?? {}
  const severityTone = sev.critical || sev.high ? 'danger' : sev.medium ? 'warn' : data?.vulnerability_count ? 'info' : 'ok'

  return (
    <Panel
      title="Overview"
      icon={<LayoutIcon className="h-5 w-5" />}
      subtitle="A live snapshot of the lab and knowledge graph for the selected target — docker status, discovered attack surface, and confirmed findings, pulled from the exact same data every other panel reads."
      action={
        <div className="flex items-center gap-2">
          <select
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            className="rounded-lg border border-white/10 bg-slate-900 px-3 py-1.5 text-sm text-slate-100"
          >
            {TARGETS.map((t) => (
              <option key={t} value={t}>
                {t}
              </option>
            ))}
          </select>
          <button onClick={refresh} className="rounded-lg p-2 text-slate-400 hover:bg-white/5 hover:text-slate-100" title="refresh">
            <RefreshIcon className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      }
    >
      {error && (
        <div className="mb-4">
          <ErrorBox message={error} />
        </div>
      )}

      {/* FR01-04: current engagement status + pending approvals, the two
         things an operator needs to see the instant they log in. */}
      <div className="mb-5 grid gap-3 sm:grid-cols-2">
        <div className="rounded-xl border border-white/10 bg-black/20 p-4">
          <div className="flex items-center gap-2 text-xs font-medium uppercase tracking-wide text-slate-500">
            <ShieldIcon className="h-3.5 w-3.5" /> Current engagement
          </div>
          {engagement ? (
            <>
              <div className="mt-1.5 text-sm font-medium text-slate-100">{engagement.name}</div>
              <div className="mt-1 flex flex-wrap gap-1.5">
                {engagement.enabled_modules.map((m) => (
                  <Badge key={m} tone="info">
                    {m}
                  </Badge>
                ))}
              </div>
            </>
          ) : (
            <div className="mt-1.5 text-sm text-red-300">
              No active engagement — scanning is blocked until one is created.
            </div>
          )}
        </div>

        <div className="rounded-xl border border-white/10 bg-black/20 p-4">
          <div className="flex items-center gap-2 text-xs font-medium uppercase tracking-wide text-slate-500">
            <AlertIcon className="h-3.5 w-3.5" /> Pending approvals ({pending.length})
          </div>
          {pending.length === 0 ? (
            <div className="mt-1.5 text-sm text-slate-500">Nothing waiting on a decision.</div>
          ) : (
            <div className="mt-2 space-y-2">
              {pending.map((p) => (
                <div key={p.req_id} className="flex items-center justify-between gap-2 text-xs">
                  <span className="truncate text-slate-300">
                    <span className="font-mono text-amber-300">{p.category}</span> — {p.target_endpoint}
                  </span>
                  <span className="flex shrink-0 gap-1">
                    <button
                      onClick={() => handleDecision(p.req_id, false)}
                      className="rounded-md border border-white/10 px-2 py-0.5 text-slate-300 hover:bg-white/10"
                    >
                      Deny
                    </button>
                    <button
                      onClick={() => handleDecision(p.req_id, true)}
                      className="rounded-md border border-purple-400/40 bg-purple-500/20 px-2 py-0.5 text-purple-200 hover:bg-purple-500/30"
                    >
                      Approve
                    </button>
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {loading && !data ? (
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
          {Array.from({ length: 5 }).map((_, i) => (
            <Skeleton key={i} className="h-20 w-full rounded-xl" />
          ))}
        </div>
      ) : (
        <>
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
            <StatCard
              label="Lab status"
              value={data?.kali_running ? 'Online' : 'Offline'}
              tone={data?.kali_running ? 'ok' : 'danger'}
              icon={<ContainerIcon className="h-4 w-4" />}
            />
            <StatCard label="Hosts discovered" value={data?.host_count ?? 0} icon={<RadarIcon className="h-4 w-4" />} />
            <StatCard
              label="Paths / endpoints"
              value={(data?.discovered_path_count ?? 0).toLocaleString()}
              icon={<PathsIcon className="h-4 w-4" />}
            />
            {/* Split from a single "Confirmed findings" stat so the exact
               distinction this whole feature is built around — detected
               vs. actually exploited with proof — is visible at a glance,
               not buried inside the report. */}
            <StatCard
              label="Exploited"
              value={data?.exploited_count ?? 0}
              tone={(data?.exploited_count ?? 0) > 0 ? 'danger' : 'ok'}
              icon={<ShieldIcon className="h-4 w-4" />}
            />
            <StatCard
              label="Confirmed only"
              value={Math.max((data?.vulnerability_count ?? 0) - (data?.exploited_count ?? 0), 0)}
              tone={severityTone}
              icon={<AlertIcon className="h-4 w-4" />}
            />
          </div>

          <div className="mt-5 flex flex-wrap items-center gap-2">
            {Object.entries(sev).map(([level, count]) => (
              <Badge
                key={level}
                tone={level === 'critical' || level === 'high' ? 'danger' : level === 'medium' ? 'warn' : 'info'}
              >
                {count} {level}
              </Badge>
            ))}
            {Object.keys(sev).length === 0 && <Badge tone="ok">No findings yet</Badge>}
          </div>

          <div className="mt-5 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-white/10 bg-black/20 p-4">
            <div className="flex items-center gap-3 text-sm">
              <FileIcon className="h-4 w-4 text-slate-500" />
              {data?.latest_report ? (
                <span className="text-slate-300">
                  Latest report: <span className="font-mono text-slate-400">{data.latest_report.filename}</span>
                </span>
              ) : (
                <span className="text-slate-500">No report generated for this target yet.</span>
              )}
            </div>
            <Button onClick={onNavigateRun} className="text-sm">
              Run against {target}
            </Button>
          </div>

          {/* FR07-07: Evaluator accuracy — real held-out test-set
             numbers from training, not a self-reported live figure. */}
          {data?.evaluator_metrics && (data.evaluator_metrics.payload || data.evaluator_metrics.network) && (
            <div className="mt-5 grid gap-3 sm:grid-cols-2">
              {data.evaluator_metrics.payload && (
                <div className="rounded-xl border border-white/10 bg-black/20 p-4">
                  <div className="text-xs font-medium uppercase tracking-wide text-slate-500">
                    Evaluator — payload model
                  </div>
                  <div className="mt-1.5 text-sm text-slate-300">
                    accuracy {(data.evaluator_metrics.payload.metrics.accuracy * 100).toFixed(1)}% · F1{' '}
                    {data.evaluator_metrics.payload.metrics.f1.toFixed(3)} · ROC-AUC{' '}
                    {data.evaluator_metrics.payload.metrics.roc_auc.toFixed(3)}
                  </div>
                  <div className="mt-1 text-xs text-slate-500">
                    trained on {data.evaluator_metrics.payload.dataset_sources?.length ?? 0} combined dataset(s),{' '}
                    {Object.values(data.evaluator_metrics.payload.dataset_rows_by_source ?? {}).reduce((a, b) => a + b, 0)} rows
                  </div>
                </div>
              )}
              {data.evaluator_metrics.network && (
                <div className="rounded-xl border border-white/10 bg-black/20 p-4">
                  <div className="text-xs font-medium uppercase tracking-wide text-slate-500">
                    Evaluator — network/port-scan model
                  </div>
                  <div className="mt-1.5 text-sm text-slate-300">
                    accuracy {(data.evaluator_metrics.network.metrics.accuracy * 100).toFixed(1)}% · F1{' '}
                    {data.evaluator_metrics.network.metrics.f1.toFixed(3)} · ROC-AUC{' '}
                    {data.evaluator_metrics.network.metrics.roc_auc.toFixed(3)}
                  </div>
                  <div className="mt-1 text-xs text-slate-500">CIC-IDS2017 PortScan, {data.evaluator_metrics.network.metrics.test_rows + data.evaluator_metrics.network.metrics.train_rows} rows</div>
                </div>
              )}
            </div>
          )}

          {/* FR01-04: recent activity — the audit log's own last few
             entries, same data HistoryPanel's full filter/search view
             reads, just surfaced here without leaving the dashboard. */}
          <div className="mt-5">
            <div className="mb-2 flex items-center gap-2 text-xs font-medium uppercase tracking-wide text-slate-500">
              <ClockIcon className="h-3.5 w-3.5" /> Recent activity
            </div>
            {recent.length === 0 ? (
              <EmptyState message="Nothing logged yet." />
            ) : (
              <div className="divide-y divide-white/5 rounded-xl border border-white/10">
                {recent.map((r) => (
                  <div key={r.filename} className="flex items-center justify-between gap-3 px-3 py-2 text-xs">
                    <span className="font-mono text-slate-300">{r.technique ?? '—'}</span>
                    <span className="truncate text-slate-500">{r.target ?? ''}</span>
                    <span className="shrink-0 font-mono text-slate-600">{r.timestamp ?? ''}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </>
      )}
    </Panel>
  )
}
