import { useEffect, useState } from 'react'
import { getHosts, getPaths, getVulnerabilities, type HostRecord, type PathRecord, type VulnerabilityRecord, ApiError } from '../lib/api'
import { Panel, ErrorBox, EmptyState, Skeleton, Badge } from './Panel'
import { RadarIcon, RefreshIcon, ContainerIcon, PathsIcon, AlertIcon } from './icons'

export function ReconPanel() {
  const [hosts, setHosts] = useState<HostRecord[]>([])
  const [paths, setPaths] = useState<PathRecord[]>([])
  const [vulns, setVulns] = useState<VulnerabilityRecord[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  async function refresh() {
    setLoading(true)
    setError(null)
    try {
      const [h, p, v] = await Promise.all([getHosts(), getPaths(), getVulnerabilities()])
      setHosts(h)
      setPaths(p)
      setVulns(v)
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e))
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    refresh()
  }, [])

  return (
    <Panel
      title="Recon data"
      icon={<RadarIcon className="h-5 w-5" />}
      subtitle="Reads the (:Host)-[:HAS_PORT]->(:Port)-[:RUNS]->(:Service), (:Host)-[:HAS_PATH]->(:DiscoveredPath) and (:Host)-[:HAS_VULNERABILITY]->(:Vulnerability|:SQLiVulnerability) graph already written by the agents."
      action={
        <button onClick={refresh} className="rounded-lg p-2 text-slate-400 hover:bg-white/5 hover:text-slate-100" title="refresh">
          <RefreshIcon className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />
        </button>
      }
    >
      {error && (
        <div className="mb-3">
          <ErrorBox message={error} />
        </div>
      )}

      <div className="grid gap-4 md:grid-cols-3">
        <section>
          <h3 className="mb-2 flex items-center gap-1.5 text-sm font-medium text-slate-300">
            <ContainerIcon className="h-4 w-4 text-slate-500" /> Hosts / services
          </h3>
          <div className="space-y-2 text-xs">
            {loading ? (
              <Skeleton className="h-16 w-full rounded-md" />
            ) : hosts.length === 0 ? (
              <EmptyState message="No hosts found yet." />
            ) : (
              hosts.map((h, i) => (
                <div key={i} className="rounded-lg border border-white/10 bg-black/30 p-2.5 transition-colors hover:border-white/20">
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-slate-200">{h.ip}</span>
                    <Badge tone={h.status === 'up' ? 'ok' : 'neutral'}>{h.status ?? '—'}</Badge>
                  </div>
                  {h.ports
                    .filter((p) => p.number !== null)
                    .map((p, j) => (
                      <div key={j} className="mt-1.5 pl-1 text-slate-400">
                        <span className="text-slate-500">:{p.number}/{p.protocol}</span> — {p.service} {p.product} {p.version}
                      </div>
                    ))}
                </div>
              ))
            )}
          </div>
        </section>

        <section>
          <h3 className="mb-2 flex items-center gap-1.5 text-sm font-medium text-slate-300">
            <PathsIcon className="h-4 w-4 text-slate-500" /> Discovered paths
            <span className="font-mono text-slate-500">({paths.length})</span>
          </h3>
          <div className="max-h-80 space-y-1 overflow-auto text-xs">
            {loading ? (
              <Skeleton className="h-16 w-full rounded-md" />
            ) : paths.length === 0 ? (
              <EmptyState message="No discovered paths." />
            ) : (
              paths.map((p, i) => (
                <div key={i} className="rounded-md border border-white/5 bg-black/30 px-2 py-1 transition-colors hover:border-white/15">
                  <span className="text-slate-500">{p.host}</span>{' '}
                  <span className="font-mono text-slate-300">{p.path}</span>
                </div>
              ))
            )}
          </div>
        </section>

        <section>
          <h3 className="mb-2 flex items-center gap-1.5 text-sm font-medium text-slate-300">
            <AlertIcon className="h-4 w-4 text-slate-500" /> Vulnerabilities
            <span className="font-mono text-slate-500">({vulns.length})</span>
          </h3>
          <div className="space-y-1.5 text-xs">
            {loading ? (
              <Skeleton className="h-16 w-full rounded-md" />
            ) : vulns.length === 0 ? (
              <EmptyState message="None found." />
            ) : (
              vulns.map((v, i) => (
                <div key={i} className="rounded-lg border border-red-500/20 bg-red-500/5 px-2.5 py-1.5">
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-red-300">{v.category ?? 'SQL Injection'}</span>
                    {v.severity && <Badge tone={v.severity === 'high' ? 'danger' : v.severity === 'medium' ? 'warn' : 'info'}>{v.severity}</Badge>}
                  </div>
                  <div className="mt-1 text-slate-400">
                    {v.vuln_type ?? v.type} {v.parameter && <>— param <span className="font-mono">{v.parameter}</span></>}
                  </div>
                  <div className="text-slate-500">{v.host}</div>
                </div>
              ))
            )}
          </div>
        </section>
      </div>
    </Panel>
  )
}
