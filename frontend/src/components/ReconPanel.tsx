import { useEffect, useState } from 'react'
import { getHosts, getPaths, getVulnerabilities, type HostRecord, type PathRecord, type VulnerabilityRecord, ApiError } from '../lib/api'
import { Panel, ErrorBox } from './Panel'

export function ReconPanel() {
  const [hosts, setHosts] = useState<HostRecord[]>([])
  const [paths, setPaths] = useState<PathRecord[]>([])
  const [vulns, setVulns] = useState<VulnerabilityRecord[]>([])
  const [error, setError] = useState<string | null>(null)

  async function refresh() {
    setError(null)
    try {
      const [h, p, v] = await Promise.all([getHosts(), getPaths(), getVulnerabilities()])
      setHosts(h)
      setPaths(p)
      setVulns(v)
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e))
    }
  }

  useEffect(() => {
    refresh()
  }, [])

  return (
    <Panel
      title="Recon data (Neo4j)"
      subtitle="Reads the (:Host)-[:HAS_PORT]->(:Port)-[:RUNS]->(:Service), (:Host)-[:HAS_PATH]->(:DiscoveredPath) and (:Host)-[:HAS_VULNERABILITY]->(:SQLiVulnerability) graph already written by ReconAgent / ExecutionAgent."
    >
      <button onClick={refresh} className="mb-3 text-xs text-slate-500 underline hover:text-slate-300">
        refresh
      </button>
      {error && <ErrorBox message={error} />}

      <div className="grid gap-4 md:grid-cols-3">
        <div>
          <h3 className="mb-2 text-sm font-medium text-slate-300">Hosts / Ports / Services</h3>
          <div className="space-y-2 text-xs">
            {hosts.map((h, i) => (
              <div key={i} className="rounded-md border border-white/10 bg-black/30 p-2">
                <div className="font-mono text-slate-200">{h.ip}</div>
                <div className="text-slate-500">{h.status ?? '—'}</div>
                {h.ports.filter((p) => p.number !== null).map((p, j) => (
                  <div key={j} className="mt-1 pl-2 text-slate-400">
                    :{p.number}/{p.protocol} — {p.service} {p.product} {p.version}
                  </div>
                ))}
              </div>
            ))}
            {hosts.length === 0 && <div className="text-slate-500">No hosts found.</div>}
          </div>
        </div>

        <div>
          <h3 className="mb-2 text-sm font-medium text-slate-300">Discovered paths</h3>
          <div className="max-h-80 space-y-1 overflow-auto text-xs">
            {paths.map((p, i) => (
              <div key={i} className="rounded-md border border-white/10 bg-black/30 px-2 py-1">
                <span className="text-slate-500">{p.host}</span>{' '}
                <span className="font-mono text-slate-300">{p.path}</span>
              </div>
            ))}
            {paths.length === 0 && <div className="text-slate-500">No discovered paths.</div>}
          </div>
        </div>

        <div>
          <h3 className="mb-2 text-sm font-medium text-slate-300">SQLi vulnerabilities</h3>
          <div className="space-y-1 text-xs">
            {vulns.map((v, i) => (
              <div key={i} className="rounded-md border border-red-500/20 bg-red-500/5 px-2 py-1">
                <span className="text-slate-500">{v.host}</span>{' '}
                <span className="font-mono text-red-300">{v.parameter}</span>
              </div>
            ))}
            {vulns.length === 0 && <div className="text-slate-500">None found.</div>}
          </div>
        </div>
      </div>
    </Panel>
  )
}
