import { useEffect, useRef, useState } from 'react'
import ForceGraph2D from 'react-force-graph-2d'
import { getGraph, type GraphData } from '../lib/api'
import { Panel, ErrorBox, Button, EmptyState } from './Panel'
import { ShareIcon, RefreshIcon } from './icons'

// Matches the target names used as service names in docker-compose.yml
const TARGETS = ['dvwa', 'juice-shop', 'vulnerable-host', 'hrms-web'] as const

const COLOR_BY_TYPE: Record<string, string> = {
  Host: '#a855f7',
  Port: '#38bdf8',
  Service: '#22d3ee',
  DiscoveredPath: '#64748b',
  SQLiVulnerability: '#ef4444',
  Vulnerability: '#f97316',
}

/**
 * Live view of the Neo4j knowledge graph (GET /api/neo4j/graph) — the
 * system's actual working state, not just a text/table summary. Polls
 * while `live` is on so the graph visibly grows as agents (single or
 * parallel) write findings during a run.
 */
export function GraphPanel() {
  const [target, setTarget] = useState<string>(TARGETS[0])
  const [data, setData] = useState<GraphData>({ nodes: [], edges: [] })
  const [error, setError] = useState<string | null>(null)
  const [live, setLive] = useState(false)
  const [selected, setSelected] = useState<GraphData['nodes'][number] | null>(null)
  const containerRef = useRef<HTMLDivElement>(null)

  async function refresh() {
    try {
      const result = await getGraph(target)
      setData(result)
      setError(null)
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    }
  }

  useEffect(() => {
    refresh()
  }, [target])

  useEffect(() => {
    if (!live) return
    const id = setInterval(refresh, 3000)
    return () => clearInterval(id)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [live, target])

  return (
    <Panel
      title="Knowledge graph"
      icon={<ShareIcon className="h-5 w-5" />}
      subtitle="Everything currently stored in Neo4j for this target — hosts, ports, services, discovered paths, and every confirmed vulnerability (SQLi-specific and the generalized category label used by store_finding/nuclei_scan/dalfox_scan). Turn on live updates to watch it grow while a run is in progress."
    >
      <div className="flex flex-wrap items-center gap-3">
        <select
          value={target}
          onChange={(e) => setTarget(e.target.value)}
          className="rounded-lg border border-white/10 bg-slate-900 px-3 py-2 text-sm text-slate-100"
        >
          {TARGETS.map((t) => (
            <option key={t} value={t}>
              {t}
            </option>
          ))}
        </select>
        <Button onClick={refresh} variant="secondary">
          <RefreshIcon className="h-4 w-4" />
          Refresh
        </Button>
        <label className="flex items-center gap-2 text-sm text-slate-300">
          <input type="checkbox" checked={live} onChange={(e) => setLive(e.target.checked)} className="accent-purple-500" />
          Live updates (every 3s)
        </label>
        <span className="text-xs text-slate-500">
          {data.nodes.length} node(s), {data.edges.length} edge(s)
        </span>
      </div>

      {error && (
        <div className="mt-3">
          <ErrorBox message={error} />
        </div>
      )}

      <div ref={containerRef} className="mt-4 h-96 overflow-hidden rounded-xl border border-white/10 bg-black">
        {data.nodes.length === 0 ? (
          <div className="flex h-full items-center justify-center">
            <EmptyState message="Nothing stored for this target yet." />
          </div>
        ) : (
          <ForceGraph2D
            graphData={{
              nodes: data.nodes,
              links: data.edges.map((e) => ({ source: e.source, target: e.target, type: e.type })),
            }}
            nodeLabel="label"
            nodeColor={(n) => COLOR_BY_TYPE[(n as { type?: string }).type ?? ''] ?? '#94a3b8'}
            linkColor={() => 'rgba(148,163,184,0.35)'}
            linkDirectionalArrowLength={4}
            onNodeClick={(n) => setSelected(n as GraphData['nodes'][number])}
            width={containerRef.current?.clientWidth}
            height={384}
            backgroundColor="#000000"
          />
        )}
      </div>

      {selected && (
        <div className="mt-3 rounded-md border border-white/10 bg-black/40 p-3 text-xs">
          <div className="mb-1 font-mono text-slate-300">{selected.label}</div>
          <pre className="overflow-auto text-slate-400">{JSON.stringify(selected.properties, null, 2)}</pre>
        </div>
      )}

      <div className="mt-3 flex flex-wrap gap-3 text-xs text-slate-400">
        {Object.entries(COLOR_BY_TYPE).map(([type, color]) => (
          <span key={type} className="flex items-center gap-1">
            <span className="inline-block h-2 w-2 rounded-full" style={{ backgroundColor: color }} />
            {type}
          </span>
        ))}
      </div>
    </Panel>
  )
}
