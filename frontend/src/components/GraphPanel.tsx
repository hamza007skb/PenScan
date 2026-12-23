import { useEffect, useRef, useState } from 'react'
import ForceGraph2D from 'react-force-graph-2d'
import { getGraph, getHosts, getKnowledgeGraph, listTargets, type GraphData } from '../lib/api'
import { Panel, ErrorBox, Button, EmptyState } from './Panel'
import { ShareIcon, RefreshIcon } from './icons'

// Fixed shared lab targets — same three RunPanel.tsx offers (hrms-web
// deliberately excluded: its build context doesn't exist on this
// machine, never a real target). Deployed GitHub-repo targets and
// anything the CALLING ACCOUNT has actually scanned are added to this
// dynamically below — this list used to be a hardcoded superset of
// every target anyone had ever used, which both showed dead entries
// (hrms-web, sgi-hr not everyone has) and never reflected what a given
// account could actually see in their own graph.
const FIXED_TARGETS = ['dvwa', 'juice-shop', 'vulnerable-host'] as const

const COLOR_BY_TYPE: Record<string, string> = {
  Host: '#a855f7',
  Port: '#38bdf8',
  Service: '#22d3ee',
  DiscoveredPath: '#64748b',
  SQLiVulnerability: '#ef4444',
  Vulnerability: '#f97316',
  CVE: '#ef4444',
  AttackPattern: '#f59e0b',
  WeaknessCategory: '#eab308',
  Impact: '#f43f5e',
  Software: '#38bdf8',
  PhpVersion: '#22d3ee',
}

/**
 * Live view of the Neo4j knowledge graph (GET /api/neo4j/graph) — the
 * system's actual working state, not just a text/table summary. Polls
 * while `live` is on so the graph visibly grows as agents (single or
 * parallel) write findings during a run.
 */
export function GraphPanel() {
  const [mode, setMode] = useState<'working' | 'knowledge'>('working')
  // Starts empty — populated from this account's own scanned hosts,
  // deployed targets, and the fixed shared lab (see the effect below)
  // the moment they load, instead of a hardcoded list that showed
  // everyone the same targets regardless of who they actually were.
  const [targets, setTargets] = useState<string[]>([])
  const [target, setTarget] = useState<string>('')
  const [data, setData] = useState<GraphData>({ nodes: [], edges: [] })
  const [error, setError] = useState<string | null>(null)
  const [live, setLive] = useState(false)
  const [selected, setSelected] = useState<GraphData['nodes'][number] | null>(null)
  const containerRef = useRef<HTMLDivElement>(null)
  // ForceGraph2D sizes its canvas once from the width/height PROPS it's
  // given — reading containerRef.current?.clientWidth directly in render
  // doesn't work for the first paint (refs don't trigger a re-render when
  // they attach, so that first render always sees containerRef.current
  // as null/width as undefined) and the canvas can get stuck with no
  // pixel buffer at all. Track the container's real size in state instead,
  // via ResizeObserver, so a genuine size — including the very first one
  // once the div mounts — always triggers a render with the right props.
  const [containerSize, setContainerSize] = useState({ width: 0, height: 384 })
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const fgRef = useRef<any>(null)

  useEffect(() => {
    const el = containerRef.current
    if (!el) return
    const update = () => setContainerSize({ width: el.clientWidth, height: 384 })
    update()
    const observer = new ResizeObserver(update)
    observer.observe(el)
    return () => observer.disconnect()
  }, [])

  // This account's own selectable targets — the fixed shared lab, plus
  // whatever they've actually scanned (getHosts — already scoped to the
  // caller) or deployed (listTargets — same), so the dropdown always
  // matches what their own graph actually has data for.
  useEffect(() => {
    Promise.all([getHosts(), listTargets()])
      .then(([hosts, deployed]) => {
        const names = new Set<string>(FIXED_TARGETS)
        hosts.forEach((h) => names.add(h.ip))
        deployed.forEach((t) => names.add(t.hostname || t.slug))
        const list = Array.from(names).sort()
        setTargets(list)
        setTarget((prev) => (prev && list.includes(prev) ? prev : list[0] ?? ''))
      })
      .catch(() => setTargets([...FIXED_TARGETS]))
  }, [])

  async function refresh() {
    if (mode === 'working' && !target) return
    try {
      const result = mode === 'knowledge' ? await getKnowledgeGraph() : await getGraph(target)
      setData(result)
      setError(null)
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    }
  }

  useEffect(() => {
    refresh()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [mode, target])

  useEffect(() => {
    if (!live) return
    const id = setInterval(refresh, 3000)
    return () => clearInterval(id)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [live, mode, target])

  return (
    <Panel
      title="Knowledge graph"
      icon={<ShareIcon className="h-5 w-5" />}
      subtitle={
        mode === 'knowledge'
          ? 'The curated, static CVE reference graph — CVE / AttackPattern / WeaknessCategory / Impact / Software — read from its own separate Neo4j instance. This is reference data the agent reasons over, not anything from a live run.'
          : 'Everything currently stored in Neo4j for this target — hosts, ports, services, discovered paths, and every confirmed vulnerability (SQLi-specific and the generalized category label used by store_finding/nuclei_scan/dalfox_scan). Turn on live updates to watch it grow while a run is in progress.'
      }
    >
      <div className="mb-3 flex gap-2">
        <Button onClick={() => setMode('working')} variant={mode === 'working' ? 'primary' : 'secondary'}>
          Working graph
        </Button>
        <Button onClick={() => setMode('knowledge')} variant={mode === 'knowledge' ? 'primary' : 'secondary'}>
          ⚡ CVE knowledge graph
        </Button>
      </div>

      <div className="flex flex-wrap items-center gap-3">
        {mode === 'working' && (
          <select
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            className="rounded-lg border border-white/10 bg-slate-900 px-3 py-2 text-sm text-slate-100"
          >
            {targets.length === 0 ? (
              <option value="">No targets yet</option>
            ) : (
              targets.map((t) => (
                <option key={t} value={t}>
                  {t}
                </option>
              ))
            )}
          </select>
        )}
        <Button onClick={refresh} variant="secondary">
          <RefreshIcon className="h-4 w-4" />
          Refresh
        </Button>
        {mode === 'working' && (
          <label className="flex items-center gap-2 text-sm text-slate-300">
            <input type="checkbox" checked={live} onChange={(e) => setLive(e.target.checked)} className="accent-purple-500" />
            Live updates (every 3s)
          </label>
        )}
        <span className="text-xs text-slate-500">
          {data.nodes.length} node(s), {data.edges.length} edge(s)
          {data.truncated && ' — DiscoveredPath nodes capped for readability; full list is in the report'}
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
            <EmptyState message={mode === 'knowledge' ? 'Knowledge graph instance returned nothing.' : 'Nothing stored for this target yet.'} />
          </div>
        ) : (
          <ForceGraph2D
            ref={fgRef}
            graphData={{
              nodes: data.nodes,
              links: data.edges.map((e) => ({ source: e.source, target: e.target, type: e.type })),
            }}
            nodeLabel="label"
            nodeColor={(n) => COLOR_BY_TYPE[(n as { type?: string }).type ?? ''] ?? '#94a3b8'}
            linkColor={() => 'rgba(148,163,184,0.35)'}
            linkDirectionalArrowLength={4}
            onNodeClick={(n) => setSelected(n as GraphData['nodes'][number])}
            onEngineStop={() => fgRef.current?.zoomToFit(400, 40)}
            width={containerSize.width || undefined}
            height={containerSize.height}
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
