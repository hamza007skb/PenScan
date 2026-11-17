import { useEffect, useState } from 'react'
import { listHistory, getHistoryFile, getHistoryExportUrl, type HistoryEntry, type HistoryFilters, ApiError } from '../lib/api'
import { Panel, ErrorBox, EmptyState, Skeleton, Button } from './Panel'
import { ClockIcon } from './icons'

export function HistoryPanel() {
  const [entries, setEntries] = useState<HistoryEntry[]>([])
  const [loading, setLoading] = useState(true)
  const [selected, setSelected] = useState<string | null>(null)
  const [content, setContent] = useState<unknown>(null)
  const [error, setError] = useState<string | null>(null)

  // FR08-06: filter/search by date range, action type (technique), and
  // component (approximated as target — see api.ts's HistoryFilters).
  const [technique, setTechnique] = useState('')
  const [target, setTarget] = useState('')
  const [dateFrom, setDateFrom] = useState('')
  const [dateTo, setDateTo] = useState('')
  const [q, setQ] = useState('')

  function currentFilters(): HistoryFilters {
    return {
      technique: technique || undefined,
      target: target || undefined,
      dateFrom: dateFrom ? dateFrom.replaceAll('-', '') : undefined,
      dateTo: dateTo ? dateTo.replaceAll('-', '') : undefined,
      q: q || undefined,
    }
  }

  function refresh() {
    setLoading(true)
    listHistory(currentFilters())
      .then(setEntries)
      .catch((e) => setError(e instanceof ApiError ? e.message : String(e)))
      .finally(() => setLoading(false))
  }

  useEffect(refresh, [])

  async function openFile(filename: string) {
    setSelected(filename)
    setContent(null)
    try {
      setContent(await getHistoryFile(filename))
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e))
    }
  }

  return (
    <Panel
      title="Audit log"
      icon={<ClockIcon className="h-5 w-5" />}
      subtitle="Every action executed (FR08-01), every Safety-Gate block (FR08-02), every approval/rejection decision (FR08-03), and every LLM prompt/response (FR08-04) — all written to History/*.json by the shared logging helpers, viewable, filterable, and exportable here."
    >
      {error && (
        <div className="mb-3">
          <ErrorBox message={error} />
        </div>
      )}

      <div className="mb-3 flex flex-wrap items-end gap-2">
        <div className="flex flex-col gap-1">
          <label className="text-[10px] uppercase tracking-wide text-slate-500">Action type</label>
          <input
            value={technique}
            onChange={(e) => setTechnique(e.target.value)}
            placeholder="e.g. nmap, blocked, approval"
            className="rounded-lg border border-white/10 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-100"
          />
        </div>
        <div className="flex flex-col gap-1">
          <label className="text-[10px] uppercase tracking-wide text-slate-500">Target / component</label>
          <input
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder="e.g. juice-shop"
            className="rounded-lg border border-white/10 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-100"
          />
        </div>
        <div className="flex flex-col gap-1">
          <label className="text-[10px] uppercase tracking-wide text-slate-500">From date</label>
          <input
            type="date"
            value={dateFrom}
            onChange={(e) => setDateFrom(e.target.value)}
            className="rounded-lg border border-white/10 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-100"
          />
        </div>
        <div className="flex flex-col gap-1">
          <label className="text-[10px] uppercase tracking-wide text-slate-500">To date</label>
          <input
            type="date"
            value={dateTo}
            onChange={(e) => setDateTo(e.target.value)}
            className="rounded-lg border border-white/10 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-100"
          />
        </div>
        <div className="flex flex-col gap-1">
          <label className="text-[10px] uppercase tracking-wide text-slate-500">Search filename</label>
          <input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="free text"
            className="rounded-lg border border-white/10 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-100"
          />
        </div>
        <Button onClick={refresh} className="text-xs">
          Apply filters
        </Button>
        <a
          href={getHistoryExportUrl(currentFilters())}
          className="rounded-lg border border-white/10 bg-white/5 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-white/10"
        >
          Export filtered (.zip)
        </a>
      </div>

      <div className="grid gap-4 md:grid-cols-2">
        <div className="max-h-96 overflow-auto rounded-xl border border-white/10">
          {loading ? (
            <div className="space-y-2 p-3">
              {Array.from({ length: 5 }).map((_, i) => (
                <Skeleton key={i} className="h-6 w-full" />
              ))}
            </div>
          ) : entries.length === 0 ? (
            <EmptyState message="No history entries match these filters." />
          ) : (
            <table className="w-full text-left text-xs">
              <thead className="sticky top-0 bg-slate-900 text-slate-400">
                <tr>
                  <th className="px-2.5 py-2">technique</th>
                  <th className="px-2.5 py-2">target</th>
                  <th className="px-2.5 py-2">timestamp</th>
                </tr>
              </thead>
              <tbody>
                {entries.map((e) => (
                  <tr
                    key={e.filename}
                    onClick={() => openFile(e.filename)}
                    className={`cursor-pointer border-t border-white/5 transition-colors hover:bg-white/5 ${
                      selected === e.filename ? 'bg-purple-500/10' : ''
                    }`}
                  >
                    <td className="px-2.5 py-2 text-slate-300">{e.technique ?? '—'}</td>
                    <td className="px-2.5 py-2 text-slate-400">{e.target ?? '—'}</td>
                    <td className="px-2.5 py-2 font-mono text-slate-500">{e.timestamp ?? '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
        <div>
          {selected ? (
            <pre className="max-h-96 overflow-auto rounded-xl bg-black/40 p-3 text-xs text-slate-300">
              {content ? JSON.stringify(content, null, 2) : 'Loading...'}
            </pre>
          ) : (
            <EmptyState message="Select an entry on the left to view its raw JSON." />
          )}
        </div>
      </div>
    </Panel>
  )
}
