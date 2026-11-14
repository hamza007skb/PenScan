import { useEffect, useState } from 'react'
import { listReports, getReportMarkdown, type ReportEntry, ApiError } from '../lib/api'
import { Panel, ErrorBox } from './Panel'

export function ReportsPanel() {
  const [entries, setEntries] = useState<ReportEntry[]>([])
  const [selected, setSelected] = useState<string | null>(null)
  const [content, setContent] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)

  function refresh() {
    listReports()
      .then(setEntries)
      .catch((e) => setError(e instanceof ApiError ? e.message : String(e)))
  }

  useEffect(refresh, [])

  async function openReport(filename: string) {
    setSelected(filename)
    setContent(null)
    try {
      setContent(await getReportMarkdown(filename))
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e))
    }
  }

  return (
    <Panel
      title="Reports"
      subtitle="The report node (Agents/report.py) runs as the graph's last step on every exit path — success, no web service found, or max iterations hit — so a run always leaves one of these behind."
    >
      {error && <ErrorBox message={error} />}
      <div className="mb-3 flex justify-end">
        <button onClick={refresh} className="text-xs text-slate-500 underline hover:text-slate-300">
          refresh
        </button>
      </div>
      <div className="grid gap-4 md:grid-cols-2">
        <div className="max-h-96 overflow-auto rounded-md border border-white/10">
          <table className="w-full text-left text-xs">
            <thead className="sticky top-0 bg-slate-900 text-slate-400">
              <tr>
                <th className="px-2 py-1.5">target</th>
                <th className="px-2 py-1.5">timestamp</th>
              </tr>
            </thead>
            <tbody>
              {entries.map((e) => (
                <tr
                  key={e.filename}
                  onClick={() => openReport(e.filename)}
                  className={`cursor-pointer border-t border-white/5 hover:bg-white/5 ${
                    selected === e.filename ? 'bg-purple-500/10' : ''
                  }`}
                >
                  <td className="px-2 py-1.5 text-slate-300">{e.target ?? '—'}</td>
                  <td className="px-2 py-1.5 font-mono text-slate-500">{e.timestamp ?? '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {entries.length === 0 && <div className="p-3 text-xs text-slate-500">No reports generated yet.</div>}
        </div>
        <div>
          {selected ? (
            <pre className="max-h-96 overflow-auto whitespace-pre-wrap rounded-md bg-black/40 p-3 text-xs text-slate-300">
              {content ?? 'Loading...'}
            </pre>
          ) : (
            <div className="text-xs text-slate-500">Select a report on the left to view it.</div>
          )}
        </div>
      </div>
    </Panel>
  )
}
