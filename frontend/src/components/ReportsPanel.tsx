import { useEffect, useState } from 'react'
import { listReports, getReportMarkdown, getReportPdfUrl, type ReportEntry, ApiError } from '../lib/api'
import { Panel, ErrorBox, EmptyState, Skeleton } from './Panel'
import { FileIcon, RefreshIcon } from './icons'
import { formatTimestamp } from '../lib/utils'

type ViewTab = 'markdown' | 'pdf'

export function ReportsPanel() {
  const [entries, setEntries] = useState<ReportEntry[]>([])
  const [loading, setLoading] = useState(true)
  const [selected, setSelected] = useState<string | null>(null)
  const [content, setContent] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [tab, setTab] = useState<ViewTab>('markdown')

  function refresh() {
    setLoading(true)
    listReports()
      .then(setEntries)
      .catch((e) => setError(e instanceof ApiError ? e.message : String(e)))
      .finally(() => setLoading(false))
  }

  useEffect(refresh, [])

  async function openReport(filename: string) {
    setSelected(filename)
    setContent(null)
    setTab('markdown')
    try {
      setContent(await getReportMarkdown(filename))
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e))
    }
  }

  return (
    <Panel
      title="Reports"
      icon={<FileIcon className="h-5 w-5" />}
      subtitle="A report is generated as the last step of every run — success, no web service found, or max iterations hit — so a run always leaves one of these behind."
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
      <div className="grid gap-4 md:grid-cols-2">
        <div className="max-h-96 overflow-auto rounded-xl border border-white/10">
          {loading ? (
            <div className="space-y-2 p-3">
              {Array.from({ length: 5 }).map((_, i) => (
                <Skeleton key={i} className="h-6 w-full" />
              ))}
            </div>
          ) : entries.length === 0 ? (
            <EmptyState message="No reports generated yet." />
          ) : (
            <table className="w-full text-left text-xs">
              <thead className="sticky top-0 bg-slate-900 text-slate-400">
                <tr>
                  <th className="px-2.5 py-2">target</th>
                  <th className="px-2.5 py-2">timestamp</th>
                </tr>
              </thead>
              <tbody>
                {entries.map((e) => (
                  <tr
                    key={e.filename}
                    onClick={() => openReport(e.filename)}
                    className={`cursor-pointer border-t border-white/5 transition-colors hover:bg-white/5 ${
                      selected === e.filename ? 'bg-purple-500/10' : ''
                    }`}
                  >
                    <td className="px-2.5 py-2 text-slate-300">{e.target ?? '—'}</td>
                    <td className="px-2.5 py-2 text-slate-500">{formatTimestamp(e.timestamp)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
        <div>
          {selected ? (
            <div className="flex flex-col gap-2">
              <div className="flex items-center justify-between">
                <div className="flex rounded-lg border border-white/10 bg-white/[0.02] p-1 text-xs">
                  <button
                    onClick={() => setTab('markdown')}
                    className={`rounded-md px-3 py-1 transition-colors ${tab === 'markdown' ? 'bg-purple-600 text-white' : 'text-slate-300 hover:bg-white/5'}`}
                  >
                    Markdown
                  </button>
                  <button
                    onClick={() => setTab('pdf')}
                    className={`rounded-md px-3 py-1 transition-colors ${tab === 'pdf' ? 'bg-purple-600 text-white' : 'text-slate-300 hover:bg-white/5'}`}
                  >
                    PDF
                  </button>
                </div>
                <a
                  href={getReportPdfUrl(selected)}
                  download={selected.replace(/\.md$/, '.pdf')}
                  className="text-xs font-medium text-purple-300 hover:text-purple-200"
                >
                  Download PDF
                </a>
              </div>

              {tab === 'markdown' ? (
                <pre className="max-h-96 overflow-auto whitespace-pre-wrap rounded-xl bg-black/40 p-3 text-xs text-slate-300">
                  {content ?? 'Loading...'}
                </pre>
              ) : (
                <iframe
                  src={getReportPdfUrl(selected)}
                  title="Report PDF"
                  className="h-96 w-full rounded-xl border border-white/10 bg-white"
                />
              )}
            </div>
          ) : (
            <EmptyState message="Select a report on the left to view it." />
          )}
        </div>
      </div>
    </Panel>
  )
}
