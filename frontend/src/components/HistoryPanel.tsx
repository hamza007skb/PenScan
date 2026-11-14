import { useEffect, useState } from 'react'
import { listHistory, getHistoryFile, type HistoryEntry, ApiError } from '../lib/api'
import { Panel, ErrorBox } from './Panel'

export function HistoryPanel() {
  const [entries, setEntries] = useState<HistoryEntry[]>([])
  const [selected, setSelected] = useState<string | null>(null)
  const [content, setContent] = useState<unknown>(null)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    listHistory()
      .then(setEntries)
      .catch((e) => setError(e instanceof ApiError ? e.message : String(e)))
  }, [])

  async function openFile(filename: string) {
    setSelected(filename)
    setContent(null)
    try {
      const data = await getHistoryFile(filename)
      setContent(data)
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e))
    }
  }

  return (
    <Panel title="Run history" subtitle="Lists History/*.json files already written by Agents/execution.py.">
      {error && <ErrorBox message={error} />}
      <div className="grid gap-4 md:grid-cols-2">
        <div className="max-h-96 overflow-auto rounded-md border border-white/10">
          <table className="w-full text-left text-xs">
            <thead className="sticky top-0 bg-slate-900 text-slate-400">
              <tr>
                <th className="px-2 py-1.5">technique</th>
                <th className="px-2 py-1.5">target</th>
                <th className="px-2 py-1.5">timestamp</th>
              </tr>
            </thead>
            <tbody>
              {entries.map((e) => (
                <tr
                  key={e.filename}
                  onClick={() => openFile(e.filename)}
                  className={`cursor-pointer border-t border-white/5 hover:bg-white/5 ${
                    selected === e.filename ? 'bg-purple-500/10' : ''
                  }`}
                >
                  <td className="px-2 py-1.5 text-slate-300">{e.technique ?? '—'}</td>
                  <td className="px-2 py-1.5 text-slate-400">{e.target ?? '—'}</td>
                  <td className="px-2 py-1.5 font-mono text-slate-500">{e.timestamp ?? '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {entries.length === 0 && <div className="p-3 text-xs text-slate-500">No history files found.</div>}
        </div>
        <div>
          {selected ? (
            <pre className="max-h-96 overflow-auto rounded-md bg-black/40 p-3 text-xs text-slate-300">
              {content ? JSON.stringify(content, null, 2) : 'Loading...'}
            </pre>
          ) : (
            <div className="text-xs text-slate-500">Select a run on the left to view its raw JSON.</div>
          )}
        </div>
      </div>
    </Panel>
  )
}
