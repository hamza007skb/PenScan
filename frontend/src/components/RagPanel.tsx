import { useState } from 'react'
import { searchRag, type RagResult, ApiError } from '../lib/api'
import { Panel, ErrorBox, Spinner } from './Panel'

const TOOLS = ['nmap', 'sqli', 'fuff'] as const
type Tool = (typeof TOOLS)[number]

export function RagPanel() {
  const [tool, setTool] = useState<Tool>('nmap')
  const [query, setQuery] = useState('')
  const [category, setCategory] = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<RagResult | null>(null)

  async function handleSearch() {
    if (!query.trim()) return
    setLoading(true)
    setError(null)
    setResult(null)
    try {
      const res = await searchRag(tool, query, tool === 'fuff' && category ? category : undefined)
      setResult(res)
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e))
    } finally {
      setLoading(false)
    }
  }

  return (
    <Panel
      title="RAG doc search"
      subtitle="Calls the existing RAGRetriever / SQLiRAGRetriever / FFUFRAGRetriever classes (nmap/, sqli/, fuff/) as-is. Requires Milvus + Ollama embeddings running."
    >
      <div className="flex flex-wrap gap-2">
        {TOOLS.map((t) => (
          <button
            key={t}
            onClick={() => setTool(t)}
            className={`rounded-md px-3 py-1.5 text-sm ${
              tool === t ? 'bg-purple-600 text-white' : 'bg-white/5 text-slate-300 hover:bg-white/10'
            }`}
          >
            {t}
          </button>
        ))}
      </div>

      <div className="mt-3 flex flex-wrap gap-2">
        <input
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder={`e.g. "${EXAMPLE[tool]}"`}
          className="min-w-64 flex-1 rounded-md border border-white/10 bg-slate-900 px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500"
        />
        {tool === 'fuff' && (
          <input
            value={category}
            onChange={(e) => setCategory(e.target.value)}
            placeholder="category (optional)"
            className="w-48 rounded-md border border-white/10 bg-slate-900 px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500"
          />
        )}
        <button
          onClick={handleSearch}
          disabled={loading}
          className="flex items-center gap-2 rounded-md bg-purple-600 px-4 py-2 text-sm font-medium text-white hover:bg-purple-500 disabled:opacity-50"
        >
          {loading && <Spinner />}
          Search
        </button>
      </div>

      {error && (
        <div className="mt-4">
          <ErrorBox message={error} />
        </div>
      )}

      {result && (
        <div className="mt-4 space-y-2">
          {result.documents.map((doc, i) => (
            <pre key={i} className="max-h-48 overflow-auto rounded-md bg-black/40 p-3 text-xs text-slate-300">
              {doc}
            </pre>
          ))}
          {result.documents.length === 0 && <div className="text-xs text-slate-500">No documents returned.</div>}
        </div>
      )}
    </Panel>
  )
}

const EXAMPLE: Record<Tool, string> = {
  nmap: 'stealth scan for web server',
  sqli: 'time based blind sql injection using sqlmap',
  fuff: 'ffuf match only 200 responses',
}
