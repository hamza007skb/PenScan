import { useEffect, useState } from 'react'
import {
  getAllowlist, updateAllowlistBinary,
  type AllowlistConfig, type BinaryAllowlistEntry, ApiError,
} from '../lib/api'
import { Panel, ErrorBox, Skeleton, Button } from './Panel'
import { ShieldIcon } from './icons'

function isBinaryEntry(v: unknown): v is BinaryAllowlistEntry {
  return !!v && typeof v === 'object' && Array.isArray((v as BinaryAllowlistEntry).allowed_flags)
}

function BinaryCard({ name, entry, onSaved }: { name: string; entry: BinaryAllowlistEntry; onSaved: (e: BinaryAllowlistEntry) => void }) {
  const [flagsText, setFlagsText] = useState(entry.allowed_flags.join(', '))
  const [maxArgs, setMaxArgs] = useState(entry.max_args)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [saved, setSaved] = useState(false)

  async function handleSave() {
    setSaving(true)
    setError(null)
    setSaved(false)
    try {
      const flags = flagsText.split(',').map((f) => f.trim()).filter(Boolean)
      const updated = await updateAllowlistBinary(name, { allowed_flags: flags, max_args: maxArgs })
      onSaved(updated)
      setSaved(true)
      setTimeout(() => setSaved(false), 2000)
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e))
    } finally {
      setSaving(false)
    }
  }

  return (
    <div className="rounded-xl border border-white/10 bg-black/30 p-3.5">
      <div className="font-mono text-sm text-slate-200">{name}</div>
      <label className="mt-2 block text-[11px] text-slate-500">Allowed flags (comma-separated)</label>
      <textarea
        value={flagsText}
        onChange={(e) => setFlagsText(e.target.value)}
        rows={3}
        className="mt-1 w-full rounded-lg border border-white/10 bg-slate-900 px-2.5 py-1.5 font-mono text-xs text-slate-200 outline-none focus:border-purple-400/50"
      />
      <label className="mt-2 block text-[11px] text-slate-500">Max args</label>
      <input
        type="number"
        min={1}
        value={maxArgs}
        onChange={(e) => setMaxArgs(Number(e.target.value))}
        className="mt-1 w-24 rounded-lg border border-white/10 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-200 outline-none focus:border-purple-400/50"
      />
      <div className="mt-3 flex items-center gap-3">
        <Button onClick={handleSave} disabled={saving} variant="secondary" className="!px-3 !py-1.5 text-xs">
          {saving ? 'Saving...' : 'Save'}
        </Button>
        {saved && <span className="text-xs text-emerald-400">Saved.</span>}
      </div>
      {error && <div className="mt-2"><ErrorBox message={error} /></div>}
    </div>
  )
}

export function AllowlistPanel() {
  const [config, setConfig] = useState<AllowlistConfig | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    getAllowlist()
      .then(setConfig)
      .catch((e) => setError(e instanceof ApiError ? e.message : String(e)))
      .finally(() => setLoading(false))
  }, [])

  const binaryEntries = config
    ? Object.entries(config).filter(([k, v]) => k !== '_comment' && k !== '_tool_catalog' && isBinaryEntry(v))
    : []
  const catalog = config?._tool_catalog ?? {}

  return (
    <Panel
      title="Command allowlist"
      icon={<ShieldIcon className="h-5 w-5" />}
      subtitle="Every tool the agent can call, and which ones have an editable flags/args restriction (admins can edit those below)."
    >
      {error && <ErrorBox message={error} />}
      {loading ? (
        <div className="grid gap-4 sm:grid-cols-2">
          {Array.from({ length: 3 }).map((_, i) => (
            <Skeleton key={i} className="h-24 w-full rounded-xl" />
          ))}
        </div>
      ) : (
        config && (
          <>
            <div className="mb-3 text-xs font-semibold uppercase tracking-wider text-slate-500">
              Editable flag restrictions
            </div>
            <div className="grid gap-4 sm:grid-cols-2">
              {binaryEntries.map(([name, entry]) => (
                <BinaryCard
                  key={name}
                  name={name}
                  entry={entry as BinaryAllowlistEntry}
                  onSaved={(updated) => setConfig((prev) => (prev ? { ...prev, [name]: updated } : prev))}
                />
              ))}
            </div>

            <div className="mb-3 mt-6 text-xs font-semibold uppercase tracking-wider text-slate-500">
              All agent tools
            </div>
            <div className="divide-y divide-white/5 rounded-xl border border-white/10">
              {Object.entries(catalog).map(([tool, info]) => (
                <div key={tool} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-xs">
                  <span className="font-mono text-slate-200">{tool}</span>
                  <span className="text-slate-500">
                    {info.binary ? `bounded by '${info.binary}' flags above` : info.note || 'not bounded by flags'}
                  </span>
                </div>
              ))}
            </div>
          </>
        )
      )}
    </Panel>
  )
}
