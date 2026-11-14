import { useEffect, useState } from 'react'
import { getAllowlist, type AllowlistConfig, ApiError } from '../lib/api'
import { Panel, ErrorBox } from './Panel'

export function AllowlistPanel() {
  const [config, setConfig] = useState<AllowlistConfig | null>(null)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    getAllowlist()
      .then(setConfig)
      .catch((e) => setError(e instanceof ApiError ? e.message : String(e)))
  }, [])

  return (
    <Panel title="Command allowlist" subtitle="Read-only view of scripts/allowlist.json, enforced by scripts/run_allowed.sh.">
      {error && <ErrorBox message={error} />}
      {config && (
        <div className="grid gap-4 sm:grid-cols-2">
          {Object.entries(config).map(([tool, cfg]) => (
            <div key={tool} className="rounded-md border border-white/10 bg-black/30 p-3">
              <div className="font-mono text-sm text-slate-200">{tool}</div>
              <div className="mt-1 text-xs text-slate-500">max_args: {cfg.max_args}</div>
              <div className="mt-2 flex flex-wrap gap-1">
                {cfg.allowed_flags.map((f) => (
                  <span key={f} className="rounded bg-white/10 px-1.5 py-0.5 font-mono text-xs text-slate-300">
                    {f}
                  </span>
                ))}
              </div>
            </div>
          ))}
        </div>
      )}
    </Panel>
  )
}
