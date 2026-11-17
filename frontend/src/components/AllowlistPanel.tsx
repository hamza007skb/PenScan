import { useEffect, useState } from 'react'
import { getAllowlist, type AllowlistConfig, ApiError } from '../lib/api'
import { Panel, ErrorBox, Skeleton } from './Panel'
import { ShieldIcon } from './icons'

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

  return (
    <Panel
      title="Command allowlist"
      icon={<ShieldIcon className="h-5 w-5" />}
      subtitle="Read-only view of scripts/allowlist.json — bounds which nmap/sqlmap/hydra flags the agent may pick for itself."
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
          <div className="grid gap-4 sm:grid-cols-2">
            {Object.entries(config)
              .filter(([tool]) => tool !== '_comment')
              .map(([tool, cfg]) => (
                <div key={tool} className="rounded-xl border border-white/10 bg-black/30 p-3.5 transition-colors hover:border-white/20">
                  <div className="font-mono text-sm text-slate-200">{tool}</div>
                  <div className="mt-1 text-xs text-slate-500">max_args: {cfg.max_args}</div>
                  <div className="mt-2 flex flex-wrap gap-1.5">
                    {cfg.allowed_flags.map((f) => (
                      <span key={f} className="rounded-md bg-white/10 px-1.5 py-0.5 font-mono text-xs text-slate-300">
                        {f}
                      </span>
                    ))}
                  </div>
                </div>
              ))}
          </div>
        )
      )}
    </Panel>
  )
}
