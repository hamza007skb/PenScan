import { useEffect, useState } from 'react'
import {
  listEngagements, createEngagement, updateEngagement, activateEngagement, deleteEngagement, getValidScope,
  type Engagement, type ValidScope, ApiError,
} from '../lib/api'
import { Panel, ErrorBox, EmptyState, Skeleton, Button, Badge } from './Panel'
import { ShieldIcon } from './icons'

function toggle<T>(list: T[], value: T): T[] {
  return list.includes(value) ? list.filter((v) => v !== value) : [...list, value]
}

// FR02: define/view/edit a named engagement's scope (which testbed
// hosts are in play, which modules are enabled) and switch which one is
// active. scope.py reads the ACTIVE engagement here to decide what any
// scan/exploit tool is allowed to touch — this panel is the only place
// that scope actually gets set.
export function EngagementsPanel({ currentUsername, isAdmin }: { currentUsername: string; isAdmin: boolean }) {
  const [engagements, setEngagements] = useState<Engagement[]>([])
  const [validScope, setValidScope] = useState<ValidScope | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [editing, setEditing] = useState<string | null>(null) // engagement id, or 'new'

  function refresh() {
    setLoading(true)
    Promise.all([listEngagements(), getValidScope()])
      .then(([e, v]) => {
        setEngagements(e)
        setValidScope(v)
      })
      .catch((e) => setError(e instanceof ApiError ? e.message : String(e)))
      .finally(() => setLoading(false))
  }

  useEffect(refresh, [])

  async function handleActivate(id: string) {
    try {
      await activateEngagement(id)
      refresh()
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e))
    }
  }

  async function handleDelete(e: Engagement) {
    if (!window.confirm(`Delete engagement "${e.name}"? This can't be undone.`)) return
    try {
      await deleteEngagement(e.id)
      refresh()
    } catch (err) {
      setError(err instanceof ApiError ? err.message : String(err))
    }
  }

  return (
    <Panel
      title="Engagements"
      icon={<ShieldIcon className="h-5 w-5" />}
      subtitle="A named scope — which testbed hosts are in play and which test modules are enabled. The ACTIVE engagement is what every scan/exploit tool is actually allowed to touch; nothing runs without one."
      action={
        <Button onClick={() => setEditing('new')} className="text-sm">
          New engagement
        </Button>
      }
    >
      {error && (
        <div className="mb-3">
          <ErrorBox message={error} />
        </div>
      )}

      {editing && validScope && (
        <EngagementForm
          validScope={validScope}
          existing={editing === 'new' ? null : engagements.find((e) => e.id === editing) ?? null}
          onCancel={() => setEditing(null)}
          onSaved={() => {
            setEditing(null)
            refresh()
          }}
        />
      )}

      {loading ? (
        <div className="mt-4 space-y-2">
          {Array.from({ length: 2 }).map((_, i) => (
            <Skeleton key={i} className="h-20 w-full rounded-xl" />
          ))}
        </div>
      ) : engagements.length === 0 ? (
        <EmptyState message="No engagements yet — create one to allow any scanning at all." />
      ) : (
        <div className="mt-4 space-y-3">
          {engagements.map((e) => (
            <div
              key={e.id}
              className={`rounded-xl border p-4 ${
                e.is_active ? 'border-purple-500/40 bg-purple-500/[0.06]' : 'border-white/10 bg-white/[0.02]'
              }`}
            >
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="font-medium text-slate-100">{e.name}</span>
                    {e.is_active && <Badge tone="ok">active</Badge>}
                  </div>
                  <div className="mt-0.5 text-xs text-slate-500">{e.target_environment}</div>
                  {e.description && <div className="mt-1 text-sm text-slate-400">{e.description}</div>}
                  {isAdmin && (
                    <div className="mt-1 text-[11px] text-slate-600">owner: {e.owner || 'shared default'}</div>
                  )}
                </div>
                <div className="flex gap-2">
                  {/* Activating is allowed for the shared default too (owner === null) —
                      it only changes the viewer's own selection, never the row itself. */}
                  {!e.is_active && (isAdmin || e.owner === currentUsername || e.owner === null) && (
                    <Button variant="secondary" onClick={() => handleActivate(e.id)} className="text-xs">
                      Set active
                    </Button>
                  )}
                  {/* Editing/deleting the shared default is admin-only — it's not
                      anyone's own row to change. */}
                  {(isAdmin || e.owner === currentUsername) && (
                    <>
                      <Button variant="secondary" onClick={() => setEditing(e.id)} className="text-xs">
                        Edit
                      </Button>
                      <Button variant="danger" onClick={() => handleDelete(e)} className="text-xs">
                        Delete
                      </Button>
                    </>
                  )}
                </div>
              </div>
              <div className="mt-3 flex flex-wrap gap-1.5">
                {e.allowed_hosts.map((h) => (
                  <span key={h} className="rounded-md bg-white/10 px-1.5 py-0.5 font-mono text-xs text-slate-300">
                    {h}
                  </span>
                ))}
              </div>
              <div className="mt-2 flex flex-wrap gap-1.5">
                {e.enabled_modules.map((m) => (
                  <Badge key={m} tone="info">
                    {m}
                  </Badge>
                ))}
              </div>
            </div>
          ))}
        </div>
      )}
    </Panel>
  )
}

function EngagementForm({
  validScope, existing, onCancel, onSaved,
}: { validScope: ValidScope; existing: Engagement | null; onCancel: () => void; onSaved: () => void }) {
  const [name, setName] = useState(existing?.name ?? '')
  const [description, setDescription] = useState(existing?.description ?? '')
  const [targetEnvironment, setTargetEnvironment] = useState(existing?.target_environment ?? '')
  const [hosts, setHosts] = useState<string[]>(existing?.allowed_hosts ?? [...validScope.hosts])
  const [cidrs, setCidrs] = useState<string[]>(existing?.allowed_cidrs ?? [...validScope.cidrs])
  const [modules, setModules] = useState<string[]>(existing?.enabled_modules ?? [...validScope.modules])
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function handleSave() {
    setSaving(true)
    setError(null)
    try {
      if (existing) {
        await updateEngagement(existing.id, {
          name, description, target_environment: targetEnvironment,
          allowed_hosts: hosts, allowed_cidrs: cidrs, enabled_modules: modules,
        })
      } else {
        await createEngagement({
          name, description, target_environment: targetEnvironment,
          allowed_hosts: hosts, allowed_cidrs: cidrs, enabled_modules: modules,
        })
      }
      onSaved()
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e))
    } finally {
      setSaving(false)
    }
  }

  return (
    <div className="mb-4 space-y-3 rounded-xl border border-white/10 bg-black/20 p-4">
      <div className="text-sm font-medium text-slate-200">{existing ? `Editing "${existing.name}"` : 'New engagement'}</div>
      {error && <ErrorBox message={error} />}

      <div className="grid gap-3 sm:grid-cols-2">
        <div>
          <label className="mb-1 block text-xs text-slate-500">Name</label>
          <input
            value={name}
            onChange={(e) => setName(e.target.value)}
            className="w-full rounded-lg border border-white/10 bg-slate-900 px-3 py-2 text-sm text-slate-100"
          />
        </div>
        <div>
          <label className="mb-1 block text-xs text-slate-500">Target environment</label>
          <input
            value={targetEnvironment}
            onChange={(e) => setTargetEnvironment(e.target.value)}
            className="w-full rounded-lg border border-white/10 bg-slate-900 px-3 py-2 text-sm text-slate-100"
          />
        </div>
      </div>
      <div>
        <label className="mb-1 block text-xs text-slate-500">Description</label>
        <input
          value={description}
          onChange={(e) => setDescription(e.target.value)}
          className="w-full rounded-lg border border-white/10 bg-slate-900 px-3 py-2 text-sm text-slate-100"
        />
      </div>

      <div>
        <label className="mb-1 block text-xs text-slate-500">
          Allowed hosts — within the testbed's own master range only
        </label>
        <div className="flex flex-wrap gap-2">
          {validScope.hosts.map((h) => (
            <button
              key={h}
              type="button"
              onClick={() => setHosts((prev) => toggle(prev, h))}
              className={`rounded-md border px-2 py-1 font-mono text-xs transition-colors ${
                hosts.includes(h) ? 'border-purple-400/50 bg-purple-500/20 text-purple-200' : 'border-white/10 text-slate-400'
              }`}
            >
              {h}
            </button>
          ))}
        </div>
      </div>

      <div>
        <label className="mb-1 block text-xs text-slate-500">Allowed CIDRs</label>
        <div className="flex flex-wrap gap-2">
          {validScope.cidrs.map((c) => (
            <button
              key={c}
              type="button"
              onClick={() => setCidrs((prev) => toggle(prev, c))}
              className={`rounded-md border px-2 py-1 font-mono text-xs transition-colors ${
                cidrs.includes(c) ? 'border-purple-400/50 bg-purple-500/20 text-purple-200' : 'border-white/10 text-slate-400'
              }`}
            >
              {c}
            </button>
          ))}
        </div>
      </div>

      <div>
        <label className="mb-1 block text-xs text-slate-500">Enabled modules</label>
        <div className="flex flex-wrap gap-2">
          {validScope.modules.map((m) => (
            <button
              key={m}
              type="button"
              onClick={() => setModules((prev) => toggle(prev, m))}
              className={`rounded-md border px-2 py-1 text-xs transition-colors ${
                modules.includes(m) ? 'border-purple-400/50 bg-purple-500/20 text-purple-200' : 'border-white/10 text-slate-400'
              }`}
            >
              {m}
            </button>
          ))}
        </div>
      </div>

      <div className="flex justify-end gap-2">
        <Button variant="secondary" onClick={onCancel}>
          Cancel
        </Button>
        <Button variant="primary" onClick={handleSave} disabled={saving || !name || hosts.length === 0}>
          {saving ? 'Saving...' : existing ? 'Save changes' : 'Create engagement'}
        </Button>
      </div>
    </div>
  )
}
