import { useEffect, useState } from 'react'
import {
  listUsers, createUser, updateUser, deleteUser,
  type UserRecord, type Role, ApiError,
} from '../lib/api'
import { Panel, ErrorBox, EmptyState, Skeleton, Button, Badge } from './Panel'
import { UsersIcon } from './icons'
import { UserInspectPanel } from './UserInspectPanel'

// Admin-only (server/main.py gates the whole /api/users router behind
// require_admin — App.tsx also hides this tab for role="user", but the
// backend check is the real boundary, this is just not showing a tab
// that would 403 anyway). Each account's own GitHub connection now lives
// in the Deploy tab (DeployPanel.tsx) instead — that's reachable by
// every user, not just admin, since deploying with your own GitHub
// token is no longer an admin-only action.
export function UsersPanel({ currentUsername }: { currentUsername: string }) {
  const [users, setUsers] = useState<UserRecord[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [editing, setEditing] = useState<string | null>(null) // username, or 'new'
  const [inspecting, setInspecting] = useState<string | null>(null) // username whose own data is being drilled into

  function refresh() {
    setLoading(true)
    listUsers()
      .then(setUsers)
      .catch((e) => setError(e instanceof ApiError ? e.message : String(e)))
      .finally(() => setLoading(false))
  }

  useEffect(refresh, [])

  async function handleDelete(username: string) {
    if (!window.confirm(`Delete user '${username}'? This cannot be undone.`)) return
    try {
      await deleteUser(username)
      refresh()
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e))
    }
  }

  async function handleRoleChange(username: string, role: Role) {
    try {
      await updateUser(username, { role })
      refresh()
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e))
    }
  }

  if (inspecting) {
    return <UserInspectPanel username={inspecting} onClose={() => setInspecting(null)} />
  }

  return (
    <div className="space-y-6">
      <Panel
        title="Users"
        icon={<UsersIcon className="h-5 w-5" />}
        subtitle="Admin accounts can deploy targets, edit engagement scope, and manage other users. User accounts can run pentests, approve their own exploit steps, and use the kill-switch."
        action={
          <Button onClick={() => setEditing('new')} className="text-sm">
            New user
          </Button>
        }
      >
        {error && (
          <div className="mb-3">
            <ErrorBox message={error} />
          </div>
        )}

        {editing === 'new' && (
          <NewUserForm onDone={() => { setEditing(null); refresh() }} onCancel={() => setEditing(null)} />
        )}

        {loading ? (
          <div className="space-y-2">
            {Array.from({ length: 3 }).map((_, i) => <Skeleton key={i} className="h-10 w-full" />)}
          </div>
        ) : users.length === 0 ? (
          <EmptyState icon={<UsersIcon className="h-8 w-8" />} message="No users yet." />
        ) : (
          <div className="overflow-hidden rounded-xl border border-white/10">
            <table className="w-full text-sm">
              <thead className="bg-white/[0.03] text-left text-xs uppercase tracking-wide text-slate-500">
                <tr>
                  <th className="px-4 py-2.5">Username</th>
                  <th className="px-4 py-2.5">Email</th>
                  <th className="px-4 py-2.5">Role</th>
                  <th className="px-4 py-2.5">Signed up via</th>
                  <th className="px-4 py-2.5">Created</th>
                  <th className="px-4 py-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/5">
                {users.map((u) => (
                  <tr key={u.username}>
                    <td className="px-4 py-2.5 font-medium text-slate-100">
                      {u.username}
                      {u.username === currentUsername && (
                        <span className="ml-2 text-xs text-slate-500">(you)</span>
                      )}
                    </td>
                    <td className="px-4 py-2.5 text-slate-400">{u.email || '—'}</td>
                    <td className="px-4 py-2.5">
                      <Badge tone={u.role === 'admin' ? 'info' : 'neutral'}>{u.role}</Badge>
                    </td>
                    <td className="px-4 py-2.5 text-slate-400 capitalize">{u.auth_provider || 'local'}</td>
                    <td className="px-4 py-2.5 text-slate-400">
                      {u.created_at ? new Date(u.created_at).toLocaleDateString() : '—'}
                    </td>
                    <td className="px-4 py-2.5 text-right">
                      <div className="flex justify-end gap-2">
                        <Button
                          variant="secondary"
                          className="px-2.5 py-1 text-xs"
                          onClick={() => setInspecting(u.username)}
                        >
                          View details
                        </Button>
                        <Button
                          variant="secondary"
                          className="px-2.5 py-1 text-xs"
                          onClick={() => handleRoleChange(u.username, u.role === 'admin' ? 'user' : 'admin')}
                        >
                          Make {u.role === 'admin' ? 'user' : 'admin'}
                        </Button>
                        <Button
                          variant="danger"
                          className="px-2.5 py-1 text-xs"
                          onClick={() => handleDelete(u.username)}
                        >
                          Delete
                        </Button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </div>
  )
}

function NewUserForm({ onDone, onCancel }: { onDone: () => void; onCancel: () => void }) {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [role, setRole] = useState<Role>('user')
  const [error, setError] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    setSaving(true)
    setError(null)
    try {
      await createUser(username, password, role)
      onDone()
    } catch (err) {
      setError(err instanceof ApiError ? err.message : String(err))
    } finally {
      setSaving(false)
    }
  }

  return (
    <form onSubmit={handleSubmit} className="mb-4 space-y-3 rounded-xl border border-white/10 bg-white/[0.02] p-4">
      {error && <ErrorBox message={error} />}
      <div className="grid gap-3 sm:grid-cols-3">
        <input
          required
          placeholder="Username"
          value={username}
          onChange={(e) => setUsername(e.target.value)}
          className="rounded-lg border border-white/10 bg-white/5 px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-purple-400/50 focus:outline-none"
        />
        <input
          required
          type="password"
          placeholder="Password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          className="rounded-lg border border-white/10 bg-white/5 px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 focus:border-purple-400/50 focus:outline-none"
        />
        <select
          value={role}
          onChange={(e) => setRole(e.target.value as Role)}
          className="rounded-lg border border-white/10 bg-white/5 px-3 py-2 text-sm text-slate-100 focus:border-purple-400/50 focus:outline-none"
        >
          <option value="user">user</option>
          <option value="admin">admin</option>
        </select>
      </div>
      <div className="flex gap-2">
        <Button type="submit" disabled={saving}>{saving ? 'Creating...' : 'Create user'}</Button>
        <Button type="button" variant="ghost" onClick={onCancel}>Cancel</Button>
      </div>
    </form>
  )
}
