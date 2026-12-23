import { useState } from 'react'
import { login, signup, ApiError } from '../lib/api'
import { ShieldIcon } from './icons'

// FR01-01/02/03: username/password login, validated server-side, with
// an error message for invalid input. There's nothing to redirect to
// here beyond calling onSuccess — App.tsx's default tab ('overview') IS
// the Human Dashboard FR01-03 wants landed on after login.
export function LoginPage({ onSuccess }: { onSuccess: () => void }) {
  const [mode, setMode] = useState<'login' | 'signup'>('login')
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(false)

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    setError(null)
    setLoading(true)
    try {
      if (mode === 'signup') await signup(username, password)
      else await login(username, password)
      onSuccess()
    } catch (err) {
      setError(err instanceof ApiError ? err.message : String(err))
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-[#0a0b10] px-4 text-slate-100">
      <div className="w-full max-w-sm rounded-2xl border border-white/10 bg-white/[0.03] p-8 shadow-[0_0_60px_-20px_rgba(168,85,247,0.3)] backdrop-blur-sm">
        <div className="mb-6 flex flex-col items-center gap-3">
          <span className="flex h-12 w-12 items-center justify-center rounded-xl bg-gradient-to-br from-purple-500 to-sky-500 text-white shadow-[0_0_24px_-6px_rgba(168,85,247,0.6)]">
            <ShieldIcon className="h-6 w-6" />
          </span>
          <div className="text-center">
            <div className="text-lg font-semibold tracking-tight">PenScan</div>
            <div className="text-xs text-slate-500">
              {mode === 'login' ? 'Sign in to the operator console' : 'Create an operator account'}
            </div>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-400">Username</label>
            <input
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              autoFocus
              autoComplete="username"
              className="w-full rounded-lg border border-white/10 bg-slate-900 px-3 py-2 text-sm text-slate-100 focus:border-purple-400/50 focus:outline-none"
            />
          </div>
          <div>
            <label className="mb-1 block text-xs font-medium text-slate-400">Password</label>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
              className="w-full rounded-lg border border-white/10 bg-slate-900 px-3 py-2 text-sm text-slate-100 focus:border-purple-400/50 focus:outline-none"
            />
          </div>

          {mode === 'signup' && (
            <p className="text-[11px] text-slate-500">
              New accounts get standard operator access — running pentests, viewing results and
              reports. An admin can grant admin access later from the Users tab if needed.
            </p>
          )}

          {error && (
            <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-300">
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={loading || !username || !password}
            className="w-full rounded-lg bg-purple-600 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-purple-500 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {loading ? (mode === 'login' ? 'Signing in...' : 'Creating account...') : mode === 'login' ? 'Sign in' : 'Create account'}
          </button>

          <button
            type="button"
            onClick={() => {
              setMode((m) => (m === 'login' ? 'signup' : 'login'))
              setError(null)
            }}
            className="w-full text-center text-xs text-slate-500 transition-colors hover:text-slate-300"
          >
            {mode === 'login' ? "Don't have an account? Create one" : 'Already have an account? Sign in'}
          </button>
        </form>
      </div>
    </div>
  )
}
