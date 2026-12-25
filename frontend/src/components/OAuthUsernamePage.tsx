import { useState } from 'react'
import { completeOAuthSignup, ApiError } from '../lib/api'
import { ShieldIcon } from './icons'

// Landed on right after a brand-new Google/GitHub sign-in — the
// provider already proved who they are (that's why there's no password
// field here), but nobody has picked a username for this account yet.
// server/routers/auth.py's _login_or_stage_oauth() sent the browser
// here with ?oauth_setup_token=...&oauth_suggested_username=...; the
// token (not the suggested name) is what actually creates the account.
export function OAuthUsernamePage({
  setupToken, suggestedUsername, onDone,
}: { setupToken: string; suggestedUsername: string; onDone: () => void }) {
  const [username, setUsername] = useState(suggestedUsername)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(false)

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault()
    setError(null)
    setLoading(true)
    try {
      await completeOAuthSignup(setupToken, username)
      onDone()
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
            <div className="text-xs text-slate-500">One last step — choose a username</div>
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
            <p className="mt-2 text-[11px] text-slate-500">
              Your identity is already verified — no password needed. This is just what shows up in the app.
            </p>
          </div>

          {error && (
            <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-300">
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={loading || !username.trim()}
            className="w-full rounded-lg bg-purple-600 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-purple-500 disabled:cursor-not-allowed disabled:opacity-50"
          >
            {loading ? 'Finishing up...' : 'Continue'}
          </button>
        </form>
      </div>
    </div>
  )
}
