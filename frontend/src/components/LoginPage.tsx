import { useState } from 'react'
import {
  login, signup, signupVerify, resendSignupOtp, forgotPassword, resetPassword,
  googleLoginUrl, githubSigninUrl, ApiError,
} from '../lib/api'
import { passwordRules, isPasswordStrong } from '../lib/utils'
import { ShieldIcon, EyeIcon, EyeOffIcon, MailIcon, GoogleIcon, GitHubIcon, CheckCircleIcon } from './icons'

type Mode = 'login' | 'signup' | 'signup-otp' | 'forgot' | 'forgot-otp'

function PasswordChecklist({ password }: { password: string }) {
  return (
    <ul className="space-y-1 rounded-lg border border-white/10 bg-black/20 p-3">
      {passwordRules(password).map((r) => (
        <li key={r.label} className={`flex items-center gap-2 text-[11px] ${r.met ? 'text-emerald-400' : 'text-slate-500'}`}>
          <CheckCircleIcon className={`h-3.5 w-3.5 shrink-0 ${r.met ? 'opacity-100' : 'opacity-30'}`} />
          {r.label}
        </li>
      ))}
    </ul>
  )
}

function OtpInput({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  return (
    <input
      value={value}
      onChange={(e) => onChange(e.target.value.replace(/\D/g, '').slice(0, 6))}
      autoFocus
      inputMode="numeric"
      placeholder="000000"
      className="w-full rounded-lg border border-white/10 bg-slate-900 px-3 py-2.5 text-center text-xl font-semibold tracking-[0.5em] text-slate-100 focus:border-purple-400/50 focus:outline-none"
    />
  )
}

// FR01-01/02/03: username/password login, validated server-side, with
// an error message for invalid input — plus Google/GitHub sign-in,
// OTP-verified signup, and an OTP-based forgot-password flow. There's
// nothing to redirect to here beyond calling onSuccess — App.tsx's
// default tab ('overview') IS the Human Dashboard FR01-03 wants landed
// on after login.
export function LoginPage({ onSuccess, initialError }: { onSuccess: () => void; initialError?: string | null }) {
  const [mode, setMode] = useState<Mode>('login')
  const [username, setUsername] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [showPassword, setShowPassword] = useState(false)
  const [otpCode, setOtpCode] = useState('')
  const [error, setError] = useState<string | null>(initialError ?? null)
  const [info, setInfo] = useState<string | null>(null)
  const [loading, setLoading] = useState(false)
  const [resetDone, setResetDone] = useState(false)

  const strong = isPasswordStrong(password)

  function switchMode(next: Mode) {
    setMode(next)
    setError(null)
    setInfo(null)
  }

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault()
    setError(null)
    setLoading(true)
    try {
      await login(username, password)
      onSuccess()
    } catch (err) {
      setError(err instanceof ApiError ? err.message : String(err))
    } finally {
      setLoading(false)
    }
  }

  async function handleSignupStart(e: React.FormEvent) {
    e.preventDefault()
    setError(null)
    if (!strong) {
      setError('Password does not meet the requirements below.')
      return
    }
    if (password !== confirmPassword) {
      setError('Passwords do not match.')
      return
    }
    setLoading(true)
    try {
      await signup(username, password, email)
      setOtpCode('')
      switchMode('signup-otp')
    } catch (err) {
      setError(err instanceof ApiError ? err.message : String(err))
    } finally {
      setLoading(false)
    }
  }

  async function handleSignupVerify(e: React.FormEvent) {
    e.preventDefault()
    setError(null)
    setLoading(true)
    try {
      await signupVerify(email, otpCode)
      onSuccess()
    } catch (err) {
      setError(err instanceof ApiError ? err.message : String(err))
    } finally {
      setLoading(false)
    }
  }

  async function handleResendSignupOtp() {
    setError(null)
    setInfo(null)
    try {
      await resendSignupOtp(email)
      setInfo('A new code is on its way.')
    } catch (err) {
      setError(err instanceof ApiError ? err.message : String(err))
    }
  }

  async function handleForgotStart(e: React.FormEvent) {
    e.preventDefault()
    setError(null)
    setLoading(true)
    try {
      await forgotPassword(email)
      setOtpCode('')
      switchMode('forgot-otp')
    } catch (err) {
      setError(err instanceof ApiError ? err.message : String(err))
    } finally {
      setLoading(false)
    }
  }

  async function handleResetSubmit(e: React.FormEvent) {
    e.preventDefault()
    setError(null)
    if (!strong) {
      setError('Password does not meet the requirements below.')
      return
    }
    if (password !== confirmPassword) {
      setError('Passwords do not match.')
      return
    }
    setLoading(true)
    try {
      await resetPassword(email, otpCode, password)
      setResetDone(true)
    } catch (err) {
      setError(err instanceof ApiError ? err.message : String(err))
    } finally {
      setLoading(false)
    }
  }

  const titleByMode: Record<Mode, string> = {
    login: 'Sign in to the operator console',
    signup: 'Create an operator account',
    'signup-otp': 'Check your email',
    forgot: 'Reset your password',
    'forgot-otp': 'Check your email',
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
            <div className="text-xs text-slate-500">{titleByMode[mode]}</div>
          </div>
        </div>

        {(mode === 'login' || mode === 'signup') && (
          <>
            <div className="space-y-2">
              <a href={googleLoginUrl()} className="block">
                <button type="button" className="flex w-full items-center justify-center gap-2.5 rounded-lg border border-white/10 bg-white/5 px-4 py-2.5 text-sm font-medium text-slate-200 transition-colors hover:bg-white/10">
                  <GoogleIcon className="h-4 w-4" />
                  Continue with Google
                </button>
              </a>
              <a href={githubSigninUrl()} className="block">
                <button type="button" className="flex w-full items-center justify-center gap-2.5 rounded-lg border border-white/10 bg-white/5 px-4 py-2.5 text-sm font-medium text-slate-200 transition-colors hover:bg-white/10">
                  <GitHubIcon className="h-4 w-4" />
                  Continue with GitHub
                </button>
              </a>
            </div>
            <div className="my-5 flex items-center gap-3">
              <div className="h-px flex-1 bg-white/10" />
              <span className="text-[11px] uppercase tracking-wide text-slate-600">or</span>
              <div className="h-px flex-1 bg-white/10" />
            </div>
          </>
        )}

        {/* ---------- LOGIN ---------- */}
        {mode === 'login' && (
          <form onSubmit={handleLogin} className="space-y-4">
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
              <div className="mb-1 flex items-center justify-between">
                <label className="block text-xs font-medium text-slate-400">Password</label>
                <button type="button" onClick={() => switchMode('forgot')} className="text-[11px] text-purple-400 transition-colors hover:text-purple-300">
                  Forgot password?
                </button>
              </div>
              <div className="relative">
                <input
                  type={showPassword ? 'text' : 'password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  autoComplete="current-password"
                  className="w-full rounded-lg border border-white/10 bg-slate-900 px-3 py-2 pr-10 text-sm text-slate-100 focus:border-purple-400/50 focus:outline-none"
                />
                <button type="button" onClick={() => setShowPassword((s) => !s)} tabIndex={-1} className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-300">
                  {showPassword ? <EyeOffIcon className="h-4 w-4" /> : <EyeIcon className="h-4 w-4" />}
                </button>
              </div>
            </div>

            {error && <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-300">{error}</div>}

            <button type="submit" disabled={loading || !username || !password} className="w-full rounded-lg bg-purple-600 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-purple-500 disabled:cursor-not-allowed disabled:opacity-50">
              {loading ? 'Signing in...' : 'Sign in'}
            </button>
            <button type="button" onClick={() => switchMode('signup')} className="w-full text-center text-xs text-slate-500 transition-colors hover:text-slate-300">
              Don't have an account? Create one
            </button>
          </form>
        )}

        {/* ---------- SIGNUP (step 1) ---------- */}
        {mode === 'signup' && (
          <form onSubmit={handleSignupStart} className="space-y-4">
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
              <label className="mb-1 block text-xs font-medium text-slate-400">Email</label>
              <div className="relative">
                <MailIcon className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-600" />
                <input
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  autoComplete="email"
                  className="w-full rounded-lg border border-white/10 bg-slate-900 py-2 pl-9 pr-3 text-sm text-slate-100 focus:border-purple-400/50 focus:outline-none"
                />
              </div>
              <p className="mt-1 text-[11px] text-slate-500">We'll send a verification code here.</p>
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-400">Password</label>
              <div className="relative">
                <input
                  type={showPassword ? 'text' : 'password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  autoComplete="new-password"
                  className="w-full rounded-lg border border-white/10 bg-slate-900 px-3 py-2 pr-10 text-sm text-slate-100 focus:border-purple-400/50 focus:outline-none"
                />
                <button type="button" onClick={() => setShowPassword((s) => !s)} tabIndex={-1} className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-300">
                  {showPassword ? <EyeOffIcon className="h-4 w-4" /> : <EyeIcon className="h-4 w-4" />}
                </button>
              </div>
            </div>
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-400">Confirm password</label>
              <input
                type={showPassword ? 'text' : 'password'}
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                autoComplete="new-password"
                className="w-full rounded-lg border border-white/10 bg-slate-900 px-3 py-2 text-sm text-slate-100 focus:border-purple-400/50 focus:outline-none"
              />
              {confirmPassword && password !== confirmPassword && <p className="mt-1 text-[11px] text-red-400">Passwords do not match.</p>}
            </div>

            <PasswordChecklist password={password} />

            <p className="text-[11px] text-slate-500">
              New accounts get standard operator access — running pentests, viewing results and reports.
              An admin can grant admin access later from the Users tab if needed.
            </p>

            {error && <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-300">{error}</div>}

            <button
              type="submit"
              disabled={loading || !username || !email || !password || !confirmPassword}
              className="w-full rounded-lg bg-purple-600 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-purple-500 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {loading ? 'Sending code...' : 'Create account'}
            </button>
            <button type="button" onClick={() => switchMode('login')} className="w-full text-center text-xs text-slate-500 transition-colors hover:text-slate-300">
              Already have an account? Sign in
            </button>
          </form>
        )}

        {/* ---------- SIGNUP (step 2: OTP) ---------- */}
        {mode === 'signup-otp' && (
          <form onSubmit={handleSignupVerify} className="space-y-4">
            <p className="text-center text-xs text-slate-400">
              Enter the 6-digit code we sent to <strong className="text-slate-200">{email}</strong>
            </p>
            <OtpInput value={otpCode} onChange={setOtpCode} />

            {info && <div className="rounded-lg border border-sky-500/30 bg-sky-500/10 px-3 py-2 text-xs text-sky-300">{info}</div>}
            {error && <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-300">{error}</div>}

            <button type="submit" disabled={loading || otpCode.length !== 6} className="w-full rounded-lg bg-purple-600 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-purple-500 disabled:cursor-not-allowed disabled:opacity-50">
              {loading ? 'Verifying...' : 'Verify & create account'}
            </button>
            <div className="flex items-center justify-between text-xs">
              <button type="button" onClick={() => switchMode('signup')} className="text-slate-500 transition-colors hover:text-slate-300">
                Back
              </button>
              <button type="button" onClick={handleResendSignupOtp} className="text-purple-400 transition-colors hover:text-purple-300">
                Resend code
              </button>
            </div>
          </form>
        )}

        {/* ---------- FORGOT (step 1: email) ---------- */}
        {mode === 'forgot' && (
          <form onSubmit={handleForgotStart} className="space-y-4">
            <div>
              <label className="mb-1 block text-xs font-medium text-slate-400">Email</label>
              <div className="relative">
                <MailIcon className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-600" />
                <input
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  autoFocus
                  autoComplete="email"
                  className="w-full rounded-lg border border-white/10 bg-slate-900 py-2 pl-9 pr-3 text-sm text-slate-100 focus:border-purple-400/50 focus:outline-none"
                />
              </div>
              <p className="mt-2 text-[11px] text-slate-500">We'll email a 6-digit code to the address on your account.</p>
            </div>

            {error && <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-300">{error}</div>}

            <button type="submit" disabled={loading || !email} className="w-full rounded-lg bg-purple-600 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-purple-500 disabled:cursor-not-allowed disabled:opacity-50">
              {loading ? 'Sending code...' : 'Send code'}
            </button>
            <button type="button" onClick={() => switchMode('login')} className="w-full text-center text-xs text-slate-500 transition-colors hover:text-slate-300">
              Back to sign in
            </button>
          </form>
        )}

        {/* ---------- FORGOT (step 2: OTP + new password) ---------- */}
        {mode === 'forgot-otp' && (
          resetDone ? (
            <div className="space-y-4">
              <div className="flex items-start gap-2.5 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-3 text-xs text-emerald-300">
                <CheckCircleIcon className="mt-0.5 h-4 w-4 shrink-0" />
                <span>Your password has been reset. Sign in with it below.</span>
              </div>
              <button
                type="button"
                onClick={() => { setResetDone(false); setPassword(''); setConfirmPassword(''); switchMode('login') }}
                className="w-full rounded-lg bg-purple-600 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-purple-500"
              >
                Go to sign in
              </button>
            </div>
          ) : (
            <form onSubmit={handleResetSubmit} className="space-y-4">
              <p className="text-center text-xs text-slate-400">
                Enter the 6-digit code we sent to <strong className="text-slate-200">{email}</strong>
              </p>
              <OtpInput value={otpCode} onChange={setOtpCode} />

              <div>
                <label className="mb-1 block text-xs font-medium text-slate-400">New password</label>
                <div className="relative">
                  <input
                    type={showPassword ? 'text' : 'password'}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    autoComplete="new-password"
                    className="w-full rounded-lg border border-white/10 bg-slate-900 px-3 py-2 pr-10 text-sm text-slate-100 focus:border-purple-400/50 focus:outline-none"
                  />
                  <button type="button" onClick={() => setShowPassword((s) => !s)} tabIndex={-1} className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-300">
                    {showPassword ? <EyeOffIcon className="h-4 w-4" /> : <EyeIcon className="h-4 w-4" />}
                  </button>
                </div>
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-slate-400">Confirm new password</label>
                <input
                  type={showPassword ? 'text' : 'password'}
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  autoComplete="new-password"
                  className="w-full rounded-lg border border-white/10 bg-slate-900 px-3 py-2 text-sm text-slate-100 focus:border-purple-400/50 focus:outline-none"
                />
                {confirmPassword && password !== confirmPassword && <p className="mt-1 text-[11px] text-red-400">Passwords do not match.</p>}
              </div>

              <PasswordChecklist password={password} />

              {error && <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-300">{error}</div>}

              <button
                type="submit"
                disabled={loading || otpCode.length !== 6 || !password || !confirmPassword}
                className="w-full rounded-lg bg-purple-600 px-4 py-2.5 text-sm font-medium text-white transition-colors hover:bg-purple-500 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {loading ? 'Resetting...' : 'Reset password'}
              </button>
              <button type="button" onClick={() => switchMode('forgot')} className="w-full text-center text-xs text-slate-500 transition-colors hover:text-slate-300">
                Back
              </button>
            </form>
          )
        )}
      </div>
    </div>
  )
}
