import { useEffect, useState } from 'react'
import { activateKillSwitch, checkSession, getToken, logout, onUnauthorized } from './lib/api'
import { RunPanel } from './components/RunPanel'
import { DockerPanel } from './components/DockerPanel'
import { ReconPanel } from './components/ReconPanel'
import { HistoryPanel } from './components/HistoryPanel'
import { RagPanel } from './components/RagPanel'
import { AllowlistPanel } from './components/AllowlistPanel'
import { ReportsPanel } from './components/ReportsPanel'
import { GraphPanel } from './components/GraphPanel'
import { OverviewPanel } from './components/OverviewPanel'
import { EngagementsPanel } from './components/EngagementsPanel'
import { DeployPanel } from './components/DeployPanel'
import { LoginPage } from './components/LoginPage'
import {
  LayoutIcon, BoltIcon, ContainerIcon, RadarIcon, ShareIcon, FileIcon, ClockIcon, SearchIcon, ShieldIcon, RocketIcon,
} from './components/icons'

const TABS = [
  { key: 'overview', label: 'Overview', icon: LayoutIcon },
  { key: 'run', label: 'Run', icon: BoltIcon },
  { key: 'deploy', label: 'Deploy', icon: RocketIcon },
  { key: 'engagements', label: 'Engagements', icon: ShieldIcon },
  { key: 'docker', label: 'Docker', icon: ContainerIcon },
  { key: 'recon', label: 'Recon', icon: RadarIcon },
  { key: 'graph', label: 'Graph', icon: ShareIcon },
  { key: 'reports', label: 'Reports', icon: FileIcon },
  { key: 'history', label: 'History', icon: ClockIcon },
  { key: 'rag', label: 'RAG search', icon: SearchIcon },
  { key: 'allowlist', label: 'Allowlist', icon: ShieldIcon },
] as const

type TabKey = (typeof TABS)[number]['key']

// FR01-06: "restrict access to all system modules to authenticated users
// only" — nothing below this gate renders until a live session is
// confirmed. 'checking' avoids a flash of the login form while the
// initial /api/auth/me call is still in flight on page load.
function AuthGate({ children }: { children: (username: string) => React.ReactNode }) {
  const [status, setStatus] = useState<'checking' | 'anonymous' | { username: string }>('checking')

  useEffect(() => {
    if (!getToken()) {
      setStatus('anonymous')
      return
    }
    checkSession()
      .then((res) => setStatus({ username: res.username }))
      .catch(() => setStatus('anonymous'))
  }, [])

  useEffect(() => onUnauthorized(() => setStatus('anonymous')), [])

  if (status === 'checking') return null
  if (status === 'anonymous') {
    return <LoginPage onSuccess={() => checkSession().then((res) => setStatus({ username: res.username }))} />
  }
  return <>{children(status.username)}</>
}

function App() {
  return (
    <AuthGate>
      {(username) => <Dashboard username={username} />}
    </AuthGate>
  )
}

function Dashboard({ username }: { username: string }) {
  const [active, setActive] = useState<TabKey>('overview')
  const [sidebarOpen, setSidebarOpen] = useState(false)
  const [killing, setKilling] = useState(false)
  const [killedAt, setKilledAt] = useState<string | null>(null)

  const activeTab = TABS.find((t) => t.key === active)!

  async function handleKillSwitch() {
    if (!window.confirm('Immediately halt ALL active testing operations? This stops every running tool right now.')) {
      return
    }
    setKilling(true)
    try {
      const res = await activateKillSwitch()
      setKilledAt(res.activated_at)
    } catch (e) {
      window.alert(`Kill-switch request failed: ${e instanceof Error ? e.message : String(e)}`)
    } finally {
      setKilling(false)
    }
  }

  async function handleLogout() {
    await logout().catch(() => {})
    window.location.reload()
  }

  return (
    <div className="flex min-h-screen text-slate-100">
      {/* Mobile overlay */}
      {sidebarOpen && (
        <div className="fixed inset-0 z-30 bg-black/60 lg:hidden" onClick={() => setSidebarOpen(false)} />
      )}

      <aside
        className={`fixed inset-y-0 left-0 z-40 w-64 shrink-0 border-r border-white/10 bg-[#0a0b10]/95 backdrop-blur-sm transition-transform lg:static lg:translate-x-0 ${
          sidebarOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="flex items-center gap-2.5 border-b border-white/10 px-5 py-5">
          <span className="flex h-9 w-9 items-center justify-center rounded-xl bg-gradient-to-br from-purple-500 to-sky-500 text-white shadow-[0_0_24px_-6px_var(--accent-glow)]">
            <ShieldIcon className="h-5 w-5" />
          </span>
          <div>
            <div className="text-base font-semibold tracking-tight">PenScan</div>
            <div className="text-[11px] text-slate-500">Autonomous pentest console</div>
          </div>
        </div>

        <nav className="flex flex-col gap-1 p-3">
          {TABS.map((t) => {
            const Icon = t.icon
            const isActive = active === t.key
            return (
              <button
                key={t.key}
                onClick={() => {
                  setActive(t.key)
                  setSidebarOpen(false)
                }}
                className={`group relative flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-all ${
                  isActive
                    ? 'bg-purple-500/10 text-purple-200'
                    : 'text-slate-400 hover:bg-white/5 hover:text-slate-100'
                }`}
              >
                {isActive && <span className="absolute left-0 h-5 w-0.5 rounded-full bg-purple-400" />}
                <Icon className={`h-4.5 w-4.5 ${isActive ? 'text-purple-300' : 'text-slate-500 group-hover:text-slate-300'}`} />
                {t.label}
              </button>
            )
          })}
        </nav>

        <div className="absolute bottom-0 left-0 right-0 border-t border-white/10 p-4 text-[11px] text-slate-500">
          Every panel calls the existing agent pipeline as-is — nothing here invents new findings.
        </div>
      </aside>

      <div className="flex min-h-screen flex-1 flex-col lg:ml-0">
        <header className="sticky top-0 z-20 flex items-center gap-3 border-b border-white/10 bg-[#0b0d12]/80 px-4 py-3.5 backdrop-blur-md sm:px-6">
          <button
            onClick={() => setSidebarOpen(true)}
            className="rounded-lg p-2 text-slate-400 hover:bg-white/5 lg:hidden"
            aria-label="open menu"
          >
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.8} className="h-5 w-5">
              <path strokeLinecap="round" d="M4 6h16M4 12h16M4 18h16" />
            </svg>
          </button>
          <activeTab.icon className="h-4.5 w-4.5 text-purple-300" />
          <h1 className="text-sm font-semibold text-slate-100 sm:text-base">{activeTab.label}</h1>

          {/* FR01-07/FR06-09: always visible, on every tab — not tucked
             inside one panel — since halting a run has to be reachable
             no matter what the operator happens to be looking at. */}
          <div className="ml-auto flex items-center gap-2">
            {killedAt && (
              <span className="hidden text-xs text-red-300 sm:inline">
                Kill-switch activated {new Date(killedAt).toLocaleTimeString()}
              </span>
            )}
            <button
              onClick={handleKillSwitch}
              disabled={killing}
              className="flex items-center gap-1.5 rounded-lg border border-red-500/40 bg-red-600/20 px-3 py-1.5 text-xs font-semibold text-red-300 transition-colors hover:bg-red-600/30 disabled:opacity-50"
              title="Immediately halt all active testing operations"
            >
              <span className="h-1.5 w-1.5 rounded-full bg-red-400" />
              {killing ? 'Halting...' : 'Kill Switch'}
            </button>
            <span className="hidden text-xs text-slate-500 sm:inline">{username}</span>
            <button
              onClick={handleLogout}
              className="rounded-lg border border-white/10 bg-white/5 px-3 py-1.5 text-xs font-medium text-slate-300 transition-colors hover:bg-white/10"
              title="Log out"
            >
              Log out
            </button>
          </div>
        </header>

        {/*
          All panels stay mounted at all times — switching tabs only toggles
          CSS visibility (`hidden`), it never unmounts a panel. Rendering only
          the active one would destroy and recreate the component on every
          tab switch, wiping its internal state (a running stream, fetched
          data, etc.) — exactly the "tab switch empties the panel" bug this
          avoids.
        */}
        <main className="mx-auto w-full max-w-6xl flex-1 space-y-6 px-4 py-6 sm:px-6">
          <div className={active === 'overview' ? '' : 'hidden'}>
            <OverviewPanel onNavigateRun={() => setActive('run')} />
          </div>
          <div className={active === 'run' ? '' : 'hidden'}>
            <RunPanel />
          </div>
          <div className={active === 'deploy' ? '' : 'hidden'}>
            <DeployPanel />
          </div>
          <div className={active === 'engagements' ? '' : 'hidden'}>
            <EngagementsPanel />
          </div>
          <div className={active === 'docker' ? '' : 'hidden'}>
            <DockerPanel />
          </div>
          <div className={active === 'recon' ? '' : 'hidden'}>
            <ReconPanel />
          </div>
          <div className={active === 'graph' ? '' : 'hidden'}>
            <GraphPanel />
          </div>
          <div className={active === 'reports' ? '' : 'hidden'}>
            <ReportsPanel />
          </div>
          <div className={active === 'history' ? '' : 'hidden'}>
            <HistoryPanel />
          </div>
          <div className={active === 'rag' ? '' : 'hidden'}>
            <RagPanel />
          </div>
          <div className={active === 'allowlist' ? '' : 'hidden'}>
            <AllowlistPanel />
          </div>
        </main>
      </div>
    </div>
  )
}

export default App
