import { useState } from 'react'
import { RunPanel } from './components/RunPanel'
import { DockerPanel } from './components/DockerPanel'
import { ReconPanel } from './components/ReconPanel'
import { HistoryPanel } from './components/HistoryPanel'
import { RagPanel } from './components/RagPanel'
import { AllowlistPanel } from './components/AllowlistPanel'
import { ReportsPanel } from './components/ReportsPanel'

const TABS = [
  { key: 'run', label: 'Run' },
  { key: 'docker', label: 'Docker' },
  { key: 'recon', label: 'Recon' },
  { key: 'reports', label: 'Reports' },
  { key: 'history', label: 'History' },
  { key: 'rag', label: 'RAG search' },
  { key: 'allowlist', label: 'Allowlist' },
] as const

type TabKey = (typeof TABS)[number]['key']

function App() {
  const [active, setActive] = useState<TabKey>('run')

  return (
    <div className="min-h-screen bg-[#0b0d12] text-slate-100">
      <header className="border-b border-white/10 px-6 py-4">
        <h1 className="text-xl font-semibold">PenScan</h1>
        <p className="text-sm text-slate-500">
          Dashboard over the existing autonomous pentest agent pipeline — every panel here calls existing agent code as-is.
        </p>
      </header>

      <nav className="flex gap-1 border-b border-white/10 px-6">
        {TABS.map((t) => (
          <button
            key={t.key}
            onClick={() => setActive(t.key)}
            className={`px-4 py-2.5 text-sm font-medium transition ${
              active === t.key
                ? 'border-b-2 border-purple-500 text-purple-300'
                : 'border-b-2 border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            {t.label}
          </button>
        ))}
      </nav>

      {/*
        All panels stay mounted at all times — switching tabs only toggles
        CSS visibility (`hidden`), it never unmounts a panel. Rendering only
        the active one (e.g. `{active === 'run' && <RunPanel />}`) would
        destroy and recreate the component on every tab switch, wiping its
        internal state (a running stream, fetched data, etc.) — exactly the
        "tab switch empties the panel" bug this avoids.
      */}
      <main className="mx-auto max-w-6xl space-y-6 px-6 py-6">
        <div className={active === 'run' ? '' : 'hidden'}>
          <RunPanel />
        </div>
        <div className={active === 'docker' ? '' : 'hidden'}>
          <DockerPanel />
        </div>
        <div className={active === 'recon' ? '' : 'hidden'}>
          <ReconPanel />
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
  )
}

export default App
