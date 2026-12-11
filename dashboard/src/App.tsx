import { useEffect, useState } from 'react'
import { isApiUp } from './api'
import { Logo } from './components/Logo'
import { AboutView } from './views/AboutView'
import { HistoryView } from './views/HistoryView'
import { ScanView } from './views/ScanView'
import { StatsView } from './views/StatsView'

type Tab = 'inspect' | 'history' | 'metrics' | 'about'

const TABS: { id: Tab; label: string }[] = [
  { id: 'inspect', label: 'Inspect' },
  { id: 'history', label: 'History' },
  { id: 'metrics', label: 'Metrics' },
  { id: 'about', label: 'About' },
]

function tabFromHash(): Tab {
  const id = window.location.hash.slice(1)
  return TABS.some(t => t.id === id) ? (id as Tab) : 'inspect'
}

export default function App() {
  const [tab, setTab] = useState<Tab>(tabFromHash)
  const [apiUp, setApiUp] = useState<boolean | null>(null)

  useEffect(() => {
    const onHash = () => setTab(tabFromHash())
    window.addEventListener('hashchange', onHash)
    return () => window.removeEventListener('hashchange', onHash)
  }, [])

  useEffect(() => {
    let live = true
    const check = () => {
      void isApiUp().then(up => {
        if (live) setApiUp(up)
      })
    }
    check()
    const timer = window.setInterval(check, 10_000)
    return () => {
      live = false
      window.clearInterval(timer)
    }
  }, [])

  return (
    <div className="flex min-h-screen flex-col">
      <header className="sticky top-0 z-10 border-b border-line bg-canvas/85 backdrop-blur-md">
        <div className="mx-auto flex h-14 w-full max-w-6xl items-center gap-8 px-5 sm:px-8">
          <a href="#inspect" className="flex shrink-0 items-center gap-2.5 text-zinc-50">
            <Logo />
            <span className="font-mono text-sm font-medium tracking-tight">goggles-ai</span>
          </a>

          <nav aria-label="Sections" className="flex h-full gap-1 overflow-x-auto overflow-y-hidden [scrollbar-width:none]">
            {TABS.map(t => (
              <a
                key={t.id}
                href={`#${t.id}`}
                aria-current={tab === t.id ? 'page' : undefined}
                className={`relative flex items-center px-3 text-[13px] font-medium whitespace-nowrap transition-colors ${
                  tab === t.id ? 'text-zinc-50' : 'text-zinc-500 hover:text-zinc-200'
                }`}
              >
                {t.label}
                {tab === t.id && <span className="absolute inset-x-3 bottom-0 h-px bg-zinc-100" />}
              </a>
            ))}
          </nav>

          <div className="ml-auto hidden shrink-0 items-center gap-2 font-mono text-[11px] text-zinc-500 sm:flex" aria-live="polite">
            <span
              className={`h-1.5 w-1.5 rounded-full ${
                apiUp === null ? 'bg-zinc-600' : apiUp ? 'bg-emerald-400' : 'bg-red-400'
              }`}
            />
            {apiUp === null ? 'Checking API' : apiUp ? 'API connected' : 'API offline'}
          </div>
        </div>
      </header>

      <main className="mx-auto w-full max-w-6xl flex-1 px-5 py-10 sm:px-8">
        {tab === 'inspect' && <ScanView />}
        {tab === 'history' && <HistoryView />}
        {tab === 'metrics' && <StatsView />}
        {tab === 'about' && <AboutView />}
      </main>

      <footer className="border-t border-line">
        <div className="mx-auto flex w-full max-w-6xl flex-wrap items-center justify-between gap-2 px-5 py-4 font-mono text-[11px] text-zinc-600 sm:px-8">
          <span>Local demo. History is kept in memory only.</span>
          <span>Does not detect visible prompt injection.</span>
        </div>
      </footer>
    </div>
  )
}
