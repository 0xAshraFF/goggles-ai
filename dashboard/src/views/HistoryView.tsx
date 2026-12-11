import { ChevronLeft, ChevronRight, RefreshCw, Trash2 } from 'lucide-react'
import { useEffect, useState } from 'react'
import { clearHistory, getHistory, getHistoryItem } from '../api'
import { ResultView } from '../components/ResultView'
import { Segmented } from '../components/Segmented'
import { errorMessage, formatTimestamp, plural } from '../lib/format'
import { TONE } from '../lib/verdict'
import type { Action, HistoryItem, ScanResponse } from '../types'

type Filter = 'all' | Action

const FILTERS: { value: Filter; label: string }[] = [
  { value: 'all', label: 'All' },
  { value: 'allow', label: 'Allow' },
  { value: 'sanitize', label: 'Sanitize' },
  { value: 'block', label: 'Block' },
]

const PAGE_SIZE = 12

export function HistoryView() {
  const [items, setItems] = useState<HistoryItem[]>([])
  const [total, setTotal] = useState(0)
  const [page, setPage] = useState(1)
  const [filter, setFilter] = useState<Filter>('all')
  const [nonce, setNonce] = useState(0)
  const [loaded, setLoaded] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [detail, setDetail] = useState<ScanResponse | null>(null)
  const [confirming, setConfirming] = useState(false)

  useEffect(() => {
    let live = true
    getHistory(page, PAGE_SIZE, filter === 'all' ? undefined : filter)
      .then(data => {
        if (!live) return
        setItems(data.items)
        setTotal(data.total)
        setError(null)
        setLoaded(true)
        // Keep the selection if it is still listed; otherwise open the newest scan.
        setSelectedId(cur =>
          cur && data.items.some(i => i.id === cur) ? cur : data.items[0]?.id ?? null,
        )
      })
      .catch((e: unknown) => {
        if (!live) return
        setItems([])
        setTotal(0)
        setError(errorMessage(e))
        setLoaded(true)
      })
    return () => {
      live = false
    }
  }, [page, filter, nonce])

  useEffect(() => {
    if (!selectedId) return
    let live = true
    getHistoryItem(selectedId)
      .then(data => {
        if (live) setDetail(data)
      })
      .catch(() => {
        if (live) setDetail(null)
      })
    return () => {
      live = false
    }
  }, [selectedId])

  useEffect(() => {
    if (!confirming) return
    const t = window.setTimeout(() => setConfirming(false), 3000)
    return () => window.clearTimeout(t)
  }, [confirming])

  const handleClear = async () => {
    if (!confirming) {
      setConfirming(true)
      return
    }
    setConfirming(false)
    try {
      await clearHistory()
    } catch (e) {
      setError(errorMessage(e))
      return
    }
    setItems([])
    setTotal(0)
    setSelectedId(null)
    setDetail(null)
  }

  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE))
  const shown = selectedId && detail?.id === selectedId ? detail : null

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-[28px] leading-tight font-semibold tracking-tight text-zinc-50">History</h1>
          <p className="mt-2 text-[15px] text-zinc-400">
            {plural(total, 'scan')} in memory. The API keeps the last 500 and forgets them on restart.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Segmented
            label="Filter by verdict"
            size="sm"
            value={filter}
            options={FILTERS}
            onChange={f => {
              setFilter(f)
              setPage(1)
            }}
          />
          <button
            type="button"
            onClick={() => setNonce(n => n + 1)}
            aria-label="Refresh"
            className="rounded-lg border border-line p-2 text-zinc-400 transition-colors hover:border-line-strong hover:text-zinc-100"
          >
            <RefreshCw size={14} />
          </button>
          <button
            type="button"
            onClick={() => void handleClear()}
            disabled={total === 0}
            className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-40 ${
              confirming
                ? 'border-red-400/50 bg-red-400/10 text-red-200'
                : 'border-line text-zinc-400 hover:border-line-strong hover:text-zinc-100'
            }`}
          >
            <Trash2 size={13} />
            {confirming ? 'Click again to clear' : 'Clear'}
          </button>
        </div>
      </header>

      {error && (
        <div role="alert" className="rounded-xl border border-red-400/30 bg-red-400/[0.06] px-5 py-4 text-sm text-red-200">
          {error}
        </div>
      )}

      {loaded && !error && items.length === 0 && (
        <div className="rounded-xl border border-dashed border-line-strong px-6 py-16 text-center">
          <p className="text-sm text-zinc-300">
            {filter === 'all' ? 'No scans yet.' : `No scans with the verdict “${filter}”.`}
          </p>
          <p className="mt-1 text-sm text-zinc-500">Run one from the Inspect tab and it will appear here.</p>
        </div>
      )}

      {items.length > 0 && (
        <div className="grid items-start gap-6 lg:grid-cols-[21rem_minmax(0,1fr)]">
          <div className="lg:sticky lg:top-20">
            <ul className="overflow-hidden rounded-xl border border-line bg-panel">
              {items.map(item => {
                const tone = TONE[item.action]
                const active = item.id === selectedId
                return (
                  <li key={item.id} className="border-b border-line last:border-b-0">
                    <button
                      type="button"
                      onClick={() => setSelectedId(item.id)}
                      aria-current={active}
                      className={`relative block w-full px-4 py-3 text-left transition-colors ${
                        active ? 'bg-white/[0.05]' : 'hover:bg-white/[0.025]'
                      }`}
                    >
                      {active && <span className={`absolute inset-y-0 left-0 w-0.5 ${tone.bar}`} />}
                      <span className="flex items-center justify-between gap-3">
                        <span className={`flex items-center gap-2 text-[13px] font-medium ${tone.text}`}>
                          <span className={`h-1.5 w-1.5 rounded-full ${tone.dot}`} />
                          {tone.label}
                        </span>
                        <span className="font-mono text-[11px] text-zinc-500">
                          {formatTimestamp(item.timestamp)}
                        </span>
                      </span>
                      <span className="mt-1 block truncate font-mono text-xs text-zinc-300">
                        {item.source_hint}
                      </span>
                      <span className="mt-0.5 block text-xs text-zinc-500">
                        {item.source} · {plural(item.threat_count, 'finding')}
                      </span>
                    </button>
                  </li>
                )
              })}
            </ul>

            {totalPages > 1 && (
              <div className="mt-3 flex items-center justify-between text-xs text-zinc-500">
                <button
                  type="button"
                  onClick={() => setPage(p => Math.max(1, p - 1))}
                  disabled={page === 1}
                  className="inline-flex items-center gap-1 rounded-md px-2 py-1 hover:text-zinc-200 disabled:opacity-40 disabled:hover:text-zinc-500"
                >
                  <ChevronLeft size={13} /> Newer
                </button>
                <span className="font-mono">
                  {page} / {totalPages}
                </span>
                <button
                  type="button"
                  onClick={() => setPage(p => Math.min(totalPages, p + 1))}
                  disabled={page === totalPages}
                  className="inline-flex items-center gap-1 rounded-md px-2 py-1 hover:text-zinc-200 disabled:opacity-40 disabled:hover:text-zinc-500"
                >
                  Older <ChevronRight size={13} />
                </button>
              </div>
            )}
          </div>

          <div className="min-w-0">
            {shown ? (
              <ResultView key={shown.id} result={shown} stacked />
            ) : (
              <div className="rounded-xl border border-line bg-panel px-6 py-16 text-center text-sm text-zinc-500">
                Loading scan…
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  )
}
