import { RefreshCw } from 'lucide-react'
import type { ReactNode } from 'react'
import { getStats } from '../api'
import { formatMs, humanizeType } from '../lib/format'
import { useFetch } from '../lib/useFetch'
import { SEVERITY_ORDER, SEVERITY_TONE, TONE } from '../lib/verdict'
import type { Action, Severity } from '../types'

const ACTIONS: Action[] = ['allow', 'sanitize', 'block']

export function StatsView() {
  const { data: stats, error, loading, reload } = useFetch(getStats)

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-[28px] leading-tight font-semibold tracking-tight text-zinc-50">Metrics</h1>
          <p className="mt-2 text-[15px] text-zinc-400">Totals across the scans the API currently holds in memory.</p>
        </div>
        <button
          type="button"
          onClick={reload}
          className="inline-flex items-center gap-1.5 rounded-lg border border-line px-3 py-1.5 text-xs font-medium text-zinc-400 transition-colors hover:border-line-strong hover:text-zinc-100"
        >
          <RefreshCw size={13} /> Refresh
        </button>
      </header>

      {error && (
        <div role="alert" className="rounded-xl border border-red-400/30 bg-red-400/[0.06] px-5 py-4 text-sm text-red-200">
          {error}
        </div>
      )}

      {loading && !stats && <p className="py-16 text-center text-sm text-zinc-500">Loading metrics…</p>}

      {stats && stats.total_scans === 0 && (
        <div className="rounded-xl border border-dashed border-line-strong px-6 py-16 text-center">
          <p className="text-sm text-zinc-300">No scans yet.</p>
          <p className="mt-1 text-sm text-zinc-500">Run one from the Inspect tab and the numbers will fill in.</p>
        </div>
      )}

      {stats && stats.total_scans > 0 && (
        <>
          {/* Headline numbers + decision split */}
          <section className="overflow-hidden rounded-xl border border-line bg-panel">
            <dl className="grid grid-cols-2 divide-line sm:grid-cols-5 sm:divide-x">
              <Kpi label="Scans" value={stats.total_scans.toLocaleString()} />
              {ACTIONS.map(a => (
                <Kpi
                  key={a}
                  label={TONE[a].label}
                  value={stats.action_counts[a].toLocaleString()}
                  sub={`${Math.round((stats.action_counts[a] / stats.total_scans) * 100)}%`}
                  dot={TONE[a].dot}
                />
              ))}
              <Kpi label="Mean scan time" value={formatMs(stats.mean_scan_time_ms)} />
            </dl>
            <div
              className="flex h-1.5 w-full"
              role="img"
              aria-label={ACTIONS.map(a => `${TONE[a].label} ${stats.action_counts[a]}`).join(', ')}
            >
              {ACTIONS.map(a =>
                stats.action_counts[a] > 0 ? (
                  <span key={a} className={TONE[a].bar} style={{ flexGrow: stats.action_counts[a] }} />
                ) : null,
              )}
            </div>
          </section>

          <div className="grid gap-6 lg:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
            <Card title="Findings by type">
              <Bars
                rows={Object.entries(stats.threat_type_counts)
                  .sort((a, b) => b[1] - a[1])
                  .slice(0, 10)
                  .map(([type, count]) => ({ key: type, label: humanizeType(type), count, bar: 'bg-zinc-300' }))}
                empty="No findings recorded."
              />
            </Card>

            <div className="space-y-6">
              <Card title="Findings by severity">
                <Bars
                  rows={SEVERITY_ORDER.filter(s => stats.severity_counts[s]).map((s: Severity) => ({
                    key: s,
                    label: s.charAt(0).toUpperCase() + s.slice(1),
                    count: stats.severity_counts[s],
                    bar: SEVERITY_TONE[s].bar,
                  }))}
                  empty="No findings recorded."
                />
              </Card>
              <Card title="Scans by source">
                <Bars
                  rows={Object.entries(stats.scan_sources)
                    .sort((a, b) => b[1] - a[1])
                    .map(([source, count]) => ({
                      key: source,
                      label: source === 'url' ? 'URL' : source === 'content' ? 'Pasted content' : 'File',
                      count,
                      bar: 'bg-zinc-500',
                    }))}
                  empty="No scans recorded."
                />
              </Card>
            </div>
          </div>
        </>
      )}
    </div>
  )
}

function Kpi({ label, value, sub, dot }: { label: string; value: string; sub?: string; dot?: string }) {
  return (
    <div className="px-5 py-5">
      <dt className="flex items-center gap-2 font-mono text-[11px] uppercase tracking-wider text-zinc-500">
        {dot && <span className={`h-1.5 w-1.5 rounded-full ${dot}`} />}
        {label}
      </dt>
      <dd className="mt-2 flex items-baseline gap-2">
        <span className="text-3xl font-semibold tracking-tight tabular-nums text-zinc-50">{value}</span>
        {sub && <span className="font-mono text-xs text-zinc-500">{sub}</span>}
      </dd>
    </div>
  )
}

function Card({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="rounded-xl border border-line bg-panel">
      <h2 className="border-b border-line px-5 py-3 text-[13px] font-medium text-zinc-200">{title}</h2>
      <div className="px-5 py-4">{children}</div>
    </section>
  )
}

interface BarRow {
  key: string
  label: string
  count: number
  bar: string
}

function Bars({ rows, empty }: { rows: BarRow[]; empty: string }) {
  if (rows.length === 0) return <p className="py-4 text-sm text-zinc-500">{empty}</p>
  const max = Math.max(...rows.map(r => r.count))
  return (
    <ul className="space-y-3">
      {rows.map(r => (
        <li key={r.key}>
          <div className="flex items-baseline justify-between gap-3 text-sm">
            <span className="truncate text-zinc-300">{r.label}</span>
            <span className="font-mono text-xs tabular-nums text-zinc-400">{r.count}</span>
          </div>
          <div className="mt-1.5 h-1.5 overflow-hidden rounded-full bg-white/[0.06]">
            <div className={`h-full rounded-full ${r.bar}`} style={{ width: `${(r.count / max) * 100}%` }} />
          </div>
        </li>
      ))}
    </ul>
  )
}
