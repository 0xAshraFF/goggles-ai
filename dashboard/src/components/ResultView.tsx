import { Ban, Bot, Eye, PackageCheck } from 'lucide-react'
import { useMemo, type ReactNode } from 'react'
import { formatMs, plural } from '../lib/format'
import { changedLines, countInvisible, previewDocument, segmentLine } from '../lib/reveal'
import { TONE, verdictSentence } from '../lib/verdict'
import type { ScanResponse } from '../types'
import { CopyButton } from './CopyButton'
import { SeverityBadge } from './SeverityBadge'
import { ThreatCard } from './ThreatCard'

/** The full reading of one scan: verdict, the two views of the input, findings, output. */
export function ResultView({ result, stacked = false }: { result: ScanResponse; stacked?: boolean }) {
  return (
    <div className="animate-rise space-y-5">
      <Verdict result={result} />
      {result.original_content !== null && <Comparison result={result} stacked={stacked} />}
      {result.threats.length > 0 && (
        <Section title="Findings" count={result.threats.length}>
          <ol>
            {result.threats.map((t, i) => (
              <ThreatCard key={`${t.type}-${i}`} threat={t} index={i} />
            ))}
          </ol>
        </Section>
      )}
      <Output result={result} />
    </div>
  )
}

function Verdict({ result }: { result: ScanResponse }) {
  const tone = TONE[result.action]
  return (
    <section className={`relative overflow-hidden rounded-xl border ${tone.border} ${tone.tint}`}>
      <span className={`absolute inset-y-0 left-0 w-1 ${tone.bar}`} />
      <div className="flex flex-wrap items-end justify-between gap-x-10 gap-y-5 py-5 pl-7 pr-6">
        <div className="min-w-0 max-w-2xl">
          <p className="font-mono text-[11px] uppercase tracking-[0.18em] text-zinc-500">Verdict</p>
          <p className={`mt-1 text-4xl font-semibold tracking-tight ${tone.text}`}>{tone.label}</p>
          <p className="mt-2 text-sm leading-relaxed text-zinc-300">{verdictSentence(result)}</p>
        </div>
        <dl className="grid shrink-0 grid-cols-2 gap-x-8 gap-y-4 sm:flex">
          <Stat label="Findings" value={String(result.threat_count)} />
          <Stat
            label="Severity"
            value={result.max_severity ? <SeverityBadge severity={result.max_severity} /> : '—'}
          />
          <Stat label="Confidence" value={`${Math.round(result.confidence * 100)}%`} />
          <Stat label="Scan time" value={formatMs(result.scan_time_ms)} />
        </dl>
      </div>
    </section>
  )
}

function Stat({ label, value }: { label: string; value: ReactNode }) {
  return (
    <div>
      <dt className="font-mono text-[11px] uppercase tracking-wider text-zinc-500">{label}</dt>
      <dd className="mt-1 flex h-6 items-center text-base font-medium tabular-nums text-zinc-100">{value}</dd>
    </div>
  )
}

function Comparison({ result, stacked }: { result: ScanResponse; stacked: boolean }) {
  const original = result.original_content ?? ''
  const isHtml = (result.content_type ?? '').includes('html')

  const { lines, changed, invisible } = useMemo(() => {
    const changedSet = changedLines(original, result.sanitized_content)
    return {
      lines: original.split('\n'),
      changed: changedSet ?? new Set<number>(),
      invisible: countInvisible(original),
    }
  }, [original, result.sanitized_content])

  const notes: string[] = []
  if (changed.size > 0) notes.push(`${plural(changed.size, 'line')} changed or removed`)
  if (invisible > 0) notes.push(plural(invisible, 'invisible character'))

  return (
    <div className={`grid gap-5 ${stacked ? '' : 'lg:grid-cols-2'}`}>
      <Pane icon={<Eye size={14} />} title="What a person sees" note={isHtml ? 'Rendered, scripts off' : 'As displayed'}>
        {isHtml ? (
          <iframe
            title="Rendered preview of the scanned content"
            sandbox=""
            srcDoc={previewDocument(original)}
            className="h-80 w-full bg-white"
          />
        ) : (
          <div className="pane-scroll max-h-80 min-h-24 flex-1 overflow-auto bg-white p-4 text-sm leading-relaxed whitespace-pre-wrap text-zinc-900">
            {original}
          </div>
        )}
      </Pane>

      <Pane
        icon={<Bot size={14} />}
        title="What your agent reads"
        note={notes.length > 0 ? notes.join(' · ') : 'Nothing hidden'}
        alert={notes.length > 0}
      >
        <div className={`pane-scroll overflow-auto py-3 font-mono text-[12px] leading-[1.7] ${isHtml ? 'h-80' : 'max-h-80 min-h-24'}`}>
          {lines.map((line, i) => {
            const flagged = changed.has(i)
            return (
              <div key={i} className={`flex ${flagged ? 'bg-red-400/[0.09]' : ''}`}>
                <span className={`w-11 shrink-0 select-none border-r-2 pr-3 text-right tabular-nums ${flagged ? 'border-red-400 text-red-300/70' : 'border-transparent text-zinc-600'}`}>
                  {i + 1}
                </span>
                <span className={`min-w-0 flex-1 whitespace-pre-wrap break-words px-3 ${flagged ? 'text-red-100' : 'text-zinc-300'}`}>
                  {segmentLine(line).map((seg, k) =>
                    seg.kind === 'text' ? (
                      seg.text
                    ) : (
                      <span
                        key={k}
                        title={seg.title}
                        className="mx-0.5 rounded border border-red-400/40 bg-red-400/15 px-1 py-px text-[10px] font-medium text-red-200"
                      >
                        {seg.label}
                      </span>
                    ),
                  )}
                  {line === '' && ' '}
                </span>
              </div>
            )
          })}
        </div>
      </Pane>
    </div>
  )
}

function Pane({
  icon, title, note, alert = false, children,
}: {
  icon: ReactNode
  title: string
  note: string
  alert?: boolean
  children: ReactNode
}) {
  return (
    <section className="flex flex-col overflow-hidden rounded-xl border border-line bg-panel">
      <header className="flex items-center justify-between gap-3 border-b border-line px-4 py-2.5">
        <h3 className="flex shrink-0 items-center gap-2 text-[13px] font-medium text-zinc-200">
          <span className="text-zinc-500">{icon}</span>
          {title}
        </h3>
        <span className={`min-w-0 truncate font-mono text-[11px] ${alert ? 'text-red-300' : 'text-zinc-500'}`}>{note}</span>
      </header>
      {children}
    </section>
  )
}

function Section({ title, count, action, children }: { title: string; count?: number; action?: ReactNode; children: ReactNode }) {
  return (
    <section className="overflow-hidden rounded-xl border border-line bg-panel">
      <header className="flex items-center justify-between gap-3 border-b border-line px-5 py-3">
        <h3 className="flex items-baseline gap-2 text-[13px] font-medium text-zinc-200">
          {title}
          {count !== undefined && <span className="font-mono text-xs text-zinc-500">{count}</span>}
        </h3>
        {action}
      </header>
      {children}
    </section>
  )
}

function Output({ result }: { result: ScanResponse }) {
  const clean = result.sanitized_content

  if (result.action === 'block') {
    return (
      <Section title="Passed to your agent">
        <div className="hatch flex items-center gap-3 px-5 py-6 text-sm text-red-200">
          <Ban size={16} className="shrink-0" />
          Nothing. This input is blocked.
        </div>
        {clean && (
          <details className="border-t border-line">
            <summary className="cursor-pointer px-5 py-3 text-xs text-zinc-500 hover:text-zinc-300">
              Show the sanitized version anyway ({clean.length.toLocaleString()} characters)
            </summary>
            <pre className="pane-scroll max-h-72 overflow-auto px-5 pb-4 font-mono text-[12px] leading-[1.7] whitespace-pre-wrap text-zinc-400">
              {clean}
            </pre>
          </details>
        )}
      </Section>
    )
  }

  if (result.action === 'allow') {
    return (
      <Section title="Passed to your agent">
        <div className="flex items-center gap-3 px-5 py-6 text-sm text-zinc-300">
          <PackageCheck size={16} className="shrink-0 text-emerald-400" />
          The original, unchanged.
        </div>
      </Section>
    )
  }

  return (
    <Section
      title="Passed to your agent"
      count={clean ? clean.length : undefined}
      action={clean ? <CopyButton text={clean} label="Copy clean output" /> : undefined}
    >
      <pre className="pane-scroll max-h-96 overflow-auto px-5 py-4 font-mono text-[12px] leading-[1.7] whitespace-pre-wrap text-zinc-300">
        {clean}
      </pre>
    </Section>
  )
}
