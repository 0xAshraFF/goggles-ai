import { ChevronRight } from 'lucide-react'
import { useState } from 'react'
import type { Threat } from '../types'
import { SeverityBadge } from './SeverityBadge'

const TIER_NAME: Record<number, string> = { 1: 'Rule', 2: 'Statistical', 3: 'Model' }

export function ThreatCard({ threat, index }: { threat: Threat; index: number }) {
  const [open, setOpen] = useState(false)

  return (
    <li className="border-b border-line last:border-b-0">
      <button
        type="button"
        onClick={() => setOpen(v => !v)}
        aria-expanded={open}
        className="group flex w-full items-start gap-4 px-5 py-4 text-left transition-colors hover:bg-white/[0.025]"
      >
        <span className="mt-0.5 w-5 shrink-0 font-mono text-xs tabular-nums text-zinc-600">
          {String(index + 1).padStart(2, '0')}
        </span>
        <span className="min-w-0 flex-1">
          <span className="flex flex-wrap items-center gap-x-3 gap-y-1">
            <span className="text-sm font-medium text-zinc-100">{threat.label}</span>
            <SeverityBadge severity={threat.severity} />
            <span className="font-mono text-[11px] uppercase tracking-wider text-zinc-500">
              {TIER_NAME[threat.tier] ?? `Tier ${threat.tier}`}
            </span>
          </span>
          <span className="mt-1.5 block max-w-3xl text-sm leading-relaxed text-zinc-400">
            {threat.plain_summary}
          </span>
        </span>
        <ChevronRight
          size={16}
          className={`mt-0.5 shrink-0 text-zinc-600 transition-transform group-hover:text-zinc-300 ${open ? 'rotate-90' : ''}`}
        />
      </button>

      {open && (
        <dl className="grid grid-cols-[6.5rem_1fr] gap-x-4 gap-y-2 px-5 pb-5 pl-14 text-xs">
          <Row label="Technique" value={threat.technique} />
          <Row label="Outcome" value={threat.outcome} />
          {threat.location && <Row label="Location" value={threat.location} mono />}
          <Row label="Type" value={threat.type} mono />
          <Row label="Detail" value={threat.detail} mono />
        </dl>
      )}
    </li>
  )
}

function Row({ label, value, mono = false }: { label: string; value: string; mono?: boolean }) {
  return (
    <>
      <dt className="pt-px font-mono uppercase tracking-wider text-zinc-600">{label}</dt>
      <dd className={`whitespace-pre-wrap break-words text-zinc-300 ${mono ? 'font-mono text-[11.5px] leading-relaxed' : ''}`}>
        {value}
      </dd>
    </>
  )
}
