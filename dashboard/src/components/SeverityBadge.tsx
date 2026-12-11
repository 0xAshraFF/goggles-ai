import { SEVERITY_TONE } from '../lib/verdict'
import type { Severity } from '../types'

export function SeverityBadge({ severity }: { severity: Severity | string }) {
  const tone = SEVERITY_TONE[severity as Severity] ?? { text: 'text-zinc-300', dot: 'bg-zinc-500' }
  return (
    <span className={`inline-flex items-center gap-1.5 font-mono text-[11px] font-medium uppercase tracking-wider ${tone.text}`}>
      <span className={`h-1.5 w-1.5 rounded-full ${tone.dot}`} />
      {severity}
    </span>
  )
}
