import type { Action, ScanResponse, Severity } from '../types'
import { plural } from './format'

interface Tone {
  label: string
  text: string
  dot: string
  bar: string
  border: string
  tint: string
}

/** Colour is reserved for these three verdicts and for severity. */
export const TONE: Record<Action, Tone> = {
  allow: {
    label: 'Allow',
    text: 'text-emerald-300',
    dot: 'bg-emerald-400',
    bar: 'bg-emerald-400',
    border: 'border-emerald-400/25',
    tint: 'bg-emerald-400/[0.05]',
  },
  sanitize: {
    label: 'Sanitize',
    text: 'text-amber-300',
    dot: 'bg-amber-400',
    bar: 'bg-amber-400',
    border: 'border-amber-400/25',
    tint: 'bg-amber-400/[0.05]',
  },
  block: {
    label: 'Block',
    text: 'text-red-300',
    dot: 'bg-red-400',
    bar: 'bg-red-400',
    border: 'border-red-400/30',
    tint: 'bg-red-400/[0.06]',
  },
}

export const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low']

export const SEVERITY_TONE: Record<Severity, { text: string; dot: string; bar: string }> = {
  critical: { text: 'text-red-300', dot: 'bg-red-400', bar: 'bg-red-400' },
  high: { text: 'text-orange-300', dot: 'bg-orange-400', bar: 'bg-orange-400' },
  medium: { text: 'text-yellow-200', dot: 'bg-yellow-300', bar: 'bg-yellow-300' },
  low: { text: 'text-sky-300', dot: 'bg-sky-400', bar: 'bg-sky-400' },
}

/** One sentence saying what the verdict means for the agent. */
export function verdictSentence(r: ScanResponse): string {
  if (r.action === 'allow') {
    return 'Nothing hidden was found. The visible text was not checked for prompt injection.'
  }
  if (r.action === 'sanitize') {
    return `${plural(r.threat_count, 'hidden payload')} found and removed. Pass the clean version to your agent, not the original.`
  }
  if (r.threats.some(t => t.type === 'fetch_failure')) {
    return 'The source could not be fetched, so nothing is passed to your agent.'
  }
  if (r.threats.some(t => t.type === 'dynamic_cloaking')) {
    return 'This page serves bots different content than browsers. Do not pass it to your agent.'
  }
  return `${plural(r.threat_count, 'finding')} under a blocking policy. Do not pass this input to your agent.`
}
