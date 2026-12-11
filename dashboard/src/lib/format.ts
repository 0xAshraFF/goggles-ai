/** Scan timings come back as whole milliseconds, so a fast scan reports 0. */
export function formatMs(ms: number): string {
  if (ms < 1) return '<1 ms'
  if (ms < 1000) return `${Math.round(ms)} ms`
  return `${(ms / 1000).toFixed(ms < 10_000 ? 2 : 1)} s`
}

export function plural(n: number, one: string, many = `${one}s`): string {
  return `${n} ${n === 1 ? one : many}`
}

/** "css_hidden_text" -> "CSS hidden text" */
export function humanizeType(type: string): string {
  const words = type.replace(/_/g, ' ')
  return words
    .replace(/\b(css|html|aria|exif|xmp|lsb|url)\b/gi, m => m.toUpperCase())
    .replace(/^./, c => c.toUpperCase())
}

const DATE_TIME = new Intl.DateTimeFormat(undefined, {
  month: 'short',
  day: 'numeric',
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
})

export function formatTimestamp(seconds: number): string {
  return DATE_TIME.format(new Date(seconds * 1000))
}

export function errorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e)
}
