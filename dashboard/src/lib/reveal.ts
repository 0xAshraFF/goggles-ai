/**
 * Helpers for the "what your agent reads" pane: make invisible characters
 * visible, and mark the source lines goggles-ai changed or removed.
 */

// Zero-width, bidi-control, filler and tag characters, as inclusive code point
// ranges. Emoji variation selectors are left out: invisible but ordinary.
const INVISIBLE_RANGES: [number, number][] = [
  [0x00ad, 0x00ad],
  [0x034f, 0x034f],
  [0x061c, 0x061c],
  [0x115f, 0x1160],
  [0x17b4, 0x17b5],
  [0x180b, 0x180e],
  [0x200b, 0x200f],
  [0x202a, 0x202e],
  [0x2060, 0x2064],
  [0x2066, 0x206f],
  [0xfeff, 0xfeff],
  [0xe0000, 0xe007f],
]

function isInvisible(ch: string): boolean {
  const cp = ch.codePointAt(0) ?? 0
  if (cp < 0x00ad) return false
  return INVISIBLE_RANGES.some(([lo, hi]) => cp >= lo && cp <= hi)
}

function stripInvisible(text: string): string {
  return Array.from(text).filter(ch => !isInvisible(ch)).join('')
}

const NAMES: Record<number, string> = {
  0x00ad: 'SHY',
  0x061c: 'ALM',
  0x200b: 'ZWSP',
  0x200c: 'ZWNJ',
  0x200d: 'ZWJ',
  0x200e: 'LRM',
  0x200f: 'RLM',
  0x202a: 'LRE',
  0x202b: 'RLE',
  0x202c: 'PDF',
  0x202d: 'LRO',
  0x202e: 'RLO',
  0x2060: 'WJ',
  0x2066: 'LRI',
  0x2067: 'RLI',
  0x2068: 'FSI',
  0x2069: 'PDI',
  0xfeff: 'BOM',
}

const isTag = (cp: number) => cp >= 0xe0000 && cp <= 0xe007f

function codepointName(cp: number): string {
  if (isTag(cp)) return 'TAG'
  return NAMES[cp] ?? `U+${cp.toString(16).toUpperCase().padStart(4, '0')}`
}

export type Segment =
  | { kind: 'text'; text: string }
  | { kind: 'hidden'; label: string; title: string; count: number }

function describeRun(run: string): Segment {
  const cps = Array.from(run, ch => ch.codePointAt(0) ?? 0)
  const title = cps
    .slice(0, 16)
    .map(cp => `U+${cp.toString(16).toUpperCase().padStart(4, '0')}`)
    .join(' ') + (cps.length > 16 ? ' …' : '')

  // Unicode tag characters mirror ASCII, so a run of them spells a message.
  if (cps.every(isTag)) {
    const decoded = cps
      .filter(cp => cp >= 0xe0020 && cp <= 0xe007e)
      .map(cp => String.fromCharCode(cp - 0xe0000))
      .join('')
    if (decoded.trim()) {
      return { kind: 'hidden', label: `TAG “${decoded}”`, title, count: cps.length }
    }
  }

  const names = new Set(cps.map(codepointName))
  const label =
    names.size === 1
      ? `${[...names][0]}${cps.length > 1 ? `×${cps.length}` : ''}`
      : `${cps.length} hidden`
  return { kind: 'hidden', label, title, count: cps.length }
}

/** Split a line into visible text and runs of invisible characters. */
export function segmentLine(line: string): Segment[] {
  const out: Segment[] = []
  let text = ''
  let run = ''
  for (const ch of line) {
    if (isInvisible(ch)) {
      if (text) out.push({ kind: 'text', text })
      text = ''
      run += ch
    } else {
      if (run) out.push(describeRun(run))
      run = ''
      text += ch
    }
  }
  if (run) out.push(describeRun(run))
  if (text) out.push({ kind: 'text', text })
  return out
}

export function countInvisible(text: string): number {
  let n = 0
  for (const ch of text) if (isInvisible(ch)) n++
  return n
}

function normalise(line: string): string {
  return stripInvisible(line).replace(/'/g, '"').replace(/\s+/g, ' ').trim()
}

/**
 * Indexes of the original lines that did not survive sanitizing unchanged,
 * found with a longest-common-subsequence match on normalised lines.
 * Returns null when there is nothing to compare or the input is too large.
 */
export function changedLines(original: string, sanitized: string | null): Set<number> | null {
  if (sanitized === null) return null
  const a = original.split('\n').map(normalise)
  const b = sanitized.split('\n').map(normalise).filter(Boolean)
  const ai = a.map((line, i) => ({ line, i })).filter(x => x.line)
  const n = ai.length
  const m = b.length
  if (n * m > 4_000_000) return null

  // dp[i][j] = LCS length of ai[i:] and b[j:]
  const dp: Uint32Array[] = Array.from({ length: n + 1 }, () => new Uint32Array(m + 1))
  for (let i = n - 1; i >= 0; i--) {
    for (let j = m - 1; j >= 0; j--) {
      dp[i][j] = ai[i].line === b[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1])
    }
  }

  const changed = new Set<number>()
  let i = 0
  let j = 0
  while (i < n) {
    if (j < m && ai[i].line === b[j]) {
      i++
      j++
    } else if (j < m && dp[i][j + 1] > dp[i + 1][j]) {
      j++
    } else {
      changed.add(ai[i].i)
      i++
    }
  }
  return changed
}

/**
 * Wrap untrusted HTML for a sandboxed preview: no scripts, no network,
 * no form posts, no meta-refresh navigation.
 */
export function previewDocument(html: string): string {
  const guard =
    '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; ' +
    'style-src \'unsafe-inline\'; img-src data:; form-action \'none\'; base-uri \'none\'">' +
    '<style>body{font-family:system-ui,sans-serif;margin:16px;color:#18181b;background:#fff;line-height:1.5}</style>'
  const safe = html.replace(/<meta[^>]+http-equiv\s*=\s*["']?refresh[^>]*>/gi, '')
  const head = /<head[^>]*>/i.exec(safe)
  if (head) {
    const at = head.index + head[0].length
    return safe.slice(0, at) + guard + safe.slice(at)
  }
  return guard + safe
}
