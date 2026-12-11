import { ArrowUpRight, Check, X } from 'lucide-react'
import { CopyButton } from '../components/CopyButton'

const DETECTORS = [
  { name: 'CSS-hidden text', tier: 'Rule', desc: 'display:none, zero opacity, off-screen positioning, clip rectangles and text coloured to match its background.' },
  { name: 'Unicode obfuscation', tier: 'Rule', desc: 'Zero-width characters, Unicode tag characters, bidi overrides and lookalike letters swapped into words.' },
  { name: 'Markup injection', tier: 'Rule', desc: 'Instructions in HTML comments, ARIA, title, alt and data-* attributes, <noscript> blocks and meta tags.' },
  { name: 'Cloaking', tier: 'Rule', desc: 'Fetches a URL as a browser and as a bot, then compares the two responses.' },
  { name: 'Image triage', tier: 'Statistical', desc: 'Checks magic bytes, scans EXIF and XMP metadata for payloads, and runs statistical LSB steganography tests.' },
  { name: 'Deep stego analysis', tier: 'Model', desc: 'Optional neural steganalysis for images. Needs the goggles-ai[deep] install.' },
]

const DOES = [
  'Finds content a model can read but a person cannot see',
  'Strips it and returns the visible content',
  'Returns a decision: allow, sanitize or block',
  'Runs on rules and statistics, with no model download by default',
]

const DOES_NOT = [
  'Detect prompt injection written in plain, visible text',
  'Render pages in a browser, so script-built content is not seen',
  'Read text drawn inside images (no OCR)',
]

const SNIPPETS = [
  {
    title: 'Python',
    code: `from goggles_ai import scan

result = scan(page_html, content_type="text/html")
if result.action == "block":
    raise ValueError("goggles-ai blocked this input")

text = result.sanitized_content or page_html`,
  },
  {
    title: 'Policy',
    code: `from goggles_ai import ScanPolicy, scan_url

policy = ScanPolicy(on_text_obfuscation="sanitize", on_structural_hiding="block")
result = scan_url("https://example.com", policy=policy)`,
  },
  {
    title: 'MCP server',
    code: `python -m goggles_ai.middleware.mcp_server             # stdio
python -m goggles_ai.middleware.mcp_server --port 8765 # HTTP + SSE`,
  },
  {
    title: 'CLI',
    code: `goggles-ai url https://example.com
goggles-ai file ./sample.html`,
  },
]

export function AboutView() {
  return (
    <div className="space-y-12">
      <header className="max-w-2xl">
        <h1 className="text-[28px] leading-tight font-semibold tracking-tight text-zinc-50">
          A sanitizer for the channels people can&rsquo;t see.
        </h1>
        <p className="mt-3 text-[15px] leading-relaxed text-zinc-400">
          People review what they can see. A model ingests everything. goggles-ai is an open-source,
          deterministic scanner that closes that gap before content reaches an agent.
        </p>
        <div className="mt-5 flex flex-wrap gap-2">
          <ExternalLink href="https://github.com/0xAshraFF/goggles-ai">GitHub</ExternalLink>
          <ExternalLink href="/docs">API reference</ExternalLink>
        </div>
      </header>

      <section className="grid gap-6 md:grid-cols-2">
        <Scope title="What it does" items={DOES} icon={<Check size={14} className="text-emerald-400" />} />
        <Scope title="What it does not do" items={DOES_NOT} icon={<X size={14} className="text-red-400" />} />
      </section>

      <section>
        <h2 className="text-lg font-semibold tracking-tight text-zinc-100">Detectors</h2>
        <div className="mt-4 overflow-hidden rounded-xl border border-line bg-panel">
          {DETECTORS.map(d => (
            <div key={d.name} className="grid gap-x-6 gap-y-1 border-b border-line px-5 py-4 last:border-b-0 sm:grid-cols-[13rem_6.5rem_1fr]">
              <p className="text-sm font-medium text-zinc-100">{d.name}</p>
              <p className="font-mono text-[11px] uppercase tracking-wider text-zinc-500 sm:pt-0.5">{d.tier}</p>
              <p className="text-sm leading-relaxed text-zinc-400">{d.desc}</p>
            </div>
          ))}
        </div>
      </section>

      <section>
        <h2 className="text-lg font-semibold tracking-tight text-zinc-100">Use it in an agent</h2>
        <div className="mt-4 grid gap-4 lg:grid-cols-2">
          {SNIPPETS.map(s => (
            <div key={s.title} className="overflow-hidden rounded-xl border border-line bg-panel">
              <div className="flex items-center justify-between border-b border-line px-4 py-2.5">
                <span className="text-[13px] font-medium text-zinc-200">{s.title}</span>
                <CopyButton text={s.code} />
              </div>
              <pre className="pane-scroll overflow-x-auto px-4 py-4 font-mono text-[12px] leading-[1.7] text-zinc-300">{s.code}</pre>
            </div>
          ))}
        </div>
      </section>
    </div>
  )
}

function Scope({ title, items, icon }: { title: string; items: string[]; icon: React.ReactNode }) {
  return (
    <div className="rounded-xl border border-line bg-panel px-5 py-5">
      <h2 className="text-[13px] font-medium text-zinc-200">{title}</h2>
      <ul className="mt-3 space-y-2.5">
        {items.map(item => (
          <li key={item} className="flex gap-3 text-sm leading-relaxed text-zinc-400">
            <span className="mt-1 shrink-0">{icon}</span>
            {item}
          </li>
        ))}
      </ul>
    </div>
  )
}

function ExternalLink({ href, children }: { href: string; children: React.ReactNode }) {
  return (
    <a
      href={href}
      target="_blank"
      rel="noreferrer"
      className="inline-flex items-center gap-1.5 rounded-lg border border-line px-3 py-1.5 text-[13px] font-medium text-zinc-300 transition-colors hover:border-line-strong hover:text-zinc-50"
    >
      {children}
      <ArrowUpRight size={13} className="text-zinc-500" />
    </a>
  )
}
