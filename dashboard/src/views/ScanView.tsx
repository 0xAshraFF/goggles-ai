import { ArrowRight, FileText, Link2, Loader2, Upload, X } from 'lucide-react'
import { useRef, useState, type KeyboardEvent } from 'react'
import { scanContent, scanFile, scanUrl } from '../api'
import { ResultView } from '../components/ResultView'
import { Segmented } from '../components/Segmented'
import { errorMessage } from '../lib/format'
import { SAMPLES, type Sample } from '../lib/samples'
import type { Policy, PolicyChoice, ScanResponse } from '../types'

type Mode = 'url' | 'content' | 'file'

const MODES: { value: Mode; label: React.ReactNode }[] = [
  { value: 'url', label: <><Link2 size={13} /> URL</> },
  { value: 'content', label: <><FileText size={13} /> Paste</> },
  { value: 'file', label: <><Upload size={13} /> File</> },
]

const CHOICES: { value: PolicyChoice; label: string }[] = [
  { value: 'sanitize', label: 'Sanitize' },
  { value: 'block', label: 'Block' },
]

const CONTENT_TYPES = [
  { value: 'text/html', label: 'HTML' },
  { value: 'text/plain', label: 'Plain text' },
  { value: 'image/png', label: 'PNG (base64)' },
  { value: 'image/jpeg', label: 'JPEG (base64)' },
]

const DEFAULT_POLICY: Policy = { on_structural_hiding: 'sanitize', on_text_obfuscation: 'block' }

export function ScanView() {
  const [mode, setMode] = useState<Mode>('content')
  const [url, setUrl] = useState('')
  const [content, setContent] = useState('')
  const [contentType, setContentType] = useState('text/html')
  const [file, setFile] = useState<File | null>(null)
  const [sampleId, setSampleId] = useState<string | null>(null)
  const [policy, setPolicy] = useState<Policy>(DEFAULT_POLICY)
  const [deep, setDeep] = useState(false)
  const [loading, setLoading] = useState(false)
  const [result, setResult] = useState<ScanResponse | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [dragging, setDragging] = useState(false)

  const fileInput = useRef<HTMLInputElement>(null)
  const resultRef = useRef<HTMLDivElement>(null)

  const ready =
    !loading &&
    (mode === 'url' ? url.trim() !== '' : mode === 'content' ? content.trim() !== '' : file !== null)

  const applySample = (sample: Sample) => {
    setMode('content')
    setContentType(sample.contentType)
    setContent(sample.input)
    setSampleId(sample.id)
    setResult(null)
    setError(null)
  }

  const run = async () => {
    if (!ready) return
    setLoading(true)
    setError(null)
    try {
      let res: ScanResponse
      if (mode === 'url') res = await scanUrl(url.trim(), policy, deep)
      else if (mode === 'content') res = await scanContent(content, contentType, policy, deep)
      else res = await scanFile(file as File, policy, deep)
      setResult(res)
      requestAnimationFrame(() =>
        resultRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' }),
      )
    } catch (e) {
      setResult(null)
      setError(errorMessage(e))
    } finally {
      setLoading(false)
    }
  }

  const onKeyDown = (e: KeyboardEvent) => {
    if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) {
      e.preventDefault()
      void run()
    } else if (e.key === 'Enter' && mode === 'url' && e.target instanceof HTMLInputElement && e.target.type === 'url') {
      e.preventDefault()
      void run()
    }
  }

  const activeSample = SAMPLES.find(s => s.id === sampleId)

  return (
    <div className="space-y-8">
      <header className="max-w-2xl">
        <h1 className="text-[28px] leading-tight font-semibold tracking-tight text-zinc-50">
          See what your agent is about to read.
        </h1>
        <p className="mt-2 text-[15px] leading-relaxed text-zinc-400">
          Scan a page, pasted content or a file for instructions a person can&rsquo;t see, then decide
          what reaches the model.
        </p>
      </header>

      <section onKeyDown={onKeyDown} className="overflow-hidden rounded-xl border border-line bg-panel">
        {/* Source */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-line px-4 py-3">
          <Segmented label="Source" value={mode} options={MODES} onChange={setMode} />
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="mr-1 font-mono text-[11px] uppercase tracking-wider text-zinc-500">Samples</span>
            {SAMPLES.map(s => (
              <button
                key={s.id}
                type="button"
                onClick={() => applySample(s)}
                title={s.hint}
                className={`rounded-full border px-2.5 py-1 text-xs transition-colors ${
                  sampleId === s.id && mode === 'content'
                    ? 'border-zinc-300 bg-zinc-100 text-zinc-950'
                    : 'border-line text-zinc-400 hover:border-line-strong hover:text-zinc-100'
                }`}
              >
                {s.label}
              </button>
            ))}
          </div>
        </div>

        {/* Input */}
        <div className="p-4">
          {mode === 'url' && (
            <label className="block">
              <span className="sr-only">URL to scan</span>
              <input
                type="url"
                value={url}
                onChange={e => setUrl(e.target.value)}
                placeholder="https://example.com/page"
                autoComplete="off"
                spellCheck={false}
                className="w-full rounded-lg border border-line bg-canvas px-3.5 py-3 font-mono text-sm text-zinc-100 placeholder-zinc-600 transition-colors focus:border-line-strong focus:outline-none"
              />
              <span className="mt-2 block text-xs text-zinc-500">
                The API fetches the page twice, as a browser and as a bot, to catch cloaking.
              </span>
            </label>
          )}

          {mode === 'content' && (
            <div>
              <div className="mb-2 flex items-center justify-between gap-3">
                <Segmented
                  label="Content type"
                  size="sm"
                  value={contentType}
                  options={CONTENT_TYPES}
                  onChange={setContentType}
                />
                {activeSample && <span className="hidden truncate text-xs text-zinc-500 md:block">{activeSample.hint}</span>}
              </div>
              <textarea
                value={content}
                onChange={e => {
                  setContent(e.target.value)
                  setSampleId(null)
                }}
                placeholder="Paste HTML, text, or a base64-encoded image…"
                rows={11}
                spellCheck={false}
                aria-label="Content to scan"
                className="pane-scroll block w-full resize-y rounded-lg border border-line bg-canvas px-3.5 py-3 font-mono text-[12.5px] leading-[1.7] text-zinc-200 placeholder-zinc-600 transition-colors focus:border-line-strong focus:outline-none"
              />
            </div>
          )}

          {mode === 'file' && (
            <div
              onDragOver={e => {
                e.preventDefault()
                setDragging(true)
              }}
              onDragLeave={() => setDragging(false)}
              onDrop={e => {
                e.preventDefault()
                setDragging(false)
                const f = e.dataTransfer.files[0]
                if (f) setFile(f)
              }}
              className={`flex flex-col items-center justify-center rounded-lg border border-dashed px-6 py-12 text-center transition-colors ${
                dragging ? 'border-zinc-300 bg-white/[0.04]' : 'border-line-strong bg-canvas'
              }`}
            >
              <input
                ref={fileInput}
                type="file"
                className="sr-only"
                aria-label="File to scan"
                onChange={e => setFile(e.target.files?.[0] ?? null)}
              />
              {file ? (
                <div className="flex items-center gap-3">
                  <FileText size={18} className="text-zinc-400" />
                  <span className="font-mono text-sm text-zinc-100">{file.name}</span>
                  <span className="font-mono text-xs text-zinc-500">{(file.size / 1024).toFixed(1)} KB</span>
                  <button
                    type="button"
                    onClick={() => {
                      setFile(null)
                      if (fileInput.current) fileInput.current.value = ''
                    }}
                    aria-label="Remove file"
                    className="rounded p-1 text-zinc-500 hover:bg-white/5 hover:text-zinc-200"
                  >
                    <X size={14} />
                  </button>
                </div>
              ) : (
                <>
                  <Upload size={20} className="text-zinc-500" />
                  <p className="mt-3 text-sm text-zinc-300">
                    Drop a file here, or{' '}
                    <button
                      type="button"
                      onClick={() => fileInput.current?.click()}
                      className="font-medium text-zinc-50 underline decoration-zinc-600 underline-offset-4 hover:decoration-zinc-300"
                    >
                      choose one
                    </button>
                  </p>
                  <p className="mt-1 text-xs text-zinc-500">HTML, text, PNG or JPEG</p>
                </>
              )}
            </div>
          )}
        </div>

        {/* Policy + run */}
        <div className="flex flex-wrap items-end justify-between gap-x-8 gap-y-4 border-t border-line bg-canvas/40 px-4 py-4">
          <div className="flex flex-wrap items-end gap-x-6 gap-y-3">
            <PolicySwitch
              label="Hidden markup"
              hint="CSS-hidden text, comments, attributes, image metadata"
              value={policy.on_structural_hiding}
              onChange={v => setPolicy(p => ({ ...p, on_structural_hiding: v }))}
            />
            <PolicySwitch
              label="Character tricks"
              hint="Zero-width characters, lookalike letters, bidi overrides"
              value={policy.on_text_obfuscation}
              onChange={v => setPolicy(p => ({ ...p, on_text_obfuscation: v }))}
            />
            <p className="max-w-[15rem] pb-1 text-xs leading-snug text-zinc-500">
              Failed fetches and cloaked pages always block.
            </p>
          </div>

          <div className="flex items-center gap-4">
            <label className="flex cursor-pointer items-center gap-2 text-xs text-zinc-400 select-none" title="Tier 3 image analysis. Needs the optional goggles-ai[deep] install.">
              <input
                type="checkbox"
                checked={deep}
                onChange={e => setDeep(e.target.checked)}
                className="h-3.5 w-3.5 accent-zinc-200"
              />
              Deep image analysis
            </label>
            <button
              type="button"
              onClick={() => void run()}
              disabled={!ready}
              className="inline-flex items-center gap-2 rounded-lg bg-zinc-100 px-4 py-2.5 text-sm font-semibold text-zinc-950 transition-colors hover:bg-white disabled:cursor-not-allowed disabled:bg-zinc-800 disabled:text-zinc-500"
            >
              {loading ? <Loader2 size={15} className="animate-spin" /> : null}
              {loading ? 'Scanning' : 'Run scan'}
              {!loading && <ArrowRight size={15} />}
            </button>
          </div>
        </div>
      </section>

      {error && (
        <div role="alert" className="rounded-xl border border-red-400/30 bg-red-400/[0.06] px-5 py-4 text-sm leading-relaxed text-red-200">
          {error}
        </div>
      )}

      <div ref={resultRef} className="scroll-mt-20">
        {result && <ResultView key={result.id} result={result} />}
      </div>
    </div>
  )
}

function PolicySwitch({
  label, hint, value, onChange,
}: {
  label: string
  hint: string
  value: PolicyChoice
  onChange: (v: PolicyChoice) => void
}) {
  return (
    <div title={hint}>
      <p className="mb-1.5 font-mono text-[11px] uppercase tracking-wider text-zinc-500">{label}</p>
      <Segmented label={`${label} policy`} size="sm" value={value} options={CHOICES} onChange={onChange} />
    </div>
  )
}
