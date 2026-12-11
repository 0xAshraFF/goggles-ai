import type { Action, HistoryPage, Policy, ScanResponse, Stats } from './types'

const BASE = '' // proxied by the Vite dev server

export const API_DOWN_MESSAGE =
  "Can't reach the goggles-ai API on port 8000. Start it with: uvicorn goggles_ai.api_server:app --port 8000"

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response
  try {
    res = await fetch(`${BASE}${path}`, init)
  } catch {
    throw new Error(API_DOWN_MESSAGE)
  }
  if (res.ok) return res.json() as Promise<T>

  const body = await res.text()
  // The dev proxy answers with an empty 5xx when the API process is not running.
  if (res.status >= 500 && !body.trim()) throw new Error(API_DOWN_MESSAGE)
  let detail = body
  try {
    const parsed: unknown = JSON.parse(body)
    if (parsed && typeof parsed === 'object' && 'detail' in parsed) {
      const d = (parsed as { detail: unknown }).detail
      detail = typeof d === 'string' ? d : JSON.stringify(d)
    }
  } catch {
    // not JSON; show the raw text
  }
  throw new Error(detail || `Request failed (${res.status})`)
}

function postJson<T>(path: string, body: unknown): Promise<T> {
  return request<T>(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
}

export function scanUrl(url: string, policy: Policy, deep = false): Promise<ScanResponse> {
  return postJson('/scan/url', { url, deep, policy })
}

export function scanContent(
  content: string,
  contentType: string,
  policy: Policy,
  deep = false,
): Promise<ScanResponse> {
  return postJson('/scan/content', { content, content_type: contentType, deep, policy })
}

export function scanFile(file: File, policy: Policy, deep = false): Promise<ScanResponse> {
  const form = new FormData()
  form.append('file', file)
  form.append('deep', String(deep))
  form.append('on_structural_hiding', policy.on_structural_hiding)
  form.append('on_text_obfuscation', policy.on_text_obfuscation)
  return request('/scan/file', { method: 'POST', body: form })
}

export function getHistory(page = 1, pageSize = 20, action?: Action): Promise<HistoryPage> {
  const params = new URLSearchParams({ page: String(page), page_size: String(pageSize) })
  if (action !== undefined) params.set('action', action)
  return request(`/history?${params}`)
}

export function getHistoryItem(id: string): Promise<ScanResponse> {
  return request(`/history/${id}`)
}

export async function clearHistory(): Promise<void> {
  await request('/history', { method: 'DELETE' })
}

export function getStats(): Promise<Stats> {
  return request('/stats')
}

export async function isApiUp(): Promise<boolean> {
  try {
    const res = await fetch(`${BASE}/health`)
    return res.ok
  } catch {
    return false
  }
}
