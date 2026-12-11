export type Severity = 'critical' | 'high' | 'medium' | 'low'

export interface Threat {
  type: string
  label: string
  severity: Severity
  tier: number
  detail: string
  plain_summary: string
  technique: string
  outcome: string
  location: string | null
}

export type Action = 'allow' | 'sanitize' | 'block'

export type PolicyChoice = 'sanitize' | 'block'

/** The two switches the API accepts. Fetch failures and cloaking always block. */
export interface Policy {
  on_structural_hiding: PolicyChoice
  on_text_obfuscation: PolicyChoice
}

export interface ScanResponse {
  id: string
  timestamp: number
  hidden_content_found: boolean
  action: Action
  confidence: number
  threat_count: number
  max_severity: Severity | null
  scan_time_ms: number
  threats: Threat[]
  sanitized_content: string | null
  tier_timings: Record<string, number>
  source: string
  source_hint: string
  content_type: string | null
  /** Present for text inputs only (pasted content and text files). */
  original_content: string | null
}

export interface HistoryItem {
  id: string
  timestamp: number
  source: string
  source_hint: string
  hidden_content_found: boolean
  action: Action
  threat_count: number
  max_severity: Severity | null
  scan_time_ms: number
}

export interface HistoryPage {
  total: number
  page: number
  page_size: number
  items: HistoryItem[]
}

export interface Stats {
  total_scans: number
  action_counts: Record<Action, number>
  threat_type_counts: Record<string, number>
  severity_counts: Record<string, number>
  mean_scan_time_ms: number
  scan_sources: Record<string, number>
}
