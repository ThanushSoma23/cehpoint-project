export interface RuleMetadata {
  rule_id: string
  name: string
  severity: string
  description: string
}

export interface AlertListItem {
  alert_id: string
  rule_id: string
  rule_name: string
  title: string
  description: string
  severity: string
  status: string
  hostname: string
  username: string | null
  source_ip: string | null
  first_seen: string
  last_seen: string
  event_count: number
  created_at: string
}

export interface PaginatedAlertsResponse {
  items: AlertListItem[]
  total: number
  page: number
  page_size: number
  total_pages: number
}

export interface AlertDetailResponse extends AlertListItem {
  evidence_event_ids: string[]
  rule_metadata: RuleMetadata | null
}

export interface EvidenceEventItem {
  event_id: string
  timestamp: string
  source_type: string
  source_file: string
  source_line_number: number | null
  source_event_id: number | null
  hostname: string
  event_category: string
  action: string
  username: string | null
  source_ip: string | null
  process_name: string | null
  process_id: string | null
  parent_process_id: string | null
  command_line: string | null
  event_severity: string
  raw_event: string
  additional_fields: Record<string, unknown>
}

export interface AlertEvidenceResponse {
  alert_id: string
  total_evidence: number
  events: EvidenceEventItem[]
}

export interface DashboardStatsResponse {
  total_events: number
  total_alerts: number
  open_alerts: number
  triaged_alerts: number
  closed_alerts: number
  alerts_by_severity: Record<string, number>
  alerts_by_rule: Record<string, number>
}

export interface SystemHealthResponse {
  status: string
  service: string
  version: string
  database?: string
}

export interface AlertQueryParams {
  page?: number
  page_size?: number
  severity?: string
  status?: string
  rule_id?: string
  hostname?: string
  username?: string
  search?: string
}
