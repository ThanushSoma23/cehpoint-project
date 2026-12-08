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

export interface EvidenceReference {
  event_id: string
  source: string
  relevant_field: string
}

export interface FindingItem {
  finding: string
  explanation: string
  evidence: EvidenceReference[]
  confidence: number
}

export interface CaseListItem {
  case_id: string
  alert_id: string
  latest_run_id: string | null
  title: string
  status: string
  severity: string
  verdict: string
  confidence: number | null
  failure_reason: string | null
  created_at: string
  updated_at: string
}

export interface PaginatedCasesResponse {
  items: CaseListItem[]
  total: number
  page: number
  page_size: number
  total_pages: number
}

export interface CaseDetailResponse extends CaseListItem {
  summary: string
  confirmed_evidence: FindingItem[]
  inferences: string[]
  unknowns: string[]
  recommendations: string[]
  evidence_event_ids: string[]
}

export interface InvestigateAlertResponse {
  alert_id: string
  run_id: string
  case_id: string | null
  run_status: string
  case_status: string | null
  failure_reason: string | null
}

export interface ToolCallTraceItem {
  tool_call_id: string
  sequence_number: number
  tool_name: string
  arguments: Record<string, unknown>
  output: Record<string, unknown> | null
  status: string
  error_message: string | null
  duration_ms: number
  started_at: string
  completed_at: string
}

export interface AgentRunResponse {
  run_id: string
  alert_id: string
  case_id: string | null
  status: string
  model_name: string
  started_at: string
  completed_at: string | null
  duration_ms: number | null
  max_tool_calls: number
  tool_calls_used: number
  token_usage: Record<string, unknown> | null
  evidence_event_ids: string[]
  error_message: string | null
  final_result: Record<string, unknown> | null
}

export interface ExecutionTraceResponse {
  run: AgentRunResponse
  input_prompt: string
  model_responses: Array<Record<string, unknown>>
  tool_calls: ToolCallTraceItem[]
  audit_logs: Array<Record<string, unknown>>
}
