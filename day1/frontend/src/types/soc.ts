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

export type CaseStatus =
  | 'OPEN'
  | 'INVESTIGATING'
  | 'TRIAGED'
  | 'ESCALATED'
  | 'CLOSED'
  | 'UNTRIAGED'

export type CaseVerdict =
  | 'true_positive'
  | 'false_positive'
  | 'suspicious'
  | 'inconclusive'
  | 'unknown'

export interface CaseCommentItem {
  comment_id: string
  case_id: string
  author: string
  content: string
  created_at: string
}

export interface ClosureHistoryItem {
  closed_at: string | null
  closed_by: string | null
  closure_reason: string | null
  final_verdict: string | null
  closing_notes: string | null
  reopened_at: string | null
  reopened_by: string | null
  reopen_reason: string | null
}

export interface CaseListItem {
  case_id: string
  alert_id: string
  latest_run_id: string | null
  title: string
  status: string
  severity: string
  verdict: string
  ai_verdict: string | null
  analyst_verdict: string | null
  decision_status: string
  assigned_analyst: string | null
  hostname: string | null
  rule_id: string | null
  confidence: number | null
  failure_reason: string | null
  closed_at: string | null
  created_at: string
  updated_at: string
  latest_activity_at: string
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
  ai_severity: string | null
  ai_confidence: number | null
  ai_summary: string | null
  decision_actor: string | null
  decision_reason: string | null
  decided_at: string | null
  closed_by: string | null
  closure_reason: string | null
  closing_notes: string | null
  closure_history: ClosureHistoryItem[]
  confirmed_evidence: FindingItem[]
  inferences: string[]
  unknowns: string[]
  recommendations: string[]
  evidence_event_ids: string[]
  alert: AlertListItem | null
  comments: CaseCommentItem[]
}

export interface CaseEvidenceImportanceNote {
  finding: string
  explanation: string
  relevant_field: string
  confidence: number
}

export interface CaseEvidenceResponse {
  case_id: string
  alert_id: string
  total_evidence: number
  events: EvidenceEventItem[]
  ai_importance_by_event: Record<string, CaseEvidenceImportanceNote[]>
}

export interface CaseTimelineEntry {
  entry_id: string
  timestamp: string
  source: 'ai_system' | 'analyst' | 'system'
  actor: string
  event_type: string
  title: string
  description: string
  details: Record<string, unknown>
}

export interface CaseTimelineResponse {
  case_id: string
  alert_id: string
  total_entries: number
  entries: CaseTimelineEntry[]
}

export interface CaseQueryParams {
  page?: number
  page_size?: number
  alert_id?: string
  status?: string
  verdict?: string
  severity?: string
  assigned_analyst?: string
  search?: string
}

export interface CreateCasePayload {
  alert_id: string
  assigned_analyst?: string
  status?: 'OPEN' | 'INVESTIGATING' | 'UNTRIAGED'
  notes?: string
  actor?: string
}

export interface CasePatchPayload {
  status?: CaseStatus
  verdict?: CaseVerdict
  severity?: 'low' | 'medium' | 'high' | 'critical'
  summary?: string
  assigned_analyst?: string
  decision_action?: 'accept_ai' | 'override'
  reason?: string
  actor?: string
}

export interface CloseCasePayload {
  closure_reason: string
  final_verdict: CaseVerdict
  closing_notes: string
  actor: string
}

export interface ReopenCasePayload {
  reason: string
  target_status: 'OPEN' | 'INVESTIGATING' | 'TRIAGED'
  actor: string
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

export interface DailyReportIncidentItem {
  case_id: string | null
  alert_id: string
  rule_id: string
  title: string
  hostname: string
  username: string | null
  source_ip: string | null
  severity: string
  status: string
  ai_verdict: string | null
  analyst_verdict: string | null
  decision_status: string
  last_seen: string
}

export interface DailySecurityReportResponse {
  report_date: string
  period_start: string
  period_end: string
  generated_at: string
  total_alerts: number
  alerts_by_severity: Record<string, number>
  cases_opened: number
  cases_closed: number
  confirmed_suspicious_cases: number
  false_positive_cases: number
  untriaged_cases: number
  ai_assessed_suspicious: number
  ai_assessed_false_positive: number
  affected_hosts: string[]
  important_incidents: DailyReportIncidentItem[]
  key_findings: string[]
  recommended_actions: string[]
  available_dates: string[]
}

export interface AnalystProfile {
  analyst_id: string
  username: string
  email?: string | null
  display_name: string
  role: string
  last_login_at: string | null
}

export interface AuthStatusResponse {
  authenticated: boolean
  analyst: AnalystProfile
  expires_at: string
}

export interface LoginPayload {
  username: string
  password: string
}

export interface RegisterPayload {
  full_name: string
  email: string
  password: string
  confirm_password: string
}

export interface RegisterResponse {
  registered: boolean
  authenticated: boolean
  analyst: AnalystProfile
  message: string
}

export interface LogoutResponse {
  authenticated: boolean
  message: string
}
