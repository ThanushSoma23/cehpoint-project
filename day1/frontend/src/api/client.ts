import type {
  AlertDetailResponse,
  AlertEvidenceResponse,
  AlertQueryParams,
  AuthStatusResponse,
  CaseCommentItem,
  CaseDetailResponse,
  CaseEvidenceResponse,
  CasePatchPayload,
  CaseQueryParams,
  CaseTimelineResponse,
  CloseCasePayload,
  CreateCasePayload,
  DailySecurityReportResponse,
  DashboardStatsResponse,
  EvidenceEventItem,
  ExecutionTraceResponse,
  InvestigateAlertResponse,
  LoginPayload,
  LogoutResponse,
  PaginatedAlertsResponse,
  PaginatedCasesResponse,
  RegisterPayload,
  RegisterResponse,
  ReopenCasePayload,
  SystemHealthResponse,
} from '../types/soc'

const RAW_API_BASE_URL = (import.meta.env?.VITE_API_BASE_URL ?? '').trim()
export const API_BASE_URL = RAW_API_BASE_URL.replace(/\/+$/, '')

let unauthorizedListener: (() => void) | null = null

export function setUnauthorizedListener(listener: (() => void) | null): void {
  unauthorizedListener = listener
}

export class ApiError extends Error {
  readonly status: number | null
  readonly isNetworkError: boolean

  constructor(message: string, status: number | null = null, isNetworkError = false) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.isNetworkError = isNetworkError
  }
}

export function buildUrl(path: string, query?: Record<string, string | number | undefined>): string {
  const base = API_BASE_URL ? `${API_BASE_URL}${path}` : path
  if (!query) {
    return base
  }
  const params = new URLSearchParams()
  for (const [key, value] of Object.entries(query)) {
    if (value !== undefined && value !== '') {
      params.set(key, String(value))
    }
  }
  const qs = params.toString()
  return qs ? `${base}?${qs}` : base
}

async function requestJson<T>(
  url: string,
  options: {
    method?: 'GET' | 'POST' | 'PATCH'
    body?: unknown
    signal?: AbortSignal
    notifyOn401?: boolean
  } = {},
): Promise<T> {
  const { method = 'GET', body, signal, notifyOn401 = true } = options
  let response: Response
  try {
    response = await fetch(url, {
      method,
      credentials: 'include',
      headers:
        body !== undefined
          ? { Accept: 'application/json', 'Content-Type': 'application/json' }
          : { Accept: 'application/json' },
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal,
    })
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') {
      throw err
    }
    throw new ApiError(
      'Unable to reach the SentinelDesk backend API. Verify the FastAPI server is running.',
      null,
      true,
    )
  }

  if (!response.ok) {
    if (response.status === 401 && notifyOn401 && unauthorizedListener) {
      unauthorizedListener()
    }
    let detail = `Request failed with HTTP ${response.status}`
    try {
      const payload = (await response.json()) as { detail?: unknown }
      if (typeof payload.detail === 'string' && payload.detail.trim()) {
        detail = payload.detail
      } else if (Array.isArray(payload.detail) && payload.detail.length > 0) {
        const first = payload.detail[0] as { msg?: string }
        if (first?.msg) {
          detail = first.msg
        }
      }
    } catch {
      // Response body was not JSON; preserve status-based message.
    }
    throw new ApiError(detail, response.status, false)
  }

  return (await response.json()) as T
}

export function fetchAuthMe(signal?: AbortSignal): Promise<AuthStatusResponse> {
  return requestJson<AuthStatusResponse>(buildUrl('/api/v1/auth/me'), {
    signal,
    notifyOn401: false,
  })
}

export function loginAnalyst(payload: LoginPayload): Promise<AuthStatusResponse> {
  return requestJson<AuthStatusResponse>(buildUrl('/api/v1/auth/login'), {
    method: 'POST',
    body: payload,
    notifyOn401: false,
  })
}

export function registerAnalyst(payload: RegisterPayload): Promise<RegisterResponse> {
  return requestJson<RegisterResponse>(buildUrl('/api/v1/auth/register'), {
    method: 'POST',
    body: payload,
    notifyOn401: false,
  })
}

export function logoutAnalyst(): Promise<LogoutResponse> {
  return requestJson<LogoutResponse>(buildUrl('/api/v1/auth/logout'), {
    method: 'POST',
    notifyOn401: false,
  })
}

export function fetchDashboardStats(signal?: AbortSignal): Promise<DashboardStatsResponse> {
  return requestJson<DashboardStatsResponse>(buildUrl('/api/v1/dashboard/stats'), { signal })
}

export function fetchAlerts(
  params: AlertQueryParams = {},
  signal?: AbortSignal,
): Promise<PaginatedAlertsResponse> {
  return requestJson<PaginatedAlertsResponse>(
    buildUrl('/api/v1/alerts', {
      page: params.page,
      page_size: params.page_size,
      severity: params.severity,
      status: params.status,
      rule_id: params.rule_id,
      hostname: params.hostname,
      username: params.username,
      search: params.search,
    }),
    { signal },
  )
}

export function fetchAlertDetail(
  alertId: string,
  signal?: AbortSignal,
): Promise<AlertDetailResponse> {
  return requestJson<AlertDetailResponse>(
    buildUrl(`/api/v1/alerts/${encodeURIComponent(alertId)}`),
    { signal },
  )
}

export function fetchAlertEvidence(
  alertId: string,
  signal?: AbortSignal,
): Promise<AlertEvidenceResponse> {
  return requestJson<AlertEvidenceResponse>(
    buildUrl(`/api/v1/alerts/${encodeURIComponent(alertId)}/evidence`),
    { signal },
  )
}

export function fetchSystemHealth(signal?: AbortSignal): Promise<SystemHealthResponse> {
  return requestJson<SystemHealthResponse>(buildUrl('/api/v1/health'), { signal })
}

export function triggerAlertInvestigation(alertId: string): Promise<InvestigateAlertResponse> {
  return requestJson<InvestigateAlertResponse>(
    buildUrl(`/api/v1/alerts/${encodeURIComponent(alertId)}/investigate`),
    { method: 'POST' },
  )
}

export function fetchCases(
  params: CaseQueryParams = {},
  signal?: AbortSignal,
): Promise<PaginatedCasesResponse> {
  return requestJson<PaginatedCasesResponse>(
    buildUrl('/api/v1/cases', {
      page: params.page,
      page_size: params.page_size,
      alert_id: params.alert_id,
      status: params.status,
      verdict: params.verdict,
      severity: params.severity,
      assigned_analyst: params.assigned_analyst,
      search: params.search,
    }),
    { signal },
  )
}

export function fetchCasesForAlert(
  alertId: string,
  signal?: AbortSignal,
): Promise<PaginatedCasesResponse> {
  return fetchCases({ alert_id: alertId, page: 1, page_size: 5 }, signal)
}

export function createCase(payload: CreateCasePayload): Promise<CaseDetailResponse> {
  return requestJson<CaseDetailResponse>(buildUrl('/api/v1/cases'), {
    method: 'POST',
    body: payload,
  })
}

export function fetchCaseDetail(
  caseId: string,
  signal?: AbortSignal,
): Promise<CaseDetailResponse> {
  return requestJson<CaseDetailResponse>(
    buildUrl(`/api/v1/cases/${encodeURIComponent(caseId)}`),
    { signal },
  )
}

export function patchCase(
  caseId: string,
  payload: CasePatchPayload,
): Promise<CaseDetailResponse> {
  return requestJson<CaseDetailResponse>(
    buildUrl(`/api/v1/cases/${encodeURIComponent(caseId)}`),
    { method: 'PATCH', body: payload },
  )
}

export function closeCase(
  caseId: string,
  payload: CloseCasePayload,
): Promise<CaseDetailResponse> {
  return requestJson<CaseDetailResponse>(
    buildUrl(`/api/v1/cases/${encodeURIComponent(caseId)}/close`),
    { method: 'POST', body: payload },
  )
}

export function reopenCase(
  caseId: string,
  payload: ReopenCasePayload,
): Promise<CaseDetailResponse> {
  return requestJson<CaseDetailResponse>(
    buildUrl(`/api/v1/cases/${encodeURIComponent(caseId)}/reopen`),
    { method: 'POST', body: payload },
  )
}

export function fetchCaseEvidence(
  caseId: string,
  signal?: AbortSignal,
): Promise<CaseEvidenceResponse> {
  return requestJson<CaseEvidenceResponse>(
    buildUrl(`/api/v1/cases/${encodeURIComponent(caseId)}/evidence`),
    { signal },
  )
}

export function fetchCaseComments(
  caseId: string,
  signal?: AbortSignal,
): Promise<CaseCommentItem[]> {
  return requestJson<CaseCommentItem[]>(
    buildUrl(`/api/v1/cases/${encodeURIComponent(caseId)}/comments`),
    { signal },
  )
}

export function addCaseComment(
  caseId: string,
  payload: { author: string; content: string },
): Promise<CaseCommentItem> {
  return requestJson<CaseCommentItem>(
    buildUrl(`/api/v1/cases/${encodeURIComponent(caseId)}/comments`),
    { method: 'POST', body: payload },
  )
}

export function fetchCaseTimeline(
  caseId: string,
  signal?: AbortSignal,
): Promise<CaseTimelineResponse> {
  return requestJson<CaseTimelineResponse>(
    buildUrl(`/api/v1/cases/${encodeURIComponent(caseId)}/timeline`),
    { signal },
  )
}

export function fetchEventById(
  eventId: string,
  signal?: AbortSignal,
): Promise<EvidenceEventItem> {
  return requestJson<EvidenceEventItem>(
    buildUrl(`/api/v1/events/${encodeURIComponent(eventId)}`),
    { signal },
  )
}

export function fetchExecutionTrace(
  runId: string,
  signal?: AbortSignal,
): Promise<ExecutionTraceResponse> {
  return requestJson<ExecutionTraceResponse>(
    buildUrl(`/api/v1/agent-runs/${encodeURIComponent(runId)}/trace`),
    { signal },
  )
}

export function fetchDailyReport(
  reportDate: string,
  signal?: AbortSignal,
): Promise<DailySecurityReportResponse> {
  return requestJson<DailySecurityReportResponse>(
    buildUrl('/api/v1/reports/daily', { date: reportDate }),
    { signal },
  )
}

export function getDailyReportDownloadUrl(
  reportDate: string,
  format: 'html' | 'pdf',
): string {
  return buildUrl(`/api/v1/reports/daily.${format}`, { date: reportDate, download: 1 })
}
