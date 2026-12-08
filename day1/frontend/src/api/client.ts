import type {
  AlertDetailResponse,
  AlertEvidenceResponse,
  AlertQueryParams,
  CaseDetailResponse,
  DashboardStatsResponse,
  ExecutionTraceResponse,
  InvestigateAlertResponse,
  PaginatedAlertsResponse,
  PaginatedCasesResponse,
  SystemHealthResponse,
} from '../types/soc'

const RAW_API_BASE_URL = (import.meta.env.VITE_API_BASE_URL ?? '').trim()
export const API_BASE_URL = RAW_API_BASE_URL.replace(/\/+$/, '')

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

function buildUrl(path: string, query?: Record<string, string | number | undefined>): string {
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

async function fetchJson<T>(url: string, signal?: AbortSignal): Promise<T> {
  let response: Response
  try {
    response = await fetch(url, {
      headers: { Accept: 'application/json' },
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
    let detail = `Request failed with HTTP ${response.status}`
    try {
      const body = (await response.json()) as { detail?: unknown }
      if (typeof body.detail === 'string' && body.detail.trim()) {
        detail = body.detail
      }
    } catch {
      // Response body was not JSON; preserve status-based message.
    }
    throw new ApiError(detail, response.status, false)
  }

  return (await response.json()) as T
}

export function fetchDashboardStats(signal?: AbortSignal): Promise<DashboardStatsResponse> {
  return fetchJson<DashboardStatsResponse>(buildUrl('/api/v1/dashboard/stats'), signal)
}

export function fetchAlerts(
  params: AlertQueryParams = {},
  signal?: AbortSignal,
): Promise<PaginatedAlertsResponse> {
  return fetchJson<PaginatedAlertsResponse>(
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
    signal,
  )
}

export function fetchAlertDetail(
  alertId: string,
  signal?: AbortSignal,
): Promise<AlertDetailResponse> {
  return fetchJson<AlertDetailResponse>(
    buildUrl(`/api/v1/alerts/${encodeURIComponent(alertId)}`),
    signal,
  )
}

export function fetchAlertEvidence(
  alertId: string,
  signal?: AbortSignal,
): Promise<AlertEvidenceResponse> {
  return fetchJson<AlertEvidenceResponse>(
    buildUrl(`/api/v1/alerts/${encodeURIComponent(alertId)}/evidence`),
    signal,
  )
}

export function fetchSystemHealth(signal?: AbortSignal): Promise<SystemHealthResponse> {
  return fetchJson<SystemHealthResponse>(buildUrl('/api/v1/health'), signal)
}

export async function triggerAlertInvestigation(
  alertId: string,
): Promise<InvestigateAlertResponse> {
  let response: Response
  try {
    response = await fetch(buildUrl(`/api/v1/alerts/${encodeURIComponent(alertId)}/investigate`), {
      method: 'POST',
      headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
    })
  } catch {
    throw new ApiError(
      'Unable to reach the SentinelDesk backend API. Verify the FastAPI server is running.',
      null,
      true,
    )
  }

  if (!response.ok) {
    let detail = `Investigation request failed with HTTP ${response.status}`
    try {
      const body = (await response.json()) as { detail?: unknown }
      if (typeof body.detail === 'string' && body.detail.trim()) {
        detail = body.detail
      }
    } catch {
      // Preserve HTTP status fallback message.
    }
    throw new ApiError(detail, response.status, false)
  }

  return (await response.json()) as InvestigateAlertResponse
}

export function fetchCasesForAlert(
  alertId: string,
  signal?: AbortSignal,
): Promise<PaginatedCasesResponse> {
  return fetchJson<PaginatedCasesResponse>(
    buildUrl('/api/v1/cases', { alert_id: alertId, page: 1, page_size: 5 }),
    signal,
  )
}

export function fetchCaseDetail(
  caseId: string,
  signal?: AbortSignal,
): Promise<CaseDetailResponse> {
  return fetchJson<CaseDetailResponse>(
    buildUrl(`/api/v1/cases/${encodeURIComponent(caseId)}`),
    signal,
  )
}

export function fetchExecutionTrace(
  runId: string,
  signal?: AbortSignal,
): Promise<ExecutionTraceResponse> {
  return fetchJson<ExecutionTraceResponse>(
    buildUrl(`/api/v1/agent-runs/${encodeURIComponent(runId)}/trace`),
    signal,
  )
}
