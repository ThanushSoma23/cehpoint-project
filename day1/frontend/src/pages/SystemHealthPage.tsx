import { useCallback } from 'react'

import { API_BASE_URL, ApiError, fetchSystemHealth } from '../api/client'
import { StateBanner } from '../components/StateBanner'
import { useAsyncData } from '../hooks/useAsyncData'

interface SystemHealthPageProps {
  environmentLabel: string
  onHealthRefreshed?: () => void
}

export function SystemHealthPage({
  environmentLabel,
  onHealthRefreshed,
}: SystemHealthPageProps) {
  const fetcher = useCallback(async (signal: AbortSignal) => {
    const resp = await fetchSystemHealth(signal)
    return resp
  }, [])

  const { data: health, error, loading, reload } = useAsyncData('health', fetcher)

  const handleRecheck = () => {
    reload()
    onHealthRefreshed?.()
  }

  const errorMessage =
    error instanceof ApiError ? error.message : 'Unable to query FastAPI backend health.'

  const apiConnected = health?.status === 'ok' && error === null
  const dbConnected = health?.database === 'connected' && error === null

  return (
    <div className="stack-lg">
      <div className="page-header">
        <div>
          <h1 className="page-title">System Health</h1>
          <p className="page-subtitle">
            Live backend API connectivity, database status, and platform module readiness.
          </p>
        </div>
        <button type="button" className="btn" onClick={handleRecheck}>
          Re-check
        </button>
      </div>

      {loading && (
        <div className="stack-md" aria-busy="true">
          <StateBanner
            kind="loading"
            title="Checking backend health..."
            message="Probing /api/v1/health for API and database status."
          />
          <div className="skeleton-box" />
        </div>
      )}

      {!loading && error !== null && (
        <StateBanner
          kind="error"
          title="Backend health check failed"
          message={errorMessage}
          onRetry={handleRecheck}
        />
      )}

      {!loading && (
        <section className="panel">
          <div className="panel__header">
            <h2 className="panel__title">Runtime Connectivity</h2>
            <span
              className={`badge ${
                error !== null
                  ? 'badge--sev-high'
                  : apiConnected
                    ? 'badge--status-open'
                    : 'badge--sev-medium'
              }`}
            >
              {error !== null ? 'Disconnected' : apiConnected ? 'Connected' : 'Degraded'}
            </span>
          </div>
          <dl className="detail-grid">
            <div className="detail-item">
              <dt>API Status</dt>
              <dd>
                <span
                  className={`sys-pill ${
                    error !== null ? 'sys-pill--err' : apiConnected ? 'sys-pill--ok' : 'sys-pill--warn'
                  }`}
                >
                  {error !== null ? 'Disconnected' : apiConnected ? 'Connected' : 'Unknown'}
                </span>
              </dd>
            </div>
            <div className="detail-item">
              <dt>Database Connectivity</dt>
              <dd>
                <span
                  className={`sys-pill ${
                    error !== null ? 'sys-pill--err' : dbConnected ? 'sys-pill--ok' : 'sys-pill--warn'
                  }`}
                >
                  {error !== null ? 'Disconnected' : dbConnected ? 'Connected' : 'Unknown'}
                </span>
              </dd>
            </div>
            <div className="detail-item">
              <dt>Environment</dt>
              <dd className="mono">{environmentLabel}</dd>
            </div>
            <div className="detail-item">
              <dt>Backend Version</dt>
              <dd className="mono">{health?.version ?? 'Unavailable'}</dd>
            </div>
            <div className="detail-item">
              <dt>Service Name</dt>
              <dd className="mono">{health?.service ?? 'SentinelDesk'}</dd>
            </div>
            <div className="detail-item">
              <dt>API Base URL</dt>
              <dd className="mono">{API_BASE_URL || 'Relative (/api proxy)'}</dd>
            </div>
          </dl>
        </section>
      )}

      <section className="panel">
        <div className="panel__header">
          <h2 className="panel__title">Module Readiness</h2>
          <span className="badge badge--status-open">All Core Modules Active</span>
        </div>
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Module</th>
                <th>Status</th>
                <th>Scope</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td className="cell-strong">Linux &amp; Windows Event Ingestion</td>
                <td>
                  <span className="badge badge--status-open">Implemented</span>
                </td>
                <td>Canonical normalization and idempotent database persistence</td>
              </tr>
              <tr>
                <td className="cell-strong">Deterministic Detection Rules (001–003)</td>
                <td>
                  <span className="badge badge--status-open">Implemented</span>
                </td>
                <td>SD-RULE-001, SD-RULE-002, SD-RULE-003 active</td>
              </tr>
              <tr>
                <td className="cell-strong">Alert &amp; Evidence REST API</td>
                <td>
                  <span className="badge badge--status-open">Implemented</span>
                </td>
                <td>/api/v1/alerts, /evidence, /dashboard/stats, /health</td>
              </tr>
              <tr>
                <td className="cell-strong">LangGraph Investigation Agent</td>
                <td>
                  <span className="badge badge--status-open">Implemented</span>
                </td>
                <td>Local Ollama triage loop, 4 read-only tools, evidence validation, and UNTRIAGED fallback</td>
              </tr>
              <tr>
                <td className="cell-strong">Case Management, Workflow &amp; Daily Reports</td>
                <td>
                  <span className="badge badge--status-open">Implemented</span>
                </td>
                <td>
                  /api/v1/cases, /close, /reopen, /comments, /timeline, /events/&#123;id&#125;, /reports/daily (.html/.pdf)
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>
    </div>
  )
}
