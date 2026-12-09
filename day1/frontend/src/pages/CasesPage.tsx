import { useCallback, useState } from 'react'

import { ApiError, fetchCases } from '../api/client'
import { SeverityBadge } from '../components/SeverityBadge'
import { StateBanner } from '../components/StateBanner'
import { StatusBadge } from '../components/StatusBadge'
import { useAsyncData } from '../hooks/useAsyncData'
import { formatUtcTimestamp } from '../utils/format'

interface CasesPageProps {
  onSelectCase: (caseId: string) => void
  onSelectAlert: (alertId: string) => void
}

interface CaseFilters {
  search: string
  status: string
  severity: string
  verdict: string
  assignedAnalyst: string
}

const INITIAL_FILTERS: CaseFilters = {
  search: '',
  status: '',
  severity: '',
  verdict: '',
  assignedAnalyst: '',
}

export function CasesPage({ onSelectCase, onSelectAlert }: CasesPageProps) {
  const [filters, setFilters] = useState<CaseFilters>(INITIAL_FILTERS)
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(20)

  const requestKey = JSON.stringify({ page, pageSize, filters })
  const fetcher = useCallback(
    (signal: AbortSignal) =>
      fetchCases(
        {
          page,
          page_size: pageSize,
          search: filters.search,
          status: filters.status,
          severity: filters.severity,
          verdict: filters.verdict,
          assigned_analyst: filters.assignedAnalyst,
        },
        signal,
      ),
    [filters, page, pageSize],
  )

  const { data, error, loading, reload } = useAsyncData(requestKey, fetcher)

  const updateFilter = (key: keyof CaseFilters, value: string) => {
    setPage(1)
    setFilters((prev) => ({ ...prev, [key]: value }))
  }

  const resetFilters = () => {
    setPage(1)
    setFilters(INITIAL_FILTERS)
  }

  const hasActiveFilters = Object.values(filters).some((v) => v.trim() !== '')
  const errorMessage = error instanceof ApiError ? error.message : 'Unable to fetch SOC cases.'

  return (
    <div className="stack-lg">
      <div className="page-header">
        <div>
          <h1 className="page-title">SOC Case Management</h1>
          <p className="page-subtitle">
            Investigate linked security alerts, confirm or override AI verdicts, track ownership, and close cases with documented reasons.
          </p>
        </div>
        <button type="button" className="btn" onClick={reload}>
          Refresh Cases
        </button>
      </div>

      <section className="panel" aria-label="Case queue filters">
        <div className="filter-grid">
          <label className="field">
            <span className="field__label">Search</span>
            <input
              type="search"
              className="input"
              placeholder="Title, case ID, host, analyst..."
              value={filters.search}
              onChange={(e) => updateFilter('search', e.target.value)}
            />
          </label>

          <label className="field">
            <span className="field__label">Case Status</span>
            <select
              className="input"
              value={filters.status}
              onChange={(e) => updateFilter('status', e.target.value)}
            >
              <option value="">All statuses</option>
              <option value="OPEN">OPEN</option>
              <option value="INVESTIGATING">INVESTIGATING</option>
              <option value="TRIAGED">TRIAGED</option>
              <option value="ESCALATED">ESCALATED</option>
              <option value="CLOSED">CLOSED</option>
              <option value="UNTRIAGED">UNTRIAGED</option>
            </select>
          </label>

          <label className="field">
            <span className="field__label">Severity</span>
            <select
              className="input"
              value={filters.severity}
              onChange={(e) => updateFilter('severity', e.target.value)}
            >
              <option value="">All severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </label>

          <label className="field">
            <span className="field__label">Verdict</span>
            <select
              className="input"
              value={filters.verdict}
              onChange={(e) => updateFilter('verdict', e.target.value)}
            >
              <option value="">All verdicts</option>
              <option value="suspicious">suspicious</option>
              <option value="true_positive">true_positive</option>
              <option value="false_positive">false_positive</option>
              <option value="inconclusive">inconclusive</option>
              <option value="unknown">unknown</option>
            </select>
          </label>

          <label className="field">
            <span className="field__label">Assigned Analyst</span>
            <input
              type="text"
              className="input"
              placeholder="e.g. soc_analyst"
              value={filters.assignedAnalyst}
              onChange={(e) => updateFilter('assignedAnalyst', e.target.value)}
            />
          </label>
        </div>

        {hasActiveFilters && (
          <div className="filter-actions">
            <span className="muted-text">Active filters applied</span>
            <button type="button" className="btn btn--ghost btn--xs" onClick={resetFilters}>
              Clear Filters
            </button>
          </div>
        )}
      </section>

      {loading && (
        <div className="stack-md" aria-busy="true">
          <StateBanner
            kind="loading"
            title="Loading SOC cases..."
            message="Retrieving persisted cases, verdicts, and analyst workflow metadata."
          />
          <div className="skeleton-box skeleton-box--tall" />
        </div>
      )}

      {!loading && error !== null && (
        <StateBanner
          kind="error"
          title="Failed to load cases"
          message={errorMessage}
          onRetry={reload}
        />
      )}

      {!loading && error === null && data && data.items.length === 0 && (
        <StateBanner
          kind="empty"
          title="No matching cases"
          message={
            hasActiveFilters
              ? 'No cases matched the active filters.'
              : 'No investigation cases exist yet. Open an alert from the Alerts queue to start a case.'
          }
          onRetry={hasActiveFilters ? resetFilters : undefined}
        />
      )}

      {!loading && error === null && data && data.items.length > 0 && (
        <section className="panel">
          <div className="panel__header">
            <h2 className="panel__title">
              Showing {data.items.length} of {data.total} case{data.total === 1 ? '' : 's'}
            </h2>
            <label className="inline-control">
              <span className="muted-text">Per page</span>
              <select
                className="input input--compact"
                value={pageSize}
                onChange={(e) => {
                  setPage(1)
                  setPageSize(Number(e.target.value))
                }}
              >
                <option value={10}>10</option>
                <option value={20}>20</option>
                <option value={50}>50</option>
              </select>
            </label>
          </div>

          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Status</th>
                  <th>Case Title</th>
                  <th>Host / Rule</th>
                  <th>AI Verdict</th>
                  <th>Analyst Verdict</th>
                  <th>Assigned</th>
                  <th>Latest Activity</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((item) => (
                  <tr
                    key={item.case_id}
                    className={`clickable-row row--${item.severity.toLowerCase()}-sev`}
                    onClick={() => onSelectCase(item.case_id)}
                  >
                    <td>
                      <SeverityBadge severity={item.severity} />
                    </td>
                    <td>
                      <StatusBadge status={item.status} />
                    </td>
                    <td>
                      <div className="rule-cell">
                        <span className="cell-strong">{item.title}</span>
                        <span className="mono muted-text">Case {item.case_id.slice(0, 8)}</span>
                      </div>
                    </td>
                    <td>
                      <div className="rule-cell">
                        <span className="mono">{item.hostname ?? '—'}</span>
                        {item.rule_id && <span className="code-pill">{item.rule_id}</span>}
                      </div>
                    </td>
                    <td>
                      {item.ai_verdict ? (
                        <span className="code-pill">{item.ai_verdict}</span>
                      ) : (
                        <span className="muted-text">—</span>
                      )}
                    </td>
                    <td>
                      {item.analyst_verdict ? (
                        <span className="badge badge--analyst">{item.analyst_verdict}</span>
                      ) : (
                        <span className="badge badge--status-triaged">pending review</span>
                      )}
                    </td>
                    <td className="mono">{item.assigned_analyst ?? 'Unassigned'}</td>
                    <td className="mono cell-nowrap">
                      {formatUtcTimestamp(item.latest_activity_at || item.updated_at)}
                    </td>
                    <td>
                      <div className="inline-actions">
                        <button
                          type="button"
                          className="btn btn--xs btn--primary"
                          onClick={(e) => {
                            e.stopPropagation()
                            onSelectCase(item.case_id)
                          }}
                        >
                          Open Case
                        </button>
                        <button
                          type="button"
                          className="btn btn--xs btn--ghost"
                          onClick={(e) => {
                            e.stopPropagation()
                            onSelectAlert(item.alert_id)
                          }}
                        >
                          Alert
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="pagination">
            <span className="muted-text mono">
              Page {data.page} of {Math.max(1, data.total_pages)}
            </span>
            <div className="inline-actions">
              <button
                type="button"
                className="btn"
                disabled={data.page <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
              >
                Previous
              </button>
              <button
                type="button"
                className="btn"
                disabled={data.page >= data.total_pages}
                onClick={() => setPage((p) => p + 1)}
              >
                Next
              </button>
            </div>
          </div>
        </section>
      )}
    </div>
  )
}
