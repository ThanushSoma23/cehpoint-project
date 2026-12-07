import { useCallback, useState } from 'react'

import { ApiError, fetchAlerts } from '../api/client'
import { SeverityBadge } from '../components/SeverityBadge'
import { StateBanner } from '../components/StateBanner'
import { StatusBadge } from '../components/StatusBadge'
import { useAsyncData } from '../hooks/useAsyncData'
import { formatUtcTimestamp } from '../utils/format'

interface AlertsPageProps {
  initialSearch?: string
  onSelectAlert: (alertId: string) => void
}

interface FilterState {
  search: string
  severity: string
  status: string
  ruleId: string
  hostname: string
  username: string
}

const INITIAL_FILTERS: FilterState = {
  search: '',
  severity: '',
  status: '',
  ruleId: '',
  hostname: '',
  username: '',
}

export function AlertsPage({
  initialSearch = '',
  onSelectAlert,
}: AlertsPageProps) {
  const [filters, setFilters] = useState<FilterState>({
    ...INITIAL_FILTERS,
    search: initialSearch,
  })
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(20)

  const requestKey = JSON.stringify({ page, pageSize, filters })
  const fetcher = useCallback(
    (signal: AbortSignal) =>
      fetchAlerts(
        {
          page,
          page_size: pageSize,
          search: filters.search,
          severity: filters.severity,
          status: filters.status,
          rule_id: filters.ruleId,
          hostname: filters.hostname,
          username: filters.username,
        },
        signal,
      ),
    [filters, page, pageSize],
  )

  const { data, error, loading, reload } = useAsyncData(requestKey, fetcher)

  const updateFilter = (key: keyof FilterState, value: string) => {
    setPage(1)
    setFilters((prev) => ({ ...prev, [key]: value }))
  }

  const resetFilters = () => {
    setPage(1)
    setFilters(INITIAL_FILTERS)
  }

  const hasActiveFilters = Object.values(filters).some((v) => v.trim() !== '')
  const errorMessage = error instanceof ApiError ? error.message : 'Unable to fetch alert queue.'

  return (
    <div className="stack-lg">
      <div className="page-header">
        <div>
          <h1 className="page-title">Alert Queue</h1>
          <p className="page-subtitle">
            Prioritized security detections sorted newest first. Select an alert to open the investigation workspace.
          </p>
        </div>
        <button type="button" className="btn" onClick={reload}>
          Refresh Queue
        </button>
      </div>

      <section className="panel" aria-label="Alert queue filters">
        <div className="filter-grid">
          <label className="field">
            <span className="field__label">Search</span>
            <input
              type="search"
              className="input"
              placeholder="Title, host, user, IP..."
              value={filters.search}
              onChange={(e) => updateFilter('search', e.target.value)}
            />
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
              <option value="informational">Informational</option>
            </select>
          </label>

          <label className="field">
            <span className="field__label">Status</span>
            <select
              className="input"
              value={filters.status}
              onChange={(e) => updateFilter('status', e.target.value)}
            >
              <option value="">All statuses</option>
              <option value="open">Open</option>
              <option value="triaged">Triaged</option>
              <option value="closed">Closed</option>
            </select>
          </label>

          <label className="field">
            <span className="field__label">Rule ID</span>
            <select
              className="input"
              value={filters.ruleId}
              onChange={(e) => updateFilter('ruleId', e.target.value)}
            >
              <option value="">All rules</option>
              <option value="SD-RULE-001">SD-RULE-001</option>
              <option value="SD-RULE-002">SD-RULE-002</option>
              <option value="SD-RULE-003">SD-RULE-003</option>
            </select>
          </label>

          <label className="field">
            <span className="field__label">Hostname</span>
            <input
              type="text"
              className="input"
              placeholder="e.g. bastion-01"
              value={filters.hostname}
              onChange={(e) => updateFilter('hostname', e.target.value)}
            />
          </label>

          <label className="field">
            <span className="field__label">Username</span>
            <input
              type="text"
              className="input"
              placeholder="e.g. ops_admin"
              value={filters.username}
              onChange={(e) => updateFilter('username', e.target.value)}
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
            title="Loading alerts..."
            message="Fetching matching alerts from the SentinelDesk API."
          />
          <div className="skeleton-box skeleton-box--tall" />
        </div>
      )}

      {!loading && error !== null && (
        <StateBanner
          kind="error"
          title="Failed to load alerts"
          message={errorMessage}
          onRetry={reload}
        />
      )}

      {!loading && error === null && data && data.items.length === 0 && (
        <StateBanner
          kind="empty"
          title="No matching alerts"
          message={
            hasActiveFilters
              ? 'No alerts matched your current search or filter criteria.'
              : 'There are currently no persisted alerts in the queue.'
          }
          onRetry={hasActiveFilters ? resetFilters : undefined}
        />
      )}

      {!loading && error === null && data && data.items.length > 0 && (
        <section className="panel">
          <div className="panel__header">
            <h2 className="panel__title">
              Showing {data.items.length} of {data.total} alert{data.total === 1 ? '' : 's'}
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
                  <th>Rule</th>
                  <th>Title</th>
                  <th>Hostname</th>
                  <th>Username</th>
                  <th>Source IP</th>
                  <th>First Seen</th>
                  <th>Last Seen</th>
                  <th>Events</th>
                  <th>Status</th>
                  <th>Inspect</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((alert) => (
                  <tr
                    key={alert.alert_id}
                    className={`clickable-row row--${alert.severity.toLowerCase()}-sev`}
                    onClick={() => onSelectAlert(alert.alert_id)}
                  >
                    <td>
                      <SeverityBadge severity={alert.severity} />
                    </td>
                    <td>
                      <div className="rule-cell">
                        <span className="code-pill">{alert.rule_id}</span>
                        <span className="rule-cell__name">{alert.rule_name}</span>
                      </div>
                    </td>
                    <td className="cell-strong">{alert.title}</td>
                    <td className="mono">{alert.hostname}</td>
                    <td className="mono">{alert.username ?? '—'}</td>
                    <td className="mono">{alert.source_ip ?? '—'}</td>
                    <td className="mono cell-nowrap">{formatUtcTimestamp(alert.first_seen)}</td>
                    <td className="mono cell-nowrap">{formatUtcTimestamp(alert.last_seen)}</td>
                    <td className="mono">{alert.event_count}</td>
                    <td>
                      <StatusBadge status={alert.status} />
                    </td>
                    <td>
                      <button
                        type="button"
                        className="btn btn--xs btn--primary"
                        onClick={(e) => {
                          e.stopPropagation()
                          onSelectAlert(alert.alert_id)
                        }}
                      >
                        Investigate
                      </button>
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
