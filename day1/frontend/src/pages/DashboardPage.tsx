import { useCallback } from 'react'

import { ApiError, fetchAlerts, fetchDashboardStats } from '../api/client'
import {
  ActivityIcon,
  AlertTriangleIcon,
  CheckCircleIcon,
  ClockIcon,
  DatabaseIcon,
} from '../components/Icons'
import { SeverityBadge } from '../components/SeverityBadge'
import { StateBanner } from '../components/StateBanner'
import { StatusBadge } from '../components/StatusBadge'
import { useAsyncData } from '../hooks/useAsyncData'
import { formatNumber, formatUtcTimestamp, severityRank } from '../utils/format'

interface DashboardPageProps {
  onSelectAlert: (alertId: string) => void
  onNavigateAlerts: () => void
}

const RULE_LABELS: Record<string, string> = {
  'SD-RULE-001': 'SSH Brute Force -> Success',
  'SD-RULE-002': 'New Local Admin Account',
  'SD-RULE-003': 'Suspicious PowerShell',
}

export function DashboardPage({ onSelectAlert, onNavigateAlerts }: DashboardPageProps) {
  const fetcher = useCallback(async (signal: AbortSignal) => {
    const [stats, recent] = await Promise.all([
      fetchDashboardStats(signal),
      fetchAlerts({ page: 1, page_size: 8 }, signal),
    ])
    return { stats, recentAlerts: recent.items }
  }, [])

  const { data, error, loading, reload } = useAsyncData('dashboard', fetcher)

  if (loading) {
    return (
      <div className="stack-lg" aria-busy="true">
        <StateBanner
          kind="loading"
          title="Loading SOC telemetry..."
          message="Querying event counts, alert breakdowns, and recent detections from FastAPI."
        />
        <div className="kpi-grid">
          {Array.from({ length: 5 }).map((_, i) => (
            <div key={i} className="skeleton-box" />
          ))}
        </div>
        <div className="skeleton-box skeleton-box--tall" />
      </div>
    )
  }

  if (error !== null) {
    const message =
      error instanceof ApiError
        ? error.message
        : 'Unexpected error while loading dashboard telemetry.'
    return (
      <StateBanner
        kind="error"
        title="Dashboard unavailable"
        message={message}
        onRetry={reload}
      />
    )
  }

  if (!data) {
    return null
  }

  const { stats, recentAlerts } = data

  const baseSeverities = ['high', 'medium', 'low']
  if ((stats.alerts_by_severity.informational ?? 0) > 0) {
    baseSeverities.push('informational')
  }
  const extraSeverities = Object.keys(stats.alerts_by_severity).filter(
    (s) => !baseSeverities.includes(s),
  )
  const severityKeys = [...baseSeverities, ...extraSeverities].sort(
    (a, b) => severityRank(a) - severityRank(b),
  )
  const maxSeverity = Math.max(
    1,
    ...severityKeys.map((sev) => stats.alerts_by_severity[sev] ?? 0),
  )

  const ruleKeys = Array.from(
    new Set(['SD-RULE-001', 'SD-RULE-002', 'SD-RULE-003', ...Object.keys(stats.alerts_by_rule)]),
  ).sort((a, b) => a.localeCompare(b))
  const maxRule = Math.max(1, ...ruleKeys.map((rid) => stats.alerts_by_rule[rid] ?? 0))

  return (
    <div className="stack-lg">
      <div className="page-header">
        <div>
          <h1 className="page-title">SOC Operations Overview</h1>
          <p className="page-subtitle">
            Real-time telemetry summary and deterministic rule detections from the database.
          </p>
        </div>
        <button type="button" className="btn" onClick={reload}>
          Refresh
        </button>
      </div>

      <section className="kpi-grid" aria-label="Operational metrics">
        <article className="kpi-card">
          <div className="kpi-card__top">
            <span className="kpi-card__label">Total Events</span>
            <span className="kpi-card__icon">
              <DatabaseIcon />
            </span>
          </div>
          <strong className="kpi-card__value">{formatNumber(stats.total_events)}</strong>
          <span className="kpi-card__meta">Linux &amp; Windows records</span>
        </article>

        <article className="kpi-card">
          <div className="kpi-card__top">
            <span className="kpi-card__label">Total Alerts</span>
            <span className="kpi-card__icon">
              <AlertTriangleIcon />
            </span>
          </div>
          <strong className="kpi-card__value">{formatNumber(stats.total_alerts)}</strong>
          <span className="kpi-card__meta">Rule matches persisted</span>
        </article>

        <article className="kpi-card kpi-card--open">
          <div className="kpi-card__top">
            <span className="kpi-card__label">Open Alerts</span>
            <span className="kpi-card__icon">
              <ActivityIcon />
            </span>
          </div>
          <strong className="kpi-card__value">{formatNumber(stats.open_alerts)}</strong>
          <span className="kpi-card__meta">Active triage queue</span>
        </article>

        <article className="kpi-card">
          <div className="kpi-card__top">
            <span className="kpi-card__label">Triaged Alerts</span>
            <span className="kpi-card__icon">
              <ClockIcon />
            </span>
          </div>
          <strong className="kpi-card__value">{formatNumber(stats.triaged_alerts)}</strong>
          <span className="kpi-card__meta">Under investigation</span>
        </article>

        <article className="kpi-card">
          <div className="kpi-card__top">
            <span className="kpi-card__label">Closed Alerts</span>
            <span className="kpi-card__icon">
              <CheckCircleIcon />
            </span>
          </div>
          <strong className="kpi-card__value">{formatNumber(stats.closed_alerts)}</strong>
          <span className="kpi-card__meta">Resolved detections</span>
        </article>
      </section>

      <section className="split-grid" aria-label="Detection overview">
        <article className="panel">
          <div className="panel__header">
            <h2 className="panel__title">Alerts by Severity</h2>
            <span className="muted-text mono">{formatNumber(stats.total_alerts)} total</span>
          </div>
          <ul className="breakdown-list">
            {severityKeys.map((severity) => {
              const count = stats.alerts_by_severity[severity] ?? 0
              const widthPct = count > 0 ? Math.max(4, Math.round((count / maxSeverity) * 100)) : 0
              return (
                <li key={severity} className="breakdown-item">
                  <div className="breakdown-item__top">
                    <div className="breakdown-item__label">
                      <SeverityBadge severity={severity} />
                    </div>
                    <span className="breakdown-item__count">{formatNumber(count)}</span>
                  </div>
                  <div className="bar-track">
                    <div
                      className={`bar-fill bar-fill--sev-${severity.toLowerCase()}`}
                      style={{ width: `${widthPct}%` }}
                    />
                  </div>
                </li>
              )
            })}
          </ul>
        </article>

        <article className="panel">
          <div className="panel__header">
            <h2 className="panel__title">Detection Rule Activity</h2>
            <span className="muted-text mono">{ruleKeys.length} active rules</span>
          </div>
          <ul className="breakdown-list">
            {ruleKeys.map((ruleId) => {
              const count = stats.alerts_by_rule[ruleId] ?? 0
              const widthPct = count > 0 ? Math.max(4, Math.round((count / maxRule) * 100)) : 0
              return (
                <li key={ruleId} className="breakdown-item">
                  <div className="breakdown-item__top">
                    <div className="breakdown-item__label">
                      <span className="code-pill">{ruleId}</span>
                      {RULE_LABELS[ruleId] && (
                        <span className="breakdown-item__sub">{RULE_LABELS[ruleId]}</span>
                      )}
                    </div>
                    <span className="breakdown-item__count">{formatNumber(count)}</span>
                  </div>
                  <div className="bar-track">
                    <div
                      className="bar-fill bar-fill--rule"
                      style={{ width: `${widthPct}%` }}
                    />
                  </div>
                </li>
              )
            })}
          </ul>
        </article>
      </section>

      <section className="panel">
        <div className="panel__header">
          <h2 className="panel__title">Recent Alerts</h2>
          <button type="button" className="btn btn--ghost" onClick={onNavigateAlerts}>
            Open Alert Queue →
          </button>
        </div>

        {recentAlerts.length === 0 ? (
          <StateBanner
            kind="empty"
            title="No alerts detected"
            message="The events database currently has no triggered alerts."
          />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Last Seen</th>
                  <th>Rule ID</th>
                  <th>Alert Title</th>
                  <th>Hostname</th>
                  <th>Username</th>
                  <th>Severity</th>
                  <th>Status</th>
                  <th>Events</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {recentAlerts.map((alert) => (
                  <tr
                    key={alert.alert_id}
                    className={`clickable-row row--${alert.severity.toLowerCase()}-sev`}
                    onClick={() => onSelectAlert(alert.alert_id)}
                  >
                    <td className="mono cell-nowrap">{formatUtcTimestamp(alert.last_seen)}</td>
                    <td>
                      <span className="code-pill">{alert.rule_id}</span>
                    </td>
                    <td className="cell-strong">{alert.title}</td>
                    <td className="mono">{alert.hostname}</td>
                    <td className="mono">{alert.username ?? '—'}</td>
                    <td>
                      <SeverityBadge severity={alert.severity} />
                    </td>
                    <td>
                      <StatusBadge status={alert.status} />
                    </td>
                    <td className="mono">{alert.event_count}</td>
                    <td>
                      <button
                        type="button"
                        className="btn btn--xs btn--primary"
                        onClick={(e) => {
                          e.stopPropagation()
                          onSelectAlert(alert.alert_id)
                        }}
                      >
                        View
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  )
}
