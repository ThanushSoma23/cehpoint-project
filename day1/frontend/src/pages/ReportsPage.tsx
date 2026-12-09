import { useCallback, useState } from 'react'

import { ApiError, fetchDailyReport, getDailyReportDownloadUrl } from '../api/client'
import { SeverityBadge } from '../components/SeverityBadge'
import { StateBanner } from '../components/StateBanner'
import { StatusBadge } from '../components/StatusBadge'
import { useAsyncData } from '../hooks/useAsyncData'
import { formatUtcTimestamp, severityRank } from '../utils/format'

interface ReportsPageProps {
  onSelectCase: (caseId: string) => void
  onSelectAlert: (alertId: string) => void
}

function getTodayUtcDateString(): string {
  return new Date().toISOString().slice(0, 10)
}

export function ReportsPage({ onSelectCase, onSelectAlert }: ReportsPageProps) {
  const [selectedDate, setSelectedDate] = useState<string>(getTodayUtcDateString)

  const fetcher = useCallback(
    (signal: AbortSignal) => fetchDailyReport(selectedDate, signal),
    [selectedDate],
  )

  const { data: report, error, loading, reload } = useAsyncData(
    `report:${selectedDate}`,
    fetcher,
  )

  const errorMessage =
    error instanceof ApiError ? error.message : 'Unable to generate daily security report.'

  return (
    <div className="stack-lg">
      <div className="page-header">
        <div>
          <h1 className="page-title">Daily Security Incident Report</h1>
          <p className="page-subtitle">
            Client-facing daily summary built strictly from persisted SQLite alerts and cases, separating AI assessments from analyst-confirmed findings.
          </p>
        </div>

        <div className="inline-actions">
          <label className="inline-control">
            <span className="field__label">Report Date (UTC)</span>
            <input
              type="date"
              className="input input--compact"
              value={selectedDate}
              onChange={(e) => {
                if (e.target.value) {
                  setSelectedDate(e.target.value)
                }
              }}
            />
          </label>
          <a
            className="btn btn--primary"
            href={getDailyReportDownloadUrl(selectedDate, 'pdf')}
            download={`sentineldesk-daily-report-${selectedDate}.pdf`}
          >
            Download PDF
          </a>
          <a
            className="btn"
            href={getDailyReportDownloadUrl(selectedDate, 'html')}
            download={`sentineldesk-daily-report-${selectedDate}.html`}
          >
            Download HTML
          </a>
          <button type="button" className="btn" onClick={reload}>
            Refresh
          </button>
        </div>
      </div>

      {report && report.available_dates.length > 0 && (
        <section className="panel panel--secondary" aria-label="Dates with persisted activity">
          <div className="inline-actions">
            <span className="field__label">Dates with Database Activity:</span>
            {report.available_dates.slice(0, 8).map((dt) => (
              <button
                key={dt}
                type="button"
                className={`btn btn--xs ${dt === selectedDate ? 'btn--primary' : ''}`}
                onClick={() => setSelectedDate(dt)}
              >
                {dt}
              </button>
            ))}
          </div>
        </section>
      )}

      {loading && (
        <div className="stack-md" aria-busy="true">
          <StateBanner
            kind="loading"
            title="Generating daily report..."
            message={`Querying SQLite telemetry and case dispositions for ${selectedDate}.`}
          />
          <div className="skeleton-box skeleton-box--tall" />
        </div>
      )}

      {!loading && error !== null && (
        <StateBanner
          kind="error"
          title="Report generation failed"
          message={errorMessage}
          onRetry={reload}
        />
      )}

      {!loading && error === null && report && (
        <>
          <section className="panel">
            <div className="panel__header">
              <div>
                <h2 className="panel__title">Reporting Period &amp; Integrity Metadata</h2>
                <p className="muted-text">
                  Window: <span className="mono">{formatUtcTimestamp(report.period_start)}</span> to{' '}
                  <span className="mono">{formatUtcTimestamp(report.period_end)}</span>
                </p>
              </div>
              <span className="mono muted-text">
                Generated: {formatUtcTimestamp(report.generated_at)}
              </span>
            </div>

            <div className="kpi-grid kpi-grid--6">
              <article className="kpi-card">
                <span className="kpi-card__label">Total Alerts</span>
                <strong className="kpi-card__value">{report.total_alerts}</strong>
              </article>
              <article className="kpi-card">
                <span className="kpi-card__label">Cases Opened</span>
                <strong className="kpi-card__value">{report.cases_opened}</strong>
              </article>
              <article className="kpi-card">
                <span className="kpi-card__label">Cases Closed</span>
                <strong className="kpi-card__value">{report.cases_closed}</strong>
              </article>
              <article className="kpi-card kpi-card--open">
                <span className="kpi-card__label">Confirmed Suspicious</span>
                <strong className="kpi-card__value">{report.confirmed_suspicious_cases}</strong>
                <span className="kpi-card__meta">Analyst confirmed</span>
              </article>
              <article className="kpi-card">
                <span className="kpi-card__label">False Positives</span>
                <strong className="kpi-card__value">{report.false_positive_cases}</strong>
                <span className="kpi-card__meta">Analyst confirmed</span>
              </article>
              <article className="kpi-card">
                <span className="kpi-card__label">Untriaged / Pending</span>
                <strong className="kpi-card__value">{report.untriaged_cases}</strong>
              </article>
            </div>
          </section>

          <div className="split-grid">
            <section className="panel">
              <div className="panel__header">
                <h2 className="panel__title">AI Assessments vs Analyst Confirmations</h2>
              </div>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Classification Source</th>
                      <th>Count</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr>
                      <td>AI-Assessed Suspicious / True Positive (Advisory)</td>
                      <td className="mono cell-strong">{report.ai_assessed_suspicious}</td>
                    </tr>
                    <tr>
                      <td>AI-Assessed False Positive (Advisory)</td>
                      <td className="mono cell-strong">{report.ai_assessed_false_positive}</td>
                    </tr>
                    <tr>
                      <td>Analyst-Confirmed Suspicious / True Positive</td>
                      <td className="mono cell-strong">{report.confirmed_suspicious_cases}</td>
                    </tr>
                    <tr>
                      <td>Analyst-Confirmed False Positive</td>
                      <td className="mono cell-strong">{report.false_positive_cases}</td>
                    </tr>
                    <tr>
                      <td>Untriaged / Pending Analyst Review</td>
                      <td className="mono cell-strong">{report.untriaged_cases}</td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </section>

            <section className="panel">
              <div className="panel__header">
                <h2 className="panel__title">Alerts by Severity &amp; Affected Hosts</h2>
              </div>
              {Object.keys(report.alerts_by_severity).length === 0 ? (
                <p className="muted-text">No alerts recorded in this reporting window.</p>
              ) : (
                <ul className="breakdown-list">
                  {Object.entries(report.alerts_by_severity)
                    .sort(([a], [b]) => severityRank(a) - severityRank(b))
                    .map(([sev, count]) => (
                      <li key={sev} className="breakdown-item__top">
                        <SeverityBadge severity={sev} />
                        <span className="mono cell-strong">{count}</span>
                      </li>
                    ))}
                </ul>
              )}

              <div style={{ marginTop: 14 }}>
                <span className="field__label">Affected Hosts ({report.affected_hosts.length})</span>
                <div className="timeline-meta" style={{ marginTop: 6 }}>
                  {report.affected_hosts.length === 0 ? (
                    <span className="muted-text">None</span>
                  ) : (
                    report.affected_hosts.map((host) => (
                      <code key={host} className="inline-code">
                        {host}
                      </code>
                    ))
                  )}
                </div>
              </div>
            </section>
          </div>

          <section className="panel">
            <div className="panel__header">
              <h2 className="panel__title">
                Important Incidents ({report.important_incidents.length})
              </h2>
            </div>

            {report.important_incidents.length === 0 ? (
              <StateBanner
                kind="empty"
                title="No incidents recorded for this date"
                message={`No alerts or cases matched ${report.report_date}. Select another date with persisted database activity above or inspect the Cases queue.`}
              />
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Severity</th>
                      <th>Rule</th>
                      <th>Incident</th>
                      <th>Host</th>
                      <th>Status</th>
                      <th>AI Verdict (Advisory)</th>
                      <th>Analyst Verdict</th>
                      <th>Open</th>
                    </tr>
                  </thead>
                  <tbody>
                    {report.important_incidents.map((item) => (
                      <tr key={`${item.alert_id}-${item.case_id ?? 'none'}`}>
                        <td>
                          <SeverityBadge severity={item.severity} />
                        </td>
                        <td>
                          <span className="code-pill">{item.rule_id}</span>
                        </td>
                        <td className="cell-strong">{item.title}</td>
                        <td className="mono">{item.hostname}</td>
                        <td>
                          <StatusBadge status={item.status} />
                        </td>
                        <td>
                          {item.ai_verdict ? (
                            <span className="badge badge--ai">{item.ai_verdict}</span>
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
                        <td>
                          {item.case_id ? (
                            <button
                              type="button"
                              className="btn btn--xs btn--primary"
                              onClick={() => onSelectCase(item.case_id!)}
                            >
                              Case
                            </button>
                          ) : (
                            <button
                              type="button"
                              className="btn btn--xs"
                              onClick={() => onSelectAlert(item.alert_id)}
                            >
                              Alert
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <div className="split-grid">
            <section className="panel">
              <div className="panel__header">
                <h2 className="panel__title">Key Findings</h2>
              </div>
              <ul className="compact-list">
                {report.key_findings.map((finding, idx) => (
                  <li key={idx} className="muted-text">
                    {finding}
                  </li>
                ))}
              </ul>
            </section>

            <section className="panel">
              <div className="panel__header">
                <h2 className="panel__title">Recommended Actions</h2>
              </div>
              <ul className="compact-list">
                {report.recommended_actions.map((rec, idx) => (
                  <li key={idx} className="muted-text">
                    {rec}
                  </li>
                ))}
              </ul>
            </section>
          </div>
        </>
      )}
    </div>
  )
}
