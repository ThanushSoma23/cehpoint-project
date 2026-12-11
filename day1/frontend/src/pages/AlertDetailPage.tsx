import { useCallback, useState } from 'react'

import { ApiError, fetchAlertDetail, fetchAlertEvidence, fetchAlerts } from '../api/client'
import { AgentTriagePanel } from '../components/AgentTriagePanel'
import { EvidenceViewerModal } from '../components/EvidenceViewerModal'
import { ProcessChain } from '../components/ProcessChain'
import { SeverityBadge } from '../components/SeverityBadge'
import { StateBanner } from '../components/StateBanner'
import { StatusBadge } from '../components/StatusBadge'
import { useAsyncData } from '../hooks/useAsyncData'
import { formatDuration, formatShortTime, formatUtcTimestamp } from '../utils/format'

interface AlertDetailPageProps {
  alertId: string
  onBack: () => void
  onSelectAlert: (alertId: string) => void
  onOpenCase: (caseId: string) => void
}

export function AlertDetailPage({
  alertId,
  onBack,
  onSelectAlert,
  onOpenCase,
}: AlertDetailPageProps) {
  const [railSearch, setRailSearch] = useState('')
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({})
  const [inspectedEventId, setInspectedEventId] = useState<string | null>(null)

  const detailFetcher = useCallback(
    async (signal: AbortSignal) => {
      const [detail, evidence] = await Promise.all([
        fetchAlertDetail(alertId, signal),
        fetchAlertEvidence(alertId, signal),
      ])
      return { alert: detail, evidence }
    },
    [alertId],
  )

  const railFetcher = useCallback(
    (signal: AbortSignal) => fetchAlerts({ page: 1, page_size: 50, search: railSearch }, signal),
    [railSearch],
  )

  const { data, error, loading, reload } = useAsyncData(`alert:${alertId}`, detailFetcher)
  const {
    data: railData,
    error: railError,
    loading: railLoading,
  } = useAsyncData(`rail:${railSearch}`, railFetcher)

  const toggleRaw = (eventId: string) => {
    setExpandedIds((prev) => ({ ...prev, [eventId]: !prev[eventId] }))
  }

  const expandAll = (open: boolean) => {
    if (!data) {
      return
    }
    const next: Record<string, boolean> = {}
    for (const evt of data.evidence.events) {
      next[evt.event_id] = open
    }
    setExpandedIds(next)
  }

  const isNotFound = error instanceof ApiError && error.status === 404
  const errorMessage =
    error instanceof ApiError ? error.message : 'Unexpected error while loading alert details.'

  return (
    <div className="stack-md">
      <div className="page-header">
        <button type="button" className="btn btn--ghost" onClick={onBack}>
          ← Back to Alert Queue
        </button>
        {!loading && error === null && (
          <button type="button" className="btn" onClick={reload}>
            Refresh Evidence
          </button>
        )}
      </div>

      <div className="workspace-split">
        <aside className="queue-rail" aria-label="Alert context queue">
          <div className="panel__header" style={{ marginBottom: 0 }}>
            <h2 className="panel__title">Alert Context</h2>
            {railData && <span className="muted-text mono">{railData.total}</span>}
          </div>

          <label className="field">
            <span className="sr-only">Filter alerts in side rail</span>
            <input
              type="search"
              className="input"
              placeholder="Filter queue..."
              value={railSearch}
              onChange={(e) => setRailSearch(e.target.value)}
            />
          </label>

          {railLoading && <p className="muted-text">Loading alert queue...</p>}

          {!railLoading && railError !== null && (
            <p className="muted-text">Unable to load alert queue list.</p>
          )}

          {!railLoading && railError === null && railData && railData.items.length === 0 && (
            <p className="muted-text">No alerts match filter.</p>
          )}

          {!railLoading && railError === null && railData && railData.items.length > 0 && (
            <ul className="queue-rail__list">
              {railData.items.map((item) => {
                const isSelected = item.alert_id === alertId
                return (
                  <li key={item.alert_id}>
                    <button
                      type="button"
                      className={`rail-item ${isSelected ? 'rail-item--active' : ''}`}
                      aria-current={isSelected ? 'true' : undefined}
                      onClick={() => onSelectAlert(item.alert_id)}
                    >
                      <div className="rail-item__top">
                        <span className="code-pill">{item.rule_id}</span>
                        <SeverityBadge severity={item.severity} />
                      </div>
                      <span className="rail-item__title">{item.title}</span>
                      <div className="rail-item__meta">
                        <span>{item.hostname}</span>
                        <span>{formatShortTime(item.last_seen)}</span>
                      </div>
                    </button>
                  </li>
                )
              })}
            </ul>
          )}
        </aside>

        <div className="investigation-main">
          {loading && (
            <div className="stack-md" aria-busy="true">
              <StateBanner
                kind="loading"
                title="Loading investigation workspace..."
                message={`Fetching alert ${alertId} and its chronological event evidence.`}
              />
              <div className="skeleton-box skeleton-box--tall" />
            </div>
          )}

          {!loading && error !== null && (
            <StateBanner
              kind="error"
              title={isNotFound ? 'Alert not found (404)' : 'Failed to load alert'}
              message={errorMessage}
              onRetry={isNotFound ? onBack : reload}
            />
          )}

          {!loading && error === null && data && (
            <>
              <section className="panel" aria-label="Alert overview">
                <div className="detail-header">
                  <div className="detail-header__badges">
                    <SeverityBadge severity={data.alert.severity} />
                    <StatusBadge status={data.alert.status} />
                    <span className="code-pill">{data.alert.rule_id}</span>
                  </div>
                  <h1 className="page-title">{data.alert.title}</h1>
                  <p className="detail-description">{data.alert.description}</p>
                </div>

                <dl className="detail-grid">
                  <div className="detail-item">
                    <dt>Hostname</dt>
                    <dd className="mono">{data.alert.hostname}</dd>
                  </div>
                  <div className="detail-item">
                    <dt>Username</dt>
                    <dd className="mono">{data.alert.username ?? '—'}</dd>
                  </div>
                  <div className="detail-item">
                    <dt>Source IP</dt>
                    <dd className="mono">{data.alert.source_ip ?? '—'}</dd>
                  </div>
                  <div className="detail-item">
                    <dt>Event Count</dt>
                    <dd className="mono">{data.alert.event_count}</dd>
                  </div>
                  <div className="detail-item">
                    <dt>First Seen</dt>
                    <dd className="mono">{formatUtcTimestamp(data.alert.first_seen)}</dd>
                  </div>
                  <div className="detail-item">
                    <dt>Last Seen</dt>
                    <dd className="mono">{formatUtcTimestamp(data.alert.last_seen)}</dd>
                  </div>
                  <div className="detail-item">
                    <dt>Window Span</dt>
                    <dd className="mono">
                      {formatDuration(data.alert.first_seen, data.alert.last_seen)}
                    </dd>
                  </div>
                  <div className="detail-item">
                    <dt>Alert ID</dt>
                    <dd className="mono">{data.alert.alert_id}</dd>
                  </div>
                </dl>

                {data.alert.rule_metadata && (
                  <div className="rule-note">
                    <span className="field__label">
                      Overview — {data.alert.rule_metadata.name}
                    </span>
                    <p className="muted-text">{data.alert.rule_metadata.description}</p>
                  </div>
                )}
              </section>

              <AgentTriagePanel
                alertId={data.alert.alert_id}
                onInvestigationCompleted={reload}
                onOpenCase={onOpenCase}
                onInspectEvent={(eventId) => setInspectedEventId(eventId)}
              />

              <ProcessChain events={data.evidence.events} />

              <section className="panel" aria-label="Evidence timeline and raw logs">
                <div className="panel__header">
                  <div>
                    <h2 className="panel__title">
                      Evidence Timeline ({data.evidence.total_evidence})
                    </h2>
                    <p className="muted-text">
                      Chronological persisted events and raw evidence retrieved from the database.
                    </p>
                  </div>
                  {data.evidence.events.length > 0 && (
                    <div className="inline-actions">
                      <button
                        type="button"
                        className="btn btn--primary btn--xs"
                        onClick={() => expandAll(true)}
                      >
                        Expand All
                      </button>
                      <button
                        type="button"
                        className="btn btn--ghost btn--xs"
                        onClick={() => expandAll(false)}
                      >
                        Collapse All
                      </button>
                    </div>
                  )}
                </div>

                {data.evidence.events.length === 0 ? (
                  <StateBanner
                    kind="empty"
                    title="No evidence events"
                    message="This alert does not reference any evidence event records."
                  />
                ) : (
                  <ol className="timeline">
                    {data.evidence.events.map((evt, index) => {
                      const isExpanded = Boolean(expandedIds[evt.event_id])
                      return (
                        <li key={evt.event_id} className="timeline-item">
                          <div className="timeline-item__marker">{index + 1}</div>
                          <div className="timeline-card">
                            <div className="timeline-card__top">
                              <div className="timeline-card__tags">
                                <SeverityBadge severity={evt.event_severity} />
                                <span className="code-pill">{evt.action}</span>
                                <span className="mono muted-text">
                                  {formatUtcTimestamp(evt.timestamp)}
                                </span>
                              </div>
                              <button
                                type="button"
                                className="btn btn--xs"
                                aria-expanded={isExpanded}
                                onClick={() => toggleRaw(evt.event_id)}
                              >
                                {isExpanded ? 'Hide Raw Evidence' : 'Inspect Raw Evidence'}
                              </button>
                            </div>

                            <div className="timeline-meta">
                              <span>
                                <strong>Event ID:</strong>{' '}
                                <button
                                  type="button"
                                  className="link-code-btn"
                                  onClick={() => setInspectedEventId(evt.event_id)}
                                >
                                  {evt.event_id}
                                </button>
                              </span>
                              <span>
                                <strong>Source:</strong>{' '}
                                <code className="inline-code">
                                  {evt.source_file}
                                  {evt.source_line_number !== null
                                    ? `:${evt.source_line_number}`
                                    : ''}
                                </code>
                              </span>
                              {evt.source_event_id !== null && (
                                <span>
                                  <strong>EventID:</strong>{' '}
                                  <code className="inline-code">{evt.source_event_id}</code>
                                </span>
                              )}
                              <span>
                                <strong>Host:</strong>{' '}
                                <code className="inline-code">{evt.hostname}</code>
                              </span>
                              {evt.username && (
                                <span>
                                  <strong>User:</strong>{' '}
                                  <code className="inline-code">{evt.username}</code>
                                </span>
                              )}
                              {evt.source_ip && (
                                <span>
                                  <strong>Source IP:</strong>{' '}
                                  <code className="inline-code">{evt.source_ip}</code>
                                </span>
                              )}
                              {evt.process_name && (
                                <span>
                                  <strong>Process:</strong>{' '}
                                  <code className="inline-code">
                                    {evt.process_name}
                                    {evt.process_id ? ` (PID ${evt.process_id}` : ''}
                                    {evt.parent_process_id
                                      ? `, PPID ${evt.parent_process_id})`
                                      : evt.process_id
                                        ? ')'
                                        : ''}
                                  </code>
                                </span>
                              )}
                            </div>

                            {evt.command_line && (
                              <div className="cmd-preview">
                                <span className="field__label">Command Line</span>
                                <pre className="raw-pre">{evt.command_line}</pre>
                              </div>
                            )}

                            {isExpanded && (
                              <div className="raw-panel">
                                <div>
                                  <span className="field__label">Raw Evidence</span>
                                  <pre className="raw-pre">{evt.raw_event}</pre>
                                </div>
                                {Object.keys(evt.additional_fields).length > 0 && (
                                  <div>
                                    <span className="field__label">Additional Fields</span>
                                    <pre className="raw-pre">
                                      {JSON.stringify(evt.additional_fields, null, 2)}
                                    </pre>
                                  </div>
                                )}
                              </div>
                            )}
                          </div>
                        </li>
                      )
                    })}
                  </ol>
                )}
              </section>
            </>
          )}
        </div>
      </div>

      <EvidenceViewerModal
        eventId={inspectedEventId}
        onClose={() => setInspectedEventId(null)}
      />
    </div>
  )
}
