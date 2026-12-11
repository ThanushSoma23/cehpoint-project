import { useCallback, useState } from 'react'

import {
  ApiError,
  fetchCaseDetail,
  fetchCaseEvidence,
  fetchCaseTimeline,
  fetchExecutionTrace,
  triggerAlertInvestigation,
} from '../api/client'
import { AnalystDecisionPanel } from '../components/AnalystDecisionPanel'
import { CaseCommentsPanel } from '../components/CaseCommentsPanel'
import { CaseEvidencePanel } from '../components/CaseEvidencePanel'
import { CaseTimelinePanel } from '../components/CaseTimelinePanel'
import { EvidenceViewerModal } from '../components/EvidenceViewerModal'
import { ProcessChain } from '../components/ProcessChain'
import { SeverityBadge } from '../components/SeverityBadge'
import { StateBanner } from '../components/StateBanner'
import { StatusBadge } from '../components/StatusBadge'
import { useAsyncData } from '../hooks/useAsyncData'
import type { ExecutionTraceResponse } from '../types/soc'
import { formatDuration, formatUtcTimestamp } from '../utils/format'

interface CaseDetailPageProps {
  caseId: string
  currentAnalystUsername?: string
  onBackToCases: () => void
  onOpenAlert: (alertId: string) => void
}

export function CaseDetailPage({
  caseId,
  currentAnalystUsername,
  onBackToCases,
  onOpenAlert,
}: CaseDetailPageProps) {
  const [investigating, setInvestigating] = useState(false)
  const [actionError, setActionError] = useState<string | null>(null)
  const [showTrace, setShowTrace] = useState(false)
  const [inspectedEventId, setInspectedEventId] = useState<string | null>(null)

  const fetcher = useCallback(
    async (signal: AbortSignal) => {
      const [caseData, evidence, timeline] = await Promise.all([
        fetchCaseDetail(caseId, signal),
        fetchCaseEvidence(caseId, signal),
        fetchCaseTimeline(caseId, signal),
      ])
      let trace: ExecutionTraceResponse | null = null
      if (caseData.latest_run_id) {
        trace = await fetchExecutionTrace(caseData.latest_run_id, signal)
      }
      return { caseData, evidence, timeline, trace }
    },
    [caseId],
  )

  const { data, error, loading, reload } = useAsyncData(`case:${caseId}`, fetcher)

  const handleRunAiTriage = async () => {
    if (!data) {
      return
    }
    setInvestigating(true)
    setActionError(null)
    try {
      await triggerAlertInvestigation(data.caseData.alert_id)
      reload()
    } catch (err) {
      setActionError(
        err instanceof ApiError ? err.message : 'AI investigation request failed.',
      )
    } finally {
      setInvestigating(false)
    }
  }

  const isNotFound = error instanceof ApiError && error.status === 404
  const errorMessage =
    error instanceof ApiError ? error.message : 'Unexpected error while loading case workspace.'

  return (
    <div className="stack-lg">
      <div className="page-header">
        <button type="button" className="btn btn--ghost" onClick={onBackToCases}>
          ← Back to Cases
        </button>
        {data && (
          <div className="inline-actions">
            <button
              type="button"
              className="btn"
              onClick={() => onOpenAlert(data.caseData.alert_id)}
            >
              View Linked Alert
            </button>
            <button
              type="button"
              className="btn btn--primary"
              disabled={investigating}
              onClick={handleRunAiTriage}
            >
              {investigating
                ? 'Running AI Triage...'
                : data.caseData.latest_run_id
                  ? 'Re-run AI Triage'
                  : 'Investigate with AI'}
            </button>
            <button type="button" className="btn" onClick={reload}>
              Refresh
            </button>
          </div>
        )}
      </div>

      {actionError && (
        <StateBanner kind="error" title="AI Investigation Error" message={actionError} />
      )}

      {loading && (
        <div className="stack-md" aria-busy="true">
          <StateBanner
            kind="loading"
            title="Loading SOC Case Workspace..."
            message={`Loading case ${caseId}, persisted evidence, comments, and timeline.`}
          />
          <div className="skeleton-box skeleton-box--tall" />
        </div>
      )}

      {!loading && error !== null && (
        <StateBanner
          kind="error"
          title={isNotFound ? 'Case not found (404)' : 'Failed to load case'}
          message={errorMessage}
          onRetry={isNotFound ? onBackToCases : reload}
        />
      )}

      {!loading && error === null && data && (
        <>
          {/* 1. Case Summary & Original Alert Information */}
          <section className="panel" aria-label="Case Summary and Alert Context">
            <div className="detail-header">
              <div className="detail-header__badges">
                <StatusBadge status={data.caseData.status} />
                <SeverityBadge severity={data.caseData.severity} />
                {data.caseData.alert && (
                  <span className="code-pill">{data.caseData.alert.rule_id}</span>
                )}
                <span className="code-pill">
                  effective verdict: {data.caseData.verdict}
                </span>
                <span className="mono muted-text">Case {data.caseData.case_id}</span>
              </div>
              <h1 className="page-title">{data.caseData.title}</h1>
              <p className="detail-description">{data.caseData.summary}</p>
            </div>

            {data.caseData.failure_reason && (
              <div style={{ marginBottom: 12 }}>
                <StateBanner
                  kind="error"
                  title={`AI Fallback Notice (${data.caseData.status})`}
                  message={data.caseData.failure_reason}
                />
              </div>
            )}

            <dl className="detail-grid">
              <div className="detail-item">
                <dt>Linked Alert ID</dt>
                <dd className="mono">{data.caseData.alert_id}</dd>
              </div>
              <div className="detail-item">
                <dt>Hostname</dt>
                <dd className="mono">{data.caseData.alert?.hostname ?? '—'}</dd>
              </div>
              <div className="detail-item">
                <dt>Username</dt>
                <dd className="mono">{data.caseData.alert?.username ?? '—'}</dd>
              </div>
              <div className="detail-item">
                <dt>Source IP</dt>
                <dd className="mono">{data.caseData.alert?.source_ip ?? '—'}</dd>
              </div>
              <div className="detail-item">
                <dt>Created At</dt>
                <dd className="mono">{formatUtcTimestamp(data.caseData.created_at)}</dd>
              </div>
              <div className="detail-item">
                <dt>Latest Activity</dt>
                <dd className="mono">
                  {formatUtcTimestamp(data.caseData.latest_activity_at)}
                </dd>
              </div>
              <div className="detail-item">
                <dt>Alert Window</dt>
                <dd className="mono">
                  {data.caseData.alert
                    ? formatDuration(
                        data.caseData.alert.first_seen,
                        data.caseData.alert.last_seen,
                      )
                    : '—'}
                </dd>
              </div>
              <div className="detail-item">
                <dt>Evidence Events</dt>
                <dd className="mono">{data.evidence.total_evidence}</dd>
              </div>
            </dl>

            {data.caseData.alert && (
              <div className="rule-note">
                <span className="field__label">
                  Original Detection Alert — {data.caseData.alert.rule_name}
                </span>
                <p className="muted-text">{data.caseData.alert.description}</p>
              </div>
            )}
          </section>

          {/* 2. Analyst Decision vs AI Assessment & Case Lifecycle Controls */}
          <AnalystDecisionPanel
            caseData={data.caseData}
            currentAnalystUsername={currentAnalystUsername}
            onUpdated={reload}
          />

          {/* 3. AI Structured Triage Breakdown (Confirmed Evidence vs Inferences/Unknowns/Actions) */}
          <section className="panel" aria-label="AI Triage Findings">
            <div className="panel__header">
              <div>
                <h2 className="panel__title">Structured Analysis &amp; Recommendations</h2>
                <p className="muted-text">
                  Confirmed database evidence is separated from analytical inferences and open questions to guide junior analyst review.
                </p>
              </div>
            </div>

            <div className="stack-md">
              {data.caseData.confirmed_evidence.length > 0 && (
                <div className="stack-sm">
                  <span className="field__label">
                    AI Confirmed Evidence Citations ({data.caseData.confirmed_evidence.length})
                  </span>
                  {data.caseData.confirmed_evidence.map((item, idx) => (
                    <div key={`${item.finding}-${idx}`} className="rule-note">
                      <div className="timeline-card__top">
                        <strong>{item.finding}</strong>
                        <span className="code-pill">
                          {Math.round(item.confidence * 100)}% conf
                        </span>
                      </div>
                      <p className="muted-text">{item.explanation}</p>
                      <div className="timeline-meta">
                        {item.evidence.map((ev, eIdx) => (
                          <button
                            key={`${ev.event_id}-${eIdx}`}
                            type="button"
                            className="link-code-btn"
                            onClick={() => setInspectedEventId(ev.event_id)}
                            title="Open persisted event record"
                          >
                            {ev.event_id} ({ev.relevant_field})
                          </button>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              )}

              <div className="split-grid">
                <div className="analysis-box">
                  <span className="field__label">
                    AI Inferences (Unconfirmed — Verify Against Evidence)
                  </span>
                  {data.caseData.inferences.length === 0 ? (
                    <p className="muted-text">No analytical inferences recorded.</p>
                  ) : (
                    <ul className="compact-list">
                      {data.caseData.inferences.map((inf, idx) => (
                        <li key={idx} className="muted-text">
                          {inf}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>

                <div className="analysis-box">
                  <span className="field__label">Unknowns &amp; Gaps to Verify</span>
                  {data.caseData.unknowns.length === 0 ? (
                    <p className="muted-text">No open unknowns recorded.</p>
                  ) : (
                    <ul className="compact-list">
                      {data.caseData.unknowns.map((unk, idx) => (
                        <li key={idx} className="muted-text">
                          {unk}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>

              {data.caseData.recommendations.length > 0 && (
                <div className="analysis-box">
                  <span className="field__label">Recommended Next Actions</span>
                  <ul className="compact-list">
                    {data.caseData.recommendations.map((rec, idx) => (
                      <li key={idx} className="muted-text">
                        {rec}
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              {data.trace && (
                <div className="stack-sm">
                  <div className="inline-actions">
                    <button
                      type="button"
                      className="btn btn--xs"
                      aria-expanded={showTrace}
                      onClick={() => setShowTrace((prev) => !prev)}
                    >
                      {showTrace
                        ? 'Hide Investigation Execution Trace'
                        : 'Inspect Investigation Execution Trace'}
                    </button>
                    <span className="mono muted-text">
                      Run {data.trace.run.run_id.slice(0, 8)} • {data.trace.run.status} •{' '}
                      {data.trace.run.model_name} • {data.trace.tool_calls.length} tool call(s)
                      {data.trace.run.duration_ms !== null
                        ? ` • ${Math.round(data.trace.run.duration_ms)} ms`
                        : ''}
                    </span>
                  </div>

                  {showTrace && (
                    <div className="raw-panel">
                      <dl className="detail-grid">
                        <div className="detail-item">
                          <dt>Started</dt>
                          <dd className="mono">{formatUtcTimestamp(data.trace.run.started_at)}</dd>
                        </div>
                        <div className="detail-item">
                          <dt>Tool Calls</dt>
                          <dd className="mono">
                            {data.trace.run.tool_calls_used} / {data.trace.run.max_tool_calls}
                          </dd>
                        </div>
                        <div className="detail-item">
                          <dt>Verified Evidence IDs</dt>
                          <dd className="mono">{data.trace.run.evidence_event_ids.length}</dd>
                        </div>
                      </dl>

                      {data.trace.tool_calls.length > 0 && (
                        <div>
                          <span className="field__label">Read-Only Tool Invocations</span>
                          <pre className="raw-pre">
                            {JSON.stringify(data.trace.tool_calls, null, 2)}
                          </pre>
                        </div>
                      )}

                      <div>
                        <span className="field__label">Model Turn Responses</span>
                        <pre className="raw-pre">
                          {JSON.stringify(data.trace.model_responses, null, 2)}
                        </pre>
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>
          </section>

          {/* 4. Process Ancestry (if Windows 4688 events exist) */}
          <ProcessChain events={data.evidence.events} />

          {/* 5. Detailed Persisted Evidence Viewer */}
          <CaseEvidencePanel
            events={data.evidence.events}
            importanceByEvent={data.evidence.ai_importance_by_event}
            onInspectEvent={(eventId) => setInspectedEventId(eventId)}
          />

          {/* 6. Previous Closure History (when reopened) */}
          {data.caseData.closure_history.length > 0 && (
            <section className="panel" aria-label="Previous Closure History">
              <div className="panel__header">
                <h2 className="panel__title">
                  Previous Closure History ({data.caseData.closure_history.length})
                </h2>
                <span className="muted-text">
                  Preserved permanently across case reopen actions
                </span>
              </div>
              <ul className="comment-list">
                {data.caseData.closure_history.map((hist, idx) => (
                  <li key={idx} className="comment-card">
                    <div className="comment-card__header">
                      <span className="code-pill">{hist.closure_reason}</span>
                      <span className="mono muted-text">
                        Closed by {hist.closed_by ?? 'analyst'} ({hist.final_verdict ?? 'unknown'})
                      </span>
                    </div>
                    <p className="muted-text">{hist.closing_notes}</p>
                    <p className="mono muted-text">
                      Reopened by {hist.reopened_by ?? 'analyst'}: {hist.reopen_reason}
                    </p>
                  </li>
                ))}
              </ul>
            </section>
          )}

          {/* 7. Analyst Comments & Notes */}
          <CaseCommentsPanel
            caseId={data.caseData.case_id}
            comments={data.caseData.comments}
            defaultAuthor={currentAnalystUsername || data.caseData.assigned_analyst}
            onCommentAdded={reload}
          />

          {/* 8. Chronological Case Timeline & Audit History */}
          <CaseTimelinePanel entries={data.timeline.entries} />
        </>
      )}

      <EvidenceViewerModal
        eventId={inspectedEventId}
        importanceNotes={
          inspectedEventId && data
            ? data.evidence.ai_importance_by_event[inspectedEventId] ?? []
            : []
        }
        onClose={() => setInspectedEventId(null)}
      />
    </div>
  )
}
