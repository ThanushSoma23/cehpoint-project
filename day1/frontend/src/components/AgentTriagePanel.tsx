import { useCallback, useState } from 'react'

import {
  ApiError,
  fetchCaseDetail,
  fetchCasesForAlert,
  fetchExecutionTrace,
  triggerAlertInvestigation,
} from '../api/client'
import { useAsyncData } from '../hooks/useAsyncData'
import type { CaseDetailResponse, ExecutionTraceResponse } from '../types/soc'
import { formatUtcTimestamp } from '../utils/format'
import { SeverityBadge } from './SeverityBadge'
import { StateBanner } from './StateBanner'
import { StatusBadge } from './StatusBadge'

interface AgentTriagePanelProps {
  alertId: string
  onInvestigationCompleted: () => void
}

interface TriageBundle {
  latestCase: CaseDetailResponse | null
  trace: ExecutionTraceResponse | null
}

export function AgentTriagePanel({
  alertId,
  onInvestigationCompleted,
}: AgentTriagePanelProps) {
  const [investigating, setInvestigating] = useState(false)
  const [actionError, setActionError] = useState<string | null>(null)
  const [showTrace, setShowTrace] = useState(false)

  const fetcher = useCallback(
    async (signal: AbortSignal): Promise<TriageBundle> => {
      const casesResp = await fetchCasesForAlert(alertId, signal)
      if (casesResp.items.length === 0) {
        return { latestCase: null, trace: null }
      }
      const latest = await fetchCaseDetail(casesResp.items[0].case_id, signal)
      let trace: ExecutionTraceResponse | null = null
      if (latest.latest_run_id) {
        trace = await fetchExecutionTrace(latest.latest_run_id, signal)
      }
      return { latestCase: latest, trace }
    },
    [alertId],
  )

  const { data, error, loading, reload } = useAsyncData(`triage:${alertId}`, fetcher)

  const handleInvestigate = async () => {
    setInvestigating(true)
    setActionError(null)
    try {
      await triggerAlertInvestigation(alertId)
      reload()
      onInvestigationCompleted()
    } catch (err) {
      setActionError(
        err instanceof ApiError
          ? err.message
          : 'Failed to start AI triage investigation.',
      )
    } finally {
      setInvestigating(false)
    }
  }

  const latestCase = data?.latestCase ?? null
  const trace = data?.trace ?? null

  return (
    <section className="panel" aria-label="AI Triage Investigation">
      <div className="panel__header">
        <div>
          <h2 className="panel__title">AI Triage &amp; Case Record</h2>
          <p className="muted-text">
            Local LangGraph + Ollama investigation with evidence grounding and UNTRIAGED fallback.
          </p>
        </div>
        <button
          type="button"
          className="btn btn--primary"
          disabled={investigating}
          onClick={handleInvestigate}
        >
          {investigating ? 'Investigating...' : latestCase ? 'Re-run Triage' : 'Investigate Alert'}
        </button>
      </div>

      {actionError && (
        <StateBanner
          kind="error"
          title="Investigation request failed"
          message={actionError}
        />
      )}

      {loading && (
        <p className="muted-text">Checking persisted triage cases and execution traces...</p>
      )}

      {!loading && error !== null && (
        <StateBanner
          kind="error"
          title="Unable to load case record"
          message={error instanceof ApiError ? error.message : 'Unexpected error loading case.'}
          onRetry={reload}
        />
      )}

      {!loading && error === null && !latestCase && (
        <StateBanner
          kind="empty"
          title="No AI triage case yet"
          message="Click Investigate Alert to run the local LangGraph SOC agent and persist an evidence-grounded case."
        />
      )}

      {!loading && error === null && latestCase && (
        <div className="stack-md">
          <div className="detail-header__badges">
            <StatusBadge status={latestCase.status} />
            <SeverityBadge severity={latestCase.severity} />
            <span className="code-pill">verdict: {latestCase.verdict}</span>
            {latestCase.confidence !== null && (
              <span className="code-pill">
                confidence: {Math.round(latestCase.confidence * 100)}%
              </span>
            )}
            <span className="mono muted-text">Case {latestCase.case_id}</span>
          </div>

          {latestCase.failure_reason && (
            <StateBanner
              kind="error"
              title={`Fallback Case (${latestCase.status})`}
              message={latestCase.failure_reason}
            />
          )}

          <p className="detail-description">{latestCase.summary}</p>

          {latestCase.confirmed_evidence.length > 0 && (
            <div className="stack-sm">
              <span className="field__label">
                Confirmed Evidence ({latestCase.confirmed_evidence.length})
              </span>
              {latestCase.confirmed_evidence.map((item, idx) => (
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
                      <span key={`${ev.event_id}-${eIdx}`}>
                        <code className="inline-code">
                          {ev.event_id} ({ev.relevant_field})
                        </code>
                      </span>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          )}

          {latestCase.inferences.length > 0 && (
            <div>
              <span className="field__label">Inferences</span>
              <ul>
                {latestCase.inferences.map((inf, idx) => (
                  <li key={idx} className="muted-text">
                    {inf}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {latestCase.unknowns.length > 0 && (
            <div>
              <span className="field__label">Unknown Information</span>
              <ul>
                {latestCase.unknowns.map((unk, idx) => (
                  <li key={idx} className="muted-text">
                    {unk}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {latestCase.recommendations.length > 0 && (
            <div>
              <span className="field__label">Recommendations</span>
              <ul>
                {latestCase.recommendations.map((rec, idx) => (
                  <li key={idx} className="muted-text">
                    {rec}
                  </li>
                ))}
              </ul>
            </div>
          )}

          {trace && (
            <div className="stack-sm">
              <div className="inline-actions">
                <button
                  type="button"
                  className="btn btn--xs"
                  aria-expanded={showTrace}
                  onClick={() => setShowTrace((prev) => !prev)}
                >
                  {showTrace ? 'Hide Execution Trace' : 'Inspect Execution Trace'}
                </button>
                <span className="mono muted-text">
                  Run {trace.run.run_id} • {trace.run.status} • {trace.run.model_name} •{' '}
                  {trace.tool_calls.length} tool call(s)
                  {trace.run.duration_ms !== null ? ` • ${trace.run.duration_ms} ms` : ''}
                </span>
              </div>

              {showTrace && (
                <div className="raw-panel">
                  <dl className="detail-grid">
                    <div className="detail-item">
                      <dt>Started</dt>
                      <dd className="mono">{formatUtcTimestamp(trace.run.started_at)}</dd>
                    </div>
                    <div className="detail-item">
                      <dt>Tool Calls Used</dt>
                      <dd className="mono">
                        {trace.run.tool_calls_used} / {trace.run.max_tool_calls}
                      </dd>
                    </div>
                    <div className="detail-item">
                      <dt>Verified Evidence IDs</dt>
                      <dd className="mono">{trace.run.evidence_event_ids.length}</dd>
                    </div>
                  </dl>

                  {trace.tool_calls.length > 0 && (
                    <div>
                      <span className="field__label">Tool Calls</span>
                      <pre className="raw-pre">
                        {JSON.stringify(trace.tool_calls, null, 2)}
                      </pre>
                    </div>
                  )}

                  <div>
                    <span className="field__label">Model Responses</span>
                    <pre className="raw-pre">
                      {JSON.stringify(trace.model_responses, null, 2)}
                    </pre>
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </section>
  )
}
