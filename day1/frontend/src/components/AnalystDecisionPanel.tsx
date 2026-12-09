import { useState } from 'react'

import { ApiError, closeCase, patchCase, reopenCase } from '../api/client'
import type { CaseDetailResponse, CaseStatus, CaseVerdict } from '../types/soc'
import { formatUtcTimestamp } from '../utils/format'
import { SeverityBadge } from './SeverityBadge'
import { StateBanner } from './StateBanner'
import { StatusBadge } from './StatusBadge'

interface AnalystDecisionPanelProps {
  caseData: CaseDetailResponse
  onUpdated: () => void
}

const CLOSURE_REASONS = [
  'Confirmed security incident',
  'False positive',
  'Authorized administrative activity',
  'Insufficient evidence',
  'Resolved after remediation',
]

const ACTIVE_STATUS_OPTIONS: CaseStatus[] = [
  'OPEN',
  'INVESTIGATING',
  'TRIAGED',
  'ESCALATED',
  'UNTRIAGED',
]

const VERDICT_OPTIONS: Array<{ value: CaseVerdict; label: string }> = [
  { value: 'suspicious', label: 'suspicious' },
  { value: 'true_positive', label: 'true_positive' },
  { value: 'false_positive', label: 'false_positive' },
  { value: 'inconclusive', label: 'inconclusive' },
  { value: 'unknown', label: 'unknown' },
]

export function AnalystDecisionPanel({ caseData, onUpdated }: AnalystDecisionPanelProps) {
  const [actor, setActor] = useState(caseData.assigned_analyst || 'soc_analyst')
  const [assigneeInput, setAssigneeInput] = useState(caseData.assigned_analyst || '')
  const [statusInput, setStatusInput] = useState<CaseStatus>(
    (ACTIVE_STATUS_OPTIONS.includes(caseData.status as CaseStatus)
      ? caseData.status
      : 'OPEN') as CaseStatus,
  )
  const [overrideVerdict, setOverrideVerdict] = useState<CaseVerdict>(
    (caseData.analyst_verdict || caseData.ai_verdict || caseData.verdict || 'suspicious') as CaseVerdict,
  )
  const [overrideReason, setOverrideReason] = useState('')
  const [statusReason, setStatusReason] = useState('')

  const [showCloseModal, setShowCloseModal] = useState(false)
  const [closureReason, setClosureReason] = useState(CLOSURE_REASONS[0])
  const [closureVerdict, setClosureVerdict] = useState<CaseVerdict>(
    (caseData.analyst_verdict || caseData.ai_verdict || caseData.verdict || 'suspicious') as CaseVerdict,
  )
  const [closingNotes, setClosingNotes] = useState('')

  const [showReopenModal, setShowReopenModal] = useState(false)
  const [reopenTargetStatus, setReopenTargetStatus] = useState<'OPEN' | 'INVESTIGATING' | 'TRIAGED'>('INVESTIGATING')
  const [reopenReason, setReopenReason] = useState('')

  const [submitting, setSubmitting] = useState(false)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)
  const [successMsg, setSuccessMsg] = useState<string | null>(null)

  const isClosed = caseData.status === 'CLOSED'
  const effectiveActor = actor.trim() || 'soc_analyst'

  const runMutation = async (fn: () => Promise<unknown>, okText: string) => {
    setSubmitting(true)
    setErrorMsg(null)
    setSuccessMsg(null)
    try {
      await fn()
      setSuccessMsg(okText)
      onUpdated()
    } catch (err) {
      setErrorMsg(err instanceof ApiError ? err.message : 'Case update failed.')
    } finally {
      setSubmitting(false)
    }
  }

  const handleAcceptAi = () => {
    if (!caseData.ai_verdict) {
      setErrorMsg('No completed AI assessment is available to accept yet.')
      return
    }
    void runMutation(
      () =>
        patchCase(caseData.case_id, {
          decision_action: 'accept_ai',
          actor: effectiveActor,
          reason: 'Analyst reviewed SQLite evidence and confirmed the AI verdict.',
        }),
      `Confirmed AI verdict '${caseData.ai_verdict}' as analyst decision.`,
    )
  }

  const handleOverrideSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    if (!overrideReason.trim()) {
      setErrorMsg('A non-empty justification is required to override the verdict.')
      return
    }
    void runMutation(
      async () => {
        await patchCase(caseData.case_id, {
          decision_action: 'override',
          verdict: overrideVerdict,
          reason: overrideReason.trim(),
          actor: effectiveActor,
        })
        setOverrideReason('')
      },
      `Analyst verdict overridden to '${overrideVerdict}'. Original AI assessment preserved.`,
    )
  }

  const handleStatusUpdate = (e: React.FormEvent) => {
    e.preventDefault()
    if (!statusReason.trim()) {
      setErrorMsg('Please enter a brief justification for the status transition.')
      return
    }
    void runMutation(
      async () => {
        await patchCase(caseData.case_id, {
          status: statusInput,
          assigned_analyst: assigneeInput.trim(),
          reason: statusReason.trim(),
          actor: effectiveActor,
        })
        setStatusReason('')
      },
      `Case status updated to ${statusInput}.`,
    )
  }

  const handleQuickEscalate = () => {
    const reasonText =
      statusReason.trim() || 'Escalated by analyst for senior SOC review.'
    void runMutation(
      () =>
        patchCase(caseData.case_id, {
          status: 'ESCALATED',
          reason: reasonText,
          actor: effectiveActor,
        }),
      'Case escalated for senior SOC review.',
    )
  }

  const handleCloseSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    if (!closureReason.trim() || !closingNotes.trim()) {
      setErrorMsg('Closure reason and closing notes are required.')
      return
    }
    void runMutation(
      async () => {
        await closeCase(caseData.case_id, {
          closure_reason: closureReason.trim(),
          final_verdict: closureVerdict,
          closing_notes: closingNotes.trim(),
          actor: effectiveActor,
        })
        setShowCloseModal(false)
        setClosingNotes('')
      },
      'Case closed and closure record persisted.',
    )
  }

  const handleReopenSubmit = (e: React.FormEvent) => {
    e.preventDefault()
    if (!reopenReason.trim()) {
      setErrorMsg('A reopen reason is required.')
      return
    }
    void runMutation(
      async () => {
        await reopenCase(caseData.case_id, {
          reason: reopenReason.trim(),
          target_status: reopenTargetStatus,
          actor: effectiveActor,
        })
        setShowReopenModal(false)
        setReopenReason('')
      },
      `Case reopened as ${reopenTargetStatus}. Previous closure history preserved.`,
    )
  }

  const decisionBadgeClass =
    caseData.decision_status === 'accepted'
      ? 'badge--status-open'
      : caseData.decision_status === 'overridden'
        ? 'badge--status-escalated'
        : 'badge--status-triaged'

  return (
    <section className="panel" aria-label="AI Assessment vs Analyst Decision">
      <div className="panel__header">
        <div>
          <h2 className="panel__title">Verdict Review &amp; Case Controls</h2>
          <p className="muted-text">
            AI conclusions remain advisory until confirmed or overridden by a human analyst.
          </p>
        </div>
        <div className="inline-actions">
          <label className="inline-control">
            <span className="field__label">Analyst</span>
            <input
              type="text"
              className="input input--compact"
              value={actor}
              onChange={(e) => setActor(e.target.value)}
              placeholder="soc_analyst"
            />
          </label>
          {!isClosed ? (
            <>
              <button
                type="button"
                className="btn btn--xs"
                disabled={submitting || caseData.status === 'ESCALATED'}
                onClick={handleQuickEscalate}
              >
                Escalate
              </button>
              <button
                type="button"
                className="btn btn--xs btn--danger"
                disabled={submitting}
                onClick={() => setShowCloseModal(true)}
              >
                Close Case
              </button>
            </>
          ) : (
            <button
              type="button"
              className="btn btn--xs btn--primary"
              disabled={submitting}
              onClick={() => setShowReopenModal(true)}
            >
              Reopen Case
            </button>
          )}
        </div>
      </div>

      {errorMsg && (
        <div style={{ marginBottom: 12 }}>
          <StateBanner kind="error" title="Action blocked" message={errorMsg} />
        </div>
      )}
      {successMsg && (
        <div style={{ marginBottom: 12 }}>
          <StateBanner kind="empty" title="Workflow updated" message={successMsg} />
        </div>
      )}

      <div className="split-grid">
        {/* Left card: Preserved AI Assessment */}
        <div className="decision-card decision-card--ai">
          <div className="decision-card__header">
            <span className="badge badge--ai">AI System Assessment (Read-Only)</span>
            {caseData.ai_confidence !== null && (
              <span className="code-pill">
                {Math.round(caseData.ai_confidence * 100)}% confidence
              </span>
            )}
          </div>

          {caseData.ai_verdict ? (
            <div className="stack-sm">
              <div className="detail-header__badges">
                <span className="code-pill">AI verdict: {caseData.ai_verdict}</span>
                {caseData.ai_severity && <SeverityBadge severity={caseData.ai_severity} />}
              </div>
              <p className="muted-text">{caseData.ai_summary ?? caseData.summary}</p>
              {!isClosed && (
                <div className="inline-actions" style={{ marginTop: 6 }}>
                  <button
                    type="button"
                    className="btn btn--primary btn--xs"
                    disabled={submitting || caseData.decision_status === 'accepted'}
                    onClick={handleAcceptAi}
                  >
                    {caseData.decision_status === 'accepted'
                      ? 'AI Verdict Accepted'
                      : 'Accept AI Verdict'}
                  </button>
                </div>
              )}
            </div>
          ) : (
            <p className="muted-text">
              No completed AI verdict yet. Run AI Triage or evaluate manually using the evidence below.
            </p>
          )}
        </div>

        {/* Right card: Confirmed Analyst Decision */}
        <div className="decision-card decision-card--analyst">
          <div className="decision-card__header">
            <span className="badge badge--analyst">Analyst Decision</span>
            <span className={`badge ${decisionBadgeClass}`}>
              {caseData.decision_status.replace('_', ' ')}
            </span>
          </div>

          <dl className="detail-grid" style={{ paddingTop: 6 }}>
            <div className="detail-item">
              <dt>Case Status</dt>
              <dd>
                <StatusBadge status={caseData.status} />
              </dd>
            </div>
            <div className="detail-item">
              <dt>Analyst Verdict</dt>
              <dd className="mono">
                {caseData.analyst_verdict ?? 'Pending Analyst Review'}
              </dd>
            </div>
            <div className="detail-item">
              <dt>Assigned To</dt>
              <dd className="mono">{caseData.assigned_analyst ?? 'Unassigned'}</dd>
            </div>
            <div className="detail-item">
              <dt>Decided At</dt>
              <dd className="mono">
                {caseData.decided_at ? formatUtcTimestamp(caseData.decided_at) : '—'}
              </dd>
            </div>
          </dl>

          {caseData.decision_reason && (
            <div className="rule-note" style={{ marginTop: 10 }}>
              <span className="field__label">
                Decision Justification ({caseData.decision_actor ?? 'analyst'})
              </span>
              <p className="muted-text">{caseData.decision_reason}</p>
            </div>
          )}

          {isClosed && (
            <div className="rule-note" style={{ marginTop: 10 }}>
              <span className="field__label">
                Closed by {caseData.closed_by ?? 'analyst'} •{' '}
                {caseData.closed_at ? formatUtcTimestamp(caseData.closed_at) : ''}
              </span>
              <p className="cell-strong">{caseData.closure_reason}</p>
              <p className="muted-text">{caseData.closing_notes}</p>
            </div>
          )}
        </div>
      </div>

      {!isClosed && (
        <div className="split-grid" style={{ marginTop: 14 }}>
          {/* Override Verdict Form */}
          <form className="workflow-form" onSubmit={handleOverrideSubmit}>
            <h3 className="field__label">Override AI Verdict</h3>
            <div className="workflow-form__row">
              <label className="field">
                <span className="field__label">Analyst Verdict</span>
                <select
                  className="input"
                  value={overrideVerdict}
                  onChange={(e) => setOverrideVerdict(e.target.value as CaseVerdict)}
                >
                  {VERDICT_OPTIONS.map((opt) => (
                    <option key={opt.value} value={opt.value}>
                      {opt.label}
                    </option>
                  ))}
                </select>
              </label>
            </div>
            <label className="field">
              <span className="field__label">Mandatory Override Justification</span>
              <textarea
                className="input textarea"
                rows={2}
                placeholder="Explain why the AI verdict is being overridden..."
                value={overrideReason}
                onChange={(e) => setOverrideReason(e.target.value)}
              />
            </label>
            <button type="submit" className="btn btn--xs" disabled={submitting}>
              Record Analyst Override
            </button>
          </form>

          {/* Status & Assignment Form */}
          <form className="workflow-form" onSubmit={handleStatusUpdate}>
            <h3 className="field__label">Update Case Status &amp; Assignment</h3>
            <div className="workflow-form__row">
              <label className="field">
                <span className="field__label">Status</span>
                <select
                  className="input"
                  value={statusInput}
                  onChange={(e) => setStatusInput(e.target.value as CaseStatus)}
                >
                  {ACTIVE_STATUS_OPTIONS.map((st) => (
                    <option key={st} value={st}>
                      {st}
                    </option>
                  ))}
                </select>
              </label>
              <label className="field">
                <span className="field__label">Assigned Analyst</span>
                <input
                  type="text"
                  className="input"
                  placeholder="e.g. analyst.maya"
                  value={assigneeInput}
                  onChange={(e) => setAssigneeInput(e.target.value)}
                />
              </label>
            </div>
            <label className="field">
              <span className="field__label">Transition Note</span>
              <input
                type="text"
                className="input"
                placeholder="Reason for status or ownership update..."
                value={statusReason}
                onChange={(e) => setStatusReason(e.target.value)}
              />
            </label>
            <button type="submit" className="btn btn--xs" disabled={submitting}>
              Update Case Status
            </button>
          </form>
        </div>
      )}

      {/* Close Case Confirmation Modal */}
      {showCloseModal && (
        <div
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-labelledby="close-case-title"
          onClick={() => setShowCloseModal(false)}
        >
          <div className="modal-dialog" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h2 id="close-case-title" className="panel__title">
                Confirm Case Closure
              </h2>
              <button
                type="button"
                className="btn btn--xs"
                onClick={() => setShowCloseModal(false)}
              >
                Cancel
              </button>
            </div>
            <form className="modal-body stack-md" onSubmit={handleCloseSubmit}>
              <p className="muted-text">
                Closing case <code className="inline-code">{caseData.case_id}</code> records a formal
                analyst disposition and marks the linked alert closed. Reopening later preserves this closure history.
              </p>

              <label className="field">
                <span className="field__label">Closure Reason *</span>
                <select
                  className="input"
                  value={closureReason}
                  onChange={(e) => setClosureReason(e.target.value)}
                >
                  {CLOSURE_REASONS.map((r) => (
                    <option key={r} value={r}>
                      {r}
                    </option>
                  ))}
                </select>
              </label>

              <label className="field">
                <span className="field__label">Final Analyst Verdict *</span>
                <select
                  className="input"
                  value={closureVerdict}
                  onChange={(e) => setClosureVerdict(e.target.value as CaseVerdict)}
                >
                  {VERDICT_OPTIONS.map((opt) => (
                    <option key={opt.value} value={opt.value}>
                      {opt.label}
                    </option>
                  ))}
                </select>
              </label>

              <label className="field">
                <span className="field__label">Closing Notes *</span>
                <textarea
                  className="input textarea"
                  rows={3}
                  required
                  placeholder="Document final investigation findings, containment steps, or authorization tickets..."
                  value={closingNotes}
                  onChange={(e) => setClosingNotes(e.target.value)}
                />
              </label>

              <div className="inline-actions" style={{ justifyContent: 'flex-end' }}>
                <button
                  type="button"
                  className="btn btn--ghost"
                  onClick={() => setShowCloseModal(false)}
                >
                  Cancel
                </button>
                <button type="submit" className="btn btn--danger" disabled={submitting}>
                  {submitting ? 'Closing...' : 'Confirm & Close Case'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Reopen Case Confirmation Modal */}
      {showReopenModal && (
        <div
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-labelledby="reopen-case-title"
          onClick={() => setShowReopenModal(false)}
        >
          <div className="modal-dialog" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h2 id="reopen-case-title" className="panel__title">
                Reopen Closed Case
              </h2>
              <button
                type="button"
                className="btn btn--xs"
                onClick={() => setShowReopenModal(false)}
              >
                Cancel
              </button>
            </div>
            <form className="modal-body stack-md" onSubmit={handleReopenSubmit}>
              <p className="muted-text">
                Reopening preserves the prior closure record in the case audit log and closure history.
              </p>

              <label className="field">
                <span className="field__label">Target Status</span>
                <select
                  className="input"
                  value={reopenTargetStatus}
                  onChange={(e) =>
                    setReopenTargetStatus(e.target.value as 'OPEN' | 'INVESTIGATING' | 'TRIAGED')
                  }
                >
                  <option value="OPEN">OPEN</option>
                  <option value="INVESTIGATING">INVESTIGATING</option>
                  <option value="TRIAGED">TRIAGED</option>
                </select>
              </label>

              <label className="field">
                <span className="field__label">Reason for Reopening *</span>
                <textarea
                  className="input textarea"
                  rows={3}
                  required
                  placeholder="Explain why this closed case is being reopened..."
                  value={reopenReason}
                  onChange={(e) => setReopenReason(e.target.value)}
                />
              </label>

              <div className="inline-actions" style={{ justifyContent: 'flex-end' }}>
                <button
                  type="button"
                  className="btn btn--ghost"
                  onClick={() => setShowReopenModal(false)}
                >
                  Cancel
                </button>
                <button type="submit" className="btn btn--primary" disabled={submitting}>
                  {submitting ? 'Reopening...' : 'Confirm Reopen'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </section>
  )
}
