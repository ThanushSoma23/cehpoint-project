import { useCallback, useEffect } from 'react'

import { ApiError, fetchEventById } from '../api/client'
import { useAsyncData } from '../hooks/useAsyncData'
import type { CaseEvidenceImportanceNote, EvidenceEventItem } from '../types/soc'
import { formatUtcTimestamp } from '../utils/format'
import { SeverityBadge } from './SeverityBadge'
import { StateBanner } from './StateBanner'

interface EvidenceViewerModalProps {
  eventId: string | null
  importanceNotes?: CaseEvidenceImportanceNote[]
  onClose: () => void
}

function EvidenceViewerModalContent({
  eventId,
  importanceNotes = [],
  onClose,
}: {
  eventId: string
  importanceNotes?: CaseEvidenceImportanceNote[]
  onClose: () => void
}) {
  const fetcher = useCallback(
    (signal: AbortSignal): Promise<EvidenceEventItem> => fetchEventById(eventId, signal),
    [eventId],
  )

  const { data: evt, error, loading, reload } = useAsyncData(`event:${eventId}`, fetcher)

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose()
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [onClose])

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="evidence-modal-title"
      onClick={onClose}
    >
      <div className="modal-dialog modal-dialog--wide" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <div>
            <h2 id="evidence-modal-title" className="panel__title">
              Persisted Event Evidence Record
            </h2>
            <p className="mono muted-text">{eventId}</p>
          </div>
          <button type="button" className="btn btn--xs" onClick={onClose}>
            Close (Esc)
          </button>
        </div>

        <div className="modal-body stack-md">
          {loading && (
            <StateBanner
              kind="loading"
              title="Loading persisted event..."
              message={`Querying persisted events table for ${eventId}.`}
            />
          )}

          {!loading && error !== null && (
            <StateBanner
              kind="error"
              title="Event record unavailable"
              message={error instanceof ApiError ? error.message : 'Failed to load event.'}
              onRetry={reload}
            />
          )}

          {!loading && error === null && evt && (
            <>
              <div className="detail-header__badges">
                <SeverityBadge severity={evt.event_severity} />
                <span className="code-pill">{evt.source_type}</span>
                <span className="code-pill">{evt.event_category}</span>
                <span className="code-pill">{evt.action}</span>
                {evt.source_event_id !== null && (
                  <span className="code-pill">EventID: {evt.source_event_id}</span>
                )}
              </div>

              {importanceNotes.length > 0 && (
                <div className="ai-callout">
                  <span className="field__label">Why AI Considered This Event Important</span>
                  <ul className="compact-list">
                    {importanceNotes.map((note, idx) => (
                      <li key={idx}>
                        <strong>{note.finding}:</strong> {note.explanation}{' '}
                        <span className="code-pill">field: {note.relevant_field}</span>{' '}
                        <span className="code-pill">{Math.round(note.confidence * 100)}% conf</span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              <dl className="detail-grid">
                <div className="detail-item">
                  <dt>Event ID</dt>
                  <dd className="mono">{evt.event_id}</dd>
                </div>
                <div className="detail-item">
                  <dt>Timestamp</dt>
                  <dd className="mono">{formatUtcTimestamp(evt.timestamp)}</dd>
                </div>
                <div className="detail-item">
                  <dt>Source File &amp; Line</dt>
                  <dd className="mono">
                    {evt.source_file}
                    {evt.source_line_number !== null ? `:${evt.source_line_number}` : ''}
                  </dd>
                </div>
                <div className="detail-item">
                  <dt>Hostname</dt>
                  <dd className="mono">{evt.hostname}</dd>
                </div>
                {evt.username !== null && (
                  <div className="detail-item">
                    <dt>Username</dt>
                    <dd className="mono">{evt.username}</dd>
                  </div>
                )}
                {evt.source_ip !== null && (
                  <div className="detail-item">
                    <dt>Source IP</dt>
                    <dd className="mono">{evt.source_ip}</dd>
                  </div>
                )}
                {evt.process_name !== null && (
                  <div className="detail-item">
                    <dt>Process</dt>
                    <dd className="mono">
                      {evt.process_name}
                      {evt.process_id !== null ? ` (PID ${evt.process_id}` : ''}
                      {evt.parent_process_id !== null
                        ? `, PPID ${evt.parent_process_id})`
                        : evt.process_id !== null
                          ? ')'
                          : ''}
                    </dd>
                  </div>
                )}
                {evt.source_event_id !== null && (
                  <div className="detail-item">
                    <dt>Source Event ID</dt>
                    <dd className="mono">{evt.source_event_id}</dd>
                  </div>
                )}
              </dl>

              {evt.command_line !== null && (
                <div>
                  <span className="field__label">Command Line</span>
                  <pre className="raw-pre">{evt.command_line}</pre>
                </div>
              )}

              <div>
                <span className="field__label">Raw Event Record</span>
                <pre className="raw-pre">{evt.raw_event}</pre>
              </div>

              {Object.keys(evt.additional_fields).length > 0 && (
                <div>
                  <span className="field__label">Additional Persisted Fields</span>
                  <pre className="raw-pre">{JSON.stringify(evt.additional_fields, null, 2)}</pre>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  )
}

export function EvidenceViewerModal({
  eventId,
  importanceNotes = [],
  onClose,
}: EvidenceViewerModalProps) {
  if (!eventId) {
    return null
  }
  return (
    <EvidenceViewerModalContent
      eventId={eventId}
      importanceNotes={importanceNotes}
      onClose={onClose}
    />
  )
}
