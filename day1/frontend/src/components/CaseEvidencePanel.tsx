import { useState } from 'react'

import type { CaseEvidenceImportanceNote, EvidenceEventItem } from '../types/soc'
import { formatUtcTimestamp } from '../utils/format'
import { SeverityBadge } from './SeverityBadge'
import { StateBanner } from './StateBanner'

interface CaseEvidencePanelProps {
  events: EvidenceEventItem[]
  importanceByEvent: Record<string, CaseEvidenceImportanceNote[]>
  onInspectEvent: (eventId: string) => void
}

export function CaseEvidencePanel({
  events,
  importanceByEvent,
  onInspectEvent,
}: CaseEvidencePanelProps) {
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({})

  const toggleExpand = (eventId: string) => {
    setExpandedIds((prev) => ({ ...prev, [eventId]: !prev[eventId] }))
  }

  return (
    <section className="panel" aria-label="Case Evidence Viewer">
      <div className="panel__header">
        <div>
          <h2 className="panel__title">
            Verified Case Evidence ({events.length})
          </h2>
          <p className="muted-text">
            Confirmed raw telemetry linked to this case. Click any Event ID to inspect the original database record.
          </p>
        </div>
        {events.length > 0 && (
          <div className="inline-actions">
            <button
              type="button"
              className="btn btn--xs"
              onClick={() => {
                const next: Record<string, boolean> = {}
                for (const evt of events) {
                  next[evt.event_id] = true
                }
                setExpandedIds(next)
              }}
            >
              Expand Raw
            </button>
            <button
              type="button"
              className="btn btn--ghost btn--xs"
              onClick={() => setExpandedIds({})}
            >
              Collapse Raw
            </button>
          </div>
        )}
      </div>

      {events.length === 0 ? (
        <StateBanner
          kind="empty"
          title="No persisted evidence linked"
          message="This case does not reference any persisted evidence events."
        />
      ) : (
        <ol className="timeline">
          {events.map((evt, idx) => {
            const notes = importanceByEvent[evt.event_id] ?? []
            const isExpanded = Boolean(expandedIds[evt.event_id])
            return (
              <li key={evt.event_id} className="timeline-item">
                <div className="timeline-item__marker">{idx + 1}</div>
                <div className="timeline-card">
                  <div className="timeline-card__top">
                    <div className="timeline-card__tags">
                      <SeverityBadge severity={evt.event_severity} />
                      <span className="code-pill">{evt.action}</span>
                      {evt.source_event_id !== null && (
                        <span className="code-pill">EventID {evt.source_event_id}</span>
                      )}
                      {notes.length > 0 && (
                        <span className="badge badge--status-triaged">AI Cited</span>
                      )}
                      <span className="mono muted-text">
                        {formatUtcTimestamp(evt.timestamp)}
                      </span>
                    </div>
                    <div className="inline-actions">
                      <button
                        type="button"
                        className="btn btn--xs btn--primary"
                        onClick={() => onInspectEvent(evt.event_id)}
                      >
                        Open Event Record
                      </button>
                      <button
                        type="button"
                        className="btn btn--xs"
                        aria-expanded={isExpanded}
                        onClick={() => toggleExpand(evt.event_id)}
                      >
                        {isExpanded ? 'Hide Raw' : 'Raw Log'}
                      </button>
                    </div>
                  </div>

                  <div className="timeline-meta">
                    <span>
                      <strong>Event ID:</strong>{' '}
                      <button
                        type="button"
                        className="link-code-btn"
                        onClick={() => onInspectEvent(evt.event_id)}
                      >
                        {evt.event_id}
                      </button>
                    </span>
                    <span>
                      <strong>Source:</strong>{' '}
                      <code className="inline-code">
                        {evt.source_file}
                        {evt.source_line_number !== null ? `:${evt.source_line_number}` : ''}
                      </code>
                    </span>
                    <span>
                      <strong>Host:</strong> <code className="inline-code">{evt.hostname}</code>
                    </span>
                    {evt.source_ip !== null && (
                      <span>
                        <strong>Source IP:</strong>{' '}
                        <code className="inline-code">{evt.source_ip}</code>
                      </span>
                    )}
                    {evt.username !== null && (
                      <span>
                        <strong>Username:</strong>{' '}
                        <code className="inline-code">{evt.username}</code>
                      </span>
                    )}
                    <span>
                      <strong>Category:</strong>{' '}
                      <code className="inline-code">{evt.event_category}</code>
                    </span>
                  </div>

                  {notes.length > 0 && (
                    <div className="ai-callout">
                      <span className="field__label">Why AI Considered This Important</span>
                      {notes.map((n, nIdx) => (
                        <p key={nIdx} className="muted-text">
                          <strong>{n.finding}:</strong> {n.explanation}
                        </p>
                      ))}
                    </div>
                  )}

                  {evt.command_line !== null && (
                    <div className="cmd-preview">
                      <span className="field__label">Command Line</span>
                      <pre className="raw-pre">{evt.command_line}</pre>
                    </div>
                  )}

                  {isExpanded && (
                    <div className="raw-panel">
                      <span className="field__label">Raw Event Data</span>
                      <pre className="raw-pre">{evt.raw_event}</pre>
                    </div>
                  )}
                </div>
              </li>
            )
          })}
        </ol>
      )}
    </section>
  )
}
