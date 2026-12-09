import { useState } from 'react'

import type { CaseTimelineEntry } from '../types/soc'
import { formatUtcTimestamp } from '../utils/format'
import { StateBanner } from './StateBanner'

interface CaseTimelinePanelProps {
  entries: CaseTimelineEntry[]
}

export function CaseTimelinePanel({ entries }: CaseTimelinePanelProps) {
  const [sourceFilter, setSourceFilter] = useState<'all' | 'ai_system' | 'analyst'>('all')

  const filtered = entries.filter((entry) => {
    if (sourceFilter === 'all') {
      return true
    }
    return entry.source === sourceFilter
  })

  return (
    <section className="panel" aria-label="Case Timeline and Audit History">
      <div className="panel__header">
        <div>
          <h2 className="panel__title">Case Timeline &amp; Audit History ({entries.length})</h2>
          <p className="muted-text">
            Chronological audit trail reconstructed from persisted SQLite agent runs, audit logs, and comments.
          </p>
        </div>
        <div className="inline-actions">
          <button
            type="button"
            className={`btn btn--xs ${sourceFilter === 'all' ? 'btn--primary' : ''}`}
            onClick={() => setSourceFilter('all')}
          >
            All ({entries.length})
          </button>
          <button
            type="button"
            className={`btn btn--xs ${sourceFilter === 'ai_system' ? 'btn--primary' : ''}`}
            onClick={() => setSourceFilter('ai_system')}
          >
            AI System
          </button>
          <button
            type="button"
            className={`btn btn--xs ${sourceFilter === 'analyst' ? 'btn--primary' : ''}`}
            onClick={() => setSourceFilter('analyst')}
          >
            Analyst
          </button>
        </div>
      </div>

      {filtered.length === 0 ? (
        <StateBanner
          kind="empty"
          title="No timeline events"
          message="No persisted audit records match the selected filter."
        />
      ) : (
        <ol className="timeline">
          {filtered.map((entry, idx) => {
            const sourceBadgeClass =
              entry.source === 'ai_system'
                ? 'badge--ai'
                : entry.source === 'analyst'
                  ? 'badge--analyst'
                  : 'badge--status-closed'
            const sourceLabel =
              entry.source === 'ai_system'
                ? 'AI SYSTEM'
                : entry.source === 'analyst'
                  ? 'ANALYST'
                  : 'SYSTEM'

            return (
              <li key={entry.entry_id} className="timeline-item">
                <div className="timeline-item__marker">{idx + 1}</div>
                <div className="timeline-card">
                  <div className="timeline-card__top">
                    <div className="timeline-card__tags">
                      <span className={`badge ${sourceBadgeClass}`}>{sourceLabel}</span>
                      <strong>{entry.title}</strong>
                      <span className="code-pill">{entry.event_type}</span>
                    </div>
                    <span className="mono muted-text">
                      {formatUtcTimestamp(entry.timestamp)}
                    </span>
                  </div>
                  <p className="muted-text">{entry.description}</p>
                  <div className="timeline-meta">
                    <span>
                      <strong>Actor:</strong> <code className="inline-code">{entry.actor}</code>
                    </span>
                  </div>
                </div>
              </li>
            )
          })}
        </ol>
      )}
    </section>
  )
}
