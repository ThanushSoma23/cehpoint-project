import type { EvidenceEventItem } from '../types/soc'
import { formatShortTime } from '../utils/format'

interface ProcessChainProps {
  events: EvidenceEventItem[]
}

export function ProcessChain({ events }: ProcessChainProps) {
  const processEvents = events.filter(
    (evt) => evt.action === 'process_created' && evt.process_name,
  )

  if (processEvents.length < 2) {
    return null
  }

  // Verify whether at least one parent_process_id link exists in the persisted chain.
  const pids = new Set(processEvents.map((evt) => evt.process_id).filter(Boolean))
  const hasLinkedParent = processEvents.some(
    (evt) => evt.parent_process_id && pids.has(evt.parent_process_id),
  )

  if (!hasLinkedParent) {
    return null
  }

  return (
    <div className="panel panel--secondary">
      <div className="panel__header">
        <h3 className="panel__title">Process Execution Ancestry</h3>
        <span className="code-pill">{processEvents.length} linked processes</span>
      </div>
      <div className="process-chain" role="list" aria-label="Process execution chain">
        {processEvents.map((evt, index) => {
          const isLeaf = index === processEvents.length - 1
          return (
            <div key={evt.event_id} style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              {index > 0 && (
                <span className="process-arrow" aria-hidden="true">
                  →
                </span>
              )}
              <div
                role="listitem"
                className={`process-node ${isLeaf ? 'process-node--leaf' : ''}`}
              >
                <span className="process-node__name">{evt.process_name}</span>
                <span className="process-node__pids">
                  PID {evt.process_id ?? '—'} • PPID {evt.parent_process_id ?? '—'}
                </span>
                <span className="process-node__time">{formatShortTime(evt.timestamp)}</span>
              </div>
            </div>
          )
        })}
      </div>
    </div>
  )
}
