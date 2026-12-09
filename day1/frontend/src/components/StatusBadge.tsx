interface StatusBadgeProps {
  status: string
}

const KNOWN_STATUSES = new Set([
  'open',
  'investigating',
  'triaged',
  'escalated',
  'closed',
  'untriaged',
])

export function StatusBadge({ status }: StatusBadgeProps) {
  const normalized = status.trim().toLowerCase()
  const variant = KNOWN_STATUSES.has(normalized) ? normalized : 'open'

  return <span className={`badge badge--status-${variant}`}>{normalized}</span>
}
