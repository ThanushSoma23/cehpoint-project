interface StatusBadgeProps {
  status: string
}

export function StatusBadge({ status }: StatusBadgeProps) {
  const normalized = status.trim().toLowerCase()
  const variant =
    normalized === 'open' || normalized === 'triaged' || normalized === 'closed'
      ? normalized
      : 'open'

  return <span className={`badge badge--status-${variant}`}>{normalized}</span>
}
