interface SeverityBadgeProps {
  severity: string
}

export function SeverityBadge({ severity }: SeverityBadgeProps) {
  const normalized = severity.trim().toLowerCase()
  const variant =
    normalized === 'critical' ||
    normalized === 'high' ||
    normalized === 'medium' ||
    normalized === 'low'
      ? normalized
      : 'informational'

  return <span className={`badge badge--sev-${variant}`}>{normalized}</span>
}
