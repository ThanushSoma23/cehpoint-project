interface StateBannerProps {
  kind: 'loading' | 'empty' | 'error'
  title: string
  message: string
  onRetry?: () => void
}

export function StateBanner({ kind, title, message, onRetry }: StateBannerProps) {
  return (
    <div className={`state-banner state-banner--${kind}`} role={kind === 'error' ? 'alert' : 'status'}>
      <div className="state-banner__body">
        <strong className="state-banner__title">{title}</strong>
        <p className="state-banner__message">{message}</p>
      </div>
      {onRetry && (
        <button type="button" className="btn btn--secondary" onClick={onRetry}>
          Retry
        </button>
      )}
    </div>
  )
}
