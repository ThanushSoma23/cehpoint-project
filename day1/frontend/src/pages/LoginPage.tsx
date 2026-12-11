import { useState } from 'react'

import { ApiError, loginAnalyst } from '../api/client'
import { ShieldIcon } from '../components/Icons'
import { StateBanner } from '../components/StateBanner'
import type { AnalystProfile, SystemHealthResponse } from '../types/soc'
import { validateLoginIdentifier } from '../utils/authValidation'

interface LoginPageProps {
  health: SystemHealthResponse | null
  healthError: boolean
  initialIdentifier?: string
  sessionNotice?: string | null
  onAuthenticated: (analyst: AnalystProfile) => void
  onNavigateRegister: () => void
}

export function LoginPage({
  health,
  healthError,
  initialIdentifier = '',
  sessionNotice,
  onAuthenticated,
  onNavigateRegister,
}: LoginPageProps) {
  const [username, setUsername] = useState(initialIdentifier)
  const [password, setPassword] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  const handleSubmit = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    const trimmedUser = username.trim()
    const identifierError = validateLoginIdentifier(trimmedUser)
    if (identifierError) {
      setErrorMsg(identifierError)
      return
    }
    if (!password) {
      setErrorMsg('Enter your analyst password.')
      return
    }

    setSubmitting(true)
    setErrorMsg(null)
    try {
      const res = await loginAnalyst({ username: trimmedUser, password })
      setPassword('')
      onAuthenticated(res.analyst)
    } catch (err) {
      setErrorMsg(
        err instanceof ApiError
          ? err.message
          : 'Unable to authenticate against the SentinelDesk backend.',
      )
    } finally {
      setSubmitting(false)
    }
  }

  const apiConnected = health?.status === 'ok' && !healthError

  return (
    <div className="login-shell">
      <div className="login-card" role="main" aria-label="SentinelDesk Analyst Sign In">
        <div className="login-card__brand">
          <div className="brand__logo">
            <ShieldIcon size={20} />
          </div>
          <div>
            <h1 className="brand__name">SentinelDesk</h1>
            <p className="brand__sub">Local-First Agentic SOC Triage Console</p>
          </div>
        </div>

        <div className="login-card__status">
          <span className={`sys-pill ${apiConnected ? 'sys-pill--ok' : 'sys-pill--err'}`}>
            <span
              className={`status-dot ${apiConnected ? 'status-dot--online' : 'status-dot--offline'}`}
            />
            API: {apiConnected ? 'Connected' : 'Unavailable'}
          </span>
          <span className="sys-pill">Authenticated SOC Access</span>
        </div>

        {sessionNotice && <StateBanner kind="empty" title="Session notice" message={sessionNotice} />}
        {errorMsg && <StateBanner kind="error" title="Authentication failed" message={errorMsg} />}

        <form className="stack-md" onSubmit={handleSubmit} noValidate>
          <label className="field">
            <span className="field__label">Email or Username</span>
            <input
              type="text"
              className="input"
              name="username"
              autoComplete="username"
              autoFocus
              required
              minLength={3}
              maxLength={254}
              placeholder="e.g. analyst@company.com or soc_analyst"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
            />
          </label>

          <label className="field">
            <span className="field__label">Password</span>
            <input
              type="password"
              className="input"
              name="password"
              autoComplete="current-password"
              required
              maxLength={128}
              placeholder="Enter analyst password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </label>

          <button type="submit" className="btn btn--primary login-submit" disabled={submitting}>
            {submitting ? 'Signing in...' : 'Sign In to SOC Console'}
          </button>
        </form>

        <div
          className="login-card__footer"
          style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}
        >
          <span>New team member?</span>
          <button
            type="button"
            className="link-code-btn"
            disabled={submitting}
            onClick={onNavigateRegister}
          >
            Create Account
          </button>
        </div>
      </div>
    </div>
  )
}
