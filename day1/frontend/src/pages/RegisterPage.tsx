import { useState } from 'react'

import { ApiError, registerAnalyst } from '../api/client'
import { ShieldIcon } from '../components/Icons'
import { StateBanner } from '../components/StateBanner'
import type { RegisterResponse, SystemHealthResponse } from '../types/soc'
import { validateRegistrationForm } from '../utils/authValidation'

interface RegisterPageProps {
  health: SystemHealthResponse | null
  healthError: boolean
  onRegistered: (response: RegisterResponse) => void
  onNavigateLogin: () => void
}

export function RegisterPage({
  health,
  healthError,
  onRegistered,
  onNavigateLogin,
}: RegisterPageProps) {
  const [fullName, setFullName] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)

  const handleSubmit = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault()
    const validationError = validateRegistrationForm({
      fullName,
      email,
      password,
      confirmPassword,
    })
    if (validationError) {
      setErrorMsg(validationError)
      return
    }

    setSubmitting(true)
    setErrorMsg(null)
    try {
      const resp = await registerAnalyst({
        full_name: fullName.replace(/\s+/g, ' ').trim(),
        email: email.trim().toLowerCase(),
        password,
        confirm_password: confirmPassword,
      })
      setPassword('')
      setConfirmPassword('')
      onRegistered(resp)
    } catch (err) {
      setErrorMsg(
        err instanceof ApiError
          ? err.message
          : 'Unable to create account against the SentinelDesk backend.',
      )
    } finally {
      setSubmitting(false)
    }
  }

  const apiConnected = health?.status === 'ok' && !healthError

  return (
    <div className="login-shell">
      <div className="login-card" role="main" aria-label="SentinelDesk Account Registration">
        <div className="login-card__brand">
          <div className="brand__logo">
            <ShieldIcon size={20} />
          </div>
          <div>
            <h1 className="brand__name">SentinelDesk</h1>
            <p className="brand__sub">Create Analyst Account</p>
          </div>
        </div>

        <div className="login-card__status">
          <span className={`sys-pill ${apiConnected ? 'sys-pill--ok' : 'sys-pill--err'}`}>
            <span
              className={`status-dot ${apiConnected ? 'status-dot--online' : 'status-dot--offline'}`}
            />
            API: {apiConnected ? 'Connected' : 'Unavailable'}
          </span>
          <span className="sys-pill">Trusted Deployment Registration</span>
        </div>

        {errorMsg && <StateBanner kind="error" title="Registration failed" message={errorMsg} />}

        <form className="stack-md" onSubmit={handleSubmit} noValidate>
          <label className="field">
            <span className="field__label">Full Name</span>
            <input
              type="text"
              className="input"
              name="full_name"
              autoComplete="name"
              autoFocus
              required
              minLength={2}
              maxLength={128}
              placeholder="e.g. Maya Lin"
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
            />
          </label>

          <label className="field">
            <span className="field__label">Email</span>
            <input
              type="email"
              className="input"
              name="email"
              autoComplete="email"
              required
              maxLength={254}
              placeholder="e.g. maya.lin@company.com"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />
          </label>

          <label className="field">
            <span className="field__label">Password</span>
            <input
              type="password"
              className="input"
              name="password"
              autoComplete="new-password"
              required
              minLength={12}
              maxLength={128}
              placeholder="12+ chars, upper, lower, digit, symbol"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
            <span className="muted-text" style={{ fontSize: '0.76rem' }}>
              Minimum 12 characters with uppercase, lowercase, number, and special character.
            </span>
          </label>

          <label className="field">
            <span className="field__label">Confirm Password</span>
            <input
              type="password"
              className="input"
              name="confirm_password"
              autoComplete="new-password"
              required
              minLength={12}
              maxLength={128}
              placeholder="Re-enter password"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
            />
          </label>

          <button type="submit" className="btn btn--primary login-submit" disabled={submitting}>
            {submitting ? 'Creating Account...' : 'Create Account'}
          </button>
        </form>

        <div className="login-card__footer" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
          <span>First registered user becomes Administrator; team members receive Analyst role.</span>
          <button
            type="button"
            className="link-code-btn"
            disabled={submitting}
            onClick={onNavigateLogin}
          >
            Back to Sign In
          </button>
        </div>
      </div>
    </div>
  )
}
