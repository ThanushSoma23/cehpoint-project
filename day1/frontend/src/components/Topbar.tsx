import { useState } from 'react'

import type { AnalystProfile, SystemHealthResponse } from '../types/soc'
import { SearchIcon } from './Icons'
import type { NavPage } from './Sidebar'

interface TopbarProps {
  currentPage: NavPage
  selectedAlertId: string | null
  selectedCaseId: string | null
  health: SystemHealthResponse | null
  healthError: boolean
  healthChecking: boolean
  environmentLabel: string
  analyst: AnalystProfile | null
  onGlobalSearch: (term: string) => void
  onLogout: () => void
}

function getPageHeader(
  currentPage: NavPage,
  selectedAlertId: string | null,
  selectedCaseId: string | null,
): { title: string; crumbs: string[] } {
  switch (currentPage) {
    case 'dashboard':
      return { title: 'Dashboard', crumbs: ['SentinelDesk', 'Dashboard'] }
    case 'alerts':
      return { title: 'Alert Queue', crumbs: ['SentinelDesk', 'Alerts'] }
    case 'alert-detail':
      return {
        title: 'Alert Investigation',
        crumbs: [
          'SentinelDesk',
          'Alerts',
          selectedAlertId ? `${selectedAlertId.slice(0, 8)}...` : 'Detail',
        ],
      }
    case 'cases':
      return { title: 'Case Management', crumbs: ['SentinelDesk', 'Cases'] }
    case 'case-detail':
      return {
        title: 'Case Workspace',
        crumbs: [
          'SentinelDesk',
          'Cases',
          selectedCaseId ? `${selectedCaseId.slice(0, 8)}...` : 'Detail',
        ],
      }
    case 'reports':
      return { title: 'Daily Security Report', crumbs: ['SentinelDesk', 'Daily Reports'] }
    case 'health':
      return { title: 'System Health', crumbs: ['SentinelDesk', 'System Health'] }
  }
}

export function Topbar({
  currentPage,
  selectedAlertId,
  selectedCaseId,
  health,
  healthError,
  healthChecking,
  environmentLabel,
  analyst,
  onGlobalSearch,
  onLogout,
}: TopbarProps) {
  const [searchDraft, setSearchDraft] = useState('')
  const { title, crumbs } = getPageHeader(currentPage, selectedAlertId, selectedCaseId)

  const apiConnected = health?.status === 'ok' && !healthError
  const dbConnected = health?.database === 'connected' && !healthError

  const apiPillClass =
    healthChecking && !health
      ? 'sys-pill--warn'
      : apiConnected
        ? 'sys-pill--ok'
        : 'sys-pill--err'
  const dbPillClass =
    healthChecking && !health
      ? 'sys-pill--warn'
      : dbConnected
        ? 'sys-pill--ok'
        : 'sys-pill--err'

  const handleSubmit = (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    onGlobalSearch(searchDraft.trim())
  }

  return (
    <header className="topbar">
      <div className="topbar__left">
        <div className="topbar__breadcrumb" aria-label="Breadcrumb">
          {crumbs.map((crumb, idx) => (
            <span key={`${crumb}-${idx}`}>
              {idx > 0 && <span aria-hidden="true"> / </span>}
              <span className={idx === crumbs.length - 1 ? 'topbar__crumb-active' : ''}>
                {crumb}
              </span>
            </span>
          ))}
        </div>
        <div className="topbar__title">{title}</div>
      </div>

      <div className="topbar__right">
        <form className="topbar-search" role="search" onSubmit={handleSubmit}>
          <SearchIcon />
          <label htmlFor="global-alert-search" className="sr-only">
            Search alerts by title, host, user, or IP
          </label>
          <input
            id="global-alert-search"
            type="search"
            className="topbar-search__input"
            placeholder="Search alerts (host, user, IP)..."
            value={searchDraft}
            onChange={(e) => setSearchDraft(e.target.value)}
          />
        </form>

        <div className="telemetry-pills">
          <span className={`sys-pill ${apiPillClass}`} title="FastAPI backend status">
            <span
              className={`status-dot ${
                healthChecking && !health
                  ? 'status-dot--checking'
                  : apiConnected
                    ? 'status-dot--online'
                    : 'status-dot--offline'
              }`}
            />
            API: {healthChecking && !health ? 'Checking' : apiConnected ? 'Connected' : 'Offline'}
          </span>

          <span className={`sys-pill ${dbPillClass}`} title="Database connectivity status">
            DB: {healthChecking && !health ? 'Checking' : dbConnected ? 'Connected' : 'Unavailable'}
          </span>

          <span className="sys-pill" title="Active Vite runtime environment">
            ENV: {environmentLabel}
          </span>

          {analyst && (
            <>
              <span className="sys-pill sys-pill--ok" title={`Signed in as ${analyst.display_name} (${analyst.role})`}>
                Analyst: {analyst.username}
              </span>
              <button
                type="button"
                className="btn btn--xs btn--ghost"
                onClick={onLogout}
              >
                Logout
              </button>
            </>
          )}
        </div>
      </div>
    </header>
  )
}
