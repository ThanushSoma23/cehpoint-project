import type { SystemHealthResponse } from '../types/soc'
import {
  ActivityIcon,
  AlertTriangleIcon,
  FileTextIcon,
  FolderIcon,
  GridIcon,
  ShieldIcon,
  TerminalInspectIcon,
} from './Icons'

export type NavPage =
  | 'dashboard'
  | 'alerts'
  | 'alert-detail'
  | 'cases'
  | 'case-detail'
  | 'reports'
  | 'health'

interface SidebarProps {
  currentPage: NavPage
  selectedAlertId: string | null
  selectedCaseId: string | null
  health: SystemHealthResponse | null
  healthChecking: boolean
  onNavigateDashboard: () => void
  onNavigateAlerts: () => void
  onNavigateAlertDetail: (alertId: string) => void
  onNavigateCases: () => void
  onNavigateCaseDetail: (caseId: string) => void
  onNavigateReports: () => void
  onNavigateHealth: () => void
}

export function Sidebar({
  currentPage,
  selectedAlertId,
  selectedCaseId,
  health,
  healthChecking,
  onNavigateDashboard,
  onNavigateAlerts,
  onNavigateAlertDetail,
  onNavigateCases,
  onNavigateCaseDetail,
  onNavigateReports,
  onNavigateHealth,
}: SidebarProps) {
  const isOnline = health?.status === 'ok'
  const dotClass =
    healthChecking && !health
      ? 'status-dot--checking'
      : isOnline
        ? 'status-dot--online'
        : 'status-dot--offline'
  const statusText =
    healthChecking && !health
      ? 'Checking System'
      : isOnline
        ? 'System Online'
        : 'System Offline'

  return (
    <aside className="sidebar" aria-label="Primary navigation">
      <div className="brand">
        <div className="brand__logo">
          <ShieldIcon size={18} />
        </div>
        <div>
          <div className="brand__name">SentinelDesk</div>
          <div className="brand__sub">SOC Ops Terminal</div>
        </div>
      </div>

      <div>
        <div className="nav-section-label">Operations</div>
        <nav className="nav-list">
          <button
            type="button"
            className={`nav-item ${currentPage === 'dashboard' ? 'nav-item--active' : ''}`}
            onClick={onNavigateDashboard}
          >
            <span className="nav-item__icon">
              <GridIcon />
            </span>
            <span className="nav-item__text">Dashboard</span>
          </button>

          <button
            type="button"
            className={`nav-item ${currentPage === 'alerts' ? 'nav-item--active' : ''}`}
            onClick={onNavigateAlerts}
          >
            <span className="nav-item__icon">
              <AlertTriangleIcon />
            </span>
            <span className="nav-item__text">Alerts</span>
          </button>

          {selectedAlertId && (
            <button
              type="button"
              className={`nav-item nav-item--sub ${
                currentPage === 'alert-detail' ? 'nav-item--active' : ''
              }`}
              title={selectedAlertId}
              onClick={() => onNavigateAlertDetail(selectedAlertId)}
            >
              <span className="nav-item__icon">
                <TerminalInspectIcon />
              </span>
              <span className="nav-item__text">
                Alert Detail ({selectedAlertId.slice(0, 8)})
              </span>
            </button>
          )}

          <button
            type="button"
            className={`nav-item ${currentPage === 'cases' ? 'nav-item--active' : ''}`}
            onClick={onNavigateCases}
          >
            <span className="nav-item__icon">
              <FolderIcon />
            </span>
            <span className="nav-item__text">Cases</span>
          </button>

          {selectedCaseId && (
            <button
              type="button"
              className={`nav-item nav-item--sub ${
                currentPage === 'case-detail' ? 'nav-item--active' : ''
              }`}
              title={selectedCaseId}
              onClick={() => onNavigateCaseDetail(selectedCaseId)}
            >
              <span className="nav-item__icon">
                <TerminalInspectIcon />
              </span>
              <span className="nav-item__text">
                Case ({selectedCaseId.slice(0, 8)})
              </span>
            </button>
          )}

          <button
            type="button"
            className={`nav-item ${currentPage === 'reports' ? 'nav-item--active' : ''}`}
            onClick={onNavigateReports}
          >
            <span className="nav-item__icon">
              <FileTextIcon />
            </span>
            <span className="nav-item__text">Daily Reports</span>
          </button>

          <button
            type="button"
            className={`nav-item ${currentPage === 'health' ? 'nav-item--active' : ''}`}
            onClick={onNavigateHealth}
          >
            <span className="nav-item__icon">
              <ActivityIcon />
            </span>
            <span className="nav-item__text">System Health</span>
          </button>
        </nav>
      </div>

      <div className="nav-upcoming-group">
        <div className="nav-section-label">Planned Modules</div>
        <div className="nav-upcoming" title="Detection Rules UI is not yet implemented">
          <span>Detection Rules</span>
          <span className="nav-upcoming__tag">Upcoming</span>
        </div>
      </div>

      <div className="sidebar__footer">
        <div className="status-row">
          <span className={`status-dot ${dotClass}`} aria-hidden="true" />
          <span>{statusText}</span>
        </div>
        <div className="sidebar__version">
          {health ? `SentinelDesk v${health.version}` : 'SentinelDesk v0.1.0'}
        </div>
      </div>
    </aside>
  )
}
