import { useCallback, useEffect, useState } from 'react'

import './App.css'
import {
  fetchAuthMe,
  fetchSystemHealth,
  logoutAnalyst,
  setUnauthorizedListener,
} from './api/client'
import { type NavPage, Sidebar } from './components/Sidebar'
import { StateBanner } from './components/StateBanner'
import { Topbar } from './components/Topbar'
import { useAsyncData } from './hooks/useAsyncData'
import { AlertDetailPage } from './pages/AlertDetailPage'
import { AlertsPage } from './pages/AlertsPage'
import { CaseDetailPage } from './pages/CaseDetailPage'
import { CasesPage } from './pages/CasesPage'
import { DashboardPage } from './pages/DashboardPage'
import { LoginPage } from './pages/LoginPage'
import { RegisterPage } from './pages/RegisterPage'
import { ReportsPage } from './pages/ReportsPage'
import { SystemHealthPage } from './pages/SystemHealthPage'
import type { AnalystProfile } from './types/soc'

type RouteState =
  | { page: 'dashboard' }
  | { page: 'alerts' }
  | { page: 'alert-detail'; alertId: string }
  | { page: 'cases' }
  | { page: 'case-detail'; caseId: string }
  | { page: 'reports' }
  | { page: 'health' }

function parseHashRoute(hash: string): RouteState {
  const cleaned = hash.replace(/^#\/?/, '')
  if (cleaned === 'alerts') {
    return { page: 'alerts' }
  }
  if (cleaned.startsWith('alerts/')) {
    const alertId = decodeURIComponent(cleaned.slice('alerts/'.length)).trim()
    if (alertId) {
      return { page: 'alert-detail', alertId }
    }
    return { page: 'alerts' }
  }
  if (cleaned === 'cases') {
    return { page: 'cases' }
  }
  if (cleaned.startsWith('cases/')) {
    const caseId = decodeURIComponent(cleaned.slice('cases/'.length)).trim()
    if (caseId) {
      return { page: 'case-detail', caseId }
    }
    return { page: 'cases' }
  }
  if (cleaned === 'reports') {
    return { page: 'reports' }
  }
  if (cleaned === 'health') {
    return { page: 'health' }
  }
  return { page: 'dashboard' }
}

function toHash(route: RouteState): string {
  switch (route.page) {
    case 'alerts':
      return '#/alerts'
    case 'alert-detail':
      return `#/alerts/${encodeURIComponent(route.alertId)}`
    case 'cases':
      return '#/cases'
    case 'case-detail':
      return `#/cases/${encodeURIComponent(route.caseId)}`
    case 'reports':
      return '#/reports'
    case 'health':
      return '#/health'
    default:
      return '#/dashboard'
  }
}

const ENVIRONMENT_LABEL = (import.meta.env.MODE || 'development').toUpperCase()

function App() {
  const [route, setRoute] = useState<RouteState>(() => parseHashRoute(window.location.hash))
  const [lastSelectedAlertId, setLastSelectedAlertId] = useState<string | null>(() => {
    const initial = parseHashRoute(window.location.hash)
    return initial.page === 'alert-detail' ? initial.alertId : null
  })
  const [lastSelectedCaseId, setLastSelectedCaseId] = useState<string | null>(() => {
    const initial = parseHashRoute(window.location.hash)
    return initial.page === 'case-detail' ? initial.caseId : null
  })
  const [globalSearchQuery, setGlobalSearchQuery] = useState('')
  const [globalSearchNonce, setGlobalSearchNonce] = useState(0)
  const [analyst, setAnalyst] = useState<AnalystProfile | null>(null)
  const [authChecking, setAuthChecking] = useState(true)
  const [authView, setAuthView] = useState<'login' | 'register'>(() =>
    window.location.hash.replace(/^#\/?/, '') === 'register' ? 'register' : 'login',
  )
  const [prefillIdentifier, setPrefillIdentifier] = useState('')
  const [sessionNotice, setSessionNotice] = useState<string | null>(null)

  const healthFetcher = useCallback((signal: AbortSignal) => fetchSystemHealth(signal), [])
  const {
    data: health,
    error: healthErrorObj,
    loading: healthChecking,
    reload: reloadHealth,
  } = useAsyncData('shell-health', healthFetcher)

  useEffect(() => {
    setUnauthorizedListener(() => {
      setAnalyst(null)
      setSessionNotice('Your session expired or was signed out. Please sign in again.')
    })
    return () => setUnauthorizedListener(null)
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    fetchAuthMe(controller.signal)
      .then((res) => {
        setAnalyst(res.analyst)
        setSessionNotice(null)
      })
      .catch((err) => {
        if (err instanceof DOMException && err.name === 'AbortError') {
          return
        }
        setAnalyst(null)
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setAuthChecking(false)
        }
      })
    return () => controller.abort()
  }, [])

  const handleLogout = async () => {
    try {
      await logoutAnalyst()
    } catch {
      // Clear local session view even if session already expired.
    }
    setAnalyst(null)
    setSessionNotice('Signed out cleanly.')
  }

  useEffect(() => {
    const onHashChange = () => {
      const cleaned = window.location.hash.replace(/^#\/?/, '')
      if (cleaned === 'register') {
        setAuthView('register')
      } else if (cleaned === 'login') {
        setAuthView('login')
      }
      const next = parseHashRoute(window.location.hash)
      setRoute(next)
      if (next.page === 'alert-detail') {
        setLastSelectedAlertId(next.alertId)
      } else if (next.page === 'case-detail') {
        setLastSelectedCaseId(next.caseId)
      }
    }
    window.addEventListener('hashchange', onHashChange)
    return () => window.removeEventListener('hashchange', onHashChange)
  }, [])

  const navigate = (next: RouteState) => {
    window.location.hash = toHash(next)
    setRoute(next)
    if (next.page === 'alert-detail') {
      setLastSelectedAlertId(next.alertId)
    } else if (next.page === 'case-detail') {
      setLastSelectedCaseId(next.caseId)
    }
    reloadHealth()
  }

  const handleGlobalSearch = (term: string) => {
    setGlobalSearchQuery(term)
    setGlobalSearchNonce((n) => n + 1)
    navigate({ page: 'alerts' })
  }

  const activeAlertId = route.page === 'alert-detail' ? route.alertId : lastSelectedAlertId
  const activeCaseId = route.page === 'case-detail' ? route.caseId : lastSelectedCaseId
  const currentPage: NavPage = route.page

  if (authChecking) {
    return (
      <div className="login-shell">
        <div className="login-card">
          <StateBanner
            kind="loading"
            title="Verifying analyst session..."
            message="Checking local SentinelDesk authentication state."
          />
        </div>
      </div>
    )
  }

  if (!analyst) {
    if (authView === 'register') {
      return (
        <RegisterPage
          health={health}
          healthError={healthErrorObj !== null}
          onRegistered={(resp) => {
            setPrefillIdentifier(resp.analyst.email || resp.analyst.username)
            setSessionNotice(resp.message)
            setAuthView('login')
            window.location.hash = '#/login'
          }}
          onNavigateLogin={() => {
            setAuthView('login')
            window.location.hash = '#/login'
          }}
        />
      )
    }

    return (
      <LoginPage
        key={prefillIdentifier || 'default-login'}
        health={health}
        healthError={healthErrorObj !== null}
        initialIdentifier={prefillIdentifier}
        sessionNotice={sessionNotice}
        onAuthenticated={(loggedInAnalyst) => {
          setAnalyst(loggedInAnalyst)
          setSessionNotice(null)
          setPrefillIdentifier('')
          setAuthView('login')
          if (window.location.hash === '#/login' || window.location.hash === '#/register') {
            window.location.hash = '#/dashboard'
          }
          reloadHealth()
        }}
        onNavigateRegister={() => {
          setSessionNotice(null)
          setAuthView('register')
          window.location.hash = '#/register'
        }}
      />
    )
  }

  return (
    <div className="terminal-shell">
      <Sidebar
        currentPage={currentPage}
        selectedAlertId={activeAlertId}
        selectedCaseId={activeCaseId}
        health={health}
        healthChecking={healthChecking}
        onNavigateDashboard={() => navigate({ page: 'dashboard' })}
        onNavigateAlerts={() => navigate({ page: 'alerts' })}
        onNavigateAlertDetail={(alertId) => navigate({ page: 'alert-detail', alertId })}
        onNavigateCases={() => navigate({ page: 'cases' })}
        onNavigateCaseDetail={(caseId) => navigate({ page: 'case-detail', caseId })}
        onNavigateReports={() => navigate({ page: 'reports' })}
        onNavigateHealth={() => navigate({ page: 'health' })}
      />

      <div className="workspace">
        <Topbar
          currentPage={currentPage}
          selectedAlertId={route.page === 'alert-detail' ? route.alertId : null}
          selectedCaseId={route.page === 'case-detail' ? route.caseId : null}
          health={health}
          healthError={healthErrorObj !== null}
          healthChecking={healthChecking}
          environmentLabel={ENVIRONMENT_LABEL}
          analyst={analyst}
          onGlobalSearch={handleGlobalSearch}
          onLogout={handleLogout}
        />

        <main className="main-content">
          {route.page === 'dashboard' && (
            <DashboardPage
              onSelectAlert={(alertId) => navigate({ page: 'alert-detail', alertId })}
              onNavigateAlerts={() => navigate({ page: 'alerts' })}
            />
          )}
          {route.page === 'alerts' && (
            <AlertsPage
              key={globalSearchNonce}
              initialSearch={globalSearchQuery}
              onSelectAlert={(alertId) => navigate({ page: 'alert-detail', alertId })}
            />
          )}
          {route.page === 'alert-detail' && (
            <AlertDetailPage
              alertId={route.alertId}
              onBack={() => navigate({ page: 'alerts' })}
              onSelectAlert={(alertId) => navigate({ page: 'alert-detail', alertId })}
              onOpenCase={(caseId) => navigate({ page: 'case-detail', caseId })}
            />
          )}
          {route.page === 'cases' && (
            <CasesPage
              onSelectCase={(caseId) => navigate({ page: 'case-detail', caseId })}
              onSelectAlert={(alertId) => navigate({ page: 'alert-detail', alertId })}
            />
          )}
          {route.page === 'case-detail' && (
            <CaseDetailPage
              caseId={route.caseId}
              currentAnalystUsername={analyst.username}
              onBackToCases={() => navigate({ page: 'cases' })}
              onOpenAlert={(alertId) => navigate({ page: 'alert-detail', alertId })}
            />
          )}
          {route.page === 'reports' && (
            <ReportsPage
              onSelectCase={(caseId) => navigate({ page: 'case-detail', caseId })}
              onSelectAlert={(alertId) => navigate({ page: 'alert-detail', alertId })}
            />
          )}
          {route.page === 'health' && (
            <SystemHealthPage
              environmentLabel={ENVIRONMENT_LABEL}
              onHealthRefreshed={reloadHealth}
            />
          )}
        </main>
      </div>
    </div>
  )
}

export default App
