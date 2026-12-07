import { useCallback, useEffect, useState } from 'react'

import './App.css'
import { fetchSystemHealth } from './api/client'
import { type NavPage, Sidebar } from './components/Sidebar'
import { Topbar } from './components/Topbar'
import { useAsyncData } from './hooks/useAsyncData'
import { AlertDetailPage } from './pages/AlertDetailPage'
import { AlertsPage } from './pages/AlertsPage'
import { DashboardPage } from './pages/DashboardPage'
import { SystemHealthPage } from './pages/SystemHealthPage'

type RouteState =
  | { page: 'dashboard' }
  | { page: 'alerts' }
  | { page: 'alert-detail'; alertId: string }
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
  const [globalSearchQuery, setGlobalSearchQuery] = useState('')
  const [globalSearchNonce, setGlobalSearchNonce] = useState(0)

  const healthFetcher = useCallback((signal: AbortSignal) => fetchSystemHealth(signal), [])
  const {
    data: health,
    error: healthErrorObj,
    loading: healthChecking,
    reload: reloadHealth,
  } = useAsyncData('shell-health', healthFetcher)

  useEffect(() => {
    const onHashChange = () => {
      const next = parseHashRoute(window.location.hash)
      setRoute(next)
      if (next.page === 'alert-detail') {
        setLastSelectedAlertId(next.alertId)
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
    }
    reloadHealth()
  }

  const handleGlobalSearch = (term: string) => {
    setGlobalSearchQuery(term)
    setGlobalSearchNonce((n) => n + 1)
    navigate({ page: 'alerts' })
  }

  const activeAlertId = route.page === 'alert-detail' ? route.alertId : lastSelectedAlertId
  const currentPage: NavPage = route.page

  return (
    <div className="terminal-shell">
      <Sidebar
        currentPage={currentPage}
        selectedAlertId={activeAlertId}
        health={health}
        healthChecking={healthChecking}
        onNavigateDashboard={() => navigate({ page: 'dashboard' })}
        onNavigateAlerts={() => navigate({ page: 'alerts' })}
        onNavigateAlertDetail={(alertId) => navigate({ page: 'alert-detail', alertId })}
        onNavigateHealth={() => navigate({ page: 'health' })}
      />

      <div className="workspace">
        <Topbar
          currentPage={currentPage}
          selectedAlertId={route.page === 'alert-detail' ? route.alertId : null}
          health={health}
          healthError={healthErrorObj !== null}
          healthChecking={healthChecking}
          environmentLabel={ENVIRONMENT_LABEL}
          onGlobalSearch={handleGlobalSearch}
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
