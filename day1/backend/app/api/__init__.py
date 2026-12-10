"""Versioned API v1 router registration."""

from fastapi import APIRouter, Depends

from app.api.routes.agent_runs import router as agent_runs_router
from app.api.routes.alerts import router as alerts_router
from app.api.routes.auth import router as auth_router
from app.api.routes.cases import router as cases_router
from app.api.routes.dashboard import router as dashboard_router
from app.api.routes.events import router as events_router
from app.api.routes.reports import router as reports_router
from app.auth.security import get_current_analyst

_AUTH_DEPS = [Depends(get_current_analyst)]

api_v1_router = APIRouter(prefix="/api/v1")
api_v1_router.include_router(auth_router)
api_v1_router.include_router(alerts_router, dependencies=_AUTH_DEPS)
api_v1_router.include_router(cases_router, dependencies=_AUTH_DEPS)
api_v1_router.include_router(agent_runs_router, dependencies=_AUTH_DEPS)
api_v1_router.include_router(dashboard_router)
api_v1_router.include_router(events_router, dependencies=_AUTH_DEPS)
api_v1_router.include_router(reports_router, dependencies=_AUTH_DEPS)

__all__ = ["api_v1_router"]
