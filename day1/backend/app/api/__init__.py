"""Versioned API v1 router registration."""

from fastapi import APIRouter

from app.api.routes.alerts import router as alerts_router
from app.api.routes.dashboard import router as dashboard_router

api_v1_router = APIRouter(prefix="/api/v1")
api_v1_router.include_router(alerts_router)
api_v1_router.include_router(dashboard_router)

__all__ = ["api_v1_router"]
