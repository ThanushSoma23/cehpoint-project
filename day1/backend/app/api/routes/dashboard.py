"""Dashboard statistics and system health API endpoints under /api/v1."""

from fastapi import APIRouter, Depends
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.auth.security import get_current_analyst
from app.config import settings
from app.database import get_db
from app.models.alert import Alert
from app.models.event import Event
from app.schemas.alert import DashboardStatsResponse

router = APIRouter(tags=["dashboard"])


@router.get(
    "/dashboard/stats",
    response_model=DashboardStatsResponse,
    dependencies=[Depends(get_current_analyst)],
)
def get_dashboard_stats(db: Session = Depends(get_db)) -> DashboardStatsResponse:
    """Return real database-backed event and alert counts for the SOC dashboard."""
    total_events = db.scalar(select(func.count()).select_from(Event)) or 0
    total_alerts = db.scalar(select(func.count()).select_from(Alert)) or 0

    status_rows = db.execute(
        select(func.lower(Alert.status), func.count()).group_by(func.lower(Alert.status))
    ).all()
    status_counts = {str(key): int(count) for key, count in status_rows if key is not None}

    severity_rows = db.execute(
        select(func.lower(Alert.severity), func.count()).group_by(func.lower(Alert.severity))
    ).all()
    alerts_by_severity = {
        str(key): int(count) for key, count in severity_rows if key is not None
    }

    rule_rows = db.execute(
        select(Alert.rule_id, func.count())
        .group_by(Alert.rule_id)
        .order_by(Alert.rule_id.asc())
    ).all()
    alerts_by_rule = {str(key): int(count) for key, count in rule_rows if key is not None}

    return DashboardStatsResponse(
        total_events=int(total_events),
        total_alerts=int(total_alerts),
        open_alerts=status_counts.get("open", 0),
        triaged_alerts=status_counts.get("triaged", 0),
        closed_alerts=status_counts.get("closed", 0),
        alerts_by_severity=alerts_by_severity,
        alerts_by_rule=alerts_by_rule,
    )


@router.get("/health", tags=["system"])
def api_health_check(db: Session = Depends(get_db)) -> dict[str, str]:
    """Verify API availability and live SQLite connectivity."""
    db.execute(text("SELECT 1"))
    return {
        "status": "ok",
        "service": settings.app_name,
        "version": settings.app_version,
        "database": "connected",
    }
