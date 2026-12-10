"""Alert query, detail, and evidence API endpoints under /api/v1/alerts."""

import math

from fastapi import APIRouter, BackgroundTasks, Body, Depends, HTTPException, Query, Response, status
from sqlalchemy import func, or_, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session

from app.agent.graph import AlertNotFoundError
from app.auth.security import get_current_analyst
from app.database import get_db
from app.detection.rules import get_default_rules
from app.models.alert import Alert
from app.models.analyst import AnalystUser
from app.models.event import Event
from app.schemas.alert import (
    AlertDetailResponse,
    AlertEvidenceResponse,
    AlertListItem,
    EvidenceEventItem,
    PaginatedAlertsResponse,
    RuleMetadata,
)
from app.schemas.investigation import InvestigateAlertRequest, InvestigateAlertResponse
from app.services.investigation_service import (
    create_pending_agent_run,
    execute_background_investigation,
    run_alert_investigation,
)

router = APIRouter(prefix="/alerts", tags=["alerts"])

_RULE_DESCRIPTIONS: dict[str, str] = {
    "SD-RULE-001": (
        "Detects 5+ failed SSH logins from the same source IP, username, and hostname "
        "within a 10-minute rolling window followed by a successful SSH login."
    ),
    "SD-RULE-002": (
        "Detects Windows Event ID 4720 (user created) followed within 10 minutes by "
        "Event ID 4732 adding that same account to the local Administrators group."
    ),
    "SD-RULE-003": (
        "Detects suspicious PowerShell execution (powershell.exe/pwsh.exe) with "
        "suspicious CLI indicators and validated persisted parent process ancestry."
    ),
}


def _get_rule_metadata_map() -> dict[str, RuleMetadata]:
    metadata: dict[str, RuleMetadata] = {}
    for rule in get_default_rules():
        title = getattr(rule, "title", rule.rule_id)
        severity = getattr(rule, "severity", "medium")
        metadata[rule.rule_id] = RuleMetadata(
            rule_id=rule.rule_id,
            name=title,
            severity=severity,
            description=_RULE_DESCRIPTIONS.get(rule.rule_id, title),
        )
    return metadata


def _escape_like(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _to_alert_list_item(alert: Alert, rule_map: dict[str, RuleMetadata]) -> AlertListItem:
    rule_meta = rule_map.get(alert.rule_id)
    return AlertListItem(
        alert_id=alert.alert_id,
        rule_id=alert.rule_id,
        rule_name=rule_meta.name if rule_meta else alert.title,
        title=alert.title,
        description=alert.description,
        severity=alert.severity,
        status=alert.status,
        hostname=alert.hostname,
        username=alert.username,
        source_ip=alert.source_ip,
        first_seen=alert.first_seen,
        last_seen=alert.last_seen,
        event_count=alert.event_count,
        created_at=alert.created_at,
    )


@router.get("", response_model=PaginatedAlertsResponse)
def list_alerts(
    page: int = Query(default=1, ge=1, description="1-based page number."),
    page_size: int = Query(default=20, ge=1, le=100, description="Items per page."),
    severity: str | None = Query(default=None, description="Filter by alert severity."),
    alert_status: str | None = Query(
        default=None, alias="status", description="Filter by alert status."
    ),
    rule_id: str | None = Query(default=None, description="Filter by detection rule ID."),
    hostname: str | None = Query(default=None, description="Filter by hostname."),
    username: str | None = Query(default=None, description="Filter by username."),
    search: str | None = Query(
        default=None,
        description="Search across alert title, hostname, username, and source IP.",
    ),
    db: Session = Depends(get_db),
) -> PaginatedAlertsResponse:
    """Return paginated alerts sorted newest first with optional filtering and search."""
    stmt = select(Alert)
    count_stmt = select(func.count()).select_from(Alert)

    filters = []
    if severity and severity.strip():
        filters.append(func.lower(Alert.severity) == severity.strip().lower())
    if alert_status and alert_status.strip():
        filters.append(func.lower(Alert.status) == alert_status.strip().lower())
    if rule_id and rule_id.strip():
        filters.append(Alert.rule_id == rule_id.strip())
    if hostname and hostname.strip():
        filters.append(func.lower(Alert.hostname) == hostname.strip().lower())
    if username and username.strip():
        filters.append(func.lower(Alert.username) == username.strip().lower())
    if search and search.strip():
        pattern = f"%{_escape_like(search.strip())}%"
        filters.append(
            or_(
                Alert.title.ilike(pattern, escape="\\"),
                Alert.hostname.ilike(pattern, escape="\\"),
                Alert.username.ilike(pattern, escape="\\"),
                Alert.source_ip.ilike(pattern, escape="\\"),
            )
        )

    if filters:
        stmt = stmt.where(*filters)
        count_stmt = count_stmt.where(*filters)

    total = db.scalar(count_stmt) or 0
    total_pages = math.ceil(total / page_size) if total > 0 else 0
    offset = (page - 1) * page_size

    rows = list(
        db.scalars(
            stmt.order_by(
                Alert.last_seen.desc(),
                Alert.first_seen.desc(),
                Alert.created_at.desc(),
                Alert.alert_id.asc(),
            )
            .offset(offset)
            .limit(page_size)
        ).all()
    )

    rule_map = _get_rule_metadata_map()
    return PaginatedAlertsResponse(
        items=[_to_alert_list_item(row, rule_map) for row in rows],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


@router.get("/{alert_id}", response_model=AlertDetailResponse)
def get_alert_detail(
    alert_id: str,
    db: Session = Depends(get_db),
) -> AlertDetailResponse:
    """Return full alert details, evidence event IDs, and detection rule metadata."""
    alert = db.scalar(select(Alert).where(Alert.alert_id == alert_id))
    if alert is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Alert '{alert_id}' not found",
        )

    rule_map = _get_rule_metadata_map()
    rule_meta = rule_map.get(alert.rule_id)

    return AlertDetailResponse(
        alert_id=alert.alert_id,
        rule_id=alert.rule_id,
        rule_name=rule_meta.name if rule_meta else alert.title,
        title=alert.title,
        description=alert.description,
        severity=alert.severity,
        status=alert.status,
        hostname=alert.hostname,
        username=alert.username,
        source_ip=alert.source_ip,
        first_seen=alert.first_seen,
        last_seen=alert.last_seen,
        event_count=alert.event_count,
        evidence_event_ids=list(alert.evidence_event_ids),
        created_at=alert.created_at,
        rule_metadata=rule_meta,
    )


@router.get("/{alert_id}/evidence", response_model=AlertEvidenceResponse)
def get_alert_evidence(
    alert_id: str,
    db: Session = Depends(get_db),
) -> AlertEvidenceResponse:
    """Retrieve chronological persisted events referenced by the alert."""
    alert = db.scalar(select(Alert).where(Alert.alert_id == alert_id))
    if alert is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Alert '{alert_id}' not found",
        )

    expected_ids = list(alert.evidence_event_ids)
    expected_id_set = set(expected_ids)
    if not expected_id_set:
        return AlertEvidenceResponse(alert_id=alert.alert_id, total_evidence=0, events=[])

    events = list(
        db.scalars(
            select(Event)
            .where(Event.event_id.in_(expected_id_set))
            .order_by(
                Event.timestamp.asc(),
                Event.source_line_number.asc(),
                Event.event_id.asc(),
            )
        ).all()
    )

    verified_events = [evt for evt in events if evt.event_id in expected_id_set]
    returned_id_set = {evt.event_id for evt in verified_events}
    if returned_id_set != expected_id_set:
        missing = sorted(expected_id_set - returned_id_set)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Alert evidence integrity error: missing persisted events {missing}",
        )

    return AlertEvidenceResponse(
        alert_id=alert.alert_id,
        total_evidence=len(verified_events),
        events=[
            EvidenceEventItem(
                event_id=evt.event_id,
                timestamp=evt.timestamp,
                source_type=evt.source_type,
                source_file=evt.source_file,
                source_line_number=evt.source_line_number,
                source_event_id=evt.source_event_id,
                hostname=evt.hostname,
                event_category=evt.event_category,
                action=evt.action,
                username=evt.username,
                source_ip=evt.source_ip,
                process_name=evt.process_name,
                process_id=evt.process_id,
                parent_process_id=evt.parent_process_id,
                command_line=evt.command_line,
                event_severity=evt.event_severity,
                raw_event=evt.raw_event,
                additional_fields=dict(evt.additional_fields),
            )
            for evt in verified_events
        ],
    )


@router.post("/{alert_id}/investigate", response_model=InvestigateAlertResponse)
async def investigate_alert_endpoint(
    alert_id: str,
    background_tasks: BackgroundTasks,
    response: Response,
    background: bool = Query(
        default=False,
        description="Run investigation asynchronously in the background and return 202 Accepted.",
    ),
    request: InvestigateAlertRequest | None = Body(default=None),
    current_analyst: AnalystUser = Depends(get_current_analyst),
    db: Session = Depends(get_db),
) -> InvestigateAlertResponse:
    """Start a LangGraph SOC triage investigation for an alert (with UNTRIAGED fallback)."""
    if background:
        try:
            run_id = create_pending_agent_run(
                db,
                alert_id,
                request=request,
                initiated_by=current_analyst.username,
                analyst_id=current_analyst.analyst_id,
            )
        except AlertNotFoundError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)
            ) from exc

        bind = db.get_bind()
        if not isinstance(bind, Engine):
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Database engine unavailable for background investigation.",
            )
        background_tasks.add_task(
            execute_background_investigation,
            bind,
            alert_id,
            run_id,
            request=request,
        )
        response.status_code = status.HTTP_202_ACCEPTED
        return InvestigateAlertResponse(
            alert_id=alert_id,
            run_id=run_id,
            case_id=None,
            run_status="running",
            case_status=None,
            failure_reason=None,
        )

    try:
        outcome = await run_alert_investigation(
            db,
            alert_id,
            request=request,
            initiated_by=current_analyst.username,
            analyst_id=current_analyst.analyst_id,
        )
    except AlertNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    return InvestigateAlertResponse(
        alert_id=outcome.alert_id,
        run_id=outcome.run_id,
        case_id=outcome.case_id,
        run_status=outcome.run_status,
        case_status=outcome.case_status,
        failure_reason=outcome.failure_reason,
    )
