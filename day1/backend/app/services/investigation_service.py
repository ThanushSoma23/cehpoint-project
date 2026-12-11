"""Application service orchestrating alert investigations, SOC cases, workflow, and traces."""

import asyncio
from datetime import datetime, timezone
import math
import uuid

from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.agent.graph import AlertNotFoundError, InvestigationOutcome, SocTriageAgent
from app.agent.ollama_client import OllamaClient
from app.config import settings
from app.detection.rules import get_default_rules
from app.models.agent_run import AgentRun, AgentToolCall
from app.models.alert import Alert
from app.models.audit_log import AuditLog
from app.models.case import Case
from app.models.case_comment import CaseComment
from app.models.event import Event
from app.schemas.agent import FindingItem
from app.schemas.alert import AlertListItem, EvidenceEventItem
from app.schemas.investigation import (
    AgentRunResponse,
    AnalystCaseOverrideRequest,
    AuditLogItem,
    CaseCommentItem,
    CaseDetailResponse,
    CaseEvidenceImportanceNote,
    CaseEvidenceResponse,
    CaseListItem,
    CaseTimelineEntry,
    CaseTimelineResponse,
    CloseCaseRequest,
    ClosureHistoryItem,
    CreateCaseCommentRequest,
    CreateCaseRequest,
    ExecutionTraceResponse,
    InvestigateAlertRequest,
    PaginatedCasesResponse,
    ReopenCaseRequest,
    ToolCallTraceItem,
)

VALID_CASE_STATUSES = {
    "OPEN",
    "INVESTIGATING",
    "TRIAGED",
    "ESCALATED",
    "CLOSED",
    "UNTRIAGED",
}


class CaseNotFoundError(LookupError):
    """Raised when a requested case ID does not exist."""


class DuplicateCaseError(ValueError):
    """Raised when attempting to create a second case for an alert that already has one."""


class InvalidCaseTransitionError(ValueError):
    """Raised when an invalid case status transition or workflow action is requested."""


class AgentRunNotFoundError(LookupError):
    """Raised when a requested agent run ID does not exist."""


class EventNotFoundError(LookupError):
    """Raised when a requested event ID does not exist."""


class CaseEvidenceIntegrityError(RuntimeError):
    """Raised when a case references persisted event IDs missing from SQLite."""


def build_ollama_client(
    *,
    model: str | None = None,
    timeout_seconds: float | None = None,
) -> OllamaClient:
    """Create a configured local OllamaClient instance."""
    return OllamaClient(
        model=model or settings.ollama_model,
        timeout_seconds=(
            timeout_seconds
            if timeout_seconds is not None
            else settings.agent_model_timeout_seconds
        ),
    )


_ALERT_LOCKS: dict[tuple[int, str], asyncio.Lock] = {}


def _get_alert_lock(alert_id: str) -> asyncio.Lock:
    loop_id = id(asyncio.get_running_loop())
    key = (loop_id, alert_id)
    lock = _ALERT_LOCKS.get(key)
    if lock is None:
        lock = asyncio.Lock()
        _ALERT_LOCKS[key] = lock
    return lock


def _escape_like(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _rule_name_map() -> dict[str, str]:
    return {rule.rule_id: getattr(rule, "title", rule.rule_id) for rule in get_default_rules()}


def _to_alert_list_item(alert: Alert, rule_names: dict[str, str] | None = None) -> AlertListItem:
    names = rule_names if rule_names is not None else _rule_name_map()
    return AlertListItem(
        alert_id=alert.alert_id,
        rule_id=alert.rule_id,
        rule_name=names.get(alert.rule_id, alert.title),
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


def _to_evidence_event_item(evt: Event) -> EvidenceEventItem:
    return EvidenceEventItem(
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
        additional_fields=dict(evt.additional_fields or {}),
    )


def _sync_alert_status(alert: Alert | None, case_status: str) -> None:
    if alert is None:
        return
    if case_status == "CLOSED":
        alert.status = "closed"
    elif case_status in ("TRIAGED", "ESCALATED"):
        alert.status = "triaged"
    else:
        alert.status = "open"


async def run_alert_investigation(
    db: Session,
    alert_id: str,
    *,
    request: InvestigateAlertRequest | None = None,
    ollama_client: OllamaClient | None = None,
    run_id: str | None = None,
    initiated_by: str | None = None,
    analyst_id: str | None = None,
) -> InvestigationOutcome:
    """Execute the LangGraph triage agent for an alert and persist Case + Trace."""
    req = request or InvestigateAlertRequest()
    client = ollama_client or build_ollama_client(
        model=req.model,
        timeout_seconds=req.model_timeout_seconds,
    )
    lock = _get_alert_lock(alert_id)
    async with lock:
        agent = SocTriageAgent(
            db,
            ollama_client=client,
            max_tool_calls=req.max_tool_calls,
            tool_timeout_seconds=req.tool_timeout_seconds,
        )
        outcome = await agent.investigate_alert(alert_id, run_id=run_id)
        if initiated_by:
            db.add(
                AuditLog(
                    audit_id=str(uuid.uuid4()),
                    entity_type="agent_run",
                    entity_id=outcome.run_id,
                    action="investigation_requested",
                    actor=initiated_by,
                    details={
                        "alert_id": alert_id,
                        "case_id": outcome.case_id,
                        "authenticated_analyst_id": analyst_id,
                    },
                    created_at=datetime.now(timezone.utc),
                )
            )
            db.commit()
        return outcome


def create_pending_agent_run(
    db: Session,
    alert_id: str,
    *,
    request: InvestigateAlertRequest | None = None,
    initiated_by: str | None = None,
    analyst_id: str | None = None,
) -> str:
    """Validate alert existence and create an initial 'running' AgentRun row for async polling."""
    alert = db.scalar(select(Alert).where(Alert.alert_id == alert_id))
    if alert is None:
        raise AlertNotFoundError(f"Alert '{alert_id}' not found")

    req = request or InvestigateAlertRequest()
    run_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc)
    run_row = AgentRun(
        run_id=run_id,
        alert_id=alert.alert_id,
        case_id=None,
        status="running",
        model_name=req.model or settings.ollama_model,
        started_at=now,
        completed_at=None,
        duration_ms=None,
        max_tool_calls=req.max_tool_calls or settings.agent_max_tool_calls,
        tool_calls_used=0,
        input_prompt="(investigation queued)",
        model_responses=[],
        final_result=None,
        evidence_event_ids=list(alert.evidence_event_ids or []),
        token_usage=None,
        error_message=None,
    )
    db.add(run_row)
    if initiated_by:
        db.add(
            AuditLog(
                audit_id=str(uuid.uuid4()),
                entity_type="agent_run",
                entity_id=run_id,
                action="investigation_requested",
                actor=initiated_by,
                details={
                    "alert_id": alert.alert_id,
                    "background": True,
                    "authenticated_analyst_id": analyst_id,
                },
                created_at=now,
            )
        )
    db.commit()
    return run_id


async def execute_background_investigation(
    engine: Engine,
    alert_id: str,
    run_id: str,
    *,
    request: InvestigateAlertRequest | None = None,
    ollama_client: OllamaClient | None = None,
) -> None:
    """Run an investigation in a background task with guaranteed terminal status persistence."""
    SessionFactory = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    with SessionFactory() as db:
        try:
            await run_alert_investigation(
                db,
                alert_id,
                request=request,
                ollama_client=ollama_client,
                run_id=run_id,
            )
        except Exception as exc:
            db.rollback()
            now = datetime.now(timezone.utc)
            failure_reason = f"Background investigation failed: {type(exc).__name__}: {exc}"
            run_row = db.scalar(select(AgentRun).where(AgentRun.run_id == run_id))
            alert = db.scalar(select(Alert).where(Alert.alert_id == alert_id))
            case_id: str | None = None

            if alert is not None:
                existing_case = db.scalar(
                    select(Case)
                    .where(Case.alert_id == alert_id)
                    .order_by(Case.created_at.desc())
                )
                if existing_case is None:
                    case_id = str(uuid.uuid4())
                    db.add(
                        Case(
                            case_id=case_id,
                            alert_id=alert.alert_id,
                            latest_run_id=run_id,
                            title=alert.title,
                            status="UNTRIAGED",
                            severity=alert.severity,
                            verdict="unknown",
                            summary=(
                                f"Automated triage could not complete (failed): {failure_reason}. "
                                f"Original alert preserved for manual analyst review: {alert.description}"
                            ),
                            confidence=None,
                            ai_verdict=None,
                            ai_severity=None,
                            ai_confidence=None,
                            ai_summary=None,
                            analyst_verdict=None,
                            decision_status="pending_review",
                            confirmed_evidence=[],
                            inferences=[],
                            unknowns=[failure_reason],
                            recommendations=[
                                "Perform manual analyst review of the preserved alert evidence events."
                            ],
                            evidence_event_ids=list(alert.evidence_event_ids or []),
                            failure_reason=failure_reason,
                            created_at=now,
                            updated_at=now,
                            latest_activity_at=now,
                        )
                    )
                    db.flush()
                else:
                    case_id = existing_case.case_id
                    existing_case.latest_run_id = run_id
                    existing_case.updated_at = now
                    existing_case.latest_activity_at = now
                    if (
                        existing_case.status in ("UNTRIAGED", "OPEN", "INVESTIGATING")
                        and existing_case.ai_verdict is None
                        and existing_case.analyst_verdict is None
                    ):
                        existing_case.status = "UNTRIAGED"
                        existing_case.failure_reason = failure_reason
                        existing_case.unknowns = [failure_reason]
                        existing_case.recommendations = [
                            "Perform manual analyst review of the preserved alert evidence events."
                        ]

            if run_row is not None:
                run_row.case_id = case_id
                run_row.status = "failed"
                run_row.completed_at = now
                run_row.error_message = failure_reason
                db.add(
                    AuditLog(
                        audit_id=str(uuid.uuid4()),
                        entity_type="agent_run",
                        entity_id=run_id,
                        action="investigation_failed",
                        actor="sentineldesk-agent",
                        details={"alert_id": alert_id, "error": failure_reason},
                        created_at=now,
                    )
                )
            db.commit()


def create_case_for_alert(
    db: Session,
    payload: CreateCaseRequest,
    *,
    actor_username: str | None = None,
    analyst_id: str | None = None,
) -> CaseDetailResponse:
    """Create a manual SOC case linked to an alert, preventing duplicate cases per alert."""
    effective_actor = actor_username or payload.actor
    alert = db.scalar(select(Alert).where(Alert.alert_id == payload.alert_id))
    if alert is None:
        raise AlertNotFoundError(f"Alert '{payload.alert_id}' not found")

    existing = db.scalar(select(Case).where(Case.alert_id == alert.alert_id))
    if existing is not None:
        raise DuplicateCaseError(
            f"Case '{existing.case_id}' already exists for alert '{alert.alert_id}'"
        )

    now = datetime.now(timezone.utc)
    case_id = str(uuid.uuid4())
    case_row = Case(
        case_id=case_id,
        alert_id=alert.alert_id,
        latest_run_id=None,
        title=alert.title,
        status=payload.status,
        severity=alert.severity,
        verdict="unknown",
        summary=alert.description,
        confidence=None,
        ai_verdict=None,
        ai_severity=None,
        ai_confidence=None,
        ai_summary=None,
        analyst_verdict=None,
        decision_status="pending_review",
        assigned_analyst=payload.assigned_analyst,
        closure_history=[],
        confirmed_evidence=[],
        inferences=[],
        unknowns=[],
        recommendations=[],
        evidence_event_ids=list(alert.evidence_event_ids or []),
        failure_reason=None,
        created_at=now,
        updated_at=now,
        latest_activity_at=now,
    )
    db.add(case_row)
    db.add(
        AuditLog(
            audit_id=str(uuid.uuid4()),
            entity_type="case",
            entity_id=case_id,
            action="case_created",
            actor=effective_actor,
            details={
                "alert_id": alert.alert_id,
                "status": payload.status,
                "assigned_analyst": payload.assigned_analyst,
                "evidence_count": len(alert.evidence_event_ids or []),
                "authenticated_analyst_id": analyst_id,
            },
            created_at=now,
        )
    )
    if payload.notes:
        comment_id = str(uuid.uuid4())
        db.add(
            CaseComment(
                comment_id=comment_id,
                case_id=case_id,
                author=effective_actor,
                content=payload.notes,
                created_at=now,
            )
        )
        db.add(
            AuditLog(
                audit_id=str(uuid.uuid4()),
                entity_type="case",
                entity_id=case_id,
                action="comment_added",
                actor=effective_actor,
                details={
                    "comment_id": comment_id,
                    "preview": payload.notes[:160],
                    "authenticated_analyst_id": analyst_id,
                },
                created_at=now,
            )
        )

    _sync_alert_status(alert, payload.status)

    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        existing_after = db.scalar(select(Case).where(Case.alert_id == alert.alert_id))
        existing_id = existing_after.case_id if existing_after else "existing"
        raise DuplicateCaseError(
            f"Case '{existing_id}' already exists for alert '{alert.alert_id}'"
        ) from exc

    return get_case_detail(db, case_id)


def list_cases(
    db: Session,
    *,
    page: int = 1,
    page_size: int = 20,
    alert_id: str | None = None,
    case_status: str | None = None,
    verdict: str | None = None,
    severity: str | None = None,
    assigned_analyst: str | None = None,
    search: str | None = None,
) -> PaginatedCasesResponse:
    """Return paginated SOC cases sorted by latest activity newest first."""
    stmt = select(Case, Alert).outerjoin(Alert, Case.alert_id == Alert.alert_id)
    count_stmt = select(func.count()).select_from(Case).outerjoin(
        Alert, Case.alert_id == Alert.alert_id
    )
    filters = []
    if alert_id and alert_id.strip():
        filters.append(Case.alert_id == alert_id.strip())
    if case_status and case_status.strip():
        filters.append(func.upper(Case.status) == case_status.strip().upper())
    if verdict and verdict.strip():
        filters.append(func.lower(Case.verdict) == verdict.strip().lower())
    if severity and severity.strip():
        filters.append(func.lower(Case.severity) == severity.strip().lower())
    if assigned_analyst and assigned_analyst.strip():
        filters.append(func.lower(Case.assigned_analyst) == assigned_analyst.strip().lower())
    if search and search.strip():
        pattern = f"%{_escape_like(search.strip())}%"
        filters.append(
            or_(
                Case.title.ilike(pattern, escape="\\"),
                Case.case_id.ilike(pattern, escape="\\"),
                Case.alert_id.ilike(pattern, escape="\\"),
                Case.assigned_analyst.ilike(pattern, escape="\\"),
                Alert.hostname.ilike(pattern, escape="\\"),
                Alert.rule_id.ilike(pattern, escape="\\"),
            )
        )

    if filters:
        stmt = stmt.where(*filters)
        count_stmt = count_stmt.where(*filters)

    total = int(db.scalar(count_stmt) or 0)
    total_pages = math.ceil(total / page_size) if total > 0 else 0
    offset = (page - 1) * page_size

    rows = db.execute(
        stmt.order_by(
            Case.latest_activity_at.desc(),
            Case.updated_at.desc(),
            Case.created_at.desc(),
            Case.case_id.asc(),
        )
        .offset(offset)
        .limit(page_size)
    ).all()

    return PaginatedCasesResponse(
        items=[
            CaseListItem(
                case_id=case_row.case_id,
                alert_id=case_row.alert_id,
                latest_run_id=case_row.latest_run_id,
                title=case_row.title,
                status=case_row.status,
                severity=case_row.severity,
                verdict=case_row.verdict,
                ai_verdict=case_row.ai_verdict,
                analyst_verdict=case_row.analyst_verdict,
                decision_status=case_row.decision_status or "pending_review",
                assigned_analyst=case_row.assigned_analyst,
                hostname=alert_row.hostname if alert_row else None,
                rule_id=alert_row.rule_id if alert_row else None,
                confidence=case_row.confidence,
                failure_reason=case_row.failure_reason,
                closed_at=case_row.closed_at,
                created_at=case_row.created_at,
                updated_at=case_row.updated_at,
                latest_activity_at=case_row.latest_activity_at or case_row.updated_at,
            )
            for case_row, alert_row in rows
        ],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


def get_case_detail(db: Session, case_id: str) -> CaseDetailResponse:
    """Retrieve a persisted Case by ID with linked alert metadata and comments."""
    case_row = db.scalar(select(Case).where(Case.case_id == case_id))
    if case_row is None:
        raise CaseNotFoundError(f"Case '{case_id}' not found")

    alert_row = db.scalar(select(Alert).where(Alert.alert_id == case_row.alert_id))
    comments = list(
        db.scalars(
            select(CaseComment)
            .where(CaseComment.case_id == case_id)
            .order_by(CaseComment.created_at.asc(), CaseComment.comment_id.asc())
        ).all()
    )
    confirmed = [
        FindingItem.model_validate(item) for item in (case_row.confirmed_evidence or [])
    ]
    closure_history = [
        ClosureHistoryItem.model_validate(item) for item in (case_row.closure_history or [])
    ]

    return CaseDetailResponse(
        case_id=case_row.case_id,
        alert_id=case_row.alert_id,
        latest_run_id=case_row.latest_run_id,
        title=case_row.title,
        status=case_row.status,
        severity=case_row.severity,
        verdict=case_row.verdict,
        summary=case_row.summary,
        confidence=case_row.confidence,
        ai_verdict=case_row.ai_verdict,
        ai_severity=case_row.ai_severity,
        ai_confidence=case_row.ai_confidence,
        ai_summary=case_row.ai_summary,
        analyst_verdict=case_row.analyst_verdict,
        decision_status=case_row.decision_status or "pending_review",
        decision_actor=case_row.decision_actor,
        decision_reason=case_row.decision_reason,
        decided_at=case_row.decided_at,
        assigned_analyst=case_row.assigned_analyst,
        closed_at=case_row.closed_at,
        closed_by=case_row.closed_by,
        closure_reason=case_row.closure_reason,
        closing_notes=case_row.closing_notes,
        closure_history=closure_history,
        confirmed_evidence=confirmed,
        inferences=list(case_row.inferences or []),
        unknowns=list(case_row.unknowns or []),
        recommendations=list(case_row.recommendations or []),
        evidence_event_ids=list(case_row.evidence_event_ids or []),
        failure_reason=case_row.failure_reason,
        alert=_to_alert_list_item(alert_row) if alert_row is not None else None,
        comments=[
            CaseCommentItem(
                comment_id=c.comment_id,
                case_id=c.case_id,
                author=c.author,
                content=c.content,
                created_at=c.created_at,
            )
            for c in comments
        ],
        created_at=case_row.created_at,
        updated_at=case_row.updated_at,
        latest_activity_at=case_row.latest_activity_at or case_row.updated_at,
    )


def apply_analyst_case_override(
    db: Session,
    case_id: str,
    override: AnalystCaseOverrideRequest,
    *,
    actor_username: str | None = None,
    analyst_id: str | None = None,
) -> CaseDetailResponse:
    """Apply an auditable analyst decision, assignment, or status update while preserving AI findings."""
    effective_actor = actor_username or override.actor
    case_row = db.scalar(select(Case).where(Case.case_id == case_id))
    if case_row is None:
        raise CaseNotFoundError(f"Case '{case_id}' not found")

    if case_row.status == "CLOSED":
        raise InvalidCaseTransitionError(
            "Closed cases cannot be modified directly. Reopen the case first."
        )

    if override.status is not None and override.status not in VALID_CASE_STATUSES:
        raise InvalidCaseTransitionError(f"Unsupported case status '{override.status}'.")

    if override.decision_action == "accept_ai":
        if not case_row.ai_verdict:
            raise InvalidCaseTransitionError(
                "Cannot accept AI verdict because no completed AI assessment exists for this case."
            )
        if override.verdict is not None and override.verdict != case_row.ai_verdict:
            raise InvalidCaseTransitionError(
                "decision_action='accept_ai' cannot specify a verdict different from the AI verdict."
            )

    now = datetime.now(timezone.utc)
    previous = {
        "status": case_row.status,
        "verdict": case_row.verdict,
        "severity": case_row.severity,
        "summary": case_row.summary,
        "assigned_analyst": case_row.assigned_analyst,
        "analyst_verdict": case_row.analyst_verdict,
        "decision_status": case_row.decision_status,
    }

    if override.decision_action == "accept_ai":
        reason_text = override.reason or "Analyst accepted AI triage assessment after evidence review."
        case_row.analyst_verdict = case_row.ai_verdict
        case_row.verdict = case_row.ai_verdict or case_row.verdict
        case_row.decision_status = "accepted"
        case_row.decision_actor = effective_actor
        case_row.decision_reason = reason_text
        case_row.decided_at = now
    elif override.verdict is not None:
        reason_text = (override.reason or "").strip()
        if not reason_text:
            raise InvalidCaseTransitionError("A non-empty justification reason is required for overrides.")
        # Backfill ai_verdict if this was a pre-migration Day 2 case without ai_verdict set yet.
        if case_row.ai_verdict is None and case_row.latest_run_id is not None and case_row.status != "UNTRIAGED":
            case_row.ai_verdict = case_row.verdict
            case_row.ai_severity = case_row.severity
            case_row.ai_confidence = case_row.confidence
            case_row.ai_summary = case_row.summary
        case_row.analyst_verdict = override.verdict
        case_row.verdict = override.verdict
        case_row.decision_status = "overridden"
        case_row.decision_actor = effective_actor
        case_row.decision_reason = reason_text
        case_row.decided_at = now

    if override.severity is not None:
        case_row.severity = override.severity
    if override.summary is not None:
        case_row.summary = override.summary
    if override.assigned_analyst is not None:
        case_row.assigned_analyst = override.assigned_analyst or None

    if override.status is not None:
        case_row.status = override.status
        if override.status == "CLOSED":
            closure_note = (override.reason or "Closed by analyst").strip()
            case_row.closed_at = now
            case_row.closed_by = effective_actor
            case_row.closure_reason = closure_note[:128]
            case_row.closing_notes = closure_note
            if case_row.analyst_verdict is None:
                case_row.analyst_verdict = case_row.verdict
                case_row.decision_status = (
                    "accepted"
                    if case_row.ai_verdict and case_row.ai_verdict == case_row.verdict
                    else "overridden"
                )
                case_row.decision_actor = effective_actor
                case_row.decision_reason = closure_note
                case_row.decided_at = now

    case_row.updated_at = now
    case_row.latest_activity_at = now

    alert = db.scalar(select(Alert).where(Alert.alert_id == case_row.alert_id))
    if override.status is not None:
        _sync_alert_status(alert, override.status)

    has_content_override = any(
        [
            override.verdict is not None and override.decision_action != "accept_ai",
            override.severity is not None,
            override.summary is not None,
            override.decision_action == "override",
        ]
    )
    if has_content_override:
        audit_action = "analyst_override"
    elif override.decision_action == "accept_ai":
        audit_action = "verdict_accepted"
    elif override.status == "ESCALATED":
        audit_action = "case_escalated"
    elif override.status == "CLOSED":
        audit_action = "case_closed"
    elif override.status is not None:
        audit_action = "status_changed"
    else:
        audit_action = "case_assigned"

    db.add(
        AuditLog(
            audit_id=str(uuid.uuid4()),
            entity_type="case",
            entity_id=case_row.case_id,
            action=audit_action,
            actor=effective_actor,
            details={
                "alert_id": case_row.alert_id,
                "reason": override.reason or case_row.decision_reason,
                "authenticated_analyst_id": analyst_id,
                "previous": previous,
                "updated": {
                    "status": case_row.status,
                    "verdict": case_row.verdict,
                    "severity": case_row.severity,
                    "summary": case_row.summary,
                    "assigned_analyst": case_row.assigned_analyst,
                    "analyst_verdict": case_row.analyst_verdict,
                    "decision_status": case_row.decision_status,
                },
            },
            created_at=now,
        )
    )
    db.commit()
    return get_case_detail(db, case_row.case_id)


def close_case(
    db: Session,
    case_id: str,
    payload: CloseCaseRequest,
    *,
    actor_username: str | None = None,
    analyst_id: str | None = None,
) -> CaseDetailResponse:
    """Close a SOC case with mandatory closure reason, final analyst verdict, and notes."""
    effective_actor = actor_username or payload.actor
    case_row = db.scalar(select(Case).where(Case.case_id == case_id))
    if case_row is None:
        raise CaseNotFoundError(f"Case '{case_id}' not found")
    if case_row.status == "CLOSED":
        raise InvalidCaseTransitionError("Case is already closed.")

    now = datetime.now(timezone.utc)
    previous = {
        "status": case_row.status,
        "verdict": case_row.verdict,
        "analyst_verdict": case_row.analyst_verdict,
    }

    case_row.status = "CLOSED"
    case_row.analyst_verdict = payload.final_verdict
    case_row.verdict = payload.final_verdict
    case_row.decision_status = (
        "accepted"
        if case_row.ai_verdict is not None and case_row.ai_verdict == payload.final_verdict
        else "overridden"
    )
    case_row.decision_actor = effective_actor
    case_row.decision_reason = f"{payload.closure_reason}: {payload.closing_notes}"
    case_row.decided_at = now
    case_row.closed_at = now
    case_row.closed_by = effective_actor
    case_row.closure_reason = payload.closure_reason
    case_row.closing_notes = payload.closing_notes
    case_row.updated_at = now
    case_row.latest_activity_at = now

    alert = db.scalar(select(Alert).where(Alert.alert_id == case_row.alert_id))
    _sync_alert_status(alert, "CLOSED")

    db.add(
        AuditLog(
            audit_id=str(uuid.uuid4()),
            entity_type="case",
            entity_id=case_row.case_id,
            action="case_closed",
            actor=effective_actor,
            details={
                "alert_id": case_row.alert_id,
                "previous": previous,
                "closure_reason": payload.closure_reason,
                "final_verdict": payload.final_verdict,
                "closing_notes": payload.closing_notes,
                "closed_at": now.isoformat(),
                "authenticated_analyst_id": analyst_id,
            },
            created_at=now,
        )
    )
    db.commit()
    return get_case_detail(db, case_row.case_id)


def reopen_case(
    db: Session,
    case_id: str,
    payload: ReopenCaseRequest,
    *,
    actor_username: str | None = None,
    analyst_id: str | None = None,
) -> CaseDetailResponse:
    """Reopen a closed case while preserving its prior closure details in closure_history."""
    effective_actor = actor_username or payload.actor
    case_row = db.scalar(select(Case).where(Case.case_id == case_id))
    if case_row is None:
        raise CaseNotFoundError(f"Case '{case_id}' not found")
    if case_row.status != "CLOSED":
        raise InvalidCaseTransitionError("Only CLOSED cases can be reopened.")

    now = datetime.now(timezone.utc)
    archived_closure = {
        "closed_at": case_row.closed_at.isoformat() if case_row.closed_at else None,
        "closed_by": case_row.closed_by,
        "closure_reason": case_row.closure_reason,
        "final_verdict": case_row.analyst_verdict or case_row.verdict,
        "closing_notes": case_row.closing_notes,
        "reopened_at": now.isoformat(),
        "reopened_by": effective_actor,
        "reopen_reason": payload.reason,
    }
    history = list(case_row.closure_history or [])
    history.append(archived_closure)

    case_row.closure_history = history
    case_row.status = payload.target_status
    case_row.closed_at = None
    case_row.closed_by = None
    case_row.closure_reason = None
    case_row.closing_notes = None
    case_row.updated_at = now
    case_row.latest_activity_at = now

    alert = db.scalar(select(Alert).where(Alert.alert_id == case_row.alert_id))
    _sync_alert_status(alert, payload.target_status)

    db.add(
        AuditLog(
            audit_id=str(uuid.uuid4()),
            entity_type="case",
            entity_id=case_row.case_id,
            action="case_reopened",
            actor=effective_actor,
            details={
                "alert_id": case_row.alert_id,
                "previous_status": "CLOSED",
                "new_status": payload.target_status,
                "reason": payload.reason,
                "archived_closure": archived_closure,
                "authenticated_analyst_id": analyst_id,
            },
            created_at=now,
        )
    )
    db.commit()
    return get_case_detail(db, case_row.case_id)


def list_case_comments(db: Session, case_id: str) -> list[CaseCommentItem]:
    """List permanent analyst comments for a case in chronological order."""
    case_row = db.scalar(select(Case).where(Case.case_id == case_id))
    if case_row is None:
        raise CaseNotFoundError(f"Case '{case_id}' not found")

    rows = list(
        db.scalars(
            select(CaseComment)
            .where(CaseComment.case_id == case_id)
            .order_by(CaseComment.created_at.asc(), CaseComment.comment_id.asc())
        ).all()
    )
    return [
        CaseCommentItem(
            comment_id=row.comment_id,
            case_id=row.case_id,
            author=row.author,
            content=row.content,
            created_at=row.created_at,
        )
        for row in rows
    ]


def add_case_comment(
    db: Session,
    case_id: str,
    payload: CreateCaseCommentRequest,
    *,
    actor_username: str | None = None,
    analyst_id: str | None = None,
) -> CaseCommentItem:
    """Persist an immutable analyst comment on a case and record an audit entry."""
    effective_author = actor_username or payload.author
    case_row = db.scalar(select(Case).where(Case.case_id == case_id))
    if case_row is None:
        raise CaseNotFoundError(f"Case '{case_id}' not found")

    now = datetime.now(timezone.utc)
    comment_id = str(uuid.uuid4())
    comment = CaseComment(
        comment_id=comment_id,
        case_id=case_row.case_id,
        author=effective_author,
        content=payload.content,
        created_at=now,
    )
    db.add(comment)
    case_row.updated_at = now
    case_row.latest_activity_at = now

    db.add(
        AuditLog(
            audit_id=str(uuid.uuid4()),
            entity_type="case",
            entity_id=case_row.case_id,
            action="comment_added",
            actor=effective_author,
            details={
                "alert_id": case_row.alert_id,
                "comment_id": comment_id,
                "preview": payload.content[:160],
                "authenticated_analyst_id": analyst_id,
            },
            created_at=now,
        )
    )
    db.commit()
    return CaseCommentItem(
        comment_id=comment.comment_id,
        case_id=comment.case_id,
        author=comment.author,
        content=comment.content,
        created_at=comment.created_at,
    )


def get_case_timeline(db: Session, case_id: str) -> CaseTimelineResponse:
    """Build a chronological case activity timeline strictly from persisted DB records."""
    case_row = db.scalar(select(Case).where(Case.case_id == case_id))
    if case_row is None:
        raise CaseNotFoundError(f"Case '{case_id}' not found")

    runs = list(
        db.scalars(
            select(AgentRun)
            .where(or_(AgentRun.case_id == case_id, AgentRun.alert_id == case_row.alert_id))
            .order_by(AgentRun.started_at.asc(), AgentRun.run_id.asc())
        ).all()
    )
    run_ids = [r.run_id for r in runs]

    audit_filters = [(AuditLog.entity_type == "case") & (AuditLog.entity_id == case_id)]
    if run_ids:
        audit_filters.append(
            (AuditLog.entity_type == "agent_run") & (AuditLog.entity_id.in_(run_ids))
        )

    audits = list(
        db.scalars(
            select(AuditLog)
            .where(or_(*audit_filters))
            .order_by(AuditLog.created_at.asc(), AuditLog.audit_id.asc())
        ).all()
    )
    comments = list(
        db.scalars(
            select(CaseComment)
            .where(CaseComment.case_id == case_id)
            .order_by(CaseComment.created_at.asc(), CaseComment.comment_id.asc())
        ).all()
    )

    entries: list[CaseTimelineEntry] = []

    for run in runs:
        entries.append(
            CaseTimelineEntry(
                entry_id=f"run-start-{run.run_id}",
                timestamp=run.started_at,
                source="ai_system",
                actor=f"sentineldesk-agent ({run.model_name})",
                event_type="ai_investigation_started",
                title="AI Investigation Started",
                description=f"Local LangGraph agent started investigation using {run.model_name}.",
                details={"run_id": run.run_id, "model_name": run.model_name},
            )
        )
        if run.completed_at is not None and run.status == "completed" and run.final_result:
            verdict = run.final_result.get("verdict", "unknown")
            conf = run.final_result.get("confidence")
            conf_str = f" ({round(float(conf) * 100)}% confidence)" if conf is not None else ""
            entries.append(
                CaseTimelineEntry(
                    entry_id=f"run-verdict-{run.run_id}",
                    timestamp=run.completed_at,
                    source="ai_system",
                    actor=f"sentineldesk-agent ({run.model_name})",
                    event_type="ai_verdict",
                    title="AI Verdict Proposed",
                    description=f"AI proposed verdict '{verdict}'{conf_str} pending analyst review.",
                    details={
                        "run_id": run.run_id,
                        "verdict": verdict,
                        "severity": run.final_result.get("severity"),
                        "confidence": conf,
                    },
                )
            )

    for log in audits:
        # Comments are emitted directly from CaseComment with full text to avoid duplicates.
        if log.action == "comment_added":
            continue

        is_ai = log.actor == "sentineldesk-agent"
        source = "ai_system" if is_ai else ("system" if log.actor == "system" else "analyst")
        details = dict(log.details or {})

        title_map = {
            "case_created": "Case Created",
            "case_updated": "Case Updated by AI Triage",
            "case_preserved_on_rerun_failure": "Existing Case Preserved After AI Failure",
            "investigation_completed": "AI Investigation Completed",
            "investigation_invalid_output": "AI Investigation Fallback (UNTRIAGED)",
            "investigation_model_unavailable": "AI Investigation Fallback (Model Unavailable)",
            "investigation_timeout": "AI Investigation Fallback (Timeout)",
            "investigation_tool_limit_exceeded": "AI Investigation Fallback (Tool Limit)",
            "investigation_failed": "AI Investigation Failed",
            "verdict_accepted": "Analyst Accepted AI Verdict",
            "analyst_override": "Analyst Override Recorded",
            "status_changed": "Case Status Updated",
            "case_escalated": "Case Escalated",
            "case_closed": "Case Closed",
            "case_reopened": "Case Reopened",
            "case_assigned": "Analyst Assigned",
        }
        title = title_map.get(log.action, log.action.replace("_", " ").title())

        if log.action == "analyst_override":
            prev_v = details.get("previous", {}).get("verdict")
            new_v = details.get("updated", {}).get("verdict")
            reason = details.get("reason", "")
            desc = f"Verdict updated from '{prev_v}' to '{new_v}'. Justification: {reason}"
        elif log.action == "verdict_accepted":
            new_v = details.get("updated", {}).get("verdict")
            desc = f"Analyst confirmed AI verdict '{new_v}'. {details.get('reason', '')}".strip()
        elif log.action == "case_closed":
            desc = (
                f"Closed as '{details.get('closure_reason', 'Closed')}' with final verdict "
                f"'{details.get('final_verdict', details.get('updated', {}).get('verdict', 'unknown'))}'."
            )
        elif log.action == "case_reopened":
            desc = (
                f"Reopened from CLOSED to {details.get('new_status', 'OPEN')}. "
                f"Reason: {details.get('reason', '')}"
            )
        elif log.action in ("status_changed", "case_escalated"):
            prev_s = details.get("previous", {}).get("status")
            new_s = details.get("updated", {}).get("status")
            desc = f"Status transitioned from {prev_s} to {new_s}. Reason: {details.get('reason', '')}"
        elif log.action == "case_assigned":
            assignee = details.get("updated", {}).get("assigned_analyst") or "unassigned"
            desc = f"Case assigned to {assignee}."
        elif log.action == "case_created":
            desc = f"Case linked to alert {details.get('alert_id', case_row.alert_id)} (status: {details.get('status', case_row.status)})."
        elif log.entity_type == "agent_run":
            desc = (
                f"Run {log.entity_id[:8]} finished ({log.action}), "
                f"tool calls used: {details.get('tool_calls_used', 0)}."
            )
        else:
            desc = str(details.get("failure_reason") or details.get("reason") or log.action)

        entries.append(
            CaseTimelineEntry(
                entry_id=f"audit-{log.audit_id}",
                timestamp=log.created_at,
                source=source,
                actor=log.actor,
                event_type=log.action,
                title=title,
                description=desc,
                details=details,
            )
        )

    for comment in comments:
        entries.append(
            CaseTimelineEntry(
                entry_id=f"comment-{comment.comment_id}",
                timestamp=comment.created_at,
                source="analyst",
                actor=comment.author,
                event_type="comment_added",
                title="Analyst Comment",
                description=comment.content,
                details={"comment_id": comment.comment_id},
            )
        )

    entries.sort(key=lambda item: (item.timestamp, item.entry_id))
    return CaseTimelineResponse(
        case_id=case_row.case_id,
        alert_id=case_row.alert_id,
        total_entries=len(entries),
        entries=entries,
    )


def get_event_by_id(db: Session, event_id: str) -> EvidenceEventItem:
    """Retrieve a single persisted SQLite Event record by event_id."""
    evt = db.scalar(select(Event).where(Event.event_id == event_id))
    if evt is None:
        raise EventNotFoundError(f"Event '{event_id}' not found")
    return _to_evidence_event_item(evt)


def get_case_evidence(db: Session, case_id: str) -> CaseEvidenceResponse:
    """Retrieve chronological persisted SQLite events referenced by a case."""
    case_row = db.scalar(select(Case).where(Case.case_id == case_id))
    if case_row is None:
        raise CaseNotFoundError(f"Case '{case_id}' not found")

    ai_importance_by_event: dict[str, list[CaseEvidenceImportanceNote]] = {}
    for item in case_row.confirmed_evidence or []:
        finding = str(item.get("finding", ""))
        explanation = str(item.get("explanation", ""))
        confidence = float(item.get("confidence", 0.0))
        for ref in item.get("evidence", []) or []:
            eid = str(ref.get("event_id", ""))
            if not eid:
                continue
            ai_importance_by_event.setdefault(eid, []).append(
                CaseEvidenceImportanceNote(
                    finding=finding,
                    explanation=explanation,
                    relevant_field=str(ref.get("relevant_field", "raw_event")),
                    confidence=confidence,
                )
            )

    expected_ids = list(case_row.evidence_event_ids or [])
    expected_set = set(expected_ids)
    if not expected_set:
        return CaseEvidenceResponse(
            case_id=case_row.case_id,
            alert_id=case_row.alert_id,
            total_evidence=0,
            events=[],
            ai_importance_by_event=ai_importance_by_event,
        )

    events = list(
        db.scalars(
            select(Event)
            .where(Event.event_id.in_(expected_set))
            .order_by(
                Event.timestamp.asc(),
                Event.source_line_number.asc(),
                Event.event_id.asc(),
            )
        ).all()
    )
    returned_set = {evt.event_id for evt in events}
    if returned_set != expected_set:
        missing = sorted(expected_set - returned_set)
        raise CaseEvidenceIntegrityError(
            f"Case evidence integrity error: missing persisted events {missing}"
        )

    return CaseEvidenceResponse(
        case_id=case_row.case_id,
        alert_id=case_row.alert_id,
        total_evidence=len(events),
        events=[_to_evidence_event_item(evt) for evt in events],
        ai_importance_by_event=ai_importance_by_event,
    )


def _to_agent_run_response(run_row: AgentRun) -> AgentRunResponse:
    return AgentRunResponse(
        run_id=run_row.run_id,
        alert_id=run_row.alert_id,
        case_id=run_row.case_id,
        status=run_row.status,
        model_name=run_row.model_name,
        started_at=run_row.started_at,
        completed_at=run_row.completed_at,
        duration_ms=run_row.duration_ms,
        max_tool_calls=run_row.max_tool_calls,
        tool_calls_used=run_row.tool_calls_used,
        token_usage=dict(run_row.token_usage) if run_row.token_usage else None,
        evidence_event_ids=list(run_row.evidence_event_ids or []),
        error_message=run_row.error_message,
        final_result=dict(run_row.final_result) if run_row.final_result else None,
    )


def get_agent_run(db: Session, run_id: str) -> AgentRunResponse:
    """Retrieve an AgentRun record by ID."""
    run_row = db.scalar(select(AgentRun).where(AgentRun.run_id == run_id))
    if run_row is None:
        raise AgentRunNotFoundError(f"Agent run '{run_id}' not found")
    return _to_agent_run_response(run_row)


def get_execution_trace(db: Session, run_id: str) -> ExecutionTraceResponse:
    """Retrieve the complete persisted execution trace for an AgentRun."""
    run_row = db.scalar(select(AgentRun).where(AgentRun.run_id == run_id))
    if run_row is None:
        raise AgentRunNotFoundError(f"Agent run '{run_id}' not found")

    tool_calls = list(
        db.scalars(
            select(AgentToolCall)
            .where(AgentToolCall.run_id == run_id)
            .order_by(AgentToolCall.sequence_number.asc())
        ).all()
    )

    audit_filters = [(AuditLog.entity_type == "agent_run") & (AuditLog.entity_id == run_id)]
    if run_row.case_id:
        audit_filters.append((AuditLog.entity_type == "case") & (AuditLog.entity_id == run_row.case_id))

    audit_rows = list(
        db.scalars(
            select(AuditLog)
            .where(or_(*audit_filters))
            .order_by(AuditLog.created_at.asc(), AuditLog.audit_id.asc())
        ).all()
    )

    return ExecutionTraceResponse(
        run=_to_agent_run_response(run_row),
        input_prompt=run_row.input_prompt,
        model_responses=list(run_row.model_responses or []),
        tool_calls=[
            ToolCallTraceItem(
                tool_call_id=tc.tool_call_id,
                sequence_number=tc.sequence_number,
                tool_name=tc.tool_name,
                arguments=dict(tc.arguments or {}),
                output=dict(tc.output) if tc.output is not None else None,
                status=tc.status,
                error_message=tc.error_message,
                duration_ms=tc.duration_ms,
                started_at=tc.started_at,
                completed_at=tc.completed_at,
            )
            for tc in tool_calls
        ],
        audit_logs=[
            AuditLogItem(
                audit_id=log.audit_id,
                entity_type=log.entity_type,
                entity_id=log.entity_id,
                action=log.action,
                actor=log.actor,
                details=dict(log.details or {}),
                created_at=log.created_at,
            )
            for log in audit_rows
        ],
    )
