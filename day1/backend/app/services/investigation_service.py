"""Application service orchestrating alert investigations, cases, and execution traces."""

import asyncio
from datetime import datetime, timezone
import math
import uuid

from sqlalchemy import func, or_, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.agent.graph import AlertNotFoundError, InvestigationOutcome, SocTriageAgent
from app.agent.ollama_client import OllamaClient
from app.config import settings
from app.models.agent_run import AgentRun, AgentToolCall
from app.models.alert import Alert
from app.models.audit_log import AuditLog
from app.models.case import Case
from app.models.event import Event
from app.schemas.agent import FindingItem
from app.schemas.alert import EvidenceEventItem
from app.schemas.investigation import (
    AgentRunResponse,
    AnalystCaseOverrideRequest,
    AuditLogItem,
    CaseDetailResponse,
    CaseEvidenceResponse,
    CaseListItem,
    ExecutionTraceResponse,
    InvestigateAlertRequest,
    PaginatedCasesResponse,
    ToolCallTraceItem,
)


class CaseNotFoundError(LookupError):
    """Raised when a requested case ID does not exist."""


class AgentRunNotFoundError(LookupError):
    """Raised when a requested agent run ID does not exist."""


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


async def run_alert_investigation(
    db: Session,
    alert_id: str,
    *,
    request: InvestigateAlertRequest | None = None,
    ollama_client: OllamaClient | None = None,
    run_id: str | None = None,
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
        return await agent.investigate_alert(alert_id, run_id=run_id)


def create_pending_agent_run(
    db: Session,
    alert_id: str,
    *,
    request: InvestigateAlertRequest | None = None,
) -> str:
    """Validate alert existence and create an initial 'running' AgentRun row for async polling."""
    alert = db.scalar(select(Alert).where(Alert.alert_id == alert_id))
    if alert is None:
        raise AlertNotFoundError(f"Alert '{alert_id}' not found")

    req = request or InvestigateAlertRequest()
    run_id = str(uuid.uuid4())
    run_row = AgentRun(
        run_id=run_id,
        alert_id=alert.alert_id,
        case_id=None,
        status="running",
        model_name=req.model or settings.ollama_model,
        started_at=datetime.now(timezone.utc),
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
                        )
                    )
                    db.flush()
                else:
                    case_id = existing_case.case_id
                    existing_case.latest_run_id = run_id
                    existing_case.updated_at = now
                    if existing_case.status == "UNTRIAGED":
                        existing_case.failure_reason = failure_reason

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


def list_cases(
    db: Session,
    *,
    page: int = 1,
    page_size: int = 20,
    alert_id: str | None = None,
    case_status: str | None = None,
    verdict: str | None = None,
) -> PaginatedCasesResponse:
    """Return paginated SOC cases sorted newest first."""
    stmt = select(Case)
    count_stmt = select(func.count()).select_from(Case)
    filters = []
    if alert_id and alert_id.strip():
        filters.append(Case.alert_id == alert_id.strip())
    if case_status and case_status.strip():
        filters.append(func.upper(Case.status) == case_status.strip().upper())
    if verdict and verdict.strip():
        filters.append(func.lower(Case.verdict) == verdict.strip().lower())

    if filters:
        stmt = stmt.where(*filters)
        count_stmt = count_stmt.where(*filters)

    total = int(db.scalar(count_stmt) or 0)
    total_pages = math.ceil(total / page_size) if total > 0 else 0
    offset = (page - 1) * page_size

    rows = list(
        db.scalars(
            stmt.order_by(Case.created_at.desc(), Case.case_id.asc())
            .offset(offset)
            .limit(page_size)
        ).all()
    )

    return PaginatedCasesResponse(
        items=[
            CaseListItem(
                case_id=row.case_id,
                alert_id=row.alert_id,
                latest_run_id=row.latest_run_id,
                title=row.title,
                status=row.status,
                severity=row.severity,
                verdict=row.verdict,
                confidence=row.confidence,
                failure_reason=row.failure_reason,
                created_at=row.created_at,
                updated_at=row.updated_at,
            )
            for row in rows
        ],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


def get_case_detail(db: Session, case_id: str) -> CaseDetailResponse:
    """Retrieve a persisted Case by ID."""
    case_row = db.scalar(select(Case).where(Case.case_id == case_id))
    if case_row is None:
        raise CaseNotFoundError(f"Case '{case_id}' not found")

    confirmed = [
        FindingItem.model_validate(item) for item in (case_row.confirmed_evidence or [])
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
        confirmed_evidence=confirmed,
        inferences=list(case_row.inferences or []),
        unknowns=list(case_row.unknowns or []),
        recommendations=list(case_row.recommendations or []),
        evidence_event_ids=list(case_row.evidence_event_ids or []),
        failure_reason=case_row.failure_reason,
        created_at=case_row.created_at,
        updated_at=case_row.updated_at,
    )


def apply_analyst_case_override(
    db: Session,
    case_id: str,
    override: AnalystCaseOverrideRequest,
) -> CaseDetailResponse:
    """Apply an analyst override to a Case while preserving evidence and recording an AuditLog."""
    case_row = db.scalar(select(Case).where(Case.case_id == case_id))
    if case_row is None:
        raise CaseNotFoundError(f"Case '{case_id}' not found")

    now = datetime.now(timezone.utc)
    previous = {
        "status": case_row.status,
        "verdict": case_row.verdict,
        "severity": case_row.severity,
        "summary": case_row.summary,
    }

    if override.status is not None:
        case_row.status = override.status
    if override.verdict is not None:
        case_row.verdict = override.verdict
    if override.severity is not None:
        case_row.severity = override.severity
    if override.summary is not None:
        case_row.summary = override.summary.strip()
    case_row.updated_at = now

    # Keep linked Alert status synchronized when analyst closes or triages a case.
    alert = db.scalar(select(Alert).where(Alert.alert_id == case_row.alert_id))
    if alert is not None and override.status is not None:
        if override.status == "CLOSED":
            alert.status = "closed"
        elif override.status == "TRIAGED":
            alert.status = "triaged"
        elif override.status == "UNTRIAGED":
            alert.status = "open"

    db.add(
        AuditLog(
            audit_id=str(uuid.uuid4()),
            entity_type="case",
            entity_id=case_row.case_id,
            action="analyst_override",
            actor=override.actor,
            details={
                "alert_id": case_row.alert_id,
                "reason": override.reason,
                "previous": previous,
                "updated": {
                    "status": case_row.status,
                    "verdict": case_row.verdict,
                    "severity": case_row.severity,
                    "summary": case_row.summary,
                },
            },
            created_at=now,
        )
    )
    db.commit()
    return get_case_detail(db, case_row.case_id)


def get_case_evidence(db: Session, case_id: str) -> CaseEvidenceResponse:
    """Retrieve chronological persisted SQLite events referenced by a case."""
    case_row = db.scalar(select(Case).where(Case.case_id == case_id))
    if case_row is None:
        raise CaseNotFoundError(f"Case '{case_id}' not found")

    expected_ids = list(case_row.evidence_event_ids or [])
    expected_set = set(expected_ids)
    if not expected_set:
        return CaseEvidenceResponse(
            case_id=case_row.case_id,
            alert_id=case_row.alert_id,
            total_evidence=0,
            events=[],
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
            for evt in events
        ],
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
