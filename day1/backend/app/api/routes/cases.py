"""Case query, workflow, comments, evidence, and timeline API endpoints under /api/v1/cases."""

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.agent.graph import AlertNotFoundError
from app.auth.security import get_current_analyst
from app.database import get_db
from app.models.analyst import AnalystUser
from app.schemas.investigation import (
    AnalystCaseOverrideRequest,
    CaseCommentItem,
    CaseDetailResponse,
    CaseEvidenceResponse,
    CaseTimelineResponse,
    CloseCaseRequest,
    CreateCaseCommentRequest,
    CreateCaseRequest,
    PaginatedCasesResponse,
    ReopenCaseRequest,
)
from app.services.investigation_service import (
    CaseEvidenceIntegrityError,
    CaseNotFoundError,
    DuplicateCaseError,
    InvalidCaseTransitionError,
    add_case_comment,
    apply_analyst_case_override,
    close_case,
    create_case_for_alert,
    get_case_detail,
    get_case_evidence,
    get_case_timeline,
    list_case_comments,
    list_cases,
    reopen_case,
)

router = APIRouter(prefix="/cases", tags=["cases"])


@router.post("", response_model=CaseDetailResponse, status_code=status.HTTP_201_CREATED)
def create_case_endpoint(
    payload: CreateCaseRequest,
    current_analyst: AnalystUser = Depends(get_current_analyst),
    db: Session = Depends(get_db),
) -> CaseDetailResponse:
    """Create a SOC case linked 1-to-1 to an alert, preventing duplicate cases."""
    try:
        return create_case_for_alert(
            db,
            payload,
            actor_username=current_analyst.username,
            analyst_id=current_analyst.analyst_id,
        )
    except AlertNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except DuplicateCaseError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc


@router.get("", response_model=PaginatedCasesResponse)
def list_cases_endpoint(
    page: int = Query(default=1, ge=1, description="1-based page number."),
    page_size: int = Query(default=20, ge=1, le=100, description="Items per page."),
    alert_id: str | None = Query(default=None, description="Filter by source alert ID."),
    case_status: str | None = Query(
        default=None, alias="status", description="Filter by case status (e.g. OPEN, TRIAGED, CLOSED)."
    ),
    verdict: str | None = Query(default=None, description="Filter by case verdict."),
    severity: str | None = Query(default=None, description="Filter by case severity."),
    assigned_analyst: str | None = Query(default=None, description="Filter by assigned analyst."),
    search: str | None = Query(
        default=None, description="Search title, case_id, alert_id, hostname, rule_id, or analyst."
    ),
    db: Session = Depends(get_db),
) -> PaginatedCasesResponse:
    """Return paginated SOC investigation cases sorted by latest activity."""
    return list_cases(
        db,
        page=page,
        page_size=page_size,
        alert_id=alert_id,
        case_status=case_status,
        verdict=verdict,
        severity=severity,
        assigned_analyst=assigned_analyst,
        search=search,
    )


@router.get("/{case_id}", response_model=CaseDetailResponse)
def get_case_detail_endpoint(
    case_id: str,
    db: Session = Depends(get_db),
) -> CaseDetailResponse:
    """Retrieve a single SOC triage case by ID."""
    try:
        return get_case_detail(db, case_id)
    except CaseNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.patch("/{case_id}", response_model=CaseDetailResponse)
def override_case_endpoint(
    case_id: str,
    payload: AnalystCaseOverrideRequest,
    current_analyst: AnalystUser = Depends(get_current_analyst),
    db: Session = Depends(get_db),
) -> CaseDetailResponse:
    """Apply an auditable analyst decision, assignment, or status update to a SOC case."""
    try:
        return apply_analyst_case_override(
            db,
            case_id,
            payload,
            actor_username=current_analyst.username,
            analyst_id=current_analyst.analyst_id,
        )
    except CaseNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except InvalidCaseTransitionError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post("/{case_id}/close", response_model=CaseDetailResponse)
def close_case_endpoint(
    case_id: str,
    payload: CloseCaseRequest,
    current_analyst: AnalystUser = Depends(get_current_analyst),
    db: Session = Depends(get_db),
) -> CaseDetailResponse:
    """Close a SOC case with a mandatory reason, final analyst verdict, and closing notes."""
    try:
        return close_case(
            db,
            case_id,
            payload,
            actor_username=current_analyst.username,
            analyst_id=current_analyst.analyst_id,
        )
    except CaseNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except InvalidCaseTransitionError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post("/{case_id}/reopen", response_model=CaseDetailResponse)
def reopen_case_endpoint(
    case_id: str,
    payload: ReopenCaseRequest,
    current_analyst: AnalystUser = Depends(get_current_analyst),
    db: Session = Depends(get_db),
) -> CaseDetailResponse:
    """Reopen a closed SOC case while preserving its closure history."""
    try:
        return reopen_case(
            db,
            case_id,
            payload,
            actor_username=current_analyst.username,
            analyst_id=current_analyst.analyst_id,
        )
    except CaseNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except InvalidCaseTransitionError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get("/{case_id}/comments", response_model=list[CaseCommentItem])
def list_case_comments_endpoint(
    case_id: str,
    db: Session = Depends(get_db),
) -> list[CaseCommentItem]:
    """List permanent analyst comments for a case in chronological order."""
    try:
        return list_case_comments(db, case_id)
    except CaseNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.post(
    "/{case_id}/comments",
    response_model=CaseCommentItem,
    status_code=status.HTTP_201_CREATED,
)
def add_case_comment_endpoint(
    case_id: str,
    payload: CreateCaseCommentRequest,
    current_analyst: AnalystUser = Depends(get_current_analyst),
    db: Session = Depends(get_db),
) -> CaseCommentItem:
    """Persist an immutable analyst comment on a case and record an audit entry."""
    try:
        return add_case_comment(
            db,
            case_id,
            payload,
            actor_username=current_analyst.username,
            analyst_id=current_analyst.analyst_id,
        )
    except CaseNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.get("/{case_id}/timeline", response_model=CaseTimelineResponse)
def get_case_timeline_endpoint(
    case_id: str,
    db: Session = Depends(get_db),
) -> CaseTimelineResponse:
    """Return the chronological case activity timeline built from persisted DB records."""
    try:
        return get_case_timeline(db, case_id)
    except CaseNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.get("/{case_id}/evidence", response_model=CaseEvidenceResponse)
def get_case_evidence_endpoint(
    case_id: str,
    db: Session = Depends(get_db),
) -> CaseEvidenceResponse:
    """Retrieve chronological persisted SQLite evidence events associated with a case."""
    try:
        return get_case_evidence(db, case_id)
    except CaseNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except CaseEvidenceIntegrityError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Case evidence integrity verification failed.",
        ) from exc
