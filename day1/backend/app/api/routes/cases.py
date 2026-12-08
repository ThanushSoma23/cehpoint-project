"""Case query and evidence API endpoints under /api/v1/cases."""

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas.investigation import (
    AnalystCaseOverrideRequest,
    CaseDetailResponse,
    CaseEvidenceResponse,
    PaginatedCasesResponse,
)
from app.services.investigation_service import (
    CaseEvidenceIntegrityError,
    CaseNotFoundError,
    apply_analyst_case_override,
    get_case_detail,
    get_case_evidence,
    list_cases,
)

router = APIRouter(prefix="/cases", tags=["cases"])


@router.get("", response_model=PaginatedCasesResponse)
def list_cases_endpoint(
    page: int = Query(default=1, ge=1, description="1-based page number."),
    page_size: int = Query(default=20, ge=1, le=100, description="Items per page."),
    alert_id: str | None = Query(default=None, description="Filter by source alert ID."),
    case_status: str | None = Query(
        default=None, alias="status", description="Filter by case status (e.g. TRIAGED, UNTRIAGED)."
    ),
    verdict: str | None = Query(default=None, description="Filter by case verdict."),
    db: Session = Depends(get_db),
) -> PaginatedCasesResponse:
    """Return paginated SOC investigation cases sorted newest first."""
    return list_cases(
        db,
        page=page,
        page_size=page_size,
        alert_id=alert_id,
        case_status=case_status,
        verdict=verdict,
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
    db: Session = Depends(get_db),
) -> CaseDetailResponse:
    """Apply an auditable analyst override to a persisted SOC case."""
    try:
        return apply_analyst_case_override(db, case_id, payload)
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
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(exc)
        ) from exc
