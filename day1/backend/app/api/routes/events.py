"""Single-event lookup API endpoint under /api/v1/events."""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas.alert import EvidenceEventItem
from app.services.investigation_service import EventNotFoundError, get_event_by_id

router = APIRouter(prefix="/events", tags=["events"])


@router.get("/{event_id}", response_model=EvidenceEventItem)
def get_event_endpoint(
    event_id: str,
    db: Session = Depends(get_db),
) -> EvidenceEventItem:
    """Retrieve a single persisted SQLite event record by event_id."""
    try:
        return get_event_by_id(db, event_id)
    except EventNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
