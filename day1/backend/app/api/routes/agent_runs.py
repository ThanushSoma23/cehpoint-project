"""Agent run and execution trace API endpoints under /api/v1/agent-runs."""

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas.investigation import AgentRunResponse, ExecutionTraceResponse
from app.services.investigation_service import (
    AgentRunNotFoundError,
    get_agent_run,
    get_execution_trace,
)

router = APIRouter(prefix="/agent-runs", tags=["agent-runs"])


@router.get("/{run_id}", response_model=AgentRunResponse)
def get_agent_run_endpoint(
    run_id: str,
    db: Session = Depends(get_db),
) -> AgentRunResponse:
    """Retrieve metadata and outcome for an agent investigation run."""
    try:
        return get_agent_run(db, run_id)
    except AgentRunNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.get("/{run_id}/trace", response_model=ExecutionTraceResponse)
def get_agent_run_trace_endpoint(
    run_id: str,
    db: Session = Depends(get_db),
) -> ExecutionTraceResponse:
    """Retrieve the complete persisted execution trace for an agent run."""
    try:
        return get_execution_trace(db, run_id)
    except AgentRunNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
