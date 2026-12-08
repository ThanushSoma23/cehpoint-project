"""Pydantic request and response schemas for SOC investigations, cases, and traces."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.schemas.agent import FindingItem
from app.schemas.alert import EvidenceEventItem


class AnalystCaseOverrideRequest(BaseModel):
    """Auditable analyst override for case status, verdict, severity, or notes."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["UNTRIAGED", "TRIAGED", "IN_PROGRESS", "CLOSED"] | None = None
    verdict: Literal["true_positive", "false_positive", "suspicious", "inconclusive", "unknown"] | None = None
    severity: Literal["low", "medium", "high", "critical"] | None = None
    summary: str | None = Field(default=None, min_length=1)
    reason: str = Field(..., min_length=1, description="Mandatory analyst justification.")
    actor: str = Field(default="soc_analyst", min_length=1)

    @field_validator("reason", "actor")
    @classmethod
    def _strip_required(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("Field must not be empty")
        return stripped

    @model_validator(mode="after")
    def _require_at_least_one_override(self) -> "AnalystCaseOverrideRequest":
        if not any([self.status, self.verdict, self.severity, self.summary]):
            raise ValueError("Analyst override must modify at least one of status, verdict, severity, or summary")
        return self


class InvestigateAlertRequest(BaseModel):
    """Optional parameters when starting an alert triage investigation."""

    model: str | None = Field(default=None, description="Override Ollama model name.")
    model_timeout_seconds: float | None = Field(
        default=None,
        gt=0.1,
        le=300.0,
        description="Override local model timeout in seconds.",
    )
    tool_timeout_seconds: float | None = Field(
        default=None,
        gt=0.1,
        le=60.0,
        description="Override per-tool execution timeout in seconds.",
    )
    max_tool_calls: int | None = Field(
        default=None,
        ge=1,
        le=6,
        description="Maximum tool calls allowed (capped at 6).",
    )


class InvestigateAlertResponse(BaseModel):
    """Response returned when an investigation finishes or is queued asynchronously."""

    alert_id: str
    run_id: str
    case_id: str | None = None
    run_status: str
    case_status: str | None = None
    failure_reason: str | None = None


class CaseListItem(BaseModel):
    """Summary item for paginated case listing."""

    case_id: str
    alert_id: str
    latest_run_id: str | None = None
    title: str
    status: str
    severity: str
    verdict: str
    confidence: float | None = None
    failure_reason: str | None = None
    created_at: datetime
    updated_at: datetime


class PaginatedCasesResponse(BaseModel):
    """Paginated collection of persisted investigation cases."""

    items: list[CaseListItem]
    total: int
    page: int
    page_size: int
    total_pages: int


class CaseDetailResponse(BaseModel):
    """Complete persisted SOC case with evidence-grounded findings and fallback status."""

    case_id: str
    alert_id: str
    latest_run_id: str | None = None
    title: str
    status: str
    severity: str
    verdict: str
    summary: str
    confidence: float | None = None
    confirmed_evidence: list[FindingItem] = Field(default_factory=list)
    inferences: list[str] = Field(default_factory=list)
    unknowns: list[str] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    evidence_event_ids: list[str] = Field(default_factory=list)
    failure_reason: str | None = None
    created_at: datetime
    updated_at: datetime


class CaseEvidenceResponse(BaseModel):
    """Chronological SQLite evidence events associated with a case."""

    case_id: str
    alert_id: str
    total_evidence: int
    events: list[EvidenceEventItem] = Field(default_factory=list)


class AgentRunResponse(BaseModel):
    """Persisted metadata and summary for a single agent investigation run."""

    run_id: str
    alert_id: str
    case_id: str | None = None
    status: str
    model_name: str
    started_at: datetime
    completed_at: datetime | None = None
    duration_ms: float | None = None
    max_tool_calls: int
    tool_calls_used: int
    token_usage: dict[str, Any] | None = None
    evidence_event_ids: list[str] = Field(default_factory=list)
    error_message: str | None = None
    final_result: dict[str, Any] | None = None


class ToolCallTraceItem(BaseModel):
    """Single recorded tool invocation within an execution trace."""

    tool_call_id: str
    sequence_number: int
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    output: dict[str, Any] | None = None
    status: str
    error_message: str | None = None
    duration_ms: float
    started_at: datetime
    completed_at: datetime


class AuditLogItem(BaseModel):
    """Audit log entry linked to the agent run or case."""

    audit_id: str
    entity_type: str
    entity_id: str
    action: str
    actor: str
    details: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime


class ExecutionTraceResponse(BaseModel):
    """Full execution trace reconstructing prompts, model turns, tools, and evidence."""

    run: AgentRunResponse
    input_prompt: str
    model_responses: list[dict[str, Any]] = Field(default_factory=list)
    tool_calls: list[ToolCallTraceItem] = Field(default_factory=list)
    audit_logs: list[AuditLogItem] = Field(default_factory=list)
