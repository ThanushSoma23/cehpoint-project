"""Pydantic request and response schemas for SOC investigations, cases, workflow, and traces."""

from datetime import datetime
import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.schemas.agent import FindingItem
from app.schemas.alert import AlertListItem, EvidenceEventItem

CaseStatusLiteral = Literal[
    "OPEN",
    "INVESTIGATING",
    "TRIAGED",
    "ESCALATED",
    "CLOSED",
    "UNTRIAGED",
]

CaseVerdictLiteral = Literal[
    "true_positive",
    "false_positive",
    "suspicious",
    "inconclusive",
    "unknown",
]

CLOSURE_REASONS: tuple[str, ...] = (
    "Confirmed security incident",
    "False positive",
    "Authorized administrative activity",
    "Insufficient evidence",
    "Resolved after remediation",
)


class CreateCaseRequest(BaseModel):
    """Create a new SOC investigation case linked 1-to-1 to an existing alert."""

    model_config = ConfigDict(extra="forbid")

    alert_id: str = Field(..., min_length=1)
    assigned_analyst: str | None = Field(default=None, max_length=64)
    status: Literal["OPEN", "INVESTIGATING", "UNTRIAGED"] = "OPEN"
    notes: str | None = Field(default=None)
    actor: str = Field(default="soc_analyst", min_length=1, max_length=64)

    @field_validator("alert_id", "actor")
    @classmethod
    def _strip_required(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("Field must not be empty")
        return stripped

    @field_validator("assigned_analyst", "notes")
    @classmethod
    def _strip_optional(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        return stripped or None


class AnalystCaseOverrideRequest(BaseModel):
    """Auditable analyst update, verdict acceptance, or verdict override for a SOC case."""

    model_config = ConfigDict(extra="forbid")

    status: CaseStatusLiteral | None = None
    verdict: CaseVerdictLiteral | None = None
    severity: Literal["low", "medium", "high", "critical"] | None = None
    summary: str | None = Field(default=None, min_length=1)
    assigned_analyst: str | None = Field(default=None, max_length=64)
    decision_action: Literal["accept_ai", "override"] | None = None
    reason: str | None = Field(default=None, description="Analyst justification (mandatory for overrides).")
    actor: str = Field(default="soc_analyst", min_length=1, max_length=64)

    @field_validator("actor")
    @classmethod
    def _strip_actor(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("actor must not be empty")
        return stripped

    @field_validator("reason", "summary", "assigned_analyst")
    @classmethod
    def _strip_optional_text(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return value.strip()

    @model_validator(mode="after")
    def _validate_request(self) -> "AnalystCaseOverrideRequest":
        has_change = any(
            [
                self.status is not None,
                self.verdict is not None,
                self.severity is not None,
                self.summary is not None,
                self.assigned_analyst is not None,
                self.decision_action is not None,
            ]
        )
        if not has_change:
            raise ValueError(
                "Analyst update must modify at least one of status, verdict, severity, summary, assigned_analyst, or decision_action"
            )

        if self.summary is not None and not self.summary:
            raise ValueError("summary must not be empty")

        # Require a non-empty justification for overrides, verdict changes, severity/summary edits, or status changes
        # (accept_ai and pure assignment changes may provide an optional note).
        is_pure_accept_or_assign = (
            self.decision_action == "accept_ai"
            or (
                self.assigned_analyst is not None
                and self.verdict is None
                and self.severity is None
                and self.summary is None
                and self.status is None
                and self.decision_action is None
            )
        )
        if not is_pure_accept_or_assign:
            if self.reason is None or not self.reason.strip():
                raise ValueError("A non-empty justification reason is required for analyst overrides and status updates")

        return self


class CloseCaseRequest(BaseModel):
    """Explicit case closure payload requiring reason, final verdict, and closing notes."""

    model_config = ConfigDict(extra="forbid")

    closure_reason: str = Field(..., min_length=1, max_length=128)
    final_verdict: CaseVerdictLiteral
    closing_notes: str = Field(..., min_length=1)
    actor: str = Field(default="soc_analyst", min_length=1, max_length=64)

    @field_validator("closure_reason", "closing_notes", "actor")
    @classmethod
    def _strip_required(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("Field must not be empty")
        return stripped


class ReopenCaseRequest(BaseModel):
    """Reopen a closed case while preserving prior closure history."""

    model_config = ConfigDict(extra="forbid")

    reason: str = Field(..., min_length=1)
    target_status: Literal["OPEN", "INVESTIGATING", "TRIAGED"] = "OPEN"
    actor: str = Field(default="soc_analyst", min_length=1, max_length=64)

    @field_validator("reason", "actor")
    @classmethod
    def _strip_required(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("Field must not be empty")
        return stripped


class CreateCaseCommentRequest(BaseModel):
    """Create a permanent analyst comment on a case."""

    model_config = ConfigDict(extra="forbid")

    author: str = Field(default="soc_analyst", min_length=1, max_length=64)
    content: str = Field(..., min_length=1)

    @field_validator("author", "content")
    @classmethod
    def _strip_required(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("Field must not be empty")
        return stripped


class CaseCommentItem(BaseModel):
    """Persisted analyst comment attached to a case."""

    comment_id: str
    case_id: str
    author: str
    content: str
    created_at: datetime


class ClosureHistoryItem(BaseModel):
    """Archived closure snapshot preserved when a closed case is reopened."""

    closed_at: datetime | str | None = None
    closed_by: str | None = None
    closure_reason: str | None = None
    final_verdict: str | None = None
    closing_notes: str | None = None
    reopened_at: datetime | str | None = None
    reopened_by: str | None = None
    reopen_reason: str | None = None


class CaseTimelineEntry(BaseModel):
    """Chronological timeline entry derived from persisted database records."""

    entry_id: str
    timestamp: datetime
    source: Literal["ai_system", "analyst", "system"]
    actor: str
    event_type: str
    title: str
    description: str
    details: dict[str, Any] = Field(default_factory=dict)


class CaseTimelineResponse(BaseModel):
    """Complete chronological case activity timeline."""

    case_id: str
    alert_id: str
    total_entries: int
    entries: list[CaseTimelineEntry] = Field(default_factory=list)


class InvestigateAlertRequest(BaseModel):
    """Optional parameters when starting an alert triage investigation."""

    model_config = ConfigDict(extra="forbid")

    model: str | None = Field(
        default=None,
        max_length=128,
        description="Override Ollama model name.",
    )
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

    @field_validator("model")
    @classmethod
    def _validate_model_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            return None
        if not re.fullmatch(r"[A-Za-z0-9._:/-]{1,128}", cleaned):
            raise ValueError("Invalid Ollama model name format.")
        return cleaned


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
    ai_verdict: str | None = None
    analyst_verdict: str | None = None
    decision_status: str = "pending_review"
    assigned_analyst: str | None = None
    hostname: str | None = None
    rule_id: str | None = None
    confidence: float | None = None
    failure_reason: str | None = None
    closed_at: datetime | None = None
    created_at: datetime
    updated_at: datetime
    latest_activity_at: datetime


class PaginatedCasesResponse(BaseModel):
    """Paginated collection of persisted investigation cases."""

    items: list[CaseListItem]
    total: int
    page: int
    page_size: int
    total_pages: int


class CaseDetailResponse(BaseModel):
    """Complete persisted SOC case separating AI assessment from analyst decisions."""

    case_id: str
    alert_id: str
    latest_run_id: str | None = None
    title: str
    status: str
    severity: str
    verdict: str
    summary: str
    confidence: float | None = None

    # Distinct AI assessment vs analyst confirmation/override
    ai_verdict: str | None = None
    ai_severity: str | None = None
    ai_confidence: float | None = None
    ai_summary: str | None = None
    analyst_verdict: str | None = None
    decision_status: str = "pending_review"
    decision_actor: str | None = None
    decision_reason: str | None = None
    decided_at: datetime | None = None
    assigned_analyst: str | None = None

    # Closure & reopen history
    closed_at: datetime | None = None
    closed_by: str | None = None
    closure_reason: str | None = None
    closing_notes: str | None = None
    closure_history: list[ClosureHistoryItem] = Field(default_factory=list)

    confirmed_evidence: list[FindingItem] = Field(default_factory=list)
    inferences: list[str] = Field(default_factory=list)
    unknowns: list[str] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    evidence_event_ids: list[str] = Field(default_factory=list)
    failure_reason: str | None = None

    # Linked alert & comments
    alert: AlertListItem | None = None
    comments: list[CaseCommentItem] = Field(default_factory=list)
    created_at: datetime
    updated_at: datetime
    latest_activity_at: datetime


class CaseEvidenceImportanceNote(BaseModel):
    """Why the AI agent cited a particular event as confirmed evidence."""

    finding: str
    explanation: str
    relevant_field: str
    confidence: float


class CaseEvidenceResponse(BaseModel):
    """Chronological SQLite evidence events associated with a case."""

    case_id: str
    alert_id: str
    total_evidence: int
    events: list[EvidenceEventItem] = Field(default_factory=list)
    ai_importance_by_event: dict[str, list[CaseEvidenceImportanceNote]] = Field(
        default_factory=dict
    )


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
