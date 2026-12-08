"""Pure Pydantic schemas for structured SOC triage agent outputs and model actions."""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

RelevantEventField = Literal[
    "raw_event",
    "command_line",
    "action",
    "source_ip",
    "destination_ip",
    "username",
    "hostname",
    "process_name",
    "process_id",
    "parent_process_id",
    "source_event_id",
    "event_category",
    "event_severity",
    "timestamp",
    "message",
]


class EvidenceReference(BaseModel):
    """Reference to an actual persisted Event record in SQLite."""

    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(..., min_length=1, description="Exact persisted Event.event_id.")
    source: str = Field(default="events", min_length=1, description="Originating table or source.")
    relevant_field: RelevantEventField = Field(
        default="raw_event",
        description="Persisted Event field supporting the finding (e.g. raw_event, command_line, action).",
    )

    @field_validator("event_id", "source")
    @classmethod
    def _strip_non_empty(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("EvidenceReference fields must not be empty")
        return stripped


class FindingItem(BaseModel):
    """Confirmed evidence-grounded finding produced by the investigation agent."""

    model_config = ConfigDict(extra="forbid")

    finding: str = Field(..., min_length=1, description="Concise finding title.")
    explanation: str = Field(..., min_length=1, description="Why the referenced events matter.")
    evidence: list[EvidenceReference] = Field(
        ..., min_length=1, description="One or more SQLite event references."
    )
    confidence: float = Field(
        ..., ge=0.0, le=1.0, description="Decimal confidence between 0.0 and 1.0."
    )

    @field_validator("finding", "explanation")
    @classmethod
    def _strip_text(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("Finding text must not be empty")
        return stripped


class StructuredInvestigationResult(BaseModel):
    """Final structured triage output separating evidence, inferences, unknowns, and actions."""

    model_config = ConfigDict(extra="forbid")

    verdict: Literal["true_positive", "false_positive", "suspicious", "inconclusive"]
    severity: Literal["low", "medium", "high", "critical"]
    summary: str = Field(..., min_length=1, description="Concise investigation summary.")
    confirmed_evidence: list[FindingItem] = Field(
        ...,
        description="Array of structured FindingItem objects ONLY (never plain strings).",
    )
    inferences: list[str] = Field(
        ...,
        min_length=1,
        description="Array of analytical inference strings (top-level field, NOT inside confirmed_evidence).",
    )
    unknowns: list[str] = Field(
        ...,
        min_length=1,
        description="Array of missing/unknown fact strings (top-level field, NOT inside confirmed_evidence).",
    )
    recommendations: list[str] = Field(
        ...,
        min_length=1,
        description="Array of concrete analyst action strings (top-level field, NOT inside confirmed_evidence).",
    )
    confidence: float = Field(
        ..., ge=0.0, le=1.0, description="Overall decimal confidence strictly between 0.0 and 1.0."
    )

    @field_validator("summary")
    @classmethod
    def _clean_summary(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("summary must not be empty")
        return stripped

    @field_validator("inferences", "unknowns", "recommendations", mode="before")
    @classmethod
    def _validate_string_lists(cls, items: Any) -> list[str]:
        if not isinstance(items, list):
            raise ValueError("must be a list of strings")
        cleaned: list[str] = []
        for item in items:
            if not isinstance(item, str):
                raise ValueError("list items must be strings")
            stripped = item.strip()
            if stripped:
                cleaned.append(stripped)
        return cleaned


class ToolCallAction(BaseModel):
    """Model request to execute one of the four read-only investigation tools."""

    model_config = ConfigDict(extra="forbid")

    action: Literal["call_tool"]
    tool_name: str = Field(..., min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict)
    reasoning: str | None = None


class FinalResultAction(BaseModel):
    """Model action delivering the final structured investigation conclusion."""

    model_config = ConfigDict(extra="forbid")

    action: Literal["final"]
    result: StructuredInvestigationResult


class SectionCorrectionPayload(BaseModel):
    """Targeted correction payload updating only invalid/repetitive analysis sections."""

    model_config = ConfigDict(extra="forbid")

    inferences: list[str] | None = Field(default=None, min_length=1)
    unknowns: list[str] | None = Field(default=None, min_length=1)
    recommendations: list[str] | None = Field(default=None, min_length=1)

    @field_validator("inferences", "unknowns", "recommendations", mode="before")
    @classmethod
    def _validate_optional_string_lists(cls, items: Any) -> list[str] | None:
        if items is None:
            return None
        if not isinstance(items, list):
            raise ValueError("must be a list of strings")
        cleaned: list[str] = []
        for item in items:
            if not isinstance(item, str):
                raise ValueError("list items must be strings")
            stripped = item.strip()
            if stripped:
                cleaned.append(stripped)
        return cleaned


ModelAction = ToolCallAction | FinalResultAction
