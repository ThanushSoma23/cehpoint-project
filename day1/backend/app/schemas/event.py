"""Canonical normalized security event schema for SentinelDesk."""

from datetime import datetime, timezone
from enum import Enum
import ipaddress
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

FORBIDDEN_GROUND_TRUTH_KEYS = frozenset(
    {
        "ground_truth",
        "incident_id",
        "is_malicious",
        "expected_classification",
        "expected_rule_id",
        "scenario_type",
        "classification",
        "label",
    }
)


class SourceType(str, Enum):
    """Supported telemetry source platforms."""

    LINUX = "linux"
    WINDOWS = "windows"


class EventCategory(str, Enum):
    """Normalized high-level security event categories."""

    AUTHENTICATION = "authentication"
    ACCOUNT_MANAGEMENT = "account_management"
    PROCESS = "process"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    SYSTEM = "system"
    NETWORK = "network"


class EventSeverity(str, Enum):
    """Normalized baseline event severity levels."""

    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


def _validate_non_empty_str(value: str, field_name: str) -> str:
    stripped = value.strip()
    if not stripped:
        raise ValueError(f"{field_name} must not be empty or whitespace")
    return stripped


def _validate_optional_ip(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    if not stripped:
        raise ValueError("IP address must not be empty whitespace")
    return str(ipaddress.ip_address(stripped))


class CanonicalEvent(BaseModel):
    """Normalized security event shared across ingestion, storage, and detection."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False)

    event_id: str = Field(..., min_length=1, description="Globally unique event identifier.")
    timestamp: datetime = Field(..., description="Timezone-aware UTC event timestamp.")
    source_type: SourceType = Field(..., description="Originating platform (linux or windows).")
    source_file: str = Field(..., min_length=1, description="Original source log filename.")
    source_line_number: int | None = Field(
        default=None,
        ge=1,
        description="1-based line number in the source file when applicable.",
    )
    source_event_id: int | None = Field(
        default=None,
        ge=1,
        description="Original Windows Event ID when applicable.",
    )
    hostname: str = Field(..., min_length=1, description="Host where the event occurred.")
    event_category: EventCategory = Field(..., description="Normalized security event category.")
    action: str = Field(..., min_length=1, description="Normalized event action verb.")
    username: str | None = Field(default=None, description="Associated account username.")
    source_ip: str | None = Field(default=None, description="Normalized source IP address.")
    destination_ip: str | None = Field(default=None, description="Normalized destination IP address.")
    process_name: str | None = Field(default=None, description="Process executable or service name.")
    process_id: int | None = Field(default=None, ge=0, description="Process identifier (PID).")
    parent_process_id: int | None = Field(
        default=None,
        ge=0,
        description="Parent process identifier (PPID) when applicable.",
    )
    command_line: str | None = Field(default=None, description="Process or sudo command line.")
    event_severity: EventSeverity = Field(
        default=EventSeverity.INFORMATIONAL,
        description="Normalized event severity.",
    )
    raw_event: str = Field(..., min_length=1, description="Unmodified original event text.")
    additional_fields: dict[str, Any] = Field(
        default_factory=dict,
        description="Extensible source-specific metadata without ground-truth fields.",
    )

    @field_validator("event_id", "source_file", "hostname", "action")
    @classmethod
    def _check_required_strings(cls, value: str, info) -> str:
        return _validate_non_empty_str(value, info.field_name)

    @field_validator("raw_event")
    @classmethod
    def _check_raw_event(cls, value: str) -> str:
        if not value or not value.strip():
            raise ValueError("raw_event must preserve non-empty original evidence")
        return value

    @field_validator("username", "process_name", "command_line")
    @classmethod
    def _check_optional_strings(cls, value: str | None, info) -> str | None:
        if value is None:
            return None
        return _validate_non_empty_str(value, info.field_name)

    @field_validator("timestamp")
    @classmethod
    def _ensure_utc_timestamp(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("timestamp must be timezone-aware")
        return value.astimezone(timezone.utc)

    @field_validator("source_ip", "destination_ip")
    @classmethod
    def _check_ip_address(cls, value: str | None) -> str | None:
        return _validate_optional_ip(value)

    @field_validator("additional_fields")
    @classmethod
    def _reject_ground_truth_leakage(cls, value: dict[str, Any]) -> dict[str, Any]:
        leaked = FORBIDDEN_GROUND_TRUTH_KEYS.intersection(value.keys())
        if leaked:
            raise ValueError(
                f"additional_fields must not contain ground-truth keys: {sorted(leaked)}"
            )
        return value
