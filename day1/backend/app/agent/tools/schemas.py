"""Pydantic input and output schemas for the four read-only investigation tools."""

from datetime import datetime, timezone
import ipaddress
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


def _normalize_optional_str(value: str | None) -> str | None:
    if value is None:
        return None
    stripped = value.strip()
    return stripped or None


def _validate_ip_str(
    value: str,
    *,
    field_name: str = "ip_address",
    allow_hostname_hint: bool = False,
) -> str:
    stripped = value.strip()
    if not stripped:
        raise ValueError(f"'{field_name}' must not be empty")
    try:
        return str(ipaddress.ip_address(stripped))
    except ValueError as exc:
        if allow_hostname_hint:
            raise ValueError(
                f"'{stripped}' is not a valid IPv4 or IPv6 address for '{field_name}'. "
                f"Do NOT pass hostnames in '{field_name}'; pass machine names in 'hostname' "
                f"or omit '{field_name}' when no IP address exists."
            ) from exc
        raise ValueError(
            f"'{stripped}' is not a valid IPv4 or IPv6 address for '{field_name}'."
        ) from exc


class SearchLogsInput(BaseModel):
    """Validated arguments for the read-only search_logs tool."""

    model_config = ConfigDict(extra="forbid")

    alert_id: str | None = Field(default=None, description="Alert ID to scope or seed search.")
    timestamp: datetime | None = Field(
        default=None,
        description="Reference UTC timestamp (searches +/- window_minutes when start/end omitted).",
    )
    window_minutes: int = Field(
        default=15,
        ge=1,
        le=1440,
        description="Half-window in minutes around timestamp when start_time/end_time are omitted.",
    )
    start_time: datetime | None = Field(default=None, description="Inclusive UTC start timestamp.")
    end_time: datetime | None = Field(default=None, description="Inclusive UTC end timestamp.")
    source_ip: str | None = Field(
        default=None,
        description=(
            "IPv4 or IPv6 address ONLY. "
            "NEVER pass a hostname here; omit completely if no IP address is present in the alert."
        ),
    )
    username: str | None = Field(default=None, description="Associated account username filter.")
    hostname: str | None = Field(
        default=None,
        description="Target machine hostname (e.g. 'WS-FIN-014', 'WIN-DC-01', 'bastion-01').",
    )
    search_terms: list[str] | str | None = Field(
        default=None,
        description="Substring keywords matched against raw_event, command_line, action, or process_name.",
    )
    limit: int = Field(default=20, ge=1, le=100, description="Maximum number of events to return.")

    @field_validator("alert_id", "username", "hostname")
    @classmethod
    def _clean_optional_strings(cls, value: str | None) -> str | None:
        return _normalize_optional_str(value)

    @field_validator("source_ip")
    @classmethod
    def _validate_source_ip(cls, value: str | None) -> str | None:
        cleaned = _normalize_optional_str(value)
        if cleaned is None:
            return None
        return _validate_ip_str(cleaned, field_name="source_ip", allow_hostname_hint=True)

    @field_validator("timestamp", "start_time", "end_time")
    @classmethod
    def _normalize_dt(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None or value.utcoffset() is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    @field_validator("search_terms")
    @classmethod
    def _normalize_terms(cls, value: list[str] | str | None) -> list[str] | None:
        if value is None:
            return None
        if isinstance(value, str):
            parts = [part.strip() for part in value.split() if part.strip()]
            return parts or None
        cleaned = [item.strip() for item in value if isinstance(item, str) and item.strip()]
        return cleaned or None

    @model_validator(mode="after")
    def _check_filters_and_range(self) -> "SearchLogsInput":
        if self.start_time and self.end_time and self.start_time > self.end_time:
            raise ValueError("start_time must be less than or equal to end_time")
        has_any_filter = any(
            [
                self.alert_id,
                self.timestamp,
                self.start_time,
                self.end_time,
                self.source_ip,
                self.username,
                self.hostname,
                self.search_terms,
            ]
        )
        if not has_any_filter:
            raise ValueError(
                "search_logs requires at least one filter (alert_id, time range, IP, username, hostname, or search_terms)"
            )
        return self


class LogSearchMatch(BaseModel):
    """Single persisted event returned by search_logs."""

    event_id: str
    timestamp: datetime
    hostname: str
    source_type: str
    source_file: str
    source_line_number: int | None = None
    source_event_id: int | None = None
    action: str
    username: str | None = None
    source_ip: str | None = None
    process_name: str | None = None
    command_line: str | None = None
    raw_event: str
    source_reference: str


class SearchLogsOutput(BaseModel):
    """Output returned by search_logs."""

    matched_count: int
    returned_count: int
    truncated: bool
    events: list[LogSearchMatch] = Field(default_factory=list)
    note: str | None = None


class CheckIpReputationInput(BaseModel):
    """Validated arguments for the read-only check_ip_reputation tool."""

    model_config = ConfigDict(extra="forbid")

    ip_address: str = Field(
        ...,
        description="IPv4 or IPv6 address ONLY. Never pass a hostname.",
    )

    @field_validator("ip_address")
    @classmethod
    def _validate_ip(cls, value: str) -> str:
        return _validate_ip_str(value, field_name="ip_address", allow_hostname_hint=True)


class CheckIpReputationOutput(BaseModel):
    """Output returned by check_ip_reputation without fabricating threat intel."""

    ip_address: str
    verdict: Literal["known_bad", "known_good", "unknown"]
    reason: str
    source: str


class GetProcessTreeInput(BaseModel):
    """Validated arguments for the read-only get_process_tree tool."""

    model_config = ConfigDict(extra="forbid")

    event_ids: list[str] | None = Field(
        default=None, description="Persisted process event IDs to reconstruct ancestry for."
    )
    process_id: str | None = Field(
        default=None, description="Process ID (PID) to trace ancestry for."
    )
    hostname: str | None = Field(default=None, description="Hostname scope for process lookup.")
    alert_id: str | None = Field(
        default=None, description="Alert ID whose process evidence should be expanded."
    )
    max_depth: int = Field(default=6, ge=1, le=20, description="Maximum tree traversal depth.")

    @field_validator("hostname", "alert_id")
    @classmethod
    def _clean_strings(cls, value: str | None) -> str | None:
        return _normalize_optional_str(value)

    @field_validator("process_id", mode="before")
    @classmethod
    def _normalize_pid(cls, value: str | int | None) -> str | None:
        if value is None:
            return None
        pid_str = str(value).strip()
        if not pid_str:
            return None
        if not pid_str.isdigit():
            raise ValueError("process_id must be a non-negative integer string")
        return pid_str

    @field_validator("event_ids")
    @classmethod
    def _clean_event_ids(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        cleaned = [eid.strip() for eid in value if isinstance(eid, str) and eid.strip()]
        return cleaned or None

    @model_validator(mode="after")
    def _require_seed(self) -> "GetProcessTreeInput":
        if not (self.event_ids or self.process_id or self.alert_id):
            raise ValueError(
                "get_process_tree requires at least one of event_ids, process_id, or alert_id"
            )
        return self


class ProcessNode(BaseModel):
    """Persisted process event node in the reconstructed tree."""

    event_id: str
    timestamp: datetime
    hostname: str
    process_name: str | None = None
    process_id: str | None = None
    parent_process_id: str | None = None
    command_line: str | None = None
    username: str | None = None


class ProcessRelationship(BaseModel):
    """Verified parent-child process edge supported by persisted event IDs."""

    parent_event_id: str
    parent_process_id: str
    parent_process_name: str | None = None
    child_event_id: str
    child_process_id: str
    child_process_name: str | None = None
    supporting_event_ids: list[str]


class MissingParentNotice(BaseModel):
    """Explicit notice when a parent PID is not present in persisted events."""

    child_event_id: str
    hostname: str
    missing_parent_process_id: str
    reason: str


class GetProcessTreeOutput(BaseModel):
    """Output returned by get_process_tree."""

    nodes: list[ProcessNode] = Field(default_factory=list)
    relationships: list[ProcessRelationship] = Field(default_factory=list)
    missing_parents: list[MissingParentNotice] = Field(default_factory=list)
    note: str | None = None


class SearchPastCasesInput(BaseModel):
    """Validated arguments for the read-only search_past_cases tool."""

    model_config = ConfigDict(extra="forbid")

    ip_address: str | None = Field(
        default=None,
        description="IPv4 or IPv6 address ONLY to match. Never pass a hostname here.",
    )
    username: str | None = Field(default=None, description="Username to match.")
    detection_rule: str | None = Field(default=None, description="Detection rule ID to match.")
    incident_pattern: str | None = Field(
        default=None, description="Keyword or pattern in title/summary/description."
    )
    exclude_case_id: str | None = Field(default=None, description="Optional case ID to exclude.")
    exclude_alert_id: str | None = Field(default=None, description="Optional alert ID to exclude.")
    limit: int = Field(default=10, ge=1, le=50, description="Maximum past cases to return.")

    @field_validator("username", "detection_rule", "incident_pattern", "exclude_case_id", "exclude_alert_id")
    @classmethod
    def _clean_strings(cls, value: str | None) -> str | None:
        return _normalize_optional_str(value)

    @field_validator("ip_address")
    @classmethod
    def _validate_ip(cls, value: str | None) -> str | None:
        cleaned = _normalize_optional_str(value)
        if cleaned is None:
            return None
        return _validate_ip_str(cleaned, field_name="ip_address", allow_hostname_hint=True)

    @model_validator(mode="after")
    def _require_criteria(self) -> "SearchPastCasesInput":
        if not (self.ip_address or self.username or self.detection_rule or self.incident_pattern):
            raise ValueError(
                "search_past_cases requires at least one of ip_address, username, detection_rule, or incident_pattern"
            )
        return self


class PastCaseMatch(BaseModel):
    """Historical case summary with similarity explanation."""

    case_id: str
    alert_id: str
    rule_id: str
    title: str
    status: str
    verdict: str
    severity: str
    hostname: str
    username: str | None = None
    source_ip: str | None = None
    similarity_explanation: str
    similarity_score: float
    created_at: datetime


class SearchPastCasesOutput(BaseModel):
    """Output returned by search_past_cases."""

    total_matches: int
    cases: list[PastCaseMatch] = Field(default_factory=list)
    advisory: str = (
        "Historical case similarity is contextual only and must not be treated as proof of malicious activity."
    )
