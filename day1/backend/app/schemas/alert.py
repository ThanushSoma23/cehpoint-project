"""Pydantic response schemas for Alert and Dashboard API endpoints."""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class RuleMetadata(BaseModel):
    """Metadata describing the detection rule that triggered an alert."""

    rule_id: str
    name: str
    severity: str
    description: str


class AlertListItem(BaseModel):
    """Alert summary returned in queue and dashboard tables."""

    alert_id: str
    rule_id: str
    rule_name: str
    title: str
    description: str
    severity: str
    status: str
    hostname: str
    username: str | None = None
    source_ip: str | None = None
    first_seen: datetime
    last_seen: datetime
    event_count: int
    created_at: datetime


class PaginatedAlertsResponse(BaseModel):
    """Paginated alert collection response."""

    items: list[AlertListItem]
    total: int
    page: int
    page_size: int
    total_pages: int


class AlertDetailResponse(BaseModel):
    """Complete alert detail including evidence references and rule metadata."""

    alert_id: str
    rule_id: str
    rule_name: str
    title: str
    description: str
    severity: str
    status: str
    hostname: str
    username: str | None = None
    source_ip: str | None = None
    first_seen: datetime
    last_seen: datetime
    event_count: int
    evidence_event_ids: list[str]
    created_at: datetime
    rule_metadata: RuleMetadata | None = None


class EvidenceEventItem(BaseModel):
    """Persisted event evidence record linked to an alert."""

    event_id: str
    timestamp: datetime
    source_type: str
    source_file: str
    source_line_number: int | None = None
    source_event_id: int | None = None
    hostname: str
    event_category: str
    action: str
    username: str | None = None
    source_ip: str | None = None
    process_name: str | None = None
    process_id: str | None = None
    parent_process_id: str | None = None
    command_line: str | None = None
    event_severity: str
    raw_event: str
    additional_fields: dict[str, Any] = Field(default_factory=dict)


class AlertEvidenceResponse(BaseModel):
    """Chronological evidence events belonging to a specific alert."""

    alert_id: str
    total_evidence: int
    events: list[EvidenceEventItem]


class DashboardStatsResponse(BaseModel):
    """Database-backed KPI and breakdown statistics for the SOC dashboard."""

    total_events: int
    total_alerts: int
    open_alerts: int
    triaged_alerts: int
    closed_alerts: int
    alerts_by_severity: dict[str, int]
    alerts_by_rule: dict[str, int]
