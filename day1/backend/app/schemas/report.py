"""Pydantic schemas for Daily Security Incident Reports."""

from datetime import datetime

from pydantic import BaseModel, Field


class DailyReportIncidentItem(BaseModel):
    """Incident summary row included in the daily client-facing report."""

    case_id: str | None = None
    alert_id: str
    rule_id: str
    title: str
    hostname: str
    username: str | None = None
    source_ip: str | None = None
    severity: str
    status: str
    ai_verdict: str | None = None
    analyst_verdict: str | None = None
    decision_status: str = "pending_review"
    last_seen: datetime


class DailySecurityReportResponse(BaseModel):
    """Database-grounded daily SOC summary distinguishing AI assessments from analyst findings."""

    report_date: str
    period_start: datetime
    period_end: datetime
    generated_at: datetime
    total_alerts: int
    alerts_by_severity: dict[str, int] = Field(default_factory=dict)
    cases_opened: int
    cases_closed: int
    confirmed_suspicious_cases: int
    false_positive_cases: int
    untriaged_cases: int
    ai_assessed_suspicious: int
    ai_assessed_false_positive: int
    affected_hosts: list[str] = Field(default_factory=list)
    important_incidents: list[DailyReportIncidentItem] = Field(default_factory=list)
    key_findings: list[str] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    available_dates: list[str] = Field(default_factory=list)
