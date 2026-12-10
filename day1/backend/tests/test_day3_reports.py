"""Automated Day 3 tests for Daily Security Incident Reports (JSON, HTML, PDF, and empty dates)."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys

from fastapi.testclient import TestClient
import pytest
from sqlalchemy.orm import sessionmaker

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.database import create_db_engine, get_db, init_db  # noqa: E402
from app.main import app  # noqa: E402
from app.models.alert import Alert  # noqa: E402
from app.models.case import Case  # noqa: E402
from tests._auth_helpers import login_test_analyst  # noqa: E402


@pytest.fixture()
def report_client(tmp_path: Path):
    db_file = tmp_path / "test_day3_reports.db"
    test_engine = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    init_db(test_engine)
    TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)

    def _override_get_db():
        db = TestSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db
    try:
        with TestSessionLocal() as db:
            with TestClient(app) as client:
                login_test_analyst(client, db)
                yield client, db
    finally:
        app.dependency_overrides.clear()
        test_engine.dispose()


def _seed_report_data(db) -> None:
    day = datetime(2026, 12, 9, 10, 0, 0, tzinfo=timezone.utc)
    a1 = Alert(
        alert_id="rep-alert-1",
        rule_id="SD-RULE-001",
        title="SSH Brute Force Followed by Login",
        description="SSH brute force on app-srv-01",
        severity="high",
        status="closed",
        hostname="app-srv-01",
        username="ops",
        source_ip="198.51.100.12",
        first_seen=day,
        last_seen=day + timedelta(minutes=3),
        event_count=6,
        evidence_event_ids=["ev-1"],
        created_at=day + timedelta(minutes=3),
    )
    a2 = Alert(
        alert_id="rep-alert-2",
        rule_id="SD-RULE-002",
        title="New Account Added to Administrators",
        description="Local admin created on win-dc-01",
        severity="critical",
        status="triaged",
        hostname="win-dc-01",
        username="temp_admin",
        source_ip=None,
        first_seen=day + timedelta(hours=1),
        last_seen=day + timedelta(hours=1, minutes=2),
        event_count=2,
        evidence_event_ids=["ev-2"],
        created_at=day + timedelta(hours=1, minutes=2),
    )
    a3 = Alert(
        alert_id="rep-alert-3",
        rule_id="SD-RULE-003",
        title="Suspicious PowerShell Execution",
        description="Encoded PowerShell on ws-fin-04",
        severity="medium",
        status="open",
        hostname="ws-fin-04",
        username="alice",
        source_ip=None,
        first_seen=day + timedelta(hours=2),
        last_seen=day + timedelta(hours=2),
        event_count=2,
        evidence_event_ids=["ev-3"],
        created_at=day + timedelta(hours=2),
    )

    c1 = Case(
        case_id="rep-case-1",
        alert_id="rep-alert-1",
        latest_run_id=None,
        title=a1.title,
        status="CLOSED",
        severity="high",
        verdict="false_positive",
        summary="Authorized penetration test scan.",
        confidence=0.80,
        ai_verdict="suspicious",
        ai_severity="high",
        ai_confidence=0.80,
        ai_summary="AI flagged SSH brute force.",
        analyst_verdict="false_positive",
        decision_status="overridden",
        decision_actor="analyst.lee",
        decision_reason="Authorized pen test",
        decided_at=day + timedelta(minutes=20),
        closed_at=day + timedelta(minutes=25),
        closed_by="analyst.lee",
        closure_reason="Authorized administrative activity",
        closing_notes="Verified authorized test window.",
        confirmed_evidence=[
            {
                "finding": "SSH brute force sequence",
                "explanation": "6 failed attempts then login.",
                "evidence": [{"event_id": "ev-1", "source": "events", "relevant_field": "raw_event"}],
                "confidence": 0.85,
            }
        ],
        inferences=[],
        unknowns=[],
        recommendations=["Maintain SSH allowlist on app-srv-01."],
        evidence_event_ids=["ev-1"],
        created_at=day + timedelta(minutes=5),
        updated_at=day + timedelta(minutes=25),
        latest_activity_at=day + timedelta(minutes=25),
    )
    c2 = Case(
        case_id="rep-case-2",
        alert_id="rep-alert-2",
        latest_run_id=None,
        title=a2.title,
        status="ESCALATED",
        severity="critical",
        verdict="true_positive",
        summary="Unauthorized account added to Administrators.",
        confidence=0.92,
        ai_verdict="suspicious",
        ai_severity="critical",
        ai_confidence=0.92,
        ai_summary="AI flagged new admin creation.",
        analyst_verdict="true_positive",
        decision_status="overridden",
        decision_actor="analyst.lee",
        decision_reason="Confirmed unauthorized persistence.",
        decided_at=day + timedelta(hours=1, minutes=10),
        confirmed_evidence=[],
        inferences=[],
        unknowns=[],
        recommendations=["Disable temp_admin and isolate win-dc-01."],
        evidence_event_ids=["ev-2"],
        created_at=day + timedelta(hours=1, minutes=5),
        updated_at=day + timedelta(hours=1, minutes=10),
        latest_activity_at=day + timedelta(hours=1, minutes=10),
    )
    c3 = Case(
        case_id="rep-case-3",
        alert_id="rep-alert-3",
        latest_run_id=None,
        title=a3.title,
        status="UNTRIAGED",
        severity="medium",
        verdict="unknown",
        summary="AI fallback to UNTRIAGED.",
        confidence=None,
        ai_verdict=None,
        analyst_verdict=None,
        decision_status="pending_review",
        confirmed_evidence=[],
        inferences=[],
        unknowns=[],
        recommendations=["Manually inspect ws-fin-04 PowerShell command line."],
        evidence_event_ids=["ev-3"],
        created_at=day + timedelta(hours=2, minutes=1),
        updated_at=day + timedelta(hours=2, minutes=1),
        latest_activity_at=day + timedelta(hours=2, minutes=1),
    )

    db.add_all([a1, a2, a3, c1, c2, c3])
    db.commit()


def test_daily_report_json_html_and_pdf_generation(report_client) -> None:
    client, db = report_client
    _seed_report_data(db)

    json_resp = client.get("/api/v1/reports/daily?date=2026-12-09")
    assert json_resp.status_code == 200
    body = json_resp.json()

    assert body["report_date"] == "2026-12-09"
    assert body["total_alerts"] == 3
    assert body["alerts_by_severity"] == {"high": 1, "critical": 1, "medium": 1}
    assert body["cases_opened"] == 3
    assert body["cases_closed"] == 1
    assert body["confirmed_suspicious_cases"] == 1
    assert body["false_positive_cases"] == 1
    assert body["untriaged_cases"] == 1
    assert body["ai_assessed_suspicious"] == 2
    assert body["ai_assessed_false_positive"] == 0
    assert body["affected_hosts"] == ["app-srv-01", "win-dc-01", "ws-fin-04"]
    assert len(body["important_incidents"]) == 3
    assert "2026-12-09" in body["available_dates"]

    html_resp = client.get("/api/v1/reports/daily.html?date=2026-12-09&download=1")
    assert html_resp.status_code == 200
    assert "text/html" in html_resp.headers["content-type"]
    assert "attachment;" in html_resp.headers.get("content-disposition", "")
    assert "SentinelDesk Daily Security Incident Report" in html_resp.text
    assert "win-dc-01" in html_resp.text
    assert "Analyst-Confirmed Suspicious" in html_resp.text

    pdf_resp = client.get("/api/v1/reports/daily.pdf?date=2026-12-09")
    assert pdf_resp.status_code == 200
    assert pdf_resp.headers["content-type"] == "application/pdf"
    assert "sentineldesk-daily-report-2026-12-09.pdf" in pdf_resp.headers.get(
        "content-disposition", ""
    )
    pdf_bytes = pdf_resp.content
    assert pdf_bytes.startswith(b"%PDF-1.4")
    assert pdf_bytes.rstrip().endswith(b"%%EOF")
    assert b"SentinelDesk Daily Security Incident Report" in pdf_bytes
    assert b"win-dc-01" in pdf_bytes


def test_empty_date_report_handling_and_invalid_date_422(report_client) -> None:
    client, db = report_client
    _seed_report_data(db)

    # Empty date with zero alerts/cases must return clean zero counts without fabricating findings.
    empty_json = client.get("/api/v1/reports/daily?date=2025-01-15")
    assert empty_json.status_code == 200
    body = empty_json.json()
    assert body["report_date"] == "2025-01-15"
    assert body["total_alerts"] == 0
    assert body["cases_opened"] == 0
    assert body["cases_closed"] == 0
    assert body["confirmed_suspicious_cases"] == 0
    assert body["false_positive_cases"] == 0
    assert body["untriaged_cases"] == 0
    assert body["affected_hosts"] == []
    assert body["important_incidents"] == []
    assert "No security alerts or case activity recorded" in body["key_findings"][0]

    empty_html = client.get("/api/v1/reports/daily.html?date=2025-01-15")
    assert empty_html.status_code == 200
    assert "No incidents or alerts recorded" in empty_html.text

    empty_pdf = client.get("/api/v1/reports/daily.pdf?date=2025-01-15")
    assert empty_pdf.status_code == 200
    assert empty_pdf.content.startswith(b"%PDF-1.4")
    assert b"No security incidents or alerts recorded" in empty_pdf.content

    # Invalid date format returns 422 validation error.
    bad_date = client.get("/api/v1/reports/daily?date=not-a-date")
    assert bad_date.status_code == 422
