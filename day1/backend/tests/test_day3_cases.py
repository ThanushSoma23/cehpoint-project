"""Automated Day 3 tests for SOC case management, evidence linking, comments, timeline, closure, and overrides."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.database import create_db_engine, init_db, get_db  # noqa: E402
from app.main import app  # noqa: E402
from app.models.agent_run import AgentRun  # noqa: E402
from app.models.alert import Alert  # noqa: E402
from app.models.audit_log import AuditLog  # noqa: E402
from app.models.case import Case  # noqa: E402
from app.models.event import Event  # noqa: E402
from tests._auth_helpers import login_test_analyst  # noqa: E402


@pytest.fixture()
def day3_client(tmp_path: Path):
    """Provide an isolated SQLite DB and FastAPI TestClient for Day 3 tests."""
    db_file = tmp_path / "test_day3.db"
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
                yield client, db, test_engine
    finally:
        app.dependency_overrides.clear()
        test_engine.dispose()


def _seed_alert_and_events(db, *, alert_id: str = "alert-d3-1") -> Alert:
    t0 = datetime(2026, 12, 9, 9, 0, 0, tzinfo=timezone.utc)
    e1 = Event(
        event_id=f"evt-{alert_id}-1",
        timestamp=t0,
        source_type="linux",
        source_file="linux_auth.log",
        source_line_number=42,
        source_event_id=None,
        hostname="web-01",
        event_category="authentication",
        action="login_failure",
        username="deploy",
        source_ip="203.0.113.50",
        process_name="sshd",
        process_id="4401",
        event_severity="low",
        raw_event="2026-12-09T09:00:00Z web-01 sshd[4401]: Failed password for deploy from 203.0.113.50",
        additional_fields={"port": 51234},
    )
    e2 = Event(
        event_id=f"evt-{alert_id}-2",
        timestamp=t0 + timedelta(minutes=1),
        source_type="linux",
        source_file="linux_auth.log",
        source_line_number=48,
        source_event_id=None,
        hostname="web-01",
        event_category="authentication",
        action="login_success",
        username="deploy",
        source_ip="203.0.113.50",
        process_name="sshd",
        process_id="4412",
        event_severity="medium",
        raw_event="2026-12-09T09:01:00Z web-01 sshd[4412]: Accepted password for deploy from 203.0.113.50",
        additional_fields={},
    )
    alert = Alert(
        alert_id=alert_id,
        rule_id="SD-RULE-001",
        title="SSH Brute Force Followed by Login",
        description="Multiple failed SSH logins followed by success for deploy on web-01",
        severity="high",
        status="open",
        hostname="web-01",
        username="deploy",
        source_ip="203.0.113.50",
        first_seen=t0,
        last_seen=t0 + timedelta(minutes=1),
        event_count=2,
        evidence_event_ids=[e1.event_id, e2.event_id],
        created_at=t0 + timedelta(minutes=1),
    )
    db.add_all([e1, e2, alert])
    db.commit()
    return alert


def _seed_ai_triaged_case(db, alert: Alert) -> Case:
    now = datetime(2026, 12, 9, 9, 5, 0, tzinfo=timezone.utc)
    run_id = f"run-{alert.alert_id}"
    case_id = f"case-{alert.alert_id}"
    case_row = Case(
        case_id=case_id,
        alert_id=alert.alert_id,
        latest_run_id=run_id,
        title=alert.title,
        status="TRIAGED",
        severity="high",
        verdict="suspicious",
        summary="AI detected failed SSH attempts followed by accepted password.",
        confidence=0.84,
        ai_verdict="suspicious",
        ai_severity="high",
        ai_confidence=0.84,
        ai_summary="AI detected failed SSH attempts followed by accepted password.",
        analyst_verdict=None,
        decision_status="pending_review",
        confirmed_evidence=[
            {
                "finding": "SSH brute force followed by login",
                "explanation": "Failed login followed by accepted login from 203.0.113.50.",
                "evidence": [
                    {
                        "event_id": alert.evidence_event_ids[0],
                        "source": "events",
                        "relevant_field": "raw_event",
                    }
                ],
                "confidence": 0.88,
            }
        ],
        inferences=["External IP may have guessed credentials."],
        unknowns=["Whether deploy login was an authorized deployment."],
        recommendations=["Verify login with deploy owner and rotate SSH credentials."],
        evidence_event_ids=list(alert.evidence_event_ids),
        created_at=now,
        updated_at=now,
        latest_activity_at=now,
    )
    run_row = AgentRun(
        run_id=run_id,
        alert_id=alert.alert_id,
        case_id=case_id,
        status="completed",
        model_name="qwen2.5:1.5b",
        started_at=now - timedelta(seconds=15),
        completed_at=now,
        duration_ms=15000.0,
        max_tool_calls=6,
        tool_calls_used=1,
        input_prompt="Investigate alert",
        model_responses=[{"step": 1}],
        final_result={"verdict": "suspicious", "severity": "high", "confidence": 0.84},
        evidence_event_ids=list(alert.evidence_event_ids),
    )
    audit_run = AuditLog(
        audit_id=f"audit-run-{alert.alert_id}",
        entity_type="agent_run",
        entity_id=run_id,
        action="investigation_completed",
        actor="sentineldesk-agent",
        details={"alert_id": alert.alert_id, "case_id": case_id, "tool_calls_used": 1},
        created_at=now,
    )
    audit_case = AuditLog(
        audit_id=f"audit-case-{alert.alert_id}",
        entity_type="case",
        entity_id=case_id,
        action="case_created",
        actor="sentineldesk-agent",
        details={"alert_id": alert.alert_id, "status": "TRIAGED", "verdict": "suspicious"},
        created_at=now,
    )
    db.add(case_row)
    db.flush()
    db.add_all([run_row, audit_run, audit_case])
    db.commit()
    return case_row


def test_case_creation_alert_linking_and_duplicate_prevention(day3_client) -> None:
    client, db, _ = day3_client
    alert = _seed_alert_and_events(db)

    create_resp = client.post(
        "/api/v1/cases",
        json={
            "alert_id": alert.alert_id,
            "assigned_analyst": "analyst.alex",
            "status": "OPEN",
            "notes": "Opened case from queue for manual triage.",
            "actor": "analyst.alex",
        },
    )
    assert create_resp.status_code == 201
    body = create_resp.json()
    assert body["alert_id"] == alert.alert_id
    assert body["status"] == "OPEN"
    assert body["assigned_analyst"] == "analyst.alex"
    assert body["evidence_event_ids"] == alert.evidence_event_ids
    assert body["decision_status"] == "pending_review"
    assert body["analyst_verdict"] is None
    assert len(body["comments"]) == 1
    assert body["comments"][0]["content"] == "Opened case from queue for manual triage."

    # Duplicate creation for the same alert must be prevented (409 Conflict).
    dup_resp = client.post(
        "/api/v1/cases",
        json={"alert_id": alert.alert_id, "actor": "analyst.alex"},
    )
    assert dup_resp.status_code == 409
    assert body["case_id"] in dup_resp.json()["detail"]

    # Missing alert returns 404.
    missing_resp = client.post(
        "/api/v1/cases",
        json={"alert_id": "non-existent-alert"},
    )
    assert missing_resp.status_code == 404


def test_status_transitions_verdict_acceptance_and_override_validation(day3_client) -> None:
    client, db, _ = day3_client
    alert = _seed_alert_and_events(db, alert_id="alert-d3-2")
    case_row = _seed_ai_triaged_case(db, alert)

    # 1. Invalid override without justification must be rejected (422).
    bad_override = client.patch(
        f"/api/v1/cases/{case_row.case_id}",
        json={"verdict": "false_positive", "reason": "   ", "actor": "analyst.maya"},
    )
    assert bad_override.status_code == 422

    # 2. Invalid status must be rejected (422).
    bad_status = client.patch(
        f"/api/v1/cases/{case_row.case_id}",
        json={"status": "BOGUS_STATE", "reason": "Test", "actor": "analyst.maya"},
    )
    assert bad_status.status_code == 422

    # 3. Accept AI verdict without overwriting AI assessment.
    accept_resp = client.patch(
        f"/api/v1/cases/{case_row.case_id}",
        json={
            "decision_action": "accept_ai",
            "status": "INVESTIGATING",
            "actor": "analyst.maya",
        },
    )
    assert accept_resp.status_code == 200
    acc = accept_resp.json()
    assert acc["decision_status"] == "accepted"
    assert acc["analyst_verdict"] == "suspicious"
    assert acc["ai_verdict"] == "suspicious"
    assert acc["status"] == "INVESTIGATING"

    # 4. Override AI verdict with justification — AI verdict/summary remain preserved.
    override_resp = client.patch(
        f"/api/v1/cases/{case_row.case_id}",
        json={
            "verdict": "false_positive",
            "status": "ESCALATED",
            "reason": "Verified deploy maintenance ticket CHG-4410, escalating for key audit.",
            "actor": "analyst.maya",
        },
    )
    assert override_resp.status_code == 200
    ov = override_resp.json()
    assert ov["verdict"] == "false_positive"
    assert ov["analyst_verdict"] == "false_positive"
    assert ov["decision_status"] == "overridden"
    assert ov["ai_verdict"] == "suspicious"
    assert ov["ai_summary"] == "AI detected failed SSH attempts followed by accepted password."
    assert ov["status"] == "ESCALATED"
    assert ov["evidence_event_ids"] == alert.evidence_event_ids


def test_comments_closure_reopening_and_timeline_ordering(day3_client) -> None:
    client, db, _ = day3_client
    alert = _seed_alert_and_events(db, alert_id="alert-d3-3")
    case_row = _seed_ai_triaged_case(db, alert)

    # Add two comments.
    c1 = client.post(
        f"/api/v1/cases/{case_row.case_id}/comments",
        json={"author": "analyst.sam", "content": "Checked VPN logs for deploy user."},
    )
    assert c1.status_code == 201
    c2 = client.post(
        f"/api/v1/cases/{case_row.case_id}/comments",
        json={"author": "analyst.sam", "content": "Confirmed change window ticket CHG-109."},
    )
    assert c2.status_code == 201

    comments_list = client.get(f"/api/v1/cases/{case_row.case_id}/comments").json()
    assert len(comments_list) == 2
    assert comments_list[0]["content"] == "Checked VPN logs for deploy user."
    assert comments_list[1]["content"] == "Confirmed change window ticket CHG-109."

    # Close without reason or notes fails validation (422).
    bad_close = client.post(
        f"/api/v1/cases/{case_row.case_id}/close",
        json={"closure_reason": " ", "final_verdict": "false_positive", "closing_notes": "Done"},
    )
    assert bad_close.status_code == 422

    # Valid closure.
    close_resp = client.post(
        f"/api/v1/cases/{case_row.case_id}/close",
        json={
            "closure_reason": "Authorized administrative activity",
            "final_verdict": "false_positive",
            "closing_notes": "Verified scheduled deployment by deploy user.",
            "actor": "analyst.sam",
        },
    )
    assert close_resp.status_code == 200
    closed_body = close_resp.json()
    assert closed_body["status"] == "CLOSED"
    assert closed_body["closure_reason"] == "Authorized administrative activity"
    assert closed_body["analyst_verdict"] == "false_positive"
    assert closed_body["ai_verdict"] == "suspicious"
    assert closed_body["closed_at"] is not None

    # Direct modification of a CLOSED case without reopening must be rejected (400).
    blocked_patch = client.patch(
        f"/api/v1/cases/{case_row.case_id}",
        json={"status": "OPEN", "reason": "Trying to bypass reopen", "actor": "analyst.sam"},
    )
    assert blocked_patch.status_code == 400

    # Reopen closed case -> preserves closure_history and logs audit record.
    login_test_analyst(client, db, username="lead.priya")
    reopen_resp = client.post(
        f"/api/v1/cases/{case_row.case_id}/reopen",
        json={
            "reason": "New follow-up alert activity observed on web-01.",
            "target_status": "INVESTIGATING",
            "actor": "lead.priya",
        },
    )
    assert reopen_resp.status_code == 200
    reopened = reopen_resp.json()
    assert reopened["status"] == "INVESTIGATING"
    assert reopened["closed_at"] is None
    assert len(reopened["closure_history"]) == 1
    assert reopened["closure_history"][0]["closure_reason"] == "Authorized administrative activity"
    assert reopened["closure_history"][0]["final_verdict"] == "false_positive"
    assert reopened["closure_history"][0]["reopened_by"] == "lead.priya"

    # Timeline ordering & DB audit persistence.
    tl_resp = client.get(f"/api/v1/cases/{case_row.case_id}/timeline")
    assert tl_resp.status_code == 200
    tl = tl_resp.json()
    timestamps = [entry["timestamp"] for entry in tl["entries"]]
    assert timestamps == sorted(timestamps)
    event_types = [entry["event_type"] for entry in tl["entries"]]
    assert "ai_investigation_started" in event_types
    assert "ai_verdict" in event_types
    assert "comment_added" in event_types
    assert "case_closed" in event_types
    assert "case_reopened" in event_types

    # Verify AuditLog rows persisted in SQLite.
    audits = db.scalars(
        select(AuditLog).where(AuditLog.entity_id == case_row.case_id)
    ).all()
    actions = {a.action for a in audits}
    assert {"case_created", "comment_added", "case_closed", "case_reopened"} <= actions


def test_evidence_retrieval_single_event_lookup_and_api_errors(day3_client) -> None:
    client, db, _ = day3_client
    alert = _seed_alert_and_events(db, alert_id="alert-d3-4")
    case_row = _seed_ai_triaged_case(db, alert)

    ev_resp = client.get(f"/api/v1/cases/{case_row.case_id}/evidence")
    assert ev_resp.status_code == 200
    ev_body = ev_resp.json()
    assert ev_body["total_evidence"] == 2
    assert alert.evidence_event_ids[0] in ev_body["ai_importance_by_event"]
    assert (
        ev_body["ai_importance_by_event"][alert.evidence_event_ids[0]][0]["finding"]
        == "SSH brute force followed by login"
    )

    # Single event lookup.
    single_resp = client.get(f"/api/v1/events/{alert.evidence_event_ids[0]}")
    assert single_resp.status_code == 200
    assert single_resp.json()["source_line_number"] == 42
    assert single_resp.json()["source_file"] == "linux_auth.log"

    # 404 error handling for missing resources.
    assert client.get("/api/v1/events/missing-evt").status_code == 404
    assert client.get("/api/v1/cases/missing-case").status_code == 404
    assert client.get("/api/v1/cases/missing-case/timeline").status_code == 404
    assert client.get("/api/v1/cases/missing-case/comments").status_code == 404
    assert (
        client.post(
            "/api/v1/cases/missing-case/close",
            json={
                "closure_reason": "False positive",
                "final_verdict": "false_positive",
                "closing_notes": "N/A",
            },
        ).status_code
        == 404
    )


def test_sqlite_migration_upgrades_existing_day2_database(tmp_path: Path) -> None:
    """Verify init_db() safely migrates a pre-Day-3 SQLite cases table without data loss."""
    legacy_db = tmp_path / "legacy_day2.db"
    engine = create_db_engine(f"sqlite:///{legacy_db.as_posix()}")
    with engine.begin() as conn:
        conn.exec_driver_sql(
            """
            CREATE TABLE alerts (
                alert_id VARCHAR(64) PRIMARY KEY,
                rule_id VARCHAR(64) NOT NULL,
                title VARCHAR(255) NOT NULL,
                description TEXT NOT NULL,
                severity VARCHAR(32) NOT NULL,
                status VARCHAR(32) NOT NULL,
                hostname VARCHAR(255) NOT NULL,
                username VARCHAR(255),
                source_ip VARCHAR(64),
                first_seen DATETIME NOT NULL,
                last_seen DATETIME NOT NULL,
                event_count INTEGER NOT NULL,
                evidence_event_ids JSON NOT NULL,
                created_at DATETIME NOT NULL
            )
            """
        )
        conn.exec_driver_sql(
            """
            CREATE TABLE cases (
                case_id VARCHAR(64) PRIMARY KEY,
                alert_id VARCHAR(64) NOT NULL,
                latest_run_id VARCHAR(64),
                title VARCHAR(255) NOT NULL,
                status VARCHAR(32) NOT NULL,
                severity VARCHAR(32) NOT NULL,
                verdict VARCHAR(32) NOT NULL,
                summary TEXT NOT NULL,
                confidence FLOAT,
                confirmed_evidence JSON NOT NULL,
                inferences JSON NOT NULL,
                unknowns JSON NOT NULL,
                recommendations JSON NOT NULL,
                evidence_event_ids JSON NOT NULL,
                failure_reason TEXT,
                created_at DATETIME NOT NULL,
                updated_at DATETIME NOT NULL
            )
            """
        )
        conn.exec_driver_sql(
            """
            INSERT INTO alerts VALUES (
                'al-1', 'SD-RULE-001', 'Legacy Alert', 'Desc', 'high', 'triaged',
                'host-1', 'root', '1.2.3.4', '2026-12-01 00:00:00', '2026-12-01 00:05:00',
                3, '["e1"]', '2026-12-01 00:05:00'
            )
            """
        )
        conn.exec_driver_sql(
            """
            INSERT INTO cases VALUES (
                'cs-1', 'al-1', 'run-1', 'Legacy Alert', 'TRIAGED', 'high', 'suspicious',
                'AI summary', 0.85, '[]', '[]', '[]', '[]', '["e1"]', NULL,
                '2026-12-01 00:06:00', '2026-12-01 00:06:00'
            )
            """
        )

    init_db(engine)

    with engine.connect() as conn:
        cols = {row[1] for row in conn.exec_driver_sql("PRAGMA table_info(cases)").fetchall()}
        assert {"ai_verdict", "analyst_verdict", "decision_status", "closure_history", "latest_activity_at"} <= cols
        row = conn.exec_driver_sql(
            "SELECT ai_verdict, decision_status FROM cases WHERE case_id='cs-1'"
        ).fetchone()
        assert row == ("suspicious", "pending_review")

    engine.dispose()
