"""Automated tests for SentinelDesk /api/v1 REST endpoints."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys

from fastapi.testclient import TestClient
import pytest
from sqlalchemy.orm import Session, sessionmaker

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.database import create_db_engine, get_db, init_db  # noqa: E402
from app.main import app  # noqa: E402
from app.models.alert import Alert  # noqa: E402
from app.models.event import Event  # noqa: E402
from tests._auth_helpers import login_test_analyst  # noqa: E402


@pytest.fixture()
def api_client_and_db(tmp_path: Path):
    """Provide a FastAPI TestClient wired to an isolated temporary SQLite DB."""
    db_file = tmp_path / "test_api.db"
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


def _seed_sample_alerts(db: Session) -> tuple[list[Event], list[Alert]]:
    t0 = datetime(2026, 12, 1, 8, 12, 0, tzinfo=timezone.utc)
    e1 = Event(
        event_id="evt-ssh-1",
        timestamp=t0,
        source_type="linux",
        source_file="linux_auth.log",
        source_line_number=10,
        source_event_id=None,
        hostname="bastion-01",
        event_category="authentication",
        action="login_failure",
        username="ops_admin",
        source_ip="192.168.100.44",
        process_name="sshd",
        process_id="22100",
        event_severity="low",
        raw_event="2026-12-01T08:12:00Z bastion-01 sshd[22100]: Failed password for ops_admin",
        additional_fields={},
    )
    e2 = Event(
        event_id="evt-ssh-2",
        timestamp=t0 + timedelta(minutes=2),
        source_type="linux",
        source_file="linux_auth.log",
        source_line_number=15,
        source_event_id=None,
        hostname="bastion-01",
        event_category="authentication",
        action="login_success",
        username="ops_admin",
        source_ip="192.168.100.44",
        process_name="sshd",
        process_id="22105",
        event_severity="informational",
        raw_event="2026-12-01T08:14:00Z bastion-01 sshd[22105]: Accepted password for ops_admin",
        additional_fields={},
    )
    e3 = Event(
        event_id="evt-win-admin-1",
        timestamp=t0 + timedelta(hours=3),
        source_type="windows",
        source_file="windows_security.jsonl",
        source_line_number=400,
        source_event_id=4720,
        hostname="WIN-DC-01",
        event_category="account_management",
        action="user_created",
        username="temp_maint01",
        event_severity="informational",
        raw_event='{"EventID":4720,"TargetUserName":"temp_maint01"}',
        additional_fields={"subject_user_name": "svc_deploy"},
    )
    e4 = Event(
        event_id="evt-win-ps-1",
        timestamp=t0 + timedelta(hours=7),
        source_type="windows",
        source_file="windows_security.jsonl",
        source_line_number=900,
        source_event_id=4688,
        hostname="WS-FIN-014",
        event_category="process",
        action="process_created",
        username="alice.morgan",
        process_name="powershell.exe",
        process_id="7844",
        parent_process_id="4112",
        command_line="powershell.exe -EncodedCommand AAAA",
        event_severity="informational",
        raw_event='{"EventID":4688,"NewProcessName":"powershell.exe"}',
        additional_fields={},
    )

    a1 = Alert(
        alert_id="alert-001",
        rule_id="SD-RULE-001",
        title="SSH Brute Force Followed by Successful Login",
        description="Brute force SSH alert",
        severity="high",
        status="open",
        hostname="bastion-01",
        username="ops_admin",
        source_ip="192.168.100.44",
        first_seen=t0,
        last_seen=t0 + timedelta(minutes=2),
        event_count=2,
        evidence_event_ids=["evt-ssh-2", "evt-ssh-1"],
    )
    a2 = Alert(
        alert_id="alert-002",
        rule_id="SD-RULE-002",
        title="New Account Added to Local Administrators",
        description="Admin escalation alert",
        severity="medium",
        status="triaged",
        hostname="WIN-DC-01",
        username="temp_maint01",
        source_ip=None,
        first_seen=t0 + timedelta(hours=3),
        last_seen=t0 + timedelta(hours=3, minutes=1),
        event_count=1,
        evidence_event_ids=["evt-win-admin-1"],
    )
    a3 = Alert(
        alert_id="alert-003",
        rule_id="SD-RULE-003",
        title="Suspicious PowerShell Execution",
        description="Encoded PowerShell alert",
        severity="high",
        status="closed",
        hostname="WS-FIN-014",
        username="alice.morgan",
        source_ip=None,
        first_seen=t0 + timedelta(hours=7),
        last_seen=t0 + timedelta(hours=7, seconds=22),
        event_count=1,
        evidence_event_ids=["evt-win-ps-1"],
    )

    db.add_all([e1, e2, e3, e4, a1, a2, a3])
    db.commit()
    return [e1, e2, e3, e4], [a1, a2, a3]


def test_list_alerts_pagination_filtering_search_and_ordering(api_client_and_db) -> None:
    """GET /api/v1/alerts should paginate, filter, search, and sort newest first."""
    client, db = api_client_and_db
    _seed_sample_alerts(db)

    # Newest first + pagination
    page1 = client.get("/api/v1/alerts?page=1&page_size=2")
    assert page1.status_code == 200
    body1 = page1.json()
    assert body1["total"] == 3
    assert body1["page"] == 1
    assert body1["page_size"] == 2
    assert body1["total_pages"] == 2
    assert [item["alert_id"] for item in body1["items"]] == ["alert-003", "alert-002"]

    page2 = client.get("/api/v1/alerts?page=2&page_size=2")
    assert page2.status_code == 200
    assert [item["alert_id"] for item in page2.json()["items"]] == ["alert-001"]

    # Filters
    assert client.get("/api/v1/alerts?severity=medium").json()["total"] == 1
    assert client.get("/api/v1/alerts?status=triaged").json()["items"][0]["alert_id"] == "alert-002"
    assert client.get("/api/v1/alerts?rule_id=SD-RULE-001").json()["items"][0]["alert_id"] == "alert-001"
    assert client.get("/api/v1/alerts?hostname=WIN-DC-01").json()["items"][0]["alert_id"] == "alert-002"
    assert client.get("/api/v1/alerts?username=alice.morgan").json()["items"][0]["alert_id"] == "alert-003"

    # Search across title, host, user, and source_ip
    assert client.get("/api/v1/alerts?search=192.168.100.44").json()["items"][0]["alert_id"] == "alert-001"
    assert client.get("/api/v1/alerts?search=PowerShell").json()["items"][0]["alert_id"] == "alert-003"
    assert client.get("/api/v1/alerts?search=nonexistent").json()["total"] == 0


def test_get_alert_detail_and_404(api_client_and_db) -> None:
    """GET /api/v1/alerts/{alert_id} should return detail + rule_metadata or 404."""
    client, db = api_client_and_db
    _seed_sample_alerts(db)

    resp = client.get("/api/v1/alerts/alert-001")
    assert resp.status_code == 200
    body = resp.json()
    assert body["alert_id"] == "alert-001"
    assert body["rule_id"] == "SD-RULE-001"
    assert body["rule_metadata"]["rule_id"] == "SD-RULE-001"
    assert body["evidence_event_ids"] == ["evt-ssh-2", "evt-ssh-1"]

    missing = client.get("/api/v1/alerts/does-not-exist")
    assert missing.status_code == 404
    assert "not found" in missing.json()["detail"].lower()


def test_get_alert_evidence_chronological_and_integrity(api_client_and_db) -> None:
    """GET /api/v1/alerts/{alert_id}/evidence should return chronological events."""
    client, db = api_client_and_db
    _seed_sample_alerts(db)

    resp = client.get("/api/v1/alerts/alert-001/evidence")
    assert resp.status_code == 200
    body = resp.json()
    assert body["alert_id"] == "alert-001"
    assert body["total_evidence"] == 2
    # Must be chronological (evt-ssh-1 before evt-ssh-2) despite unsorted evidence_event_ids
    assert [e["event_id"] for e in body["events"]] == ["evt-ssh-1", "evt-ssh-2"]
    assert body["events"][0]["source_file"] == "linux_auth.log"
    assert body["events"][0]["source_line_number"] == 10
    assert body["events"][0]["raw_event"].startswith("2026-12-01T08:12:00Z")

    assert client.get("/api/v1/alerts/unknown-id/evidence").status_code == 404

    # Corrupt reference check: alert pointing to missing event must raise 500 rather than fake data
    broken_alert = Alert(
        alert_id="alert-broken",
        rule_id="SD-RULE-001",
        title="Broken",
        description="Broken",
        severity="high",
        status="open",
        hostname="bastion-01",
        username="ops_admin",
        source_ip="10.0.0.1",
        first_seen=datetime(2026, 12, 1, 8, 0, tzinfo=timezone.utc),
        last_seen=datetime(2026, 12, 1, 8, 5, tzinfo=timezone.utc),
        event_count=1,
        evidence_event_ids=["missing-event-id"],
    )
    db.add(broken_alert)
    db.commit()
    assert client.get("/api/v1/alerts/alert-broken/evidence").status_code == 500


def test_dashboard_stats_real_database_counts(api_client_and_db) -> None:
    """GET /api/v1/dashboard/stats should reflect exact SQLite counts dynamically."""
    client, db = api_client_and_db

    empty = client.get("/api/v1/dashboard/stats")
    assert empty.status_code == 200
    assert empty.json() == {
        "total_events": 0,
        "total_alerts": 0,
        "open_alerts": 0,
        "triaged_alerts": 0,
        "closed_alerts": 0,
        "alerts_by_severity": {},
        "alerts_by_rule": {},
    }

    _seed_sample_alerts(db)
    populated = client.get("/api/v1/dashboard/stats")
    assert populated.status_code == 200
    assert populated.json() == {
        "total_events": 4,
        "total_alerts": 3,
        "open_alerts": 1,
        "triaged_alerts": 1,
        "closed_alerts": 1,
        "alerts_by_severity": {"high": 2, "medium": 1},
        "alerts_by_rule": {
            "SD-RULE-001": 1,
            "SD-RULE-002": 1,
            "SD-RULE-003": 1,
        },
    }


def test_api_v1_health_endpoint(api_client_and_db) -> None:
    """GET /api/v1/health should verify database connectivity."""
    client, _ = api_client_and_db
    resp = client.get("/api/v1/health")
    assert resp.status_code == 200
    assert resp.json() == {
        "status": "ok",
        "service": "SentinelDesk",
        "version": "0.1.0",
        "database": "connected",
    }
