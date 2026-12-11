"""Day 4 automated tests: parser edge cases, detection boundaries, agent safety, and auth/security."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import time
from typing import Any

from fastapi import Depends
from fastapi.testclient import TestClient
import httpx
from pydantic import ValidationError
import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import sessionmaker

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.agent.graph import SocTriageAgent  # noqa: E402
from app.agent.ollama_client import OllamaClient  # noqa: E402
from app.agent.tools.executor import ToolDefinition, ToolExecutor  # noqa: E402
from app.agent.tools.past_cases import run_search_past_cases  # noqa: E402
from app.agent.tools.process_tree import run_get_process_tree  # noqa: E402
from app.agent.tools.reputation import run_check_ip_reputation  # noqa: E402
from app.agent.tools.schemas import (  # noqa: E402
    CheckIpReputationInput,
    GetProcessTreeInput,
    SearchLogsInput,
    SearchPastCasesInput,
)
from app.agent.tools.search_logs import run_search_logs  # noqa: E402
from app.auth.security import create_analyst_account, require_admin  # noqa: E402
from app.config import Settings  # noqa: E402
from app.database import create_db_engine, get_db, init_db  # noqa: E402
from app.detection.engine import DetectionEngine, compute_deterministic_alert_id  # noqa: E402
from app.detection.rules import (  # noqa: E402
    NewAdminAccountRule,
    SshBruteForceSuccessRule,
    SuspiciousPowerShellRule,
)
from app.ingestion.exceptions import IngestionParseError  # noqa: E402
from app.ingestion.linux_parser import parse_linux_line  # noqa: E402
from app.ingestion.load_sample import load_sample_data  # noqa: E402
from app.ingestion.windows_parser import parse_windows_line  # noqa: E402
from app.main import app  # noqa: E402
from app.models.alert import Alert  # noqa: E402
from app.models.analyst import AnalystSession, AnalystUser  # noqa: E402
from app.models.audit_log import AuditLog  # noqa: E402
from app.models.case import Case  # noqa: E402
from app.models.event import Event  # noqa: E402


@pytest.fixture()
def sec_client_and_db(tmp_path: Path):
    """Provide an isolated DB and TestClient without pre-authenticated cookies."""
    db_file = tmp_path / "test_day4_security.db"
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
                yield client, db, test_engine
    finally:
        app.dependency_overrides.clear()
        test_engine.dispose()


# ---------------------------------------------------------------------------
# A. Parser Tests
# ---------------------------------------------------------------------------


def test_parser_linux_and_windows_preserves_raw_and_line_refs() -> None:
    linux_raw = "2026-12-01T08:12:43Z bastion-01 sshd[22100]: Failed password for invalid user ghost from 203.0.113.10 port 44123 ssh2"
    evt = parse_linux_line(linux_raw, line_number=3385, source_file="linux_auth.log")
    assert evt.action == "invalid_user_login_failure"
    assert evt.username == "ghost"
    assert evt.source_ip == "203.0.113.10"
    assert evt.source_file == "linux_auth.log"
    assert evt.source_line_number == 3385
    assert evt.raw_event == linux_raw

    win_raw = (
        '{"Timestamp":"2026-12-01T11:34:10Z","Computer":"WIN-DC-01","EventID":4720,'
        '"Channel":"Security","Provider":"Microsoft-Windows-Security-Auditing",'
        '"EventData":{"TargetUserName":"temp_maint01","SubjectUserName":"svc_deploy"}}'
    )
    win_evt = parse_windows_line(win_raw, line_number=4770, source_file="windows_security.jsonl")
    assert win_evt.action == "user_created"
    assert win_evt.source_event_id == 4720
    assert win_evt.hostname == "WIN-DC-01"
    assert win_evt.username == "temp_maint01"
    assert win_evt.source_file == "windows_security.jsonl"
    assert win_evt.source_line_number == 4770
    assert win_evt.raw_event == win_raw


@pytest.mark.parametrize(
    "bad_line",
    [
        "",
        "   \t  ",
        "not a syslog line at all",
        "not-a-timestamp bastion-01 sshd[123]: Accepted password for ops from 10.0.0.1 port 22 ssh2",
        "2026-12-01T08:12:43 bastion-01 sshd[123]: Accepted password for ops from 10.0.0.1 port 22 ssh2",
        "2026-12-01T08:12:43Z bastion-01 unknownproc[123]: arbitrary message",
    ],
)
def test_linux_parser_rejects_invalid_timestamps_and_unexpected_formats(bad_line: str) -> None:
    with pytest.raises(IngestionParseError):
        parse_linux_line(bad_line, line_number=1)


@pytest.mark.parametrize(
    "bad_json",
    [
        "{broken-json",
        "[1, 2, 3]",
        '"just a string"',
        '{"Timestamp":"2026-12-01T00:00:00Z","EventID":4624,"EventData":{"TargetUserName":"a"}}',
        '{"Timestamp":"invalid-ts","Computer":"DC1","EventID":4624,"EventData":{"TargetUserName":"a"}}',
        '{"Timestamp":"2026-12-01T00:00:00Z","Computer":"DC1","EventID":4624}',
        '{"Timestamp":"2026-12-01T00:00:00Z","Computer":"DC1","EventID":9999,"EventData":{}}',
        '{"Timestamp":"2026-12-01T00:00:00Z","Computer":"DC1","EventID":4732,"EventData":{"TargetUserName":"Administrators"}}',
        '{"Timestamp":"2026-12-01T00:00:00Z","Computer":"DC1","EventID":4688,"EventData":{"NewProcessName":"C:\\\\Windows\\\\cmd.exe"}}',
    ],
)
def test_windows_parser_rejects_malformed_json_missing_fields_and_bad_timestamps(bad_json: str) -> None:
    with pytest.raises(IngestionParseError):
        parse_windows_line(bad_json, line_number=1)


# ---------------------------------------------------------------------------
# B. Detection-Rule Boundary & Stability Tests
# ---------------------------------------------------------------------------


def _mk_ssh_event(idx: int, ts: datetime, action: str, ip: str = "198.51.100.77") -> Event:
    return Event(
        event_id=f"ssh-{idx}",
        timestamp=ts,
        source_type="linux",
        source_file="linux_auth.log",
        source_line_number=idx,
        source_event_id=None,
        hostname="bastion-01",
        event_category="authentication",
        action=action,
        username="ops_admin",
        source_ip=ip,
        process_name="sshd",
        process_id="1001",
        event_severity="low",
        raw_event=f"raw-{idx}",
        additional_fields={},
    )


def test_detection_rule001_boundary_and_idempotent_alert_ids(sec_client_and_db) -> None:
    _, db, _ = sec_client_and_db
    base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
    rule = SshBruteForceSuccessRule(failure_threshold=5, window_minutes=10)

    # Exactly 4 failures + success -> negative
    four_failures = [_mk_ssh_event(i, base + timedelta(minutes=i), "login_failure") for i in range(4)]
    success_early = _mk_ssh_event(5, base + timedelta(minutes=5), "login_success")
    assert rule.evaluate([*four_failures, success_early]) == []

    # 1 failure at t=0, 4 failures at t=5..8, success at t=10m01s -> 1st failure outside window -> negative
    outside_window = [
        _mk_ssh_event(1, base, "login_failure"),
        *[_mk_ssh_event(i, base + timedelta(minutes=4 + i), "login_failure") for i in range(2, 6)],
        _mk_ssh_event(6, base + timedelta(minutes=10, seconds=1), "login_success"),
    ]
    assert rule.evaluate(outside_window) == []

    # Exactly 5 failures inside 10m00s boundary -> positive
    exact_boundary = [
        _mk_ssh_event(10, base, "login_failure"),
        *[_mk_ssh_event(10 + i, base + timedelta(minutes=i), "invalid_user_login_failure") for i in range(1, 5)],
        _mk_ssh_event(15, base + timedelta(minutes=10), "login_success"),
    ]
    candidates = rule.evaluate(exact_boundary)
    assert len(candidates) == 1
    assert compute_deterministic_alert_id(candidates[0]) == compute_deterministic_alert_id(candidates[0])

    # Persist & verify duplicate alert prevention on repeated engine runs
    db.add_all(exact_boundary)
    db.commit()
    engine = DetectionEngine(rules=[rule])
    run1 = engine.run(db)
    run2 = engine.run(db)
    assert run1.alerts_persisted == 1
    assert run2.alerts_persisted == 0
    assert run2.duplicate_alerts_skipped == 1
    assert db.scalar(select(func.count()).select_from(Alert)) == 1


def test_detection_rule002_and_rule003_boundary_and_fp_regressions() -> None:
    t0 = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
    r2 = NewAdminAccountRule(window_minutes=10)
    ev_create = Event(
        event_id="w-4720",
        timestamp=t0,
        source_type="windows",
        source_file="windows_security.jsonl",
        source_line_number=1,
        source_event_id=4720,
        hostname="WIN-DC-01",
        event_category="account_management",
        action="user_created",
        username="temp_maint01",
        event_severity="informational",
        raw_event="{}",
        additional_fields={"subject_user_name": "svc_deploy"},
    )
    ev_add_exact = Event(
        event_id="w-4732-exact",
        timestamp=t0 + timedelta(minutes=10),
        source_type="windows",
        source_file="windows_security.jsonl",
        source_line_number=2,
        source_event_id=4732,
        hostname="WIN-DC-01",
        event_category="account_management",
        action="group_member_added",
        username="temp_maint01",
        event_severity="informational",
        raw_event="{}",
        additional_fields={"group_name": "Administrators", "subject_user_name": "svc_deploy"},
    )
    assert len(r2.evaluate([ev_create, ev_add_exact])) == 1

    ev_add_late = Event(
        event_id="w-4732-late",
        timestamp=t0 + timedelta(minutes=10, seconds=1),
        source_type="windows",
        source_file="windows_security.jsonl",
        source_line_number=3,
        source_event_id=4732,
        hostname="WIN-DC-01",
        event_category="account_management",
        action="group_member_added",
        username="temp_maint01",
        event_severity="informational",
        raw_event="{}",
        additional_fields={"group_name": "Administrators", "subject_user_name": "svc_deploy"},
    )
    assert r2.evaluate([ev_create, ev_add_late]) == []

    # SD-RULE-003: ordinary parent (WindowsTerminal.exe) must not trigger even with benign PS
    r3 = SuspiciousPowerShellRule()
    term = Event(
        event_id="p-term",
        timestamp=t0,
        source_type="windows",
        source_file="windows_security.jsonl",
        source_line_number=10,
        source_event_id=4688,
        hostname="WS-FIN-014",
        event_category="process",
        action="process_created",
        username="alice",
        process_name="WindowsTerminal.exe",
        process_id="100",
        parent_process_id="50",
        command_line="WindowsTerminal.exe",
        event_severity="informational",
        raw_event="{}",
        additional_fields={},
    )
    ps_benign = Event(
        event_id="p-ps-benign",
        timestamp=t0 + timedelta(seconds=2),
        source_type="windows",
        source_file="windows_security.jsonl",
        source_line_number=11,
        source_event_id=4688,
        hostname="WS-FIN-014",
        event_category="process",
        action="process_created",
        username="alice",
        process_name="powershell.exe",
        process_id="200",
        parent_process_id="100",
        command_line="powershell.exe -Command Get-Service",
        event_severity="informational",
        raw_event="{}",
        additional_fields={},
    )
    assert r3.evaluate([term, ps_benign]) == []


# ---------------------------------------------------------------------------
# C. Agent & Tool Tests
# ---------------------------------------------------------------------------


def test_tools_handle_unknown_ip_missing_parent_empty_cases_and_invalid_args(
    sec_client_and_db, tmp_path: Path
) -> None:
    _, db, _ = sec_client_and_db
    t0 = datetime(2026, 12, 1, 15, 20, 0, tzinfo=timezone.utc)
    child = Event(
        event_id="proc-child-only",
        timestamp=t0,
        source_type="windows",
        source_file="windows_security.jsonl",
        source_line_number=1,
        source_event_id=4688,
        hostname="WS-FIN-014",
        event_category="process",
        action="process_created",
        username="alice",
        process_name="powershell.exe",
        process_id="5001",
        parent_process_id="4999",
        command_line="powershell.exe -enc AAAA",
        event_severity="informational",
        raw_event='{"EventID":4688}',
        additional_fields={},
    )
    db.add(child)
    db.commit()

    # Unknown IP returns verdict='unknown' without fabricating intel
    rep = run_check_ip_reputation(
        CheckIpReputationInput(ip_address="203.0.113.200"),
        reputation_dir=tmp_path / "empty_rep",
    )
    assert rep.verdict == "unknown"

    # Missing parent recorded explicitly in missing_parents
    tree = run_get_process_tree(db, GetProcessTreeInput(event_ids=["proc-child-only"]))
    assert len(tree.nodes) == 1
    assert len(tree.missing_parents) == 1
    assert tree.missing_parents[0].missing_parent_process_id == "4999"

    # Past-case search handles empty DB cleanly
    past = run_search_past_cases(db, SearchPastCasesInput(username="nobody"))
    assert past.total_matches == 0
    assert past.cases == []

    # Search logs returns real persisted evidence
    found = run_search_logs(db, SearchLogsInput(hostname="WS-FIN-014"))
    assert found.matched_count == 1
    assert found.events[0].event_id == "proc-child-only"

    # Invalid arguments rejected by Pydantic schemas
    with pytest.raises(ValidationError):
        SearchLogsInput(source_ip="WS-FIN-014")
    with pytest.raises(ValidationError):
        CheckIpReputationInput(ip_address="not-an-ip", extra_arg=1)  # type: ignore[call-arg]

    # Timeout and call limit enforced by ToolExecutor
    def _slow_handler(_db, _params):
        time.sleep(0.3)
        return CheckIpReputationInput(ip_address="127.0.0.1")

    slow_registry = {
        "slow_tool": ToolDefinition(
            name="slow_tool",
            description="slow",
            input_model=CheckIpReputationInput,
            requires_db=False,
            handler=_slow_handler,  # type: ignore[arg-type]
        )
    }
    executor = ToolExecutor(db, max_calls=1, timeout_seconds=0.05, registry=slow_registry)
    rec1 = executor.execute("slow_tool", {"ip_address": "127.0.0.1"})
    rec2 = executor.execute("slow_tool", {"ip_address": "127.0.0.1"})
    assert rec1.status == "timeout"
    assert rec2.status == "rejected"


@pytest.mark.anyio
async def test_agent_no_model_malformed_and_fabricated_evidence_fallbacks(
    sec_client_and_db,
) -> None:
    _, db, _ = sec_client_and_db
    t0 = datetime(2026, 12, 1, 8, 12, 0, tzinfo=timezone.utc)
    evt = Event(
        event_id="evt-real-1",
        timestamp=t0,
        source_type="linux",
        source_file="linux_auth.log",
        source_line_number=1,
        source_event_id=None,
        hostname="bastion-01",
        event_category="authentication",
        action="login_failure",
        username="ops_admin",
        source_ip="192.168.100.44",
        process_name="sshd",
        process_id="100",
        event_severity="low",
        raw_event="raw",
        additional_fields={},
    )
    alert = Alert(
        alert_id="al-d4-1",
        rule_id="SD-RULE-001",
        title="SSH Brute Force",
        description="Brute force",
        severity="high",
        status="open",
        hostname="bastion-01",
        username="ops_admin",
        source_ip="192.168.100.44",
        first_seen=t0,
        last_seen=t0,
        event_count=1,
        evidence_event_ids=["evt-real-1"],
    )
    db.add_all([evt, alert])
    db.commit()

    # 1. No-model / connection failure fallback
    async def _connect_error(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    unavail_client = OllamaClient(
        base_url="http://127.0.0.1:11434",
        transport=httpx.MockTransport(_connect_error),
    )
    out1 = await SocTriageAgent(db, ollama_client=unavail_client).investigate_alert(alert.alert_id)
    assert out1.run_status == "model_unavailable"
    assert out1.case_status == "UNTRIAGED"

    # 2. Malformed non-JSON LLM response
    async def _malformed(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"model": "qwen2.5:1.5b", "message": {"content": "not json {"}})

    bad_client = OllamaClient(
        base_url="http://127.0.0.1:11434",
        transport=httpx.MockTransport(_malformed),
    )
    out2 = await SocTriageAgent(db, ollama_client=bad_client).investigate_alert(alert.alert_id)
    assert out2.run_status == "invalid_output"
    assert out2.case_status == "UNTRIAGED"

    # 3. Fabricated evidence_id rejected
    async def _fabricated(_request: httpx.Request) -> httpx.Response:
        body: dict[str, Any] = {
            "action": "final",
            "result": {
                "verdict": "true_positive",
                "severity": "high",
                "summary": "SSH brute force confirmed on bastion-01.",
                "confirmed_evidence": [
                    {
                        "finding": "Fabricated citation",
                        "explanation": "Citing nonexistent event.",
                        "evidence": [
                            {
                                "event_id": "evt-fabricated-999",
                                "source": "events",
                                "relevant_field": "raw_event",
                            }
                        ],
                        "confidence": 0.9,
                    }
                ],
                "inferences": ["Credentials guessed externally."],
                "unknowns": ["Whether login succeeded laterally."],
                "recommendations": ["Rotate ops_admin credentials."],
                "confidence": 0.9,
            },
        }
        import json as _json

        return httpx.Response(200, json={"model": "qwen2.5:1.5b", "message": {"content": _json.dumps(body)}})

    fab_client = OllamaClient(
        base_url="http://127.0.0.1:11434",
        transport=httpx.MockTransport(_fabricated),
    )
    out3 = await SocTriageAgent(db, ollama_client=fab_client).investigate_alert(alert.alert_id)
    assert out3.run_status == "invalid_output"
    assert out3.case_status == "UNTRIAGED"


# ---------------------------------------------------------------------------
# D. Authentication & Security Tests
# ---------------------------------------------------------------------------


def test_unauthenticated_access_rejected_across_protected_endpoints(sec_client_and_db) -> None:
    client, _, _ = sec_client_and_db

    # Public health checks stay accessible
    assert client.get("/health").status_code == 200
    assert client.get("/api/v1/health").status_code == 200

    # All SOC data & mutation endpoints reject unauthenticated access
    protected_gets = [
        "/api/v1/auth/me",
        "/api/v1/dashboard/stats",
        "/api/v1/alerts",
        "/api/v1/alerts/nonexistent",
        "/api/v1/alerts/nonexistent/evidence",
        "/api/v1/cases",
        "/api/v1/cases/nonexistent",
        "/api/v1/events/nonexistent",
        "/api/v1/agent-runs/nonexistent",
        "/api/v1/reports/daily",
        "/api/v1/reports/daily.html",
        "/api/v1/reports/daily.pdf",
    ]
    for path in protected_gets:
        resp = client.get(path)
        assert resp.status_code == 401, f"Expected 401 for unauthenticated GET {path}, got {resp.status_code}"

    assert client.post("/api/v1/alerts/a1/investigate").status_code == 401
    assert client.post("/api/v1/cases", json={"alert_id": "a1"}).status_code == 401
    assert client.post("/api/v1/auth/logout").status_code == 401


def test_valid_login_argon2_hashing_logout_revocation_and_lockout(sec_client_and_db) -> None:
    client, db, _ = sec_client_and_db
    secret_pw = "SentinelDesk-Strong-Pass-987!"
    analyst = create_analyst_account(
        db,
        username="analyst.alice",
        password=secret_pw,
        display_name="Alice Analyst",
        role="analyst",
    )
    # No plaintext password stored in DB
    assert analyst.password_hash.startswith("$argon2id$")
    assert secret_pw not in analyst.password_hash

    # Wrong password returns generic 401 without revealing account existence
    bad_resp = client.post(
        "/api/v1/auth/login",
        json={"username": "analyst.alice", "password": "WrongPassword123!"},
    )
    assert bad_resp.status_code == 401
    assert bad_resp.json()["detail"] == "Invalid username or password."

    # Nonexistent user returns identical generic 401
    ghost_resp = client.post(
        "/api/v1/auth/login",
        json={"username": "ghost_user", "password": "WrongPassword123!"},
    )
    assert ghost_resp.status_code == 401
    assert ghost_resp.json()["detail"] == "Invalid username or password."

    # Valid login sets HttpOnly cookie and permits protected endpoints
    ok_resp = client.post(
        "/api/v1/auth/login",
        json={"username": "analyst.alice", "password": secret_pw},
    )
    assert ok_resp.status_code == 200
    assert ok_resp.json()["authenticated"] is True
    assert ok_resp.json()["analyst"]["username"] == "analyst.alice"
    assert "password_hash" not in ok_resp.text
    assert "set-cookie" in ok_resp.headers
    assert "httponly" in ok_resp.headers["set-cookie"].lower()

    me_resp = client.get("/api/v1/auth/me")
    assert me_resp.status_code == 200
    assert me_resp.json()["analyst"]["username"] == "analyst.alice"

    assert client.get("/api/v1/alerts").status_code == 200

    # Save cookie to verify server-side revocation after logout
    saved_cookie = client.cookies.get("sentineldesk_session")
    assert saved_cookie

    logout_resp = client.post("/api/v1/auth/logout")
    assert logout_resp.status_code == 200
    assert logout_resp.json()["authenticated"] is False

    # Replaying revoked cookie must be rejected with 401
    client.cookies.set("sentineldesk_session", saved_cookie)
    assert client.get("/api/v1/alerts").status_code == 401
    session_row = db.scalar(select(AnalystSession).where(AnalystSession.analyst_id == analyst.analyst_id))
    assert session_row is not None and session_row.revoked_at is not None

    # Repeated invalid login attempts trigger 429 lockout
    client.cookies.clear()
    for _ in range(4):
        assert client.post(
            "/api/v1/auth/login",
            json={"username": "analyst.alice", "password": "BadPassword123!"},
        ).status_code == 401
    locked_resp = client.post(
        "/api/v1/auth/login",
        json={"username": "analyst.alice", "password": "BadPassword123!"},
    )
    assert locked_resp.status_code == 429

    # Secrets must never appear in audit logs
    audits = db.scalars(select(AuditLog)).all()
    for log in audits:
        serialized = str(log.details)
        assert secret_pw not in serialized
        assert "BadPassword123!" not in serialized


def test_actor_spoofing_blocked_and_admin_authorization_enforced(sec_client_and_db) -> None:
    client, db, _ = sec_client_and_db
    pw = "Analyst-Strong-Secret-2026!"
    create_analyst_account(db, username="analyst.bob", password=pw, role="analyst")

    t0 = datetime(2026, 12, 1, 9, 0, 0, tzinfo=timezone.utc)
    alert = Alert(
        alert_id="al-spoof-1",
        rule_id="SD-RULE-001",
        title="Test Alert",
        description="Test",
        severity="high",
        status="open",
        hostname="bastion-01",
        username="ops",
        source_ip="10.0.0.5",
        first_seen=t0,
        last_seen=t0,
        event_count=0,
        evidence_event_ids=[],
    )
    db.add(alert)
    db.commit()

    assert client.post("/api/v1/auth/login", json={"username": "analyst.bob", "password": pw}).status_code == 200

    # Passing a forged actor in JSON body must be ignored; audit log records analyst.bob
    case_resp = client.post(
        "/api/v1/cases",
        json={"alert_id": alert.alert_id, "actor": "forged_admin", "notes": "Checked host."},
    )
    assert case_resp.status_code == 201
    case_id = case_resp.json()["case_id"]
    assert case_resp.json()["comments"][0]["author"] == "analyst.bob"

    audit = db.scalar(
        select(AuditLog).where(AuditLog.entity_id == case_id, AuditLog.action == "case_created")
    )
    assert audit is not None
    assert audit.actor == "analyst.bob"

    # Admin dependency rejects standard 'analyst' role with 403
    @app.get("/api/v1/_test_admin_only")
    def _admin_probe(_admin: AnalystUser = Depends(require_admin)):
        return {"ok": True}

    try:
        assert client.get("/api/v1/_test_admin_only").status_code == 403
    finally:
        app.router.routes = [r for r in app.router.routes if getattr(r, "path", "") != "/api/v1/_test_admin_only"]


def test_security_settings_and_input_validation(sec_client_and_db) -> None:
    client, db, _ = sec_client_and_db
    pw = "Analyst-Strong-Secret-2026!"
    create_analyst_account(db, username="analyst.carol", password=pw, role="admin")
    assert client.post("/api/v1/auth/login", json={"username": "analyst.carol", "password": pw}).status_code == 200

    # Reject extra unknown fields on login & investigate
    assert client.post(
        "/api/v1/auth/login",
        json={"username": "analyst.carol", "password": pw, "is_admin": True},
    ).status_code == 422

    assert client.post(
        "/api/v1/alerts/missing/investigate",
        json={"model": "qwen2.5:1.5b; rm -rf /"},
    ).status_code == 422

    # Reject external LLM URLs in Settings
    with pytest.raises(ValidationError):
        Settings(_env_file=None, ollama_base_url="https://api.openai.com")

    # Production mode must fail closed if AUTH_SECRET_KEY is missing or weak
    prod_settings = Settings(_env_file=None, environment="production", auth_secret_key="too-short")
    with pytest.raises(RuntimeError):
        prod_settings.resolve_signing_secret()


def test_sample_data_loader_is_idempotent(tmp_path: Path, monkeypatch) -> None:
    db_file = tmp_path / "sample_loader.db"
    test_engine = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)

    import app.ingestion.load_sample as loader_mod

    monkeypatch.setattr(loader_mod, "SessionLocal", TestSessionLocal)
    monkeypatch.setattr(loader_mod, "init_db", lambda: init_db(test_engine))

    data_dir = tmp_path / "generated"
    from generator.generate import generate_dataset

    generate_dataset(output_dir=data_dir, seed=42, linux_count=500, windows_count=500)

    first = load_sample_data(data_dir=data_dir, batch_size=250)
    second = load_sample_data(data_dir=data_dir, batch_size=250)

    assert first["totals"]["events"] == 1000
    assert first["totals"]["alerts"] == 3
    assert first["totals"]["cases"] == 3
    assert second["totals"] == first["totals"]
    assert second["cases"]["cases_created"] == 0
    assert second["cases"]["cases_already_present"] == 3
    test_engine.dispose()


def test_cli_reset_password_success_clears_lockout_preserves_data_and_audits(
    sec_client_and_db, monkeypatch, capsys
) -> None:
    import app.auth.cli as auth_cli
    from app.auth.security import verify_password

    client, db, test_engine = sec_client_and_db
    TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)
    monkeypatch.setattr(auth_cli, "SessionLocal", TestSessionLocal)
    monkeypatch.setattr(auth_cli, "init_db", lambda: init_db(test_engine))

    old_pw = "Old-Analyst-Secret-2026!"
    new_pw = "New-Rotated-Secret-2026!"
    other_pw = "Other-Analyst-Secret-2026!"

    target = create_analyst_account(db, username="analyst.reset", password=old_pw, role="analyst")
    other = create_analyst_account(db, username="analyst.other", password=other_pw, role="admin")

    # Seed an existing session, event, alert, and case to ensure nothing unrelated is touched
    t0 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
    existing_session = AnalystSession(
        session_id="sess-preserve-1",
        analyst_id=other.analyst_id,
        expires_at=t0 + timedelta(days=30),
        revoked_at=None,
        created_at=t0,
    )
    evt = Event(
        event_id="evt-preserve-1",
        timestamp=t0,
        source_type="linux",
        source_file="linux_auth.log",
        source_line_number=1,
        hostname="bastion-01",
        event_category="authentication",
        action="login_failure",
        username="ops",
        source_ip="10.0.0.1",
        event_severity="low",
        raw_event="raw",
        additional_fields={},
    )
    alert = Alert(
        alert_id="alert-preserve-1",
        rule_id="SD-RULE-001",
        title="Preserve Alert",
        description="Preserve",
        severity="high",
        status="open",
        hostname="bastion-01",
        username="ops",
        source_ip="10.0.0.1",
        first_seen=t0,
        last_seen=t0,
        event_count=1,
        evidence_event_ids=["evt-preserve-1"],
    )
    case = Case(
        case_id="case-preserve-1",
        alert_id="alert-preserve-1",
        title="Preserve Case",
        status="OPEN",
        severity="high",
        verdict="unknown",
        summary="Preserve",
        evidence_event_ids=["evt-preserve-1"],
    )
    db.add_all([existing_session, evt, alert, case])

    # Simulate prior failed login attempts and active lockout on target analyst
    prior_updated_at = target.updated_at
    target.failed_login_attempts = 5
    target.locked_until = datetime.now(timezone.utc) + timedelta(minutes=10)
    db.commit()

    prompts = iter([new_pw, new_pw])
    monkeypatch.setattr(auth_cli, "getpass", lambda _prompt="": next(prompts))

    rc = auth_cli.main(["reset-password", "--username", "analyst.reset"])
    assert rc == 0

    captured = capsys.readouterr()
    assert new_pw not in captured.out
    assert new_pw not in captured.err
    assert old_pw not in captured.out
    assert old_pw not in captured.err

    db.expire_all()
    refreshed = db.scalar(select(AnalystUser).where(AnalystUser.analyst_id == target.analyst_id))
    assert refreshed is not None
    assert refreshed.password_hash.startswith("$argon2id$")
    assert verify_password(new_pw, refreshed.password_hash)
    assert not verify_password(old_pw, refreshed.password_hash)
    assert refreshed.failed_login_attempts == 0
    assert refreshed.locked_until is None
    assert refreshed.updated_at >= prior_updated_at

    # Verify AuditLog entry and ensure no plaintext secret was logged
    audit = db.scalar(
        select(AuditLog).where(
            AuditLog.entity_type == "analyst",
            AuditLog.entity_id == target.analyst_id,
            AuditLog.action == "analyst_password_reset",
        )
    )
    assert audit is not None
    assert new_pw not in str(audit.details)
    assert audit.details.get("username") == "analyst.reset"
    assert audit.details.get("lockout_cleared") is True

    # Verify existing accounts, sessions, events, alerts, and cases remain intact
    assert db.scalar(select(func.count()).select_from(AnalystUser)) == 2
    assert db.scalar(select(AnalystSession).where(AnalystSession.session_id == "sess-preserve-1")) is not None
    assert db.scalar(select(func.count()).select_from(Event)) == 1
    assert db.scalar(select(func.count()).select_from(Alert)) == 1
    assert db.scalar(select(func.count()).select_from(Case)) == 1

    # Verify new password works via HTTP login and old password fails
    assert client.post("/api/v1/auth/login", json={"username": "analyst.reset", "password": old_pw}).status_code == 401
    assert client.post("/api/v1/auth/login", json={"username": "analyst.reset", "password": new_pw}).status_code == 200


def test_cli_reset_password_missing_user_and_mismatched_passwords(
    sec_client_and_db, monkeypatch, capsys
) -> None:
    import app.auth.cli as auth_cli
    from app.auth.security import verify_password

    _, db, test_engine = sec_client_and_db
    TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)
    monkeypatch.setattr(auth_cli, "SessionLocal", TestSessionLocal)
    monkeypatch.setattr(auth_cli, "init_db", lambda: init_db(test_engine))

    orig_pw = "Original-Secret-Password-2026!"
    analyst = create_analyst_account(db, username="analyst.mismatch", password=orig_pw, role="analyst")
    analyst.failed_login_attempts = 3
    db.commit()
    orig_hash = analyst.password_hash

    # 1. Missing user returns error without creating audit log
    rc_missing = auth_cli.main(["reset-password", "nonexistent.user"])
    assert rc_missing != 0
    err_missing = capsys.readouterr().err
    assert "not found" in err_missing.lower()

    # 2. Mismatched passwords return error, preserve hash/attempts, and write no reset audit log
    mismatch_inputs = iter(["First-New-Password-2026!", "Different-New-Password-2026!"])
    monkeypatch.setattr(auth_cli, "getpass", lambda _prompt="": next(mismatch_inputs))

    rc_mismatch = auth_cli.main(["reset-password", "analyst.mismatch"])
    assert rc_mismatch != 0
    captured = capsys.readouterr()
    assert "do not match" in captured.err.lower()
    assert "First-New-Password-2026!" not in captured.out + captured.err
    assert "Different-New-Password-2026!" not in captured.out + captured.err

    # 3. Weak password (<12 chars) rejected without modifying account
    weak_inputs = iter(["short", "short"])
    monkeypatch.setattr(auth_cli, "getpass", lambda _prompt="": next(weak_inputs))
    rc_weak = auth_cli.main(["reset-password", "--username", "analyst.mismatch"])
    assert rc_weak != 0
    captured_weak = capsys.readouterr()
    assert "12" in captured_weak.err
    assert "short" not in captured_weak.out + captured_weak.err

    db.expire_all()
    unchanged = db.scalar(select(AnalystUser).where(AnalystUser.analyst_id == analyst.analyst_id))
    assert unchanged is not None
    assert unchanged.password_hash == orig_hash
    assert verify_password(orig_pw, unchanged.password_hash)
    assert unchanged.failed_login_attempts == 3

    reset_audits = db.scalars(
        select(AuditLog).where(AuditLog.action == "analyst_password_reset")
    ).all()
    assert reset_audits == []


@pytest.mark.anyio
async def test_failed_triage_on_open_case_transitions_to_untriaged(sec_client_and_db) -> None:
    """Day 5 regression: pre-created OPEN cases transition cleanly to UNTRIAGED on Ollama failure."""
    from app.models.case import Case as CaseModel
    from app.models.event import Event as EventModel
    from app.schemas.investigation import CreateCaseRequest
    from app.services.investigation_service import create_case_for_alert, run_alert_investigation

    _, db, _ = sec_client_and_db
    now = datetime(2026, 12, 11, 8, 0, 0, tzinfo=timezone.utc)
    evt = EventModel(
        event_id="evt-open-fallback-1",
        timestamp=now,
        source_type="linux",
        source_file="linux_auth.log",
        source_line_number=1,
        hostname="bastion-01",
        event_category="authentication",
        action="login_failure",
        username="ops_admin",
        source_ip="192.168.100.44",
        process_name="sshd",
        process_id="1001",
        event_severity="medium",
        raw_event="2026-12-11T08:00:00Z bastion-01 sshd[1001]: Failed password for ops_admin from 192.168.100.44 port 50000 ssh2",
    )
    alert = Alert(
        alert_id="alert-open-fallback-1",
        rule_id="SD-RULE-001",
        title="SSH Brute Force Followed by Successful Login",
        description="Test alert with pre-existing OPEN case.",
        severity="high",
        status="open",
        hostname="bastion-01",
        username="ops_admin",
        source_ip="192.168.100.44",
        first_seen=now,
        last_seen=now,
        event_count=1,
        evidence_event_ids=["evt-open-fallback-1"],
    )
    db.add_all([evt, alert])
    db.commit()

    created_case = create_case_for_alert(
        db,
        CreateCaseRequest(alert_id=alert.alert_id, status="OPEN"),
        actor_username="sample_loader",
    )
    assert created_case.status == "OPEN"

    def _timeout_handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("Simulated Ollama timeout")

    failing_client = OllamaClient(
        base_url="http://127.0.0.1:11434",
        model="qwen2.5:1.5b",
        transport=httpx.MockTransport(_timeout_handler),
    )
    outcome = await run_alert_investigation(db, alert.alert_id, ollama_client=failing_client)
    assert outcome.case_id == created_case.case_id
    assert outcome.run_status == "timeout"
    assert outcome.case_status == "UNTRIAGED"

    db.expire_all()
    case_row = db.scalar(select(CaseModel).where(CaseModel.case_id == created_case.case_id))
    assert case_row is not None
    assert case_row.status == "UNTRIAGED"
    assert case_row.ai_verdict is None
    assert case_row.confirmed_evidence == []
    assert case_row.failure_reason and "timed out" in case_row.failure_reason.lower()
