"""Automated tests for LangGraph SOC triage agent, evidence validation, fallbacks, and Day 2 APIs."""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
from typing import Any

from fastapi.testclient import TestClient
import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.agent.graph import SocTriageAgent  # noqa: E402
from app.agent.ollama_client import OllamaClient  # noqa: E402
from app.database import create_db_engine, init_db  # noqa: E402
from app.database import get_db  # noqa: E402
from app.main import app  # noqa: E402
from app.models.agent_run import AgentRun, AgentToolCall  # noqa: E402
from app.models.alert import Alert  # noqa: E402
from app.models.audit_log import AuditLog  # noqa: E402
from app.models.case import Case  # noqa: E402
from app.models.event import Event  # noqa: E402
from tests._auth_helpers import login_test_analyst  # noqa: E402


@pytest.fixture()
def api_and_db(tmp_path: Path):
    """Provide an isolated SQLite DB and FastAPI TestClient for Day 2 integration tests."""
    db_file = tmp_path / "test_day2.db"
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


def _seed_ssh_alert(db: Session) -> Alert:
    t0 = datetime(2026, 12, 1, 8, 12, 0, tzinfo=timezone.utc)
    e1 = Event(
        event_id="evt-ssh-101",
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
        raw_event="2026-12-01T08:12:00Z bastion-01 sshd[22100]: Failed password for ops_admin from 192.168.100.44",
        additional_fields={},
    )
    e2 = Event(
        event_id="evt-ssh-102",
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
        raw_event="2026-12-01T08:14:00Z bastion-01 sshd[22105]: Accepted password for ops_admin from 192.168.100.44",
        additional_fields={},
    )
    alert = Alert(
        alert_id="alert-ssh-test-1",
        rule_id="SD-RULE-001",
        title="SSH Brute Force Followed by Successful Login",
        description="Multiple failed SSH logins followed by success for ops_admin",
        severity="high",
        status="open",
        hostname="bastion-01",
        username="ops_admin",
        source_ip="192.168.100.44",
        first_seen=t0,
        last_seen=t0 + timedelta(minutes=2),
        event_count=2,
        evidence_event_ids=["evt-ssh-101", "evt-ssh-102"],
    )
    db.add_all([e1, e2, alert])
    db.commit()
    return alert


def _make_mock_ollama_client(responses: list[dict[str, Any] | Exception]) -> OllamaClient:
    """Create an OllamaClient backed by httpx.MockTransport returning scripted responses."""
    queue = list(responses)

    async def _handler(_request: httpx.Request) -> httpx.Response:
        if not queue:
            raise AssertionError("Mock Ollama received more requests than expected")
        next_item = queue.pop(0)
        if isinstance(next_item, Exception):
            raise next_item
        return httpx.Response(200, json=next_item)

    return OllamaClient(
        base_url="http://127.0.0.1:11434",
        model="qwen2.5:1.5b",
        timeout_seconds=10.0,
        transport=httpx.MockTransport(_handler),
    )


def _ollama_chat_payload(content_obj: Any) -> dict[str, Any]:
    content = content_obj if isinstance(content_obj, str) else json.dumps(content_obj)
    return {
        "model": "qwen2.5:1.5b",
        "message": {"role": "assistant", "content": content},
        "done": True,
        "prompt_eval_count": 120,
        "eval_count": 45,
    }


@pytest.mark.anyio
async def test_successful_agent_investigation_with_tools_and_full_trace(api_and_db) -> None:
    client, db, _ = api_and_db
    alert = _seed_ssh_alert(db)

    mock_ollama = _make_mock_ollama_client(
        [
            _ollama_chat_payload(
                {
                    "action": "call_tool",
                    "tool_name": "check_ip_reputation",
                    "arguments": {"ip_address": "192.168.100.44"},
                    "reasoning": "Check reputation of source IP",
                }
            ),
            _ollama_chat_payload(
                {
                    "action": "call_tool",
                    "tool_name": "search_logs",
                    "arguments": {"alert_id": alert.alert_id},
                    "reasoning": "Verify raw log lines around the alert",
                }
            ),
            _ollama_chat_payload(
                {
                    "action": "final",
                    "result": {
                        "verdict": "true_positive",
                        "severity": "high",
                        "summary": "Confirmed SSH brute-force attempts followed by successful login for ops_admin.",
                        "confirmed_evidence": [
                            {
                                "finding": "Failed and successful SSH logins observed",
                                "explanation": "Source IP 192.168.100.44 failed authentication and then logged in.",
                                "evidence": [
                                    {
                                        "event_id": "evt-ssh-101",
                                        "source": "events",
                                        "relevant_field": "raw_event",
                                    },
                                    {
                                        "event_id": "evt-ssh-102",
                                        "source": "events",
                                        "relevant_field": "raw_event",
                                    },
                                ],
                                "confidence": 0.92,
                            }
                        ],
                        "inferences": ["Credential guessing or password spray likely succeeded."],
                        "unknowns": ["IP reputation for 192.168.100.44 is unknown locally."],
                        "recommendations": ["Rotate ops_admin credentials and inspect active SSH sessions."],
                        "confidence": 0.9,
                    },
                }
            ),
        ]
    )

    agent = SocTriageAgent(db, ollama_client=mock_ollama)
    outcome = await agent.investigate_alert(alert.alert_id)

    assert outcome.run_status == "completed"
    assert outcome.case_status == "TRIAGED"
    assert outcome.failure_reason is None

    # Verify Alert status transitioned to triaged.
    db.refresh(alert)
    assert alert.status == "triaged"

    # Verify Case, AgentRun, ToolCalls, and AuditLogs via API endpoints.
    case_resp = client.get(f"/api/v1/cases/{outcome.case_id}")
    assert case_resp.status_code == 200
    case_body = case_resp.json()
    assert case_body["status"] == "TRIAGED"
    assert case_body["verdict"] == "true_positive"
    assert len(case_body["confirmed_evidence"]) == 1
    assert case_body["inferences"]
    assert case_body["unknowns"]
    assert case_body["recommendations"]

    case_ev_resp = client.get(f"/api/v1/cases/{outcome.case_id}/evidence")
    assert case_ev_resp.status_code == 200
    assert [e["event_id"] for e in case_ev_resp.json()["events"]] == [
        "evt-ssh-101",
        "evt-ssh-102",
    ]

    run_resp = client.get(f"/api/v1/agent-runs/{outcome.run_id}")
    assert run_resp.status_code == 200
    run_body = run_resp.json()
    assert run_body["status"] == "completed"
    assert run_body["tool_calls_used"] == 2
    assert run_body["token_usage"]["total_tokens"] == 495

    trace_resp = client.get(f"/api/v1/agent-runs/{outcome.run_id}/trace")
    assert trace_resp.status_code == 200
    trace_body = trace_resp.json()
    assert "PERSISTED ALERT EVIDENCE EVENTS" in trace_body["input_prompt"]
    assert len(trace_body["model_responses"]) == 3
    assert [tc["tool_name"] for tc in trace_body["tool_calls"]] == [
        "check_ip_reputation",
        "search_logs",
    ]
    assert len(trace_body["audit_logs"]) == 2


@pytest.mark.anyio
async def test_fabricated_evidence_id_is_rejected_and_falls_back_to_untriaged(api_and_db) -> None:
    _, db, _ = api_and_db
    alert = _seed_ssh_alert(db)

    mock_ollama = _make_mock_ollama_client(
        [
            _ollama_chat_payload(
                {
                    "action": "final",
                    "result": {
                        "verdict": "true_positive",
                        "severity": "high",
                        "summary": "Claiming fabricated event ID.",
                        "confirmed_evidence": [
                            {
                                "finding": "Fabricated finding",
                                "explanation": "References non-existent event",
                                "evidence": [
                                    {
                                        "event_id": "non-existent-event-9999",
                                        "source": "events",
                                        "relevant_field": "raw_event",
                                    }
                                ],
                                "confidence": 0.9,
                            }
                        ],
                        "inferences": ["Simulated inference for evidence test."],
                        "unknowns": ["Simulated unknown for evidence test."],
                        "recommendations": ["Simulated recommendation for evidence test."],
                        "confidence": 0.9,
                    },
                }
            )
        ]
    )

    agent = SocTriageAgent(db, ollama_client=mock_ollama)
    outcome = await agent.investigate_alert(alert.alert_id)

    assert outcome.run_status == "invalid_output"
    assert outcome.case_status == "UNTRIAGED"
    assert "non-existent" in (outcome.failure_reason or "").lower()

    case_row = db.scalar(select(Case).where(Case.case_id == outcome.case_id))
    assert case_row is not None
    assert case_row.status == "UNTRIAGED"
    assert case_row.verdict == "unknown"
    assert case_row.confirmed_evidence == []
    # Original alert evidence preserved.
    assert case_row.evidence_event_ids == ["evt-ssh-101", "evt-ssh-102"]


@pytest.mark.anyio
async def test_ollama_unavailable_fallback_creates_untriaged_case(api_and_db) -> None:
    client, db, _ = api_and_db
    alert = _seed_ssh_alert(db)

    mock_ollama = _make_mock_ollama_client(
        [httpx.ConnectError("Connection refused: Ollama not running")]
    )
    agent = SocTriageAgent(db, ollama_client=mock_ollama)
    outcome = await agent.investigate_alert(alert.alert_id)

    assert outcome.run_status == "model_unavailable"
    assert outcome.case_status == "UNTRIAGED"
    assert "unavailable" in (outcome.failure_reason or "").lower()

    case_body = client.get(f"/api/v1/cases/{outcome.case_id}").json()
    assert case_body["status"] == "UNTRIAGED"
    assert case_body["verdict"] == "unknown"
    assert case_body["evidence_event_ids"] == ["evt-ssh-101", "evt-ssh-102"]

    # Alert remains open on fallback.
    db.refresh(alert)
    assert alert.status == "open"


@pytest.mark.anyio
async def test_model_timeout_fallback_creates_untriaged_case(api_and_db) -> None:
    _, db, _ = api_and_db
    alert = _seed_ssh_alert(db)

    mock_ollama = _make_mock_ollama_client([httpx.ReadTimeout("Model read timed out")])
    agent = SocTriageAgent(db, ollama_client=mock_ollama)
    outcome = await agent.investigate_alert(alert.alert_id)

    assert outcome.run_status == "timeout"
    assert outcome.case_status == "UNTRIAGED"
    assert "timed out" in (outcome.failure_reason or "").lower()

    run_row = db.scalar(select(AgentRun).where(AgentRun.run_id == outcome.run_id))
    assert run_row is not None
    assert run_row.status == "timeout"


@pytest.mark.anyio
async def test_invalid_model_json_fallback_creates_untriaged_case(api_and_db) -> None:
    _, db, _ = api_and_db
    alert = _seed_ssh_alert(db)

    mock_ollama = _make_mock_ollama_client(
        [_ollama_chat_payload("this is not valid json at all {{{")]
    )
    agent = SocTriageAgent(db, ollama_client=mock_ollama)
    outcome = await agent.investigate_alert(alert.alert_id)

    assert outcome.run_status == "invalid_output"
    assert outcome.case_status == "UNTRIAGED"
    assert "not valid json" in (outcome.failure_reason or "").lower()


@pytest.mark.anyio
async def test_tool_call_limit_exceeded_fallback_enforces_six_call_max(api_and_db) -> None:
    _, db, _ = api_and_db
    alert = _seed_ssh_alert(db)

    tool_loop_responses = [
        _ollama_chat_payload(
            {
                "action": "call_tool",
                "tool_name": "check_ip_reputation",
                "arguments": {"ip_address": f"192.168.100.{40 + i}"},
            }
        )
        for i in range(7)
    ]
    mock_ollama = _make_mock_ollama_client(tool_loop_responses)
    agent = SocTriageAgent(db, ollama_client=mock_ollama, max_tool_calls=6)
    outcome = await agent.investigate_alert(alert.alert_id)

    assert outcome.run_status == "tool_limit_exceeded"
    assert outcome.case_status == "UNTRIAGED"
    assert "6" in (outcome.failure_reason or "")

    tool_calls = list(
        db.scalars(
            select(AgentToolCall)
            .where(AgentToolCall.run_id == outcome.run_id)
            .order_by(AgentToolCall.sequence_number.asc())
        ).all()
    )
    assert len(tool_calls) == 7
    assert [tc.status for tc in tool_calls[:6]] == ["success"] * 6
    assert tool_calls[6].status == "rejected"


def test_api_investigate_endpoints_sync_background_and_404s(api_and_db, monkeypatch) -> None:
    client, db, _ = api_and_db
    alert = _seed_ssh_alert(db)

    # Monkeypatch Ollama builder to simulate unavailable Ollama via HTTP endpoint cleanly.
    from app.services import investigation_service

    monkeypatch.setattr(
        investigation_service,
        "build_ollama_client",
        lambda **_kwargs: _make_mock_ollama_client([httpx.ConnectError("No local Ollama")]),
    )

    # 1. Unknown alert returns 404.
    assert client.post("/api/v1/alerts/does-not-exist/investigate").status_code == 404

    # 2. Foreground investigate returns UNTRIAGED case when Ollama is unavailable.
    resp = client.post(f"/api/v1/alerts/{alert.alert_id}/investigate")
    assert resp.status_code == 200
    body = resp.json()
    assert body["alert_id"] == alert.alert_id
    assert body["run_status"] == "model_unavailable"
    assert body["case_status"] == "UNTRIAGED"
    assert body["case_id"] is not None

    # 3. List cases endpoint returns the created case.
    cases_list = client.get(f"/api/v1/cases?alert_id={alert.alert_id}&status=UNTRIAGED")
    assert cases_list.status_code == 200
    assert cases_list.json()["total"] == 1

    # 4. Background async mode returns 202 Accepted and completes via BackgroundTasks.
    monkeypatch.setattr(
        investigation_service,
        "build_ollama_client",
        lambda **_kwargs: _make_mock_ollama_client(
            [
                _ollama_chat_payload(
                    {
                        "action": "final",
                        "result": {
                            "verdict": "true_positive",
                            "severity": "high",
                            "summary": "Confirmed via background run.",
                            "confirmed_evidence": [
                                {
                                    "finding": "SSH login failure and success",
                                    "explanation": "Persisted sshd events",
                                    "evidence": [
                                        {
                                            "event_id": "evt-ssh-101",
                                            "source": "events",
                                            "relevant_field": "raw_event",
                                        }
                                    ],
                                    "confidence": 0.88,
                                }
                            ],
                            "inferences": ["Brute force succeeded"],
                            "unknowns": ["Source host attribution unknown"],
                            "recommendations": ["Block IP and reset credentials"],
                            "confidence": 0.88,
                        },
                    }
                )
            ]
        ),
    )

    bg_resp = client.post(f"/api/v1/alerts/{alert.alert_id}/investigate?background=true")
    assert bg_resp.status_code == 202
    bg_run_id = bg_resp.json()["run_id"]

    # TestClient executes FastAPI BackgroundTasks before returning from .post().
    run_after = client.get(f"/api/v1/agent-runs/{bg_run_id}")
    assert run_after.status_code == 200
    assert run_after.json()["status"] == "completed"
    assert run_after.json()["case_id"] is not None

    # 5. Missing case/run returns 404.
    assert client.get("/api/v1/cases/missing-case").status_code == 404
    assert client.get("/api/v1/cases/missing-case/evidence").status_code == 404
    assert client.get("/api/v1/agent-runs/missing-run").status_code == 404
    assert client.get("/api/v1/agent-runs/missing-run/trace").status_code == 404


@pytest.mark.anyio
async def test_repeated_and_concurrent_investigations_upsert_single_case_and_preserve_triaged(
    api_and_db,
) -> None:
    """Audit regression: repeated/concurrent runs must not duplicate cases or downgrade TRIAGED."""
    import asyncio
    from app.services.investigation_service import run_alert_investigation

    _, db, test_engine = api_and_db
    alert = _seed_ssh_alert(db)
    SessionFactory = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)

    # 1. Initial failure creates 1 UNTRIAGED case.
    with SessionFactory() as db1:
        out1 = await run_alert_investigation(
            db1,
            alert.alert_id,
            ollama_client=_make_mock_ollama_client([httpx.ConnectError("down")]),
        )
    assert out1.case_status == "UNTRIAGED"

    # 2. Successful re-run promotes the same case_id to TRIAGED (no duplicate case).
    with SessionFactory() as db2:
        out2 = await run_alert_investigation(
            db2,
            alert.alert_id,
            ollama_client=_make_mock_ollama_client(
                [
                    _ollama_chat_payload(
                        {
                            "action": "final",
                            "result": {
                                "verdict": "true_positive",
                                "severity": "high",
                                "summary": "Promoted to TRIAGED.",
                                "confirmed_evidence": [
                                    {
                                        "finding": "SSH brute force",
                                        "explanation": "Observed sshd events",
                                        "evidence": [
                                            {
                                                "event_id": "evt-ssh-101",
                                                "source": "events",
                                                "relevant_field": "raw_event",
                                            }
                                        ],
                                        "confidence": 0.9,
                                    }
                                ],
                                "inferences": ["Brute force succeeded against ops_admin."],
                                "unknowns": ["Attribution of source IP 192.168.100.44 is unknown."],
                                "recommendations": ["Rotate password"],
                                "confidence": 0.9,
                            },
                        }
                    )
                ]
            ),
        )
    assert out2.case_id == out1.case_id
    assert out2.case_status == "TRIAGED"

    # 3. Failed re-run after TRIAGED preserves TRIAGED case while recording failed AgentRun.
    with SessionFactory() as db3:
        out3 = await run_alert_investigation(
            db3,
            alert.alert_id,
            ollama_client=_make_mock_ollama_client([httpx.ReadTimeout("timeout")]),
        )
    assert out3.case_id == out1.case_id
    assert out3.run_status == "timeout"
    assert out3.case_status == "TRIAGED"

    # 4. Concurrent investigations on the same alert serialize cleanly and keep 1 case.
    async def _concurrent_call() -> str:
        with SessionFactory() as cdb:
            res = await run_alert_investigation(
                cdb,
                alert.alert_id,
                ollama_client=_make_mock_ollama_client([httpx.ConnectError("down")]),
            )
            return res.run_id

    run_ids = await asyncio.gather(_concurrent_call(), _concurrent_call())
    assert len(set(run_ids)) == 2
    assert len(list(db.scalars(select(Case).where(Case.alert_id == alert.alert_id)).all())) == 1
    assert len(list(db.scalars(select(AgentRun).where(AgentRun.alert_id == alert.alert_id)).all())) == 5


@pytest.mark.anyio
async def test_background_investigation_unexpected_exception_never_leaves_run_running(
    api_and_db, monkeypatch
) -> None:
    """Audit regression: background task crashes must mark AgentRun failed and create UNTRIAGED case."""
    from app.services import investigation_service

    _, db, test_engine = api_and_db
    alert = _seed_ssh_alert(db)
    run_id = investigation_service.create_pending_agent_run(db, alert.alert_id)

    async def _boom(*_args, **_kwargs):
        raise RuntimeError("Simulated unexpected crash")

    monkeypatch.setattr(investigation_service, "run_alert_investigation", _boom)

    await investigation_service.execute_background_investigation(
        test_engine,
        alert.alert_id,
        run_id,
    )

    db.expire_all()
    run_row = db.scalar(select(AgentRun).where(AgentRun.run_id == run_id))
    assert run_row is not None
    assert run_row.status == "failed"
    assert run_row.completed_at is not None
    assert "Simulated unexpected crash" in (run_row.error_message or "")
    assert run_row.case_id is not None

    case_row = db.scalar(select(Case).where(Case.case_id == run_row.case_id))
    assert case_row is not None
    assert case_row.status == "UNTRIAGED"


def test_final_result_action_validation_rejects_strings_in_confirmed_evidence_and_missing_fields() -> None:
    """Issue 2 regression: FinalResultAction must reject string items in confirmed_evidence and missing fields."""
    from pydantic import ValidationError
    from app.schemas.agent import FinalResultAction

    valid_finding = {
        "finding": "SSH brute force",
        "explanation": "Multiple failures followed by login success",
        "evidence": [
            {"event_id": "evt-ssh-101", "source": "events", "relevant_field": "raw_event"}
        ],
        "confidence": 0.9,
    }

    # 1. Valid FinalResultAction passes.
    valid = FinalResultAction.model_validate(
        {
            "action": "final",
            "result": {
                "verdict": "true_positive",
                "severity": "high",
                "summary": "Confirmed SSH brute force.",
                "confirmed_evidence": [valid_finding],
                "inferences": ["Credentials were guessed"],
                "unknowns": ["Source IP reputation unknown"],
                "recommendations": ["Rotate password"],
                "confidence": 0.85,
            },
        }
    )
    assert valid.result.confirmed_evidence[0].finding == "SSH brute force"

    # 2. Strings appended inside confirmed_evidence must fail validation.
    with pytest.raises(ValidationError):
        FinalResultAction.model_validate(
            {
                "action": "final",
                "result": {
                    "verdict": "true_positive",
                    "severity": "high",
                    "summary": "Malformed confirmed_evidence.",
                    "confirmed_evidence": [
                        valid_finding,
                        "inferences",
                        "unknowns",
                        "recommendations",
                    ],
                    "inferences": [],
                    "unknowns": [],
                    "recommendations": [],
                    "confidence": 0.85,
                },
            }
        )

    # 3. Missing required fields (confidence, summary) must fail validation rather than fabricate defaults.
    with pytest.raises(ValidationError):
        FinalResultAction.model_validate(
            {
                "action": "final",
                "result": {
                    "verdict": "true_positive",
                    "severity": "high",
                    "summary": "Missing confidence",
                    "confirmed_evidence": [valid_finding],
                },
            }
        )


@pytest.mark.anyio
async def test_agent_rejects_strings_in_confirmed_evidence_and_enters_untriaged_fallback(
    api_and_db,
) -> None:
    """Issue 2 end-to-end: malformed FinalResultAction enters UNTRIAGED fallback cleanly."""
    _, db, _ = api_and_db
    alert = _seed_ssh_alert(db)

    mock_ollama = _make_mock_ollama_client(
        [
            _ollama_chat_payload(
                {
                    "action": "final",
                    "result": {
                        "verdict": "true_positive",
                        "severity": "high",
                        "summary": "Strings in confirmed_evidence",
                        "confirmed_evidence": [
                            {
                                "finding": "SSH login",
                                "explanation": "Observed sshd event",
                                "evidence": [
                                    {
                                        "event_id": "evt-ssh-101",
                                        "source": "events",
                                        "relevant_field": "raw_event",
                                    }
                                ],
                                "confidence": 0.9,
                            },
                            "inferences",
                            "unknowns",
                            "recommendations",
                        ],
                        "inferences": ["Simulated inference for evidence test."],
                        "unknowns": ["Simulated unknown for evidence test."],
                        "recommendations": ["Simulated recommendation for evidence test."],
                        "confidence": 0.9,
                    },
                }
            )
        ]
    )

    agent = SocTriageAgent(db, ollama_client=mock_ollama)
    outcome = await agent.investigate_alert(alert.alert_id)

    assert outcome.run_status == "invalid_output"
    assert outcome.case_status == "UNTRIAGED"
    assert "confirmed_evidence" in (outcome.failure_reason or "")
    db.refresh(alert)
    assert alert.status == "open"


@pytest.mark.anyio
async def test_agent_records_invalid_tool_argument_and_allows_recovery(api_and_db) -> None:
    """Issue 1 end-to-end: invalid source_ip='WS-FIN-014' is recorded in trace, model recovers with hostname."""
    client, db, _ = api_and_db
    alert = _seed_ssh_alert(db)

    mock_ollama = _make_mock_ollama_client(
        [
            _ollama_chat_payload(
                {
                    "action": "call_tool",
                    "tool_name": "search_logs",
                    "arguments": {"source_ip": "bastion-01"},
                    "reasoning": "Mistakenly put hostname in source_ip",
                }
            ),
            _ollama_chat_payload(
                {
                    "action": "call_tool",
                    "tool_name": "search_logs",
                    "arguments": {"hostname": "bastion-01"},
                    "reasoning": "Corrected to use hostname field",
                }
            ),
            _ollama_chat_payload(
                {
                    "action": "final",
                    "result": {
                        "verdict": "true_positive",
                        "severity": "high",
                        "summary": "Confirmed SSH brute force after tool correction.",
                        "confirmed_evidence": [
                            {
                                "finding": "SSH brute force",
                                "explanation": "Observed sshd events on bastion-01",
                                "evidence": [
                                    {
                                        "event_id": "evt-ssh-101",
                                        "source": "events",
                                        "relevant_field": "raw_event",
                                    }
                                ],
                                "confidence": 0.9,
                            }
                        ],
                        "inferences": ["Attacker targeted ops_admin"],
                        "unknowns": ["Source IP reputation unknown"],
                        "recommendations": ["Reset ops_admin credentials"],
                        "confidence": 0.9,
                    },
                }
            ),
        ]
    )

    agent = SocTriageAgent(db, ollama_client=mock_ollama)
    outcome = await agent.investigate_alert(alert.alert_id)

    assert outcome.run_status == "completed"
    assert outcome.case_status == "TRIAGED"

    trace = client.get(f"/api/v1/agent-runs/{outcome.run_id}/trace").json()
    assert len(trace["tool_calls"]) == 2
    assert trace["tool_calls"][0]["status"] == "error"
    assert "hostname" in (trace["tool_calls"][0]["error_message"] or "").lower()
    assert trace["tool_calls"][1]["status"] == "success"
    assert trace["tool_calls"][1]["arguments"]["hostname"] == "bastion-01"


def _seed_priv_esc_alert(db: Session) -> Alert:
    t0 = datetime(2026, 12, 1, 11, 34, 0, tzinfo=timezone.utc)
    e1 = Event(
        event_id="evt-4720-1",
        timestamp=t0,
        source_type="windows",
        source_file="windows_security.jsonl",
        source_line_number=10,
        source_event_id=4720,
        hostname="WIN-DC-01",
        event_category="account_management",
        action="user_created",
        username="temp_maint01",
        event_severity="informational",
        raw_event='{"EventID":4720,"TargetUserName":"temp_maint01","SubjectUserName":"svc_deploy"}',
        additional_fields={"subject_user_name": "svc_deploy", "sam_account_name": "temp_maint01"},
    )
    e2 = Event(
        event_id="evt-4732-1",
        timestamp=t0 + timedelta(seconds=15),
        source_type="windows",
        source_file="windows_security.jsonl",
        source_line_number=11,
        source_event_id=4732,
        hostname="WIN-DC-01",
        event_category="account_management",
        action="group_member_added",
        username="temp_maint01",
        event_severity="high",
        raw_event='{"EventID":4732,"TargetUserName":"Administrators","MemberName":"temp_maint01"}',
        additional_fields={"group_name": "Administrators", "subject_user_name": "svc_deploy"},
    )
    alert = Alert(
        alert_id="alert-privesc-1",
        rule_id="SD-RULE-002",
        title="New Account Added to Local Administrators",
        description="New account temp_maint01 created and added to Administrators",
        severity="high",
        status="open",
        hostname="WIN-DC-01",
        username="temp_maint01",
        source_ip=None,
        first_seen=t0,
        last_seen=t0 + timedelta(seconds=15),
        event_count=2,
        evidence_event_ids=["evt-4720-1", "evt-4732-1"],
    )
    db.add_all([e1, e2, alert])
    db.commit()
    return alert


def _seed_powershell_alert(db: Session) -> Alert:
    t0 = datetime(2026, 12, 1, 15, 20, 0, tzinfo=timezone.utc)
    e1 = Event(
        event_id="evt-ps-parent-1",
        timestamp=t0,
        source_type="windows",
        source_file="windows_security.jsonl",
        source_line_number=20,
        source_event_id=4688,
        hostname="WS-FIN-014",
        event_category="process",
        action="process_created",
        username="alice.morgan",
        process_name="WINWORD.EXE",
        process_id="4112",
        parent_process_id="2048",
        command_line="WINWORD.EXE invoice.docm",
        event_severity="informational",
        raw_event='{"EventID":4688,"NewProcessName":"WINWORD.EXE"}',
        additional_fields={},
    )
    e2 = Event(
        event_id="evt-ps-child-1",
        timestamp=t0 + timedelta(seconds=4),
        source_type="windows",
        source_file="windows_security.jsonl",
        source_line_number=21,
        source_event_id=4688,
        hostname="WS-FIN-014",
        event_category="process",
        action="process_created",
        username="alice.morgan",
        process_name="powershell.exe",
        process_id="7844",
        parent_process_id="4112",
        command_line="powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -EncodedCommand AAAA",
        event_severity="high",
        raw_event='{"EventID":4688,"NewProcessName":"powershell.exe"}',
        additional_fields={},
    )
    alert = Alert(
        alert_id="alert-ps-test-1",
        rule_id="SD-RULE-003",
        title="Suspicious PowerShell Execution",
        description="WINWORD.EXE spawned hidden encoded powershell.exe",
        severity="high",
        status="open",
        hostname="WS-FIN-014",
        username="alice.morgan",
        source_ip=None,
        first_seen=t0,
        last_seen=t0 + timedelta(seconds=4),
        event_count=2,
        evidence_event_ids=["evt-ps-parent-1", "evt-ps-child-1"],
    )
    db.add_all([e1, e2, alert])
    db.commit()
    return alert


@pytest.mark.anyio
async def test_suspicious_priv_esc_and_powershell_reject_unsupported_false_positive(
    api_and_db,
) -> None:
    """Accuracy audit: unsupported false_positive on priv-esc & evasive PowerShell triggers UNTRIAGED fallback."""
    _, db, _ = api_and_db
    priv_alert = _seed_priv_esc_alert(db)
    ps_alert = _seed_powershell_alert(db)

    # 1. Unsupported false_positive on 4720+4732 Administrators -> rejected -> UNTRIAGED.
    bad_priv_mock = _make_mock_ollama_client(
        [
            _ollama_chat_payload(
                {
                    "action": "final",
                    "result": {
                        "verdict": "false_positive",
                        "severity": "low",
                        "summary": "Account creation and group addition are routine.",
                        "confirmed_evidence": [
                            {
                                "finding": "Account added to Administrators",
                                "explanation": "User temp_maint01 created and added to Administrators.",
                                "evidence": [
                                    {"event_id": "evt-4720-1", "source": "events", "relevant_field": "raw_event"},
                                    {"event_id": "evt-4732-1", "source": "events", "relevant_field": "raw_event"},
                                ],
                                "confidence": 0.9,
                            }
                        ],
                        "inferences": ["Routine admin onboarding."],
                        "unknowns": ["No change ticket observed in logs."],
                        "recommendations": ["Close alert."],
                        "confidence": 0.85,
                    },
                }
            )
        ]
    )
    out_priv_bad = await SocTriageAgent(
        db, ollama_client=bad_priv_mock, max_correction_attempts=0
    ).investigate_alert(priv_alert.alert_id)
    assert out_priv_bad.run_status == "invalid_output"
    assert out_priv_bad.case_status == "UNTRIAGED"
    assert "unsupported false_positive" in (out_priv_bad.failure_reason or "").lower()

    # 2. Valid suspicious verdict on priv-esc -> succeeds TRIAGED.
    good_priv_mock = _make_mock_ollama_client(
        [
            _ollama_chat_payload(
                {
                    "action": "final",
                    "result": {
                        "verdict": "suspicious",
                        "severity": "high",
                        "summary": "Unverified account temp_maint01 was created and added to local Administrators on WIN-DC-01.",
                        "confirmed_evidence": [
                            {
                                "finding": "Privileged account creation and escalation",
                                "explanation": "Event 4720 created temp_maint01 and 4732 added it to Administrators.",
                                "evidence": [
                                    {"event_id": "evt-4720-1", "source": "events", "relevant_field": "raw_event"},
                                    {"event_id": "evt-4732-1", "source": "events", "relevant_field": "raw_event"},
                                ],
                                "confidence": 0.92,
                            }
                        ],
                        "inferences": ["svc_deploy may have been used for unauthorized persistence."],
                        "unknowns": ["Whether an approved change ticket authorizes temp_maint01."],
                        "recommendations": ["Verify svc_deploy activity with IT operations and disable temp_maint01 if unauthorized."],
                        "confidence": 0.88,
                    },
                }
            )
        ]
    )
    out_priv_ok = await SocTriageAgent(db, ollama_client=good_priv_mock).investigate_alert(
        priv_alert.alert_id
    )
    assert out_priv_ok.run_status == "completed"
    assert out_priv_ok.case_status == "TRIAGED"

    # 3. Contradictory false_positive on WINWORD -> hidden/encoded/bypass PowerShell -> rejected -> UNTRIAGED.
    bad_ps_mock = _make_mock_ollama_client(
        [
            _ollama_chat_payload(
                {
                    "action": "final",
                    "result": {
                        "verdict": "false_positive",
                        "severity": "low",
                        "summary": "Likely benign PowerShell execution despite encoded_command, hidden_window, and execution_policy_bypass.",
                        "confirmed_evidence": [
                            {
                                "finding": "PowerShell execution from WINWORD.EXE",
                                "explanation": "Observed WINWORD.EXE spawning powershell.exe.",
                                "evidence": [
                                    {"event_id": "evt-ps-parent-1", "source": "events", "relevant_field": "raw_event"},
                                    {"event_id": "evt-ps-child-1", "source": "events", "relevant_field": "command_line"},
                                ],
                                "confidence": 0.8,
                            }
                        ],
                        "inferences": ["Possible administrative macro."],
                        "unknowns": ["Script payload contents not decoded."],
                        "recommendations": ["Confirm with user alice.morgan."],
                        "confidence": 0.8,
                    },
                }
            )
        ]
    )
    out_ps_bad = await SocTriageAgent(
        db, ollama_client=bad_ps_mock, max_correction_attempts=0
    ).investigate_alert(ps_alert.alert_id)
    assert out_ps_bad.run_status == "invalid_output"
    assert out_ps_bad.case_status == "UNTRIAGED"

    # 4. Valid true_positive on PowerShell -> succeeds TRIAGED.
    good_ps_mock = _make_mock_ollama_client(
        [
            _ollama_chat_payload(
                {
                    "action": "final",
                    "result": {
                        "verdict": "true_positive",
                        "severity": "high",
                        "summary": "WINWORD.EXE spawned hidden, policy-bypassing, encoded PowerShell on WS-FIN-014.",
                        "confirmed_evidence": [
                            {
                                "finding": "Office parent spawned evasive PowerShell",
                                "explanation": "WINWORD.EXE launched powershell.exe with hidden window, bypass, and encoded command.",
                                "evidence": [
                                    {"event_id": "evt-ps-parent-1", "source": "events", "relevant_field": "process_name"},
                                    {"event_id": "evt-ps-child-1", "source": "events", "relevant_field": "command_line"},
                                ],
                                "confidence": 0.95,
                            }
                        ],
                        "inferences": ["Likely malicious macro execution attempting defense evasion."],
                        "unknowns": ["Decoded Base64 payload and network connections after launch."],
                        "recommendations": ["Isolate WS-FIN-014 and decode the Base64 PowerShell payload."],
                        "confidence": 0.93,
                    },
                }
            )
        ]
    )
    out_ps_ok = await SocTriageAgent(db, ollama_client=good_ps_mock).investigate_alert(
        ps_alert.alert_id
    )
    assert out_ps_ok.run_status == "completed"
    assert out_ps_ok.case_status == "TRIAGED"


@pytest.mark.anyio
async def test_duplicate_or_meaningless_analysis_sections_rejected_to_untriaged(
    api_and_db,
) -> None:
    """Accuracy audit: failed correction after repeated sections triggers UNTRIAGED and preserves evidence."""
    _, db, _ = api_and_db
    alert = _seed_ssh_alert(db)

    repeated_sentence = "Multiple SSH failures followed by success observed on bastion-01 for ops_admin."
    bad_payload = _ollama_chat_payload(
        {
            "action": "final",
            "result": {
                "verdict": "suspicious",
                "severity": "high",
                "summary": repeated_sentence,
                "confirmed_evidence": [
                    {
                        "finding": "SSH login events",
                        "explanation": "Observed failed and successful SSH logins.",
                        "evidence": [
                            {"event_id": "evt-ssh-101", "source": "events", "relevant_field": "raw_event"},
                        ],
                        "confidence": 0.85,
                    }
                ],
                "inferences": [repeated_sentence],
                "unknowns": [repeated_sentence],
                "recommendations": [repeated_sentence],
                "confidence": 0.85,
            },
        }
    )
    still_identical_payload = _ollama_chat_payload(
        {
            "action": "final",
            "result": {
                "verdict": "suspicious",
                "severity": "high",
                "summary": "SSH brute force observed on bastion-01.",
                "confirmed_evidence": [
                    {
                        "finding": "SSH login events",
                        "explanation": "Observed failed and successful SSH logins.",
                        "evidence": [
                            {"event_id": "evt-ssh-101", "source": "events", "relevant_field": "raw_event"},
                        ],
                        "confidence": 0.85,
                    }
                ],
                "inferences": ["Credentials may have been compromised by brute force."],
                "unknowns": ["Credentials may have been compromised by brute force."],
                "recommendations": ["Rotate ops_admin credentials immediately."],
                "confidence": 0.85,
            },
        }
    )
    dup_mock = _make_mock_ollama_client([bad_payload, still_identical_payload])
    out = await SocTriageAgent(
        db, ollama_client=dup_mock, max_correction_attempts=1
    ).investigate_alert(alert.alert_id)
    assert out.run_status == "invalid_output"
    assert out.case_status == "UNTRIAGED"
    assert "identical repeated statements" in (out.failure_reason or "").lower()

    run_row = db.scalar(select(AgentRun).where(AgentRun.run_id == out.run_id))
    assert run_row is not None
    assert len(run_row.model_responses) == 2
    assert "validation_error" in run_row.model_responses[0]
    assert "validation_error" in run_row.model_responses[1]

    case_row = db.scalar(select(Case).where(Case.case_id == out.case_id))
    assert case_row is not None
    assert case_row.evidence_event_ids == ["evt-ssh-101", "evt-ssh-102"]


@pytest.mark.anyio
async def test_successful_bounded_correction_after_duplicate_sections_on_powershell(
    api_and_db,
) -> None:
    """Task 1+3: 1 bounded correction attempt resolves identical inferences/unknowns with missing decoded command."""
    _, db, _ = api_and_db
    ps_alert = _seed_powershell_alert(db)

    initial_dup = _ollama_chat_payload(
        {
            "action": "final",
            "result": {
                "verdict": "suspicious",
                "severity": "high",
                "summary": "WINWORD.EXE launched PowerShell with hidden window, bypass, and encoded command.",
                "confirmed_evidence": [
                    {
                        "finding": "Office parent spawned evasive PowerShell",
                        "explanation": "Persisted process events show WINWORD.EXE -> powershell.exe.",
                        "evidence": [
                            {"event_id": "evt-ps-parent-1", "source": "events", "relevant_field": "process_name"},
                            {"event_id": "evt-ps-child-1", "source": "events", "relevant_field": "command_line"},
                        ],
                        "confidence": 0.9,
                    }
                ],
                "inferences": ["Macro payload likely executed obfuscated PowerShell."],
                "unknowns": ["Macro payload likely executed obfuscated PowerShell."],
                "recommendations": ["Isolate WS-FIN-014 and inspect Office document macros."],
                "confidence": 0.88,
            },
        }
    )
    corrected = _ollama_chat_payload(
        {
            "action": "final",
            "result": {
                "verdict": "suspicious",
                "severity": "high",
                "summary": "WINWORD.EXE launched PowerShell with hidden window, bypass, and encoded command.",
                "confirmed_evidence": [
                    {
                        "finding": "Office parent spawned evasive PowerShell",
                        "explanation": "Persisted process events show WINWORD.EXE -> powershell.exe.",
                        "evidence": [
                            {"event_id": "evt-ps-parent-1", "source": "events", "relevant_field": "process_name"},
                            {"event_id": "evt-ps-child-1", "source": "events", "relevant_field": "command_line"},
                        ],
                        "confidence": 0.9,
                    }
                ],
                "inferences": ["Macro payload likely executed obfuscated PowerShell to evade detection."],
                "unknowns": ["The decoded Base64 PowerShell command payload has not yet been extracted."],
                "recommendations": ["Isolate WS-FIN-014 and decode the Base64 PowerShell command."],
                "confidence": 0.88,
            },
        }
    )
    mock_ollama = _make_mock_ollama_client([initial_dup, corrected])
    out = await SocTriageAgent(
        db, ollama_client=mock_ollama, max_correction_attempts=1
    ).investigate_alert(ps_alert.alert_id)

    assert out.run_status == "completed"
    assert out.case_status == "TRIAGED"
    case_row = db.scalar(select(Case).where(Case.case_id == out.case_id))
    assert case_row is not None
    assert case_row.verdict == "suspicious"
    assert "decoded" in case_row.unknowns[0].lower()

    run_row = db.scalar(select(AgentRun).where(AgentRun.run_id == out.run_id))
    assert run_row is not None
    assert len(run_row.model_responses) == 2
    assert "validation_error" in run_row.model_responses[0]


@pytest.mark.anyio
async def test_duplicate_tool_call_prevented_and_ssh_completes_within_six_calls(
    api_and_db,
) -> None:
    """Task 2+3: duplicate tool call is rejected in trace while SD-RULE-001 finishes within <=6 executed calls."""
    client, db, _ = api_and_db
    ssh_alert = _seed_ssh_alert(db)

    mock_ollama = _make_mock_ollama_client(
        [
            _ollama_chat_payload(
                {
                    "action": "call_tool",
                    "tool_name": "check_ip_reputation",
                    "arguments": {"ip_address": "192.168.100.44"},
                }
            ),
            _ollama_chat_payload(
                {
                    "action": "call_tool",
                    "tool_name": "check_ip_reputation",
                    "arguments": {"ip_address": "192.168.100.44"},
                }
            ),
            _ollama_chat_payload(
                {
                    "action": "final",
                    "result": {
                        "verdict": "true_positive",
                        "severity": "high",
                        "summary": "SSH brute force followed by login success on bastion-01.",
                        "confirmed_evidence": [
                            {
                                "finding": "SSH failures followed by login success",
                                "explanation": "sshd events confirm failures and accepted login.",
                                "evidence": [
                                    {"event_id": "evt-ssh-101", "source": "events", "relevant_field": "raw_event"},
                                    {"event_id": "evt-ssh-102", "source": "events", "relevant_field": "raw_event"},
                                ],
                                "confidence": 0.92,
                            }
                        ],
                        "inferences": ["External or unauthorized actor likely guessed ops_admin credentials."],
                        "unknowns": ["Reputation of 192.168.100.44 is unknown locally."],
                        "recommendations": ["Reset ops_admin password and terminate active SSH sessions."],
                        "confidence": 0.9,
                    },
                }
            ),
        ]
    )

    out = await SocTriageAgent(db, ollama_client=mock_ollama, max_tool_calls=6).investigate_alert(
        ssh_alert.alert_id
    )
    assert out.run_status == "completed"
    assert out.case_status == "TRIAGED"

    trace = client.get(f"/api/v1/agent-runs/{out.run_id}/trace").json()
    assert trace["run"]["tool_calls_used"] <= 6
    assert trace["run"]["tool_calls_used"] == 1
    assert len(trace["tool_calls"]) == 2
    assert trace["tool_calls"][0]["status"] == "success"
    assert trace["tool_calls"][1]["status"] == "rejected"
    assert "duplicate" in (trace["tool_calls"][1]["error_message"] or "").lower()


def test_sequential_investigations_no_http_500_and_auditable_analyst_override(
    api_and_db, monkeypatch
) -> None:
    """Audit regression: sequential tool-using investigations avoid HTTP 500 and analyst overrides audit cleanly."""
    client, db, _ = api_and_db
    ssh_alert = _seed_ssh_alert(db)
    priv_alert = _seed_priv_esc_alert(db)
    from app.services import investigation_service

    # Sequential investigation 1 (priv_alert) runs search_logs tool + succeeds.
    monkeypatch.setattr(
        investigation_service,
        "build_ollama_client",
        lambda **_kwargs: _make_mock_ollama_client(
            [
                _ollama_chat_payload(
                    {
                        "action": "call_tool",
                        "tool_name": "search_logs",
                        "arguments": {"alert_id": priv_alert.alert_id},
                    }
                ),
                _ollama_chat_payload(
                    {
                        "action": "final",
                        "result": {
                            "verdict": "suspicious",
                            "severity": "high",
                            "summary": "Unverified local admin creation on WIN-DC-01.",
                            "confirmed_evidence": [
                                {
                                    "finding": "User created and added to Administrators",
                                    "explanation": "4720 and 4732 events confirmed.",
                                    "evidence": [
                                        {"event_id": "evt-4720-1", "source": "events", "relevant_field": "raw_event"},
                                        {"event_id": "evt-4732-1", "source": "events", "relevant_field": "raw_event"},
                                    ],
                                    "confidence": 0.9,
                                }
                            ],
                            "inferences": ["Possible unauthorized persistence."],
                            "unknowns": ["Change ticket status unknown."],
                            "recommendations": ["Audit svc_deploy logon history."],
                            "confidence": 0.85,
                        },
                    }
                ),
            ]
        ),
    )
    r1 = client.post(f"/api/v1/alerts/{priv_alert.alert_id}/investigate")
    assert r1.status_code == 200
    assert r1.json()["case_status"] == "TRIAGED"

    # Sequential investigation 2 (SD-RULE-001) also calls search_logs tool and persists Case without HTTP 500.
    monkeypatch.setattr(
        investigation_service,
        "build_ollama_client",
        lambda **_kwargs: _make_mock_ollama_client(
            [
                _ollama_chat_payload(
                    {
                        "action": "call_tool",
                        "tool_name": "search_logs",
                        "arguments": {"alert_id": ssh_alert.alert_id},
                    }
                ),
                _ollama_chat_payload(
                    {
                        "action": "final",
                        "result": {
                            "verdict": "true_positive",
                            "severity": "high",
                            "summary": "SSH brute force succeeded for ops_admin on bastion-01.",
                            "confirmed_evidence": [
                                {
                                    "finding": "SSH brute force followed by login",
                                    "explanation": "Failed SSH login followed by accepted password.",
                                    "evidence": [
                                        {"event_id": "evt-ssh-101", "source": "events", "relevant_field": "raw_event"},
                                        {"event_id": "evt-ssh-102", "source": "events", "relevant_field": "raw_event"},
                                    ],
                                    "confidence": 0.95,
                                }
                            ],
                            "inferences": ["Compromised password credential for ops_admin."],
                            "unknowns": ["External attribution of 192.168.100.44."],
                            "recommendations": ["Rotate ops_admin password and inspect bastion-01 sessions."],
                            "confidence": 0.92,
                        },
                    }
                ),
            ]
        ),
    )
    r2 = client.post(f"/api/v1/alerts/{ssh_alert.alert_id}/investigate")
    assert r2.status_code == 200
    body2 = r2.json()
    assert body2["case_status"] == "TRIAGED"

    # Analyst override is recorded in AuditLog and preserves original evidence + execution trace.
    login_test_analyst(client, db, username="analyst.jane")
    override_resp = client.patch(
        f"/api/v1/cases/{body2['case_id']}",
        json={
            "status": "CLOSED",
            "verdict": "false_positive",
            "reason": "Verified authorized penetration test from 192.168.100.44 per CR-2026-114.",
            "actor": "analyst.jane",
        },
    )
    assert override_resp.status_code == 200
    ov_body = override_resp.json()
    assert ov_body["status"] == "CLOSED"
    assert ov_body["verdict"] == "false_positive"
    assert ov_body["evidence_event_ids"] == ["evt-ssh-101", "evt-ssh-102"]

    trace_after = client.get(f"/api/v1/agent-runs/{body2['run_id']}/trace").json()
    override_audits = [a for a in trace_after["audit_logs"] if a["action"] == "analyst_override"]
    assert len(override_audits) == 1
    assert override_audits[0]["actor"] == "analyst.jane"
    assert override_audits[0]["details"]["previous"]["verdict"] == "true_positive"
    assert override_audits[0]["details"]["updated"]["verdict"] == "false_positive"


@pytest.mark.anyio
async def test_dynamic_event_id_enum_schema_and_rejection_of_unretrieved_event_id(
    api_and_db,
) -> None:
    """Dynamic Ollama JSON Schema constrains EvidenceReference.event_id and unretrieved SQLite IDs are rejected."""
    _, db, _ = api_and_db
    ssh_alert = _seed_ssh_alert(db)
    # Seed an unrelated SQLite event not linked to ssh_alert and never retrieved by tools.
    unrelated = Event(
        event_id="evt-unrelated-999",
        timestamp=datetime(2026, 12, 1, 9, 0, 0, tzinfo=timezone.utc),
        source_type="linux",
        source_file="linux_auth.log",
        source_line_number=99,
        source_event_id=None,
        hostname="bastion-02",
        event_category="authentication",
        action="login_success",
        username="bob",
        source_ip="10.0.0.5",
        process_name="sshd",
        process_id="999",
        event_severity="informational",
        raw_event="Accepted password for bob",
        additional_fields={},
    )
    db.add(unrelated)
    db.commit()

    from app.agent.schemas import build_ollama_response_schema, build_section_correction_schema

    schema = build_ollama_response_schema(["evt-ssh-102", "evt-ssh-101"])
    ev_ref = schema["$defs"]["EvidenceReference"]["properties"]["event_id"]
    assert ev_ref["type"] == "string"
    assert ev_ref["enum"] == ["evt-ssh-101", "evt-ssh-102"]
    assert "minLength" not in ev_ref

    sec_schema = build_section_correction_schema(["unknowns", "recommendations"])
    assert set(sec_schema["properties"].keys()) == {"unknowns", "recommendations"}
    assert sec_schema["required"] == ["unknowns", "recommendations"]
    assert sec_schema["additionalProperties"] is False

    # Model cites evt-unrelated-999 (exists in SQLite, NOT in allowed_event_ids) -> rejected immediately.
    bad_client = _make_mock_ollama_client(
        [
            _ollama_chat_payload(
                {
                    "action": "final",
                    "result": {
                        "verdict": "true_positive",
                        "severity": "high",
                        "summary": "SSH brute force succeeded for ops_admin on bastion-01.",
                        "confirmed_evidence": [
                            {
                                "finding": "SSH login events",
                                "explanation": "Unretrieved event cited.",
                                "evidence": [
                                    {"event_id": "evt-unrelated-999", "source": "events", "relevant_field": "raw_event"}
                                ],
                                "confidence": 0.9,
                            }
                        ],
                        "inferences": ["Credential compromise is likely."],
                        "unknowns": ["External attribution of 192.168.100.44."],
                        "recommendations": ["Rotate ops_admin credentials immediately."],
                        "confidence": 0.9,
                    },
                }
            )
        ]
    )
    out = await SocTriageAgent(db, ollama_client=bad_client, max_correction_attempts=1).investigate_alert(
        ssh_alert.alert_id
    )
    assert out.run_status == "invalid_output"
    assert out.case_status == "UNTRIAGED"
    assert "not present in retrieved or alert evidence" in (out.failure_reason or "").lower()
    case_row = db.scalar(select(Case).where(Case.case_id == out.case_id))
    assert case_row is not None
    assert case_row.evidence_event_ids == ["evt-ssh-101", "evt-ssh-102"]


def test_near_duplicate_summary_and_unsupported_telemetry_claim_validation(api_and_db) -> None:
    """Near-duplicate Jaccard overlap and unsupported telemetry claims (e.g. Administrators on SSH) fail validation."""
    _, db, _ = api_and_db
    ssh_alert = _seed_ssh_alert(db)

    from app.agent.evidence_validator import EvidenceValidationError, validate_investigation_evidence
    from app.schemas.agent import StructuredInvestigationResult

    near_dup = StructuredInvestigationResult.model_validate(
        {
            "verdict": "true_positive",
            "severity": "high",
            "summary": "Repeated failed SSH login attempts followed by accepted password for ops_admin on bastion-01.",
            "confirmed_evidence": [
                {
                    "finding": "SSH brute force followed by success",
                    "explanation": "Events confirm failed attempts then login success.",
                    "evidence": [{"event_id": "evt-ssh-101", "source": "events", "relevant_field": "raw_event"}],
                    "confidence": 0.9,
                }
            ],
            "inferences": ["Compromised password credential likely allowed remote shell access."],
            # Near-duplicate phrasing of summary disguised as unknowns:
            "unknowns": ["Repeated failed SSH login attempts followed by accepted password for ops_admin at bastion-01"],
            "recommendations": ["Rotate ops_admin password and inspect bastion-01 sessions."],
            "confidence": 0.85,
        }
    )
    ssh_events = db.scalars(
        select(Event).where(Event.event_id.in_(ssh_alert.evidence_event_ids))
    ).all()
    with pytest.raises(EvidenceValidationError) as exc_dup:
        validate_investigation_evidence(
            db,
            near_dup,
            require_confirmed_evidence=True,
            context_events=ssh_events,
            allowed_event_ids=["evt-ssh-101", "evt-ssh-102"],
        )
    assert exc_dup.value.is_section_only_error is True
    assert "unknowns" in exc_dup.value.invalid_sections

    # Unsupported claim mentioning 'Administrators' on SSH events:
    wrong_telemetry = StructuredInvestigationResult.model_validate(
        {
            "verdict": "true_positive",
            "severity": "high",
            "summary": "A newly created account was added to the Administrators group on bastion-01.",
            "confirmed_evidence": [
                {
                    "finding": "Account added to Administrators",
                    "explanation": "SSH log shows login events.",
                    "evidence": [{"event_id": "evt-ssh-101", "source": "events", "relevant_field": "raw_event"}],
                    "confidence": 0.9,
                }
            ],
            "inferences": ["Privilege escalation attempt."],
            "unknowns": ["Whether any approved change ticket exists."],
            "recommendations": ["Review group membership changes."],
            "confidence": 0.85,
        }
    )
    with pytest.raises(EvidenceValidationError) as exc_tel:
        validate_investigation_evidence(
            db,
            wrong_telemetry,
            require_confirmed_evidence=True,
            context_events=db.scalars(select(Event).where(Event.event_id.in_(ssh_alert.evidence_event_ids))).all(),
            allowed_event_ids=["evt-ssh-101", "evt-ssh-102"],
        )
    assert "administrators" in str(exc_tel.value).lower()


@pytest.mark.anyio
async def test_targeted_section_correction_preserves_verified_confirmed_evidence(
    api_and_db,
) -> None:
    """Targeted SectionCorrectionPayload fixes invalid unknowns while preserving verified confirmed_evidence unchanged."""
    _, db, _ = api_and_db
    priv_alert = _seed_priv_esc_alert(db)

    client = _make_mock_ollama_client(
        [
            # Step 1: Valid confirmed_evidence, but unknowns duplicates summary.
            _ollama_chat_payload(
                {
                    "action": "final",
                    "result": {
                        "verdict": "suspicious",
                        "severity": "high",
                        "summary": "Account temp_maint01 was created and added to local Administrators on WIN-DC-01.",
                        "confirmed_evidence": [
                            {
                                "finding": "Local Administrators privilege escalation",
                                "explanation": "Event 4720 created temp_maint01 and 4732 added it to Administrators.",
                                "evidence": [
                                    {"event_id": "evt-4720-1", "source": "events", "relevant_field": "raw_event"},
                                    {"event_id": "evt-4732-1", "source": "events", "relevant_field": "raw_event"},
                                ],
                                "confidence": 0.91,
                            }
                        ],
                        "inferences": ["Unauthorized privilege persistence by svc_deploy cannot be ruled out."],
                        "unknowns": ["Account temp_maint01 was created and added to local Administrators on WIN-DC-01."],
                        "recommendations": ["Confirm change authorization with IT operations and inspect svc_deploy."],
                        "confidence": 0.86,
                    },
                }
            ),
            # Step 2: Targeted section correction returns ONLY unknowns schema payload.
            _ollama_chat_payload(
                {
                    "unknowns": [
                        "Whether an approved ITSM change ticket authorized temp_maint01 creation and group membership."
                    ]
                }
            ),
        ]
    )

    out = await SocTriageAgent(db, ollama_client=client, max_correction_attempts=1).investigate_alert(
        priv_alert.alert_id
    )
    assert out.run_status == "completed"
    assert out.case_status == "TRIAGED"

    run_row = db.scalar(select(AgentRun).where(AgentRun.run_id == out.run_id))
    assert run_row is not None
    assert len(run_row.model_responses) == 2
    assert run_row.model_responses[1]["correction_mode"] == "targeted_sections"
    assert run_row.model_responses[1]["target_sections"] == ["unknowns"]

    case_row = db.scalar(select(Case).where(Case.case_id == out.case_id))
    assert case_row is not None
    assert case_row.evidence_event_ids == ["evt-4720-1", "evt-4732-1"]
    assert case_row.confirmed_evidence[0]["finding"] == "Local Administrators privilege escalation"
    assert case_row.unknowns == [
        "Whether an approved ITSM change ticket authorized temp_maint01 creation and group membership."
    ]


@pytest.mark.anyio
async def test_targeted_section_correction_fails_closed_to_untriaged_after_one_attempt(
    api_and_db,
) -> None:
    """Targeted correction is strictly capped at 1 attempt and falls back to UNTRIAGED if still duplicate."""
    _, db, _ = api_and_db
    priv_alert = _seed_priv_esc_alert(db)

    summary_text = "Account temp_maint01 was created and added to local Administrators on WIN-DC-01."
    client = _make_mock_ollama_client(
        [
            _ollama_chat_payload(
                {
                    "action": "final",
                    "result": {
                        "verdict": "suspicious",
                        "severity": "high",
                        "summary": summary_text,
                        "confirmed_evidence": [
                            {
                                "finding": "Local Administrators privilege escalation",
                                "explanation": "Event 4720 created temp_maint01 and 4732 added it to Administrators.",
                                "evidence": [
                                    {"event_id": "evt-4720-1", "source": "events", "relevant_field": "raw_event"},
                                    {"event_id": "evt-4732-1", "source": "events", "relevant_field": "raw_event"},
                                ],
                                "confidence": 0.91,
                            }
                        ],
                        "inferences": ["Unauthorized privilege escalation attempt."],
                        "unknowns": [summary_text],
                        "recommendations": ["Audit svc_deploy activity."],
                        "confidence": 0.85,
                    },
                }
            ),
            # Correction attempt ALSO repeats summary -> must fail closed after 1 attempt.
            _ollama_chat_payload({"unknowns": [summary_text]}),
        ]
    )

    out = await SocTriageAgent(db, ollama_client=client, max_correction_attempts=1).investigate_alert(
        priv_alert.alert_id
    )
    assert out.run_status == "invalid_output"
    assert out.case_status == "UNTRIAGED"
    case_row = db.scalar(select(Case).where(Case.case_id == out.case_id))
    assert case_row is not None
    assert case_row.evidence_event_ids == ["evt-4720-1", "evt-4732-1"]
    run_row = db.scalar(select(AgentRun).where(AgentRun.run_id == out.run_id))
    assert run_row is not None
    assert len(run_row.model_responses) == 2
