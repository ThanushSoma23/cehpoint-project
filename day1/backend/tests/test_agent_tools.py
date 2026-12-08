"""Automated tests for the four read-only SOC investigation tools and ToolExecutor."""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
import time

import pytest
from pydantic import BaseModel, ValidationError
from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.agent.tools.executor import ToolDefinition, ToolExecutor, build_default_tool_registry  # noqa: E402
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
from app.database import create_db_engine, init_db  # noqa: E402
from app.models.alert import Alert  # noqa: E402
from app.models.case import Case  # noqa: E402
from app.models.event import Event  # noqa: E402


@pytest.fixture()
def db_session(tmp_path: Path):
    """Provide a file-backed isolated SQLite session for read-only tool testing."""
    db_file = tmp_path / "tools_test.db"
    engine = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    init_db(engine)
    SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
        engine.dispose()


def _seed_investigation_data(db: Session) -> dict[str, str]:
    t0 = datetime(2026, 12, 1, 8, 10, 0, tzinfo=timezone.utc)
    events = [
        Event(
            event_id="evt-ssh-fail-1",
            timestamp=t0,
            source_type="linux",
            source_file="linux_auth.log",
            source_line_number=101,
            source_event_id=None,
            hostname="bastion-01",
            event_category="authentication",
            action="login_failure",
            username="ops_admin",
            source_ip="192.168.100.44",
            process_name="sshd",
            process_id="22100",
            event_severity="low",
            raw_event="2026-12-01T08:10:00Z bastion-01 sshd[22100]: Failed password for ops_admin from 192.168.100.44",
            additional_fields={},
        ),
        Event(
            event_id="evt-ssh-ok-1",
            timestamp=t0 + timedelta(minutes=2),
            source_type="linux",
            source_file="linux_auth.log",
            source_line_number=108,
            source_event_id=None,
            hostname="bastion-01",
            event_category="authentication",
            action="login_success",
            username="ops_admin",
            source_ip="192.168.100.44",
            process_name="sshd",
            process_id="22105",
            event_severity="informational",
            raw_event="2026-12-01T08:12:00Z bastion-01 sshd[22105]: Accepted password for ops_admin from 192.168.100.44",
            additional_fields={},
        ),
        Event(
            event_id="evt-proc-parent",
            timestamp=t0 + timedelta(hours=1),
            source_type="windows",
            source_file="windows_security.jsonl",
            source_line_number=500,
            source_event_id=4688,
            hostname="WS-FIN-014",
            event_category="process",
            action="process_created",
            username="alice.morgan",
            process_name="WINWORD.EXE",
            process_id="4112",
            parent_process_id="2100",
            command_line="WINWORD.EXE C:\\Users\\alice\\invoice.docm",
            event_severity="informational",
            raw_event='{"EventID":4688,"NewProcessName":"WINWORD.EXE","NewProcessId":"4112","ParentProcessId":"2100"}',
            additional_fields={},
        ),
        Event(
            event_id="evt-proc-child",
            timestamp=t0 + timedelta(hours=1, seconds=5),
            source_type="windows",
            source_file="windows_security.jsonl",
            source_line_number=501,
            source_event_id=4688,
            hostname="WS-FIN-014",
            event_category="process",
            action="process_created",
            username="alice.morgan",
            process_name="powershell.exe",
            process_id="7844",
            parent_process_id="4112",
            command_line="powershell.exe -EncodedCommand ZQBjAGgAbwA=",
            event_severity="high",
            raw_event='{"EventID":4688,"NewProcessName":"powershell.exe","NewProcessId":"7844","ParentProcessId":"4112"}',
            additional_fields={},
        ),
    ]
    alert_ssh = Alert(
        alert_id="alert-ssh-1",
        rule_id="SD-RULE-001",
        title="SSH Brute Force Followed by Successful Login",
        description="Brute force SSH login from 192.168.100.44",
        severity="high",
        status="open",
        hostname="bastion-01",
        username="ops_admin",
        source_ip="192.168.100.44",
        first_seen=t0,
        last_seen=t0 + timedelta(minutes=2),
        event_count=2,
        evidence_event_ids=["evt-ssh-fail-1", "evt-ssh-ok-1"],
    )
    alert_ps = Alert(
        alert_id="alert-ps-1",
        rule_id="SD-RULE-003",
        title="Suspicious PowerShell Execution",
        description="Encoded PowerShell spawned by WINWORD.EXE",
        severity="high",
        status="open",
        hostname="WS-FIN-014",
        username="alice.morgan",
        source_ip=None,
        first_seen=t0 + timedelta(hours=1),
        last_seen=t0 + timedelta(hours=1, seconds=5),
        event_count=2,
        evidence_event_ids=["evt-proc-parent", "evt-proc-child"],
    )
    prior_case = Case(
        case_id="case-hist-1",
        alert_id="alert-ssh-1",
        title="Prior SSH Brute Force Incident",
        status="TRIAGED",
        severity="high",
        verdict="true_positive",
        summary="Historical brute-force attack targeting ops_admin from 192.168.100.44.",
        confirmed_evidence=[],
        inferences=[],
        unknowns=[],
        recommendations=[],
        evidence_event_ids=["evt-ssh-fail-1"],
    )
    db.add_all(events + [alert_ssh, alert_ps, prior_case])
    db.commit()
    return {"alert_ssh": "alert-ssh-1", "alert_ps": "alert-ps-1", "prior_case": "case-hist-1"}


def test_search_logs_matches_events_and_handles_missing_alert(db_session: Session) -> None:
    _seed_investigation_data(db_session)

    res = run_search_logs(
        db_session,
        SearchLogsInput(source_ip="192.168.100.44", search_terms=["Failed"]),
    )
    assert res.matched_count == 1
    assert res.returned_count == 1
    assert res.events[0].event_id == "evt-ssh-fail-1"
    assert res.events[0].source_reference == "linux_auth.log:101"
    assert "Failed password" in res.events[0].raw_event

    # Scoping by alert_id without extra filters returns alert context cleanly.
    res_alert = run_search_logs(db_session, SearchLogsInput(alert_id="alert-ssh-1"))
    assert res_alert.matched_count == 2
    assert [e.event_id for e in res_alert.events] == ["evt-ssh-fail-1", "evt-ssh-ok-1"]

    # Missing alert_id handled gracefully without inventing records.
    missing = run_search_logs(db_session, SearchLogsInput(alert_id="no-such-alert"))
    assert missing.matched_count == 0
    assert missing.events == []
    assert "not found" in (missing.note or "").lower()

    # Correct hostname handling returns matching host events without requiring source_ip.
    by_host = run_search_logs(db_session, SearchLogsInput(hostname="WS-FIN-014"))
    assert by_host.matched_count == 2
    assert [e.event_id for e in by_host.events] == ["evt-proc-parent", "evt-proc-child"]


def test_check_ip_reputation_returns_unknown_without_dataset_and_reads_local_feed(
    tmp_path: Path,
) -> None:
    # Empty directory -> must return unknown, never invent intelligence.
    empty_dir = tmp_path / "empty_rep"
    empty_dir.mkdir()
    res_unknown = run_check_ip_reputation(
        CheckIpReputationInput(ip_address="192.168.100.44"),
        reputation_dir=empty_dir,
    )
    assert res_unknown.verdict == "unknown"
    assert "no reliable local ip reputation dataset" in res_unknown.reason.lower()

    # Configured local JSON dataset -> matches exact IP and CIDR cleanly.
    rep_dir = tmp_path / "rep_data"
    rep_dir.mkdir()
    (rep_dir / "local_intel.json").write_text(
        json.dumps(
            {
                "198.51.100.25": {
                    "verdict": "known_bad",
                    "reason": "Observed C2 scanner in internal blocklist",
                    "source": "internal_blocklist_v1",
                },
                "10.10.0.0/16": {
                    "verdict": "known_good",
                    "reason": "Internal corporate subnet",
                    "source": "corp_cidr_inventory",
                },
            }
        ),
        encoding="utf-8",
    )
    bad = run_check_ip_reputation(
        CheckIpReputationInput(ip_address="198.51.100.25"),
        reputation_dir=rep_dir,
    )
    assert bad.verdict == "known_bad"
    assert bad.source == "internal_blocklist_v1"

    good = run_check_ip_reputation(
        CheckIpReputationInput(ip_address="10.10.2.15"),
        reputation_dir=rep_dir,
    )
    assert good.verdict == "known_good"

    unlisted = run_check_ip_reputation(
        CheckIpReputationInput(ip_address="203.0.113.99"),
        reputation_dir=rep_dir,
    )
    assert unlisted.verdict == "unknown"


def test_get_process_tree_reconstructs_relationships_without_inventing_missing_parents(
    db_session: Session,
) -> None:
    _seed_investigation_data(db_session)

    tree = run_get_process_tree(db_session, GetProcessTreeInput(alert_id="alert-ps-1"))
    assert len(tree.nodes) == 2
    assert len(tree.relationships) == 1
    rel = tree.relationships[0]
    assert rel.parent_event_id == "evt-proc-parent"
    assert rel.parent_process_name == "WINWORD.EXE"
    assert rel.child_event_id == "evt-proc-child"
    assert rel.child_process_name == "powershell.exe"
    assert rel.supporting_event_ids == ["evt-proc-parent", "evt-proc-child"]

    # PID 2100 (parent of WINWORD.EXE) is not persisted -> explicitly reported as missing, not invented.
    assert len(tree.missing_parents) == 1
    assert tree.missing_parents[0].missing_parent_process_id == "2100"
    assert tree.missing_parents[0].child_event_id == "evt-proc-parent"

    # Missing event IDs return empty tree gracefully.
    empty = run_get_process_tree(db_session, GetProcessTreeInput(event_ids=["missing-evt"]))
    assert empty.nodes == []
    assert empty.relationships == []


def test_search_past_cases_returns_similarity_explanation_and_advisory(
    db_session: Session,
) -> None:
    _seed_investigation_data(db_session)

    res = run_search_past_cases(
        db_session,
        SearchPastCasesInput(
            ip_address="192.168.100.44",
            username="ops_admin",
            detection_rule="SD-RULE-001",
        ),
    )
    assert res.total_matches == 1
    match = res.cases[0]
    assert match.case_id == "case-hist-1"
    assert "matching source IP" in match.similarity_explanation
    assert "matching username" in match.similarity_explanation
    assert "same detection rule" in match.similarity_explanation
    assert "not proof" in res.advisory.lower() or "must not be treated as proof" in res.advisory.lower()


def test_invalid_tool_inputs_rejected(db_session: Session) -> None:
    with pytest.raises(ValidationError):
        SearchLogsInput()  # No filters
    with pytest.raises(ValidationError):
        SearchLogsInput(source_ip="not-an-ip")
    # Passing a hostname into source_ip must be rejected with a clear hint, never coerced.
    with pytest.raises(ValidationError) as exc_info:
        SearchLogsInput(source_ip="WS-FIN-014")
    assert "hostname" in str(exc_info.value).lower()
    with pytest.raises(ValidationError):
        SearchLogsInput(
            start_time=datetime(2026, 12, 2, tzinfo=timezone.utc),
            end_time=datetime(2026, 12, 1, tzinfo=timezone.utc),
        )
    with pytest.raises(ValidationError):
        CheckIpReputationInput(ip_address="999.999.999.999")
    with pytest.raises(ValidationError):
        CheckIpReputationInput(ip_address="WS-FIN-014")
    with pytest.raises(ValidationError):
        GetProcessTreeInput(process_id="abc")
    with pytest.raises(ValidationError):
        SearchPastCasesInput()  # No criteria
    with pytest.raises(ValidationError):
        SearchLogsInput(username="alice", unexpected_field="x")  # extra=forbid

    # ToolExecutor must validate before invocation and record the failure in the trace.
    executor = ToolExecutor(db_session, max_calls=6, timeout_seconds=5.0)
    rec = executor.execute("search_logs", {"source_ip": "WS-FIN-014"})
    assert rec.status == "error"
    assert rec.output is None
    assert "not a valid ipv4 or ipv6 address" in (rec.error_message or "").lower()
    assert "hostname" in (rec.error_message or "").lower()


def test_tool_executor_read_only_limit_timeout_and_error_recording(db_session: Session) -> None:
    _seed_investigation_data(db_session)

    # 1. Unknown tool name & invalid arguments recorded in trace.
    executor = ToolExecutor(db_session, max_calls=6, timeout_seconds=5.0)
    bad_tool = executor.execute("exec_shell", {"cmd": "whoami"})
    assert bad_tool.status == "error"
    assert "disallowed" in (bad_tool.error_message or "").lower()

    bad_args = executor.execute("check_ip_reputation", {"ip_address": "invalid"})
    assert bad_args.status == "error"
    assert "invalid tool input" in (bad_args.error_message or "").lower()

    # Calls 3..6 succeed (with distinct IPs), duplicate is rejected, call 7 is rejected by 6-call cap.
    for i in range(4):
        ok = executor.execute("check_ip_reputation", {"ip_address": f"192.168.100.{40 + i}"})
        assert ok.status == "success"

    rejected = executor.execute("check_ip_reputation", {"ip_address": "192.168.100.49"})
    assert rejected.status == "rejected"
    assert "limit reached" in (rejected.error_message or "").lower()

    # 1b. Duplicate tool-call prevention with equivalent arguments (including whitespace normalization).
    dedup_exec = ToolExecutor(db_session, max_calls=6, timeout_seconds=5.0)
    first_call = dedup_exec.execute(
        "search_logs", {"hostname": "WS-FIN-014", "search_terms": ["powershell", "WINWORD"]}
    )
    assert first_call.status == "success"
    dup_call = dedup_exec.execute(
        "search_logs", {"hostname": " ws-fin-014 ", "search_terms": ["winword", "POWERSHELL"]}
    )
    assert dup_call.status == "rejected"
    assert "duplicate tool call prevented" in (dup_call.error_message or "").lower()

    # 2. Timeout enforcement (~0.1s timeout on slow tool does not hang).
    class _EmptyArgs(BaseModel):
        flag: bool = True

    def _slow_handler(_db: Session, _params: BaseModel) -> BaseModel:
        time.sleep(0.5)
        return _EmptyArgs()

    slow_registry = dict(build_default_tool_registry())
    slow_registry["search_logs"] = ToolDefinition(
        name="search_logs",
        description="slow test tool",
        input_model=_EmptyArgs,
        requires_db=True,
        handler=_slow_handler,
    )
    timeout_exec = ToolExecutor(
        db_session, max_calls=6, timeout_seconds=0.05, registry=slow_registry
    )
    timed_out = timeout_exec.execute("search_logs", {"flag": True})
    assert timed_out.status == "timeout"
    assert "exceeded execution timeout" in (timed_out.error_message or "").lower()

    # 3. PRAGMA query_only=ON prevents writes inside any DB tool.
    def _mutating_handler(ro_db: Session, _params: BaseModel) -> BaseModel:
        ro_db.execute(text("DELETE FROM events"))
        return _EmptyArgs()

    write_registry = {
        "search_logs": ToolDefinition(
            name="search_logs",
            description="mutating test tool",
            input_model=_EmptyArgs,
            requires_db=True,
            handler=_mutating_handler,
        )
    }
    ro_exec = ToolExecutor(db_session, max_calls=6, timeout_seconds=5.0, registry=write_registry)
    blocked_write = ro_exec.execute("search_logs", {"flag": True})
    assert blocked_write.status == "error"
    assert "readonly" in (blocked_write.error_message or "").lower() or "attempt to write" in (
        blocked_write.error_message or ""
    ).lower()


def test_file_sqlite_pool_not_poisoned_and_memory_timeout_restores_writable(tmp_path: Path) -> None:
    """Audit regression: PRAGMA query_only=ON must never poison pooled or :memory: sessions."""
    # 1. File-backed engine with pool_size=1 to force connection reuse.
    from sqlalchemy import create_engine
    from sqlalchemy.pool import QueuePool

    db_file = tmp_path / "pool_test.db"
    pooled_engine = create_engine(
        f"sqlite:///{db_file.as_posix()}",
        connect_args={"check_same_thread": False},
        poolclass=QueuePool,
        pool_size=1,
        max_overflow=0,
    )
    init_db(pooled_engine)
    PoolSession = sessionmaker(autocommit=False, autoflush=False, bind=pooled_engine)
    try:
        with PoolSession() as db:
            _seed_investigation_data(db)

        # Open a second session and run a DB-backed tool (isolated NullPool engine).
        with PoolSession() as caller_db:
            caller_db.close()
        with PoolSession() as caller_db:
            executor = ToolExecutor(caller_db, max_calls=6, timeout_seconds=5.0)
            res = executor.execute("search_logs", {"alert_id": "alert-ssh-1"})
            assert res.status == "success"

        # Now check out the pooled connection again and write to verify query_only was reset to OFF.
        with PoolSession() as write_db:
            write_db.add(
                Case(
                    case_id="case-after-ro-tool",
                    alert_id="alert-ssh-1",
                    title="Post-tool write check",
                    status="UNTRIAGED",
                    severity="low",
                    verdict="unknown",
                    summary="Verify pool connection remains writable.",
                    confirmed_evidence=[],
                    inferences=[],
                    unknowns=[],
                    recommendations=[],
                    evidence_event_ids=[],
                )
            )
            write_db.commit()
    finally:
        pooled_engine.dispose()

    # 1b. Multi-connection QueuePool regression (exact SD-RULE-001 HTTP 500 scenario):
    # Pre-warm 3 connections in QueuePool, run read-only tool, then verify ALL pooled connections remain writable.
    db_file_multi = tmp_path / "pool_multi.db"
    multi_engine = create_engine(
        f"sqlite:///{db_file_multi.as_posix()}",
        connect_args={"check_same_thread": False},
        poolclass=QueuePool,
        pool_size=3,
        max_overflow=0,
    )
    init_db(multi_engine)
    MultiSession = sessionmaker(autocommit=False, autoflush=False, bind=multi_engine)
    try:
        with MultiSession() as db:
            _seed_investigation_data(db)

        # Warm 3 distinct pooled connections.
        s_a, s_b, s_c = MultiSession(), MultiSession(), MultiSession()
        s_a.execute(text("SELECT 1"))
        s_b.execute(text("SELECT 1"))
        s_c.execute(text("SELECT 1"))
        s_a.close(); s_b.close(); s_c.close()

        with MultiSession() as caller_db:
            caller_db.execute(text("SELECT 1"))
            executor = ToolExecutor(caller_db, max_calls=6, timeout_seconds=5.0)
            assert executor.execute("search_logs", {"alert_id": "alert-ssh-1"}).status == "success"

        # Check all 3 pooled connections are writable (PRAGMA query_only == 0).
        check_sessions = [MultiSession(), MultiSession(), MultiSession()]
        try:
            for cs in check_sessions:
                assert cs.execute(text("PRAGMA query_only")).scalar() == 0
        finally:
            for cs in check_sessions:
                cs.close()
    finally:
        multi_engine.dispose()

    # 2. In-memory SQLite timeout must restore PRAGMA query_only=OFF on caller session.
    mem_engine = create_db_engine("sqlite:///:memory:")
    init_db(mem_engine)
    MemSession = sessionmaker(autocommit=False, autoflush=False, bind=mem_engine)
    try:
        with MemSession() as mem_db:
            class _WaitArgs(BaseModel):
                ok: bool = True

            def _slow_db_tool(db_arg: Session, _params: BaseModel) -> BaseModel:
                db_arg.execute(text("SELECT 1"))
                time.sleep(0.25)
                return _WaitArgs()

            reg = {
                "search_logs": ToolDefinition(
                    name="search_logs",
                    description="slow in-memory tool",
                    input_model=_WaitArgs,
                    requires_db=True,
                    handler=_slow_db_tool,
                )
            }
            mem_exec = ToolExecutor(mem_db, max_calls=6, timeout_seconds=0.05, registry=reg)
            rec = mem_exec.execute("search_logs", {"ok": True})
            assert rec.status == "timeout"
            # Wait briefly for worker thread to exit before writing to same :memory: connection.
            time.sleep(0.3)
            assert mem_db.execute(text("PRAGMA query_only")).scalar() == 0
    finally:
        mem_engine.dispose()
