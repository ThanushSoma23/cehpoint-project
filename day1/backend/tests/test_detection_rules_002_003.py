"""Automated tests for SD-RULE-002, SD-RULE-003, and cross-rule DetectionEngine."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import uuid

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = REPO_ROOT / "backend"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.database import create_db_engine, init_db  # noqa: E402
from app.detection import (  # noqa: E402
    DetectionEngine,
    NewAdminAccountRule,
    SuspiciousPowerShellRule,
)
from app.ingestion import ingest_sample_dataset  # noqa: E402
from app.models.alert import Alert  # noqa: E402
from app.models.event import Event  # noqa: E402
from generator.generate import generate_dataset  # noqa: E402


@pytest.fixture()
def temp_db_session(tmp_path: Path):
    """Provide an isolated temporary SQLite database and session for each test."""
    db_file = tmp_path / "test_detection_all.db"
    test_engine = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    init_db(test_engine)
    TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)
    session = TestSessionLocal()
    try:
        yield session
    finally:
        session.close()
        test_engine.dispose()


def _make_4720(
    *,
    ts: datetime,
    hostname: str = "WIN-DC-01",
    target_user: str = "temp_maint01",
    actor: str = "svc_deploy",
    line_number: int = 1,
) -> Event:
    return Event(
        event_id=str(uuid.uuid4()),
        timestamp=ts,
        source_type="windows",
        source_file="windows_security.jsonl",
        source_line_number=line_number,
        source_event_id=4720,
        hostname=hostname,
        event_category="account_management",
        action="user_created",
        username=target_user,
        source_ip=None,
        destination_ip=None,
        process_name=None,
        process_id=None,
        parent_process_id=None,
        command_line=None,
        event_severity="informational",
        raw_event=f'{{"EventID":4720,"TargetUserName":"{target_user}"}}',
        additional_fields={
            "subject_user_name": actor,
            "sam_account_name": target_user,
        },
    )


def _make_4732(
    *,
    ts: datetime,
    hostname: str = "WIN-DC-01",
    target_user: str = "temp_maint01",
    group_name: str = "Administrators",
    actor: str = "svc_deploy",
    line_number: int = 2,
) -> Event:
    return Event(
        event_id=str(uuid.uuid4()),
        timestamp=ts,
        source_type="windows",
        source_file="windows_security.jsonl",
        source_line_number=line_number,
        source_event_id=4732,
        hostname=hostname,
        event_category="account_management",
        action="group_member_added",
        username=target_user,
        source_ip=None,
        destination_ip=None,
        process_name=None,
        process_id=None,
        parent_process_id=None,
        command_line=None,
        event_severity="informational",
        raw_event=f'{{"EventID":4732,"TargetUserName":"{group_name}","AccountName":"{target_user}"}}',
        additional_fields={
            "group_name": group_name,
            "member_name": f"CN={target_user},CN=Users,DC=corp,DC=local",
            "subject_user_name": actor,
        },
    )


def _make_4688(
    *,
    ts: datetime,
    hostname: str = "WS-FIN-014",
    process_name: str,
    process_id: str | None,
    parent_process_id: str | None,
    command_line: str = "",
    username: str = "alice.morgan",
    line_number: int = 1,
) -> Event:
    return Event(
        event_id=str(uuid.uuid4()),
        timestamp=ts,
        source_type="windows",
        source_file="windows_security.jsonl",
        source_line_number=line_number,
        source_event_id=4688,
        hostname=hostname,
        event_category="process",
        action="process_created",
        username=username,
        source_ip=None,
        destination_ip=None,
        process_name=process_name,
        process_id=process_id,
        parent_process_id=parent_process_id,
        command_line=command_line or process_name,
        event_severity="informational",
        raw_event=f'{{"EventID":4688,"NewProcessName":"{process_name}"}}',
        additional_fields={},
    )


# --- SD-RULE-002 tests ---


def test_rule002_new_admin_account_triggers_alert(temp_db_session: Session) -> None:
    """Account creation (4720) followed by Administrators add (4732) must alert."""
    t0 = datetime(2026, 12, 1, 11, 34, 10, tzinfo=timezone.utc)
    e_create = _make_4720(ts=t0, actor="svc_deploy", target_user="temp_maint01", line_number=1)
    e_admin = _make_4732(
        ts=t0 + timedelta(seconds=52),
        actor="svc_deploy",
        target_user="temp_maint01",
        group_name="Administrators",
        line_number=2,
    )
    temp_db_session.add_all([e_create, e_admin])
    temp_db_session.commit()

    summary = DetectionEngine(rules=[NewAdminAccountRule()]).run(temp_db_session)
    assert summary.alerts_generated == 1
    assert summary.alerts_persisted == 1
    alert = summary.alerts[0]
    assert alert.rule_id == "SD-RULE-002"
    assert alert.severity == "high"
    assert alert.hostname == "WIN-DC-01"
    assert alert.username == "temp_maint01"
    assert alert.event_count == 2
    assert alert.evidence_event_ids == [e_create.event_id, e_admin.event_id]


def test_rule002_account_creation_without_group_addition_does_not_trigger(
    temp_db_session: Session,
) -> None:
    """Standalone 4720 account creation must not trigger SD-RULE-002."""
    t0 = datetime(2026, 12, 1, 11, 0, 0, tzinfo=timezone.utc)
    temp_db_session.add(_make_4720(ts=t0, target_user="svc_app_01"))
    temp_db_session.commit()

    summary = DetectionEngine(rules=[NewAdminAccountRule()]).run(temp_db_session)
    assert summary.alerts_generated == 0


def test_rule002_remote_desktop_users_addition_does_not_trigger(
    temp_db_session: Session,
) -> None:
    """Adding a new account to Remote Desktop Users must not trigger SD-RULE-002."""
    t0 = datetime(2026, 12, 1, 14, 5, 10, tzinfo=timezone.utc)
    temp_db_session.add_all(
        [
            _make_4720(ts=t0, target_user="intern_jdoe", actor="it_helpdesk", line_number=1),
            _make_4732(
                ts=t0 + timedelta(seconds=50),
                target_user="intern_jdoe",
                group_name="Remote Desktop Users",
                actor="it_helpdesk",
                line_number=2,
            ),
        ]
    )
    temp_db_session.commit()

    summary = DetectionEngine(rules=[NewAdminAccountRule()]).run(temp_db_session)
    assert summary.alerts_generated == 0


def test_rule002_different_target_accounts_do_not_correlate(temp_db_session: Session) -> None:
    """4720 for user A and 4732 Administrators for user B must not correlate."""
    t0 = datetime(2026, 12, 1, 11, 0, 0, tzinfo=timezone.utc)
    temp_db_session.add_all(
        [
            _make_4720(ts=t0, target_user="user_a", line_number=1),
            _make_4732(
                ts=t0 + timedelta(minutes=1),
                target_user="user_b",
                group_name="Administrators",
                line_number=2,
            ),
        ]
    )
    temp_db_session.commit()

    summary = DetectionEngine(rules=[NewAdminAccountRule()]).run(temp_db_session)
    assert summary.alerts_generated == 0


def test_rule002_different_hosts_do_not_correlate(temp_db_session: Session) -> None:
    """4720 on WIN-DC-01 and 4732 on WIN-APP-01 must not correlate."""
    t0 = datetime(2026, 12, 1, 11, 0, 0, tzinfo=timezone.utc)
    temp_db_session.add_all(
        [
            _make_4720(ts=t0, hostname="WIN-DC-01", target_user="temp_maint01", line_number=1),
            _make_4732(
                ts=t0 + timedelta(minutes=1),
                hostname="WIN-APP-01",
                target_user="temp_maint01",
                group_name="Administrators",
                line_number=2,
            ),
        ]
    )
    temp_db_session.commit()

    summary = DetectionEngine(rules=[NewAdminAccountRule()]).run(temp_db_session)
    assert summary.alerts_generated == 0


def test_rule002_group_addition_before_creation_does_not_trigger(
    temp_db_session: Session,
) -> None:
    """4732 occurring before 4720 must not trigger SD-RULE-002."""
    t0 = datetime(2026, 12, 1, 11, 0, 0, tzinfo=timezone.utc)
    temp_db_session.add_all(
        [
            _make_4732(
                ts=t0,
                target_user="temp_maint01",
                group_name="Administrators",
                line_number=1,
            ),
            _make_4720(
                ts=t0 + timedelta(minutes=1),
                target_user="temp_maint01",
                line_number=2,
            ),
        ]
    )
    temp_db_session.commit()

    summary = DetectionEngine(rules=[NewAdminAccountRule()]).run(temp_db_session)
    assert summary.alerts_generated == 0


def test_rule002_outside_time_window_does_not_trigger(temp_db_session: Session) -> None:
    """4732 occurring outside the configured 10-minute window must not trigger."""
    t0 = datetime(2026, 12, 1, 11, 0, 0, tzinfo=timezone.utc)
    temp_db_session.add_all(
        [
            _make_4720(ts=t0, target_user="temp_maint01", line_number=1),
            _make_4732(
                ts=t0 + timedelta(minutes=11),
                target_user="temp_maint01",
                group_name="Administrators",
                line_number=2,
            ),
        ]
    )
    temp_db_session.commit()

    summary = DetectionEngine(rules=[NewAdminAccountRule(window_minutes=10)]).run(temp_db_session)
    assert summary.alerts_generated == 0


# --- SD-RULE-003 tests ---


def test_rule003_suspicious_powershell_with_ancestry_triggers_alert(
    temp_db_session: Session,
) -> None:
    """Coherent Office -> PowerShell chain with suspicious flags must alert and capture full chain."""
    t0 = datetime(2026, 12, 1, 15, 20, 0, tzinfo=timezone.utc)
    e_exp = _make_4688(
        ts=t0,
        process_name="explorer.exe",
        process_id="2048",
        parent_process_id="1100",
        line_number=1,
    )
    e_word = _make_4688(
        ts=t0 + timedelta(seconds=15),
        process_name="WINWORD.EXE",
        process_id="4112",
        parent_process_id="2048",
        line_number=2,
    )
    e_ps = _make_4688(
        ts=t0 + timedelta(seconds=22),
        process_name="powershell.exe",
        process_id="7844",
        parent_process_id="4112",
        command_line=(
            "powershell.exe -NoProfile -WindowStyle Hidden "
            "-ExecutionPolicy Bypass -EncodedCommand VwByAGkAdABlAA=="
        ),
        line_number=3,
    )
    temp_db_session.add_all([e_exp, e_word, e_ps])
    temp_db_session.commit()

    summary = DetectionEngine(rules=[SuspiciousPowerShellRule()]).run(temp_db_session)
    assert summary.alerts_generated == 1
    alert = summary.alerts[0]
    assert alert.rule_id == "SD-RULE-003"
    assert alert.severity == "high"
    assert alert.hostname == "WS-FIN-014"
    assert alert.username == "alice.morgan"
    assert alert.event_count == 3
    assert alert.evidence_event_ids == [e_exp.event_id, e_word.event_id, e_ps.event_id]


def test_rule003_benign_get_service_powershell_does_not_trigger(
    temp_db_session: Session,
) -> None:
    """Ordinary Get-Service PowerShell launched from WindowsTerminal must not alert."""
    t0 = datetime(2026, 12, 1, 16, 10, 0, tzinfo=timezone.utc)
    temp_db_session.add_all(
        [
            _make_4688(
                ts=t0,
                hostname="WS-ENG-027",
                username="david.kim",
                process_name="explorer.exe",
                process_id="3100",
                parent_process_id="1204",
                line_number=1,
            ),
            _make_4688(
                ts=t0 + timedelta(seconds=12),
                hostname="WS-ENG-027",
                username="david.kim",
                process_name="WindowsTerminal.exe",
                process_id="5200",
                parent_process_id="3100",
                line_number=2,
            ),
            _make_4688(
                ts=t0 + timedelta(seconds=20),
                hostname="WS-ENG-027",
                username="david.kim",
                process_name="powershell.exe",
                process_id="6420",
                parent_process_id="5200",
                command_line='powershell.exe -NoLogo -Command "Get-Service -Name wuauserv | Select-Object Name, Status"',
                line_number=3,
            ),
        ]
    )
    temp_db_session.commit()

    summary = DetectionEngine(rules=[SuspiciousPowerShellRule()]).run(temp_db_session)
    assert summary.alerts_generated == 0


def test_rule003_ordinary_powershell_without_indicators_does_not_trigger(
    temp_db_session: Session,
) -> None:
    """Even with a persisted parent, PowerShell without suspicious CLI indicators must not trigger."""
    t0 = datetime(2026, 12, 1, 15, 0, 0, tzinfo=timezone.utc)
    temp_db_session.add_all(
        [
            _make_4688(
                ts=t0,
                process_name="WINWORD.EXE",
                process_id="4112",
                parent_process_id="2048",
                line_number=1,
            ),
            _make_4688(
                ts=t0 + timedelta(seconds=5),
                process_name="pwsh.exe",
                process_id="7844",
                parent_process_id="4112",
                command_line="pwsh.exe -NoLogo -Command Get-Date",
                line_number=2,
            ),
        ]
    )
    temp_db_session.commit()

    summary = DetectionEngine(rules=[SuspiciousPowerShellRule()]).run(temp_db_session)
    assert summary.alerts_generated == 0


def test_rule003_suspicious_cli_without_persisted_ancestry_does_not_trigger(
    temp_db_session: Session,
) -> None:
    """Suspicious PowerShell without a persisted parent 4688 event must not trigger."""
    t0 = datetime(2026, 12, 1, 15, 0, 0, tzinfo=timezone.utc)
    temp_db_session.add(
        _make_4688(
            ts=t0,
            process_name="powershell.exe",
            process_id="7844",
            parent_process_id="4112",
            command_line="powershell.exe -NoProfile -EncodedCommand AAAA",
            line_number=1,
        )
    )
    temp_db_session.commit()

    summary = DetectionEngine(rules=[SuspiciousPowerShellRule()]).run(temp_db_session)
    assert summary.alerts_generated == 0


def test_rule003_parent_child_on_different_hosts_do_not_correlate(
    temp_db_session: Session,
) -> None:
    """Parent PID on host A must never correlate with PowerShell PPID on host B."""
    t0 = datetime(2026, 12, 1, 15, 0, 0, tzinfo=timezone.utc)
    temp_db_session.add_all(
        [
            _make_4688(
                ts=t0,
                hostname="WS-FIN-014",
                process_name="WINWORD.EXE",
                process_id="4112",
                parent_process_id="2048",
                line_number=1,
            ),
            _make_4688(
                ts=t0 + timedelta(seconds=10),
                hostname="WS-HR-008",
                process_name="powershell.exe",
                process_id="7844",
                parent_process_id="4112",
                command_line="powershell.exe -ExecutionPolicy Bypass -EncodedCommand AAAA",
                line_number=2,
            ),
        ]
    )
    temp_db_session.commit()

    summary = DetectionEngine(rules=[SuspiciousPowerShellRule()]).run(temp_db_session)
    assert summary.alerts_generated == 0


def test_rule003_invalid_or_missing_pids_do_not_fabricate_ancestry(
    temp_db_session: Session,
) -> None:
    """Missing, non-numeric, or self-referencing PIDs must not create ancestry or alerts."""
    t0 = datetime(2026, 12, 1, 15, 0, 0, tzinfo=timezone.utc)
    temp_db_session.add_all(
        [
            _make_4688(
                ts=t0,
                process_name="WINWORD.EXE",
                process_id=None,
                parent_process_id="2048",
                line_number=1,
            ),
            _make_4688(
                ts=t0 + timedelta(seconds=5),
                process_name="powershell.exe",
                process_id="7844",
                parent_process_id=None,
                command_line="powershell.exe -EncodedCommand AAAA",
                line_number=2,
            ),
            _make_4688(
                ts=t0 + timedelta(seconds=10),
                process_name="powershell.exe",
                process_id="8800",
                parent_process_id="not-a-pid",
                command_line="powershell.exe -EncodedCommand AAAA",
                line_number=3,
            ),
            _make_4688(
                ts=t0 + timedelta(seconds=15),
                process_name="powershell.exe",
                process_id="9900",
                parent_process_id="9900",
                command_line="powershell.exe -EncodedCommand AAAA",
                line_number=4,
            ),
        ]
    )
    temp_db_session.commit()

    summary = DetectionEngine(rules=[SuspiciousPowerShellRule()]).run(temp_db_session)
    assert summary.alerts_generated == 0


def test_rule003_inconsistent_timestamps_do_not_correlate(temp_db_session: Session) -> None:
    """A parent 4688 event timestamped AFTER the child PowerShell must not link."""
    t0 = datetime(2026, 12, 1, 15, 20, 0, tzinfo=timezone.utc)
    temp_db_session.add_all(
        [
            _make_4688(
                ts=t0,
                process_name="powershell.exe",
                process_id="7844",
                parent_process_id="4112",
                command_line="powershell.exe -WindowStyle Hidden -EncodedCommand AAAA",
                line_number=1,
            ),
            _make_4688(
                ts=t0 + timedelta(seconds=30),
                process_name="WINWORD.EXE",
                process_id="4112",
                parent_process_id="2048",
                line_number=2,
            ),
        ]
    )
    temp_db_session.commit()

    summary = DetectionEngine(rules=[SuspiciousPowerShellRule()]).run(temp_db_session)
    assert summary.alerts_generated == 0


# --- Cross-rule integration tests ---


def test_all_three_rules_execute_without_ground_truth_and_stay_idempotent(
    temp_db_session: Session, tmp_path: Path
) -> None:
    """All three rules must detect planted incidents without ground_truth.json and stay idempotent."""
    dataset_dir = tmp_path / "dataset"
    generate_dataset(output_dir=dataset_dir, seed=42)
    (dataset_dir / "ground_truth.json").unlink()
    assert not (dataset_dir / "ground_truth.json").exists()

    ingest_sample_dataset(db=temp_db_session, data_dir=dataset_dir, batch_size=500)

    engine = DetectionEngine()
    first = engine.run(temp_db_session)
    assert first.events_evaluated == 20_000
    assert [r.rule_id for r in first.rules_executed] == [
        "SD-RULE-001",
        "SD-RULE-002",
        "SD-RULE-003",
    ]
    assert {a.rule_id for a in first.alerts} == {"SD-RULE-001", "SD-RULE-002", "SD-RULE-003"}
    assert first.alerts_persisted == first.alerts_generated

    # All evidence event IDs resolve to persisted Event rows.
    all_evidence = {eid for a in first.alerts for eid in a.evidence_event_ids}
    resolved = set(
        temp_db_session.scalars(select(Event.event_id).where(Event.event_id.in_(all_evidence))).all()
    )
    assert resolved == all_evidence

    # Simulate analyst changing status on one alert; re-run must not duplicate or overwrite status.
    persisted_alert = temp_db_session.scalar(select(Alert).where(Alert.rule_id == "SD-RULE-002"))
    assert persisted_alert is not None
    persisted_alert.status = "triaged"
    temp_db_session.commit()

    second = engine.run(temp_db_session)
    assert second.alerts_persisted == 0
    assert second.duplicate_alerts_skipped == first.alerts_generated
    assert temp_db_session.scalar(select(func.count()).select_from(Alert)) == first.alerts_generated
    refreshed = temp_db_session.scalar(select(Alert).where(Alert.alert_id == persisted_alert.alert_id))
    assert refreshed is not None
    assert refreshed.status == "triaged"


def test_empty_database_returns_zero_alerts_across_all_rules(temp_db_session: Session) -> None:
    """Empty events table must produce zero alerts across all three registered rules."""
    summary = DetectionEngine().run(temp_db_session)
    assert summary.events_evaluated == 0
    assert summary.alerts_generated == 0
    assert summary.alerts_persisted == 0
    assert [r.rule_id for r in summary.rules_executed] == [
        "SD-RULE-001",
        "SD-RULE-002",
        "SD-RULE-003",
    ]
