"""Automated tests for SD-RULE-001 and DetectionEngine."""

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
    AlertCandidate,
    DetectionEngine,
    InvalidRuleResultError,
    SshBruteForceSuccessRule,
)
from app.ingestion import IngestionService  # noqa: E402
from app.models.alert import Alert  # noqa: E402
from app.models.event import Event  # noqa: E402
from app.schemas.event import SourceType  # noqa: E402
from generator.generate import generate_dataset  # noqa: E402


@pytest.fixture()
def temp_db_session(tmp_path: Path):
    """Provide an isolated temporary SQLite database and session for each test."""
    db_file = tmp_path / "test_detection.db"
    test_engine = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    init_db(test_engine)
    TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)
    session = TestSessionLocal()
    try:
        yield session
    finally:
        session.close()
        test_engine.dispose()


def _make_ssh_event(
    *,
    ts: datetime,
    action: str,
    hostname: str = "bastion-01",
    username: str = "ops_admin",
    source_ip: str = "192.168.100.44",
    source_type: str = "linux",
    process_name: str = "sshd",
    line_number: int = 1,
) -> Event:
    eid = str(uuid.uuid4())
    return Event(
        event_id=eid,
        timestamp=ts,
        source_type=source_type,
        source_file="linux_auth.log" if source_type == "linux" else "windows_security.jsonl",
        source_line_number=line_number,
        source_event_id=None if source_type == "linux" else 4625,
        hostname=hostname,
        event_category="authentication",
        action=action,
        username=username,
        source_ip=source_ip,
        destination_ip=None,
        process_name=process_name,
        process_id="22100",
        parent_process_id=None,
        command_line=None,
        event_severity="low" if "failure" in action else "informational",
        raw_event=f"{ts.isoformat()} {hostname} {process_name}[22100]: {action} {username} from {source_ip}",
        additional_fields={},
    )


def test_planted_brute_force_then_success_triggers_alert(temp_db_session: Session) -> None:
    """Five or more SSH failures followed by success within 10 minutes must alert."""
    base = datetime(2026, 12, 1, 8, 12, 0, tzinfo=timezone.utc)
    events = [
        _make_ssh_event(
            ts=base + timedelta(seconds=i * 30),
            action="login_failure",
            line_number=i + 1,
        )
        for i in range(6)
    ]
    events.append(
        _make_ssh_event(
            ts=base + timedelta(minutes=4),
            action="login_success",
            line_number=7,
        )
    )
    temp_db_session.add_all(events)
    temp_db_session.commit()

    summary = DetectionEngine().run(temp_db_session)
    assert summary.events_evaluated == 7
    assert summary.alerts_generated == 1
    assert summary.alerts_persisted == 1
    assert summary.duplicate_alerts_skipped == 0

    alert = summary.alerts[0]
    assert alert.rule_id == "SD-RULE-001"
    assert alert.severity == "high"
    assert alert.status == "open"
    assert alert.hostname == "bastion-01"
    assert alert.username == "ops_admin"
    assert alert.source_ip == "192.168.100.44"
    assert alert.event_count == 7
    assert alert.evidence_event_ids == [e.event_id for e in events]


def test_invalid_user_login_failure_also_qualifies(temp_db_session: Session) -> None:
    """invalid_user_login_failure must count alongside login_failure for SD-RULE-001."""
    base = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)
    events = [
        _make_ssh_event(
            ts=base + timedelta(seconds=i * 20),
            action="invalid_user_login_failure" if i % 2 == 0 else "login_failure",
            line_number=i + 1,
        )
        for i in range(5)
    ]
    events.append(_make_ssh_event(ts=base + timedelta(minutes=3), action="login_success", line_number=6))
    temp_db_session.add_all(events)
    temp_db_session.commit()

    summary = DetectionEngine().run(temp_db_session)
    assert summary.alerts_generated == 1
    assert summary.alerts[0].event_count == 6


def test_four_failed_attempts_do_not_trigger_alert(temp_db_session: Session) -> None:
    """Four failures followed by success is below threshold 5 and must not alert."""
    base = datetime(2026, 12, 1, 8, 0, 0, tzinfo=timezone.utc)
    events = [
        _make_ssh_event(ts=base + timedelta(seconds=i * 30), action="login_failure", line_number=i + 1)
        for i in range(4)
    ]
    events.append(_make_ssh_event(ts=base + timedelta(minutes=3), action="login_success", line_number=5))
    temp_db_session.add_all(events)
    temp_db_session.commit()

    summary = DetectionEngine().run(temp_db_session)
    assert summary.alerts_generated == 0
    assert summary.alerts_persisted == 0


def test_five_failures_without_success_do_not_trigger_alert(temp_db_session: Session) -> None:
    """Five or more failures without a subsequent successful SSH login must not alert."""
    base = datetime(2026, 12, 1, 9, 0, 0, tzinfo=timezone.utc)
    events = [
        _make_ssh_event(ts=base + timedelta(seconds=i * 20), action="login_failure", line_number=i + 1)
        for i in range(7)
    ]
    temp_db_session.add_all(events)
    temp_db_session.commit()

    summary = DetectionEngine().run(temp_db_session)
    assert summary.alerts_generated == 0


def test_failures_from_different_source_ips_are_not_combined(temp_db_session: Session) -> None:
    """Failures split across different source IPs must not aggregate into an alert."""
    base = datetime(2026, 12, 1, 8, 0, 0, tzinfo=timezone.utc)
    events = [
        _make_ssh_event(
            ts=base + timedelta(seconds=i * 15),
            action="login_failure",
            source_ip="10.10.1.10" if i < 3 else "10.10.1.11",
            line_number=i + 1,
        )
        for i in range(6)
    ]
    events.append(
        _make_ssh_event(
            ts=base + timedelta(minutes=3),
            action="login_success",
            source_ip="10.10.1.10",
            line_number=7,
        )
    )
    temp_db_session.add_all(events)
    temp_db_session.commit()

    summary = DetectionEngine().run(temp_db_session)
    assert summary.alerts_generated == 0


def test_failures_for_different_usernames_are_not_combined(temp_db_session: Session) -> None:
    """Failures split across different usernames must not aggregate into an alert."""
    base = datetime(2026, 12, 1, 8, 0, 0, tzinfo=timezone.utc)
    events = [
        _make_ssh_event(
            ts=base + timedelta(seconds=i * 15),
            action="login_failure",
            username="alice.morgan" if i < 3 else "bob.patel",
            line_number=i + 1,
        )
        for i in range(6)
    ]
    events.append(
        _make_ssh_event(
            ts=base + timedelta(minutes=3),
            action="login_success",
            username="alice.morgan",
            line_number=7,
        )
    )
    temp_db_session.add_all(events)
    temp_db_session.commit()

    summary = DetectionEngine().run(temp_db_session)
    assert summary.alerts_generated == 0


def test_failures_on_different_hosts_are_not_combined(temp_db_session: Session) -> None:
    """Failures split across different hostnames must not aggregate into an alert."""
    base = datetime(2026, 12, 1, 8, 0, 0, tzinfo=timezone.utc)
    events = [
        _make_ssh_event(
            ts=base + timedelta(seconds=i * 15),
            action="login_failure",
            hostname="web-prod-01" if i < 3 else "web-prod-02",
            line_number=i + 1,
        )
        for i in range(6)
    ]
    events.append(
        _make_ssh_event(
            ts=base + timedelta(minutes=3),
            action="login_success",
            hostname="web-prod-01",
            line_number=7,
        )
    )
    temp_db_session.add_all(events)
    temp_db_session.commit()

    summary = DetectionEngine().run(temp_db_session)
    assert summary.alerts_generated == 0


def test_events_outside_ten_minute_window_do_not_qualify(temp_db_session: Session) -> None:
    """Failures older than 10 minutes before the successful login must be excluded."""
    base = datetime(2026, 12, 1, 8, 0, 0, tzinfo=timezone.utc)
    # 3 failures at 08:00..08:01, then 3 failures at 08:12..08:13, success at 08:13:30.
    # Only 3 failures fall within [08:03:30, 08:13:30].
    events = [
        _make_ssh_event(ts=base + timedelta(seconds=i * 20), action="login_failure", line_number=i + 1)
        for i in range(3)
    ] + [
        _make_ssh_event(
            ts=base + timedelta(minutes=12, seconds=i * 20),
            action="login_failure",
            line_number=i + 4,
        )
        for i in range(3)
    ] + [
        _make_ssh_event(
            ts=base + timedelta(minutes=13, seconds=30),
            action="login_success",
            line_number=7,
        )
    ]
    temp_db_session.add_all(events)
    temp_db_session.commit()

    summary = DetectionEngine().run(temp_db_session)
    assert summary.alerts_generated == 0


def test_successful_login_before_failures_does_not_trigger_alert(temp_db_session: Session) -> None:
    """A successful login preceding 5 failures must not trigger an alert."""
    base = datetime(2026, 12, 1, 8, 0, 0, tzinfo=timezone.utc)
    events = [
        _make_ssh_event(ts=base, action="login_success", line_number=1),
    ] + [
        _make_ssh_event(
            ts=base + timedelta(minutes=1, seconds=i * 20),
            action="login_failure",
            line_number=i + 2,
        )
        for i in range(5)
    ]
    temp_db_session.add_all(events)
    temp_db_session.commit()

    summary = DetectionEngine().run(temp_db_session)
    assert summary.alerts_generated == 0


def test_non_ssh_events_do_not_trigger_ssh_rule(temp_db_session: Session) -> None:
    """Non-SSH events (Windows auth or Linux sudo) must not trigger SD-RULE-001."""
    base = datetime(2026, 12, 1, 8, 0, 0, tzinfo=timezone.utc)
    events = [
        _make_ssh_event(
            ts=base + timedelta(seconds=i * 20),
            action="login_failure",
            source_type="windows",
            process_name="svchost.exe",
            line_number=i + 1,
        )
        for i in range(6)
    ]
    events.append(
        _make_ssh_event(
            ts=base + timedelta(minutes=3),
            action="login_success",
            source_type="windows",
            process_name="svchost.exe",
            line_number=7,
        )
    )
    temp_db_session.add_all(events)
    temp_db_session.commit()

    summary = DetectionEngine().run(temp_db_session)
    assert summary.alerts_generated == 0


def test_repeated_detection_runs_are_idempotent(temp_db_session: Session) -> None:
    """Re-running DetectionEngine must not create duplicate alerts in SQLite."""
    base = datetime(2026, 12, 1, 8, 12, 0, tzinfo=timezone.utc)
    events = [
        _make_ssh_event(ts=base + timedelta(seconds=i * 25), action="login_failure", line_number=i + 1)
        for i in range(5)
    ]
    events.append(_make_ssh_event(ts=base + timedelta(minutes=4), action="login_success", line_number=6))
    temp_db_session.add_all(events)
    temp_db_session.commit()

    engine = DetectionEngine()
    first = engine.run(temp_db_session)
    second = engine.run(temp_db_session)

    assert first.alerts_persisted == 1
    assert first.duplicate_alerts_skipped == 0
    assert second.alerts_generated == 1
    assert second.alerts_persisted == 0
    assert second.duplicate_alerts_skipped == 1
    assert first.alerts[0].alert_id == second.alerts[0].alert_id
    assert temp_db_session.scalar(select(func.count()).select_from(Alert)) == 1


def test_evidence_event_ids_resolve_and_missing_evidence_raises(temp_db_session: Session) -> None:
    """Every evidence_event_id must resolve in DB, and invalid rule output must raise."""
    base = datetime(2026, 12, 1, 8, 12, 0, tzinfo=timezone.utc)
    events = [
        _make_ssh_event(ts=base + timedelta(seconds=i * 25), action="login_failure", line_number=i + 1)
        for i in range(5)
    ]
    events.append(_make_ssh_event(ts=base + timedelta(minutes=4), action="login_success", line_number=6))
    temp_db_session.add_all(events)
    temp_db_session.commit()

    summary = DetectionEngine().run(temp_db_session)
    persisted_ids = set(
        temp_db_session.scalars(
            select(Event.event_id).where(Event.event_id.in_(summary.alerts[0].evidence_event_ids))
        ).all()
    )
    assert persisted_ids == set(summary.alerts[0].evidence_event_ids)

    class _BadRule:
        rule_id = "BAD-RULE"

        def evaluate(self, _events):
            return [
                AlertCandidate(
                    rule_id="BAD-RULE",
                    title="Bad",
                    description="Bad",
                    severity="low",
                    hostname="bastion-01",
                    username="ops_admin",
                    source_ip="10.0.0.1",
                    first_seen=base,
                    last_seen=base,
                    evidence_event_ids=["non-existent-event-id"],
                )
            ]

    with pytest.raises(InvalidRuleResultError):
        DetectionEngine(rules=[_BadRule()]).run(temp_db_session)


def test_detection_works_without_ground_truth_file_present(
    temp_db_session: Session, tmp_path: Path
) -> None:
    """Detection must operate solely on persisted events with no ground_truth.json on disk."""
    dataset_dir = tmp_path / "no_gt"
    generate_dataset(output_dir=dataset_dir, seed=42, linux_count=500, windows_count=500)
    (dataset_dir / "ground_truth.json").unlink()
    assert not (dataset_dir / "ground_truth.json").exists()

    IngestionService().ingest_file(temp_db_session, dataset_dir / "linux_auth.log", SourceType.LINUX)
    summary = DetectionEngine(rules=[SshBruteForceSuccessRule()]).run(temp_db_session)

    assert summary.events_evaluated == 500
    assert summary.alerts_persisted >= 1
    assert any(a.username == "ops_admin" and a.source_ip == "192.168.100.44" for a in summary.alerts)


def test_empty_database_produces_zero_alerts(temp_db_session: Session) -> None:
    """Running DetectionEngine on an empty events table must return a clean zero-alert summary."""
    summary = DetectionEngine().run(temp_db_session)
    assert summary.events_evaluated == 0
    assert summary.alerts_generated == 0
    assert summary.alerts_persisted == 0
    assert summary.duplicate_alerts_skipped == 0
    assert summary.alerts == []
    assert len(summary.rules_executed) >= 1
    assert any(r.rule_id == "SD-RULE-001" for r in summary.rules_executed)
