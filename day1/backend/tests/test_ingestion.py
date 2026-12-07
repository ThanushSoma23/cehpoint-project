"""Automated tests for Linux/Windows parsers, Event ORM persistence, and IngestionService."""

from datetime import datetime, timezone
import json
from pathlib import Path
import sys

import pytest
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = REPO_ROOT / "backend"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.database import create_db_engine, init_db  # noqa: E402
from app.ingestion import (  # noqa: E402
    IngestionParseError,
    IngestionService,
    ingest_sample_dataset,
    parse_linux_line,
    parse_windows_line,
)
from app.models.event import Event  # noqa: E402
from app.schemas.event import EventCategory, EventSeverity, SourceType  # noqa: E402
from generator.generate import generate_dataset  # noqa: E402


@pytest.fixture()
def temp_db_session(tmp_path: Path):
    """Provide an isolated temporary SQLite database and session for each test."""
    db_file = tmp_path / "test_ingestion.db"
    test_engine = create_db_engine(f"sqlite:///{db_file.as_posix()}")
    init_db(test_engine)
    TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)
    session = TestSessionLocal()
    try:
        yield session, test_engine
    finally:
        session.close()
        test_engine.dispose()


def test_linux_successful_login_parsing() -> None:
    """Linux parser should extract fields cleanly for SSH Accepted logins."""
    raw = (
        "2026-12-01T08:15:56Z bastion-01 sshd[22199]: "
        "Accepted password for ops_admin from 192.168.100.44 port 44199 ssh2"
    )
    evt = parse_linux_line(raw, line_number=3411, source_file="linux_auth.log")

    assert evt.source_type == SourceType.LINUX
    assert evt.source_file == "linux_auth.log"
    assert evt.source_line_number == 3411
    assert evt.source_event_id is None
    assert evt.timestamp == datetime(2026, 12, 1, 8, 15, 56, tzinfo=timezone.utc)
    assert evt.hostname == "bastion-01"
    assert evt.event_category == EventCategory.AUTHENTICATION
    assert evt.action == "login_success"
    assert evt.username == "ops_admin"
    assert evt.source_ip == "192.168.100.44"
    assert evt.process_name == "sshd"
    assert evt.process_id == 22199
    assert evt.raw_event == raw
    assert evt.additional_fields["auth_method"] == "password"
    assert evt.additional_fields["source_port"] == 44199


def test_linux_failed_login_parsing() -> None:
    """Linux parser should parse standard and invalid-user failed SSH attempts."""
    raw_standard = (
        "2026-12-01T08:12:43Z bastion-01 sshd[22100]: "
        "Failed password for ops_admin from 192.168.100.44 port 44100 ssh2"
    )
    evt = parse_linux_line(raw_standard, line_number=10)
    assert evt.action == "login_failure"
    assert evt.event_severity == EventSeverity.LOW
    assert evt.username == "ops_admin"
    assert evt.source_ip == "192.168.100.44"
    assert evt.additional_fields["invalid_user"] is False

    raw_invalid = (
        "2026-12-01T00:00:07Z app-srv-01 sshd[48221]: "
        "Failed password for invalid user postgres_bak from 10.10.20.16 port 45871 ssh2"
    )
    evt_invalid = parse_linux_line(raw_invalid, line_number=3)
    assert evt_invalid.action == "invalid_user_login_failure"
    assert evt_invalid.username == "postgres_bak"
    assert evt_invalid.source_ip == "10.10.20.16"
    assert evt_invalid.additional_fields["invalid_user"] is True


def test_windows_successful_logon_parsing() -> None:
    """Windows parser should parse Event ID 4624 and preserve EventRecordID."""
    payload = {
        "Timestamp": "2026-12-01T00:00:11Z",
        "Computer": "WIN-DC-01",
        "Channel": "Security",
        "Provider": "Microsoft-Windows-Security-Auditing",
        "EventID": 4624,
        "EventRecordID": 100003,
        "Level": "Information",
        "Task": "Logon",
        "EventData": {
            "TargetUserName": "svc_backup",
            "TargetDomainName": "CORP",
            "LogonType": 3,
            "IpAddress": "10.10.20.21",
            "IpPort": 52171,
            "LogonProcessName": "NtLmSsp",
            "ProcessId": 840,
            "ProcessName": r"C:\Windows\System32\svchost.exe",
        },
    }
    raw = json.dumps(payload)
    evt = parse_windows_line(raw, line_number=3)

    assert evt.source_type == SourceType.WINDOWS
    assert evt.source_event_id == 4624
    assert evt.source_line_number == 3
    assert evt.hostname == "WIN-DC-01"
    assert evt.event_category == EventCategory.AUTHENTICATION
    assert evt.action == "logon_success"
    assert evt.username == "svc_backup"
    assert evt.source_ip == "10.10.20.21"
    assert evt.process_name == "svchost.exe"
    assert evt.process_id == 840
    assert evt.raw_event == raw
    assert evt.additional_fields["event_record_id"] == 100003
    assert evt.additional_fields["logon_type"] == 3


def test_windows_failed_logon_parsing() -> None:
    """Windows parser should parse Event ID 4625 with failure status metadata."""
    raw = json.dumps(
        {
            "Timestamp": "2026-12-01T00:00:05Z",
            "Computer": "WS-ENG-027",
            "Channel": "Security",
            "Provider": "Microsoft-Windows-Security-Auditing",
            "EventID": 4625,
            "EventRecordID": 100001,
            "Level": "Information",
            "Task": "Logon",
            "EventData": {
                "TargetUserName": "svc_backup",
                "TargetDomainName": "CORP",
                "LogonType": 3,
                "IpAddress": "10.10.1.44",
                "IpPort": 58086,
                "FailureReason": "%%2313",
                "Status": "0xC000006D",
                "SubStatus": "0xC000006A",
                "ProcessId": 1115,
                "ProcessName": r"C:\Windows\System32\svchost.exe",
            },
        }
    )
    evt = parse_windows_line(raw, line_number=1)
    assert evt.source_event_id == 4625
    assert evt.action == "logon_failure"
    assert evt.event_severity == EventSeverity.LOW
    assert evt.additional_fields["status"] == "0xC000006D"
    assert evt.additional_fields["sub_status"] == "0xC000006A"


def test_windows_user_creation_parsing() -> None:
    """Windows parser should parse Event ID 4720 user account creation."""
    raw = json.dumps(
        {
            "Timestamp": "2026-12-01T11:34:10Z",
            "Computer": "WIN-DC-01",
            "Channel": "Security",
            "Provider": "Microsoft-Windows-Security-Auditing",
            "EventID": 4720,
            "EventRecordID": 104770,
            "Level": "Information",
            "Task": "User Account Management",
            "EventData": {
                "TargetUserName": "temp_maint01",
                "TargetDomainName": "CORP",
                "TargetSid": "S-1-5-21-3948102-119283-448102-2109",
                "SubjectUserName": "svc_deploy",
                "SubjectDomainName": "CORP",
                "SamAccountName": "temp_maint01",
            },
        }
    )
    evt = parse_windows_line(raw, line_number=4770)
    assert evt.source_event_id == 4720
    assert evt.event_category == EventCategory.ACCOUNT_MANAGEMENT
    assert evt.action == "user_created"
    assert evt.username == "temp_maint01"
    assert evt.additional_fields["subject_user_name"] == "svc_deploy"


def test_windows_process_creation_parsing_decimal_and_hex_pids() -> None:
    """Windows 4688 parser should normalize both decimal and hex PIDs while preserving raw."""
    raw_hex = json.dumps(
        {
            "Timestamp": "2026-12-01T15:20:22Z",
            "Computer": "WS-FIN-014",
            "Channel": "Security",
            "Provider": "Microsoft-Windows-Security-Auditing",
            "EventID": 4688,
            "EventRecordID": 106353,
            "Level": "Information",
            "Task": "Process Creation",
            "EventData": {
                "SubjectUserName": "alice.morgan",
                "SubjectDomainName": "CORP",
                "NewProcessId": "0x1ea4",
                "NewProcessName": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                "ProcessId": "0x1010",
                "ParentProcessName": r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
                "CommandLine": "powershell.exe -NoProfile -EncodedCommand AAAA",
            },
        }
    )
    evt = parse_windows_line(raw_hex, line_number=6353)
    assert evt.source_event_id == 4688
    assert evt.event_category == EventCategory.PROCESS
    assert evt.action == "process_created"
    assert evt.process_name == "powershell.exe"
    assert evt.process_id == 7844
    assert evt.parent_process_id == 4112
    assert evt.additional_fields["raw_process_id"] == "0x1ea4"
    assert evt.additional_fields["raw_parent_process_id"] == "0x1010"


def test_malformed_linux_line_handling(temp_db_session, tmp_path: Path) -> None:
    """Malformed Linux lines must raise IngestionParseError and be tracked as rejected."""
    session, _ = temp_db_session
    with pytest.raises(IngestionParseError):
        parse_linux_line("not a valid syslog line", line_number=1)

    with pytest.raises(IngestionParseError):
        parse_linux_line(
            "2026-12-01T08:12:43 bastion-01 sshd[123]: Failed password for root from 10.0.0.1 port 22 ssh2",
            line_number=2,
        )

    log_path = tmp_path / "mixed_linux.log"
    valid_line = (
        "2026-12-01T08:12:43Z bastion-01 sshd[22100]: "
        "Failed password for ops_admin from 192.168.100.44 port 44100 ssh2"
    )
    log_path.write_text(
        f"{valid_line}\ncorrupted line without syslog prefix\n",
        encoding="utf-8",
    )

    summary = IngestionService().ingest_file(session, log_path, SourceType.LINUX)
    assert summary.total_lines == 2
    assert summary.accepted_count == 1
    assert summary.rejected_count == 1
    assert len(summary.errors) == 1
    assert summary.errors[0].line_number == 2
    assert summary.errors[0].error_type == "IngestionParseError"


def test_malformed_windows_json_handling(temp_db_session, tmp_path: Path) -> None:
    """Malformed Windows JSON lines must fail explicitly and be recorded as rejected."""
    session, _ = temp_db_session
    with pytest.raises(IngestionParseError):
        parse_windows_line("{invalid-json", line_number=1)

    with pytest.raises(IngestionParseError):
        parse_windows_line(
            json.dumps(
                {
                    "Timestamp": "2026-12-01T00:00:05Z",
                    "Computer": "WS-01",
                    "EventID": 9999,
                    "EventData": {},
                }
            ),
            line_number=2,
        )

    jsonl_path = tmp_path / "mixed_win.jsonl"
    valid_json = json.dumps(
        {
            "Timestamp": "2026-12-01T00:00:05Z",
            "Computer": "WS-ENG-027",
            "EventID": 4624,
            "EventRecordID": 1,
            "EventData": {"TargetUserName": "alice.morgan", "IpAddress": "10.10.1.10"},
        }
    )
    jsonl_path.write_text(f"{valid_json}\n{{bad json\n", encoding="utf-8")

    summary = IngestionService().ingest_file(session, jsonl_path, SourceType.WINDOWS)
    assert summary.total_lines == 2
    assert summary.accepted_count == 1
    assert summary.rejected_count == 1
    assert len(summary.errors) == 1
    assert summary.errors[0].line_number == 2


def test_database_persistence_raw_evidence_and_line_numbers(temp_db_session, tmp_path: Path) -> None:
    """Persisted events must keep raw_event verbatim, line numbers, and UTC timestamps."""
    session, _ = temp_db_session
    raw_line = (
        "2026-12-01T06:15:44Z app-srv-01 sudo[23410]: "
        "carol.chen : TTY=pts/0 ; PWD=/home/carol.chen ; USER=root ; COMMAND=/usr/bin/df -h"
    )
    log_path = tmp_path / "custom_auth.log"
    log_path.write_text(f"{raw_line}\n", encoding="utf-8")

    summary = IngestionService().ingest_file(session, log_path, SourceType.LINUX)
    assert summary.accepted_count == 1

    stored = session.scalar(select(Event))
    assert stored is not None
    assert stored.raw_event == raw_line
    assert stored.source_file == "custom_auth.log"
    assert stored.source_line_number == 1
    assert stored.timestamp == datetime(2026, 12, 1, 6, 15, 44, tzinfo=timezone.utc)
    assert stored.timestamp.tzinfo == timezone.utc
    assert stored.process_id == "23410"

    roundtrip = stored.to_canonical()
    assert roundtrip.raw_event == raw_line
    assert roundtrip.process_id == 23410


def test_duplicate_ingestion_and_reingestion_idempotency(temp_db_session, tmp_path: Path) -> None:
    """Re-ingesting the same file must not duplicate rows or overwrite existing raw evidence."""
    session, _ = temp_db_session
    raw_1 = (
        "2026-12-01T00:00:01Z app-srv-01 sshd[30167]: "
        "Failed password for carol.chen from 10.10.1.16 port 34522 ssh2"
    )
    raw_2 = (
        "2026-12-01T00:00:07Z ci-runner-01 sshd[38651]: "
        "Accepted publickey for alice.morgan from 10.10.1.14 port 53481 ssh2"
    )
    log_path = tmp_path / "linux_auth.log"
    log_path.write_text(f"{raw_1}\n{raw_2}\n", encoding="utf-8")

    service = IngestionService(batch_size=1)
    first = service.ingest_file(session, log_path, SourceType.LINUX)
    assert first.accepted_count == 2
    assert first.duplicate_count == 0

    second = service.ingest_file(session, log_path, SourceType.LINUX)
    assert second.accepted_count == 0
    assert second.duplicate_count == 2
    assert second.rejected_count == 0

    total_rows = session.scalar(select(func.count()).select_from(Event))
    assert total_rows == 2


def test_transaction_rollback_and_integrity_error_isolation(
    temp_db_session, tmp_path: Path, monkeypatch
) -> None:
    """Database commit failures must roll back cleanly; IntegrityError must isolate duplicates."""
    session, _ = temp_db_session
    line_1 = (
        "2026-12-01T00:00:01Z app-srv-01 sshd[30167]: "
        "Failed password for carol.chen from 10.10.1.16 port 34522 ssh2"
    )
    line_2 = (
        "2026-12-01T00:00:07Z ci-runner-01 sshd[38651]: "
        "Accepted publickey for alice.morgan from 10.10.1.14 port 53481 ssh2"
    )
    log_path = tmp_path / "linux_auth.log"
    log_path.write_text(f"{line_1}\n{line_2}\n", encoding="utf-8")

    # 1. Pre-insert line 1 and bypass pre-check so SQLite raises a real IntegrityError on bulk commit.
    evt_1 = parse_linux_line(line_1, line_number=1, source_file="linux_auth.log")
    session.add(Event.from_canonical(evt_1))
    session.commit()

    class _EmptyScalars:
        def all(self) -> list[str]:
            return []

    service = IngestionService(batch_size=10)
    monkeypatch.setattr(session, "scalars", lambda *args, **kwargs: _EmptyScalars())
    summary = service.ingest_file(session, log_path, SourceType.LINUX)
    assert summary.accepted_count == 1
    assert summary.duplicate_count == 1
    assert session.scalar(select(func.count()).select_from(Event)) == 2

    # 2. Verify SQLAlchemyError triggers rollback and propagates.
    monkeypatch.undo()
    rollback_called = False
    original_rollback = session.rollback

    def tracked_rollback() -> None:
        nonlocal rollback_called
        rollback_called = True
        original_rollback()

    def failing_commit() -> None:
        raise SQLAlchemyError("simulated disk error")

    log_path_2 = tmp_path / "linux_auth_2.log"
    log_path_2.write_text(f"{line_1}\n", encoding="utf-8")
    monkeypatch.setattr(session, "rollback", tracked_rollback)
    monkeypatch.setattr(session, "commit", failing_commit)

    with pytest.raises(SQLAlchemyError):
        service.ingest_file(session, log_path_2, SourceType.LINUX)
    assert rollback_called is True


def test_complete_sample_dataset_ingestion_and_ground_truth_isolation(
    temp_db_session, tmp_path: Path
) -> None:
    """Full 20,000-event sample dataset must ingest cleanly and remain idempotent."""
    session, _ = temp_db_session
    dataset_dir = tmp_path / "generated"
    generate_dataset(output_dir=dataset_dir, seed=42)

    summaries = ingest_sample_dataset(db=session, data_dir=dataset_dir, batch_size=500)
    assert len(summaries) == 2
    linux_summary, windows_summary = summaries

    assert linux_summary.accepted_count == 10_000
    assert linux_summary.rejected_count == 0
    assert linux_summary.duplicate_count == 0

    assert windows_summary.accepted_count == 10_000
    assert windows_summary.rejected_count == 0
    assert windows_summary.duplicate_count == 0

    assert session.scalar(select(func.count()).select_from(Event)) == 20_000

    # Verify all planted ground-truth event IDs exist in DB without ground-truth fields.
    gt = json.loads((dataset_dir / "ground_truth.json").read_text(encoding="utf-8"))
    for scenario in gt["scenarios"]:
        if scenario["expected_classification"] == "malicious":
            rows = session.scalars(
                select(Event).where(Event.event_id.in_(scenario["relevant_event_ids"]))
            ).all()
            assert len(rows) == len(scenario["relevant_event_ids"])
            for row in rows:
                assert row.raw_event
                assert "incident_id" not in row.additional_fields
                assert "is_malicious" not in row.additional_fields

    # Re-ingestion must be 100% idempotent.
    re_summaries = ingest_sample_dataset(db=session, data_dir=dataset_dir, batch_size=500)
    assert re_summaries[0].accepted_count == 0
    assert re_summaries[0].duplicate_count == 10_000
    assert re_summaries[1].accepted_count == 0
    assert re_summaries[1].duplicate_count == 10_000
    assert session.scalar(select(func.count()).select_from(Event)) == 20_000
