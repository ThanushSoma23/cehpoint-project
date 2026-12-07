"""Automated tests for CanonicalEvent schema, synthetic generator, and validator."""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys

from pydantic import ValidationError
import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = REPO_ROOT / "backend"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.schemas.event import (  # noqa: E402
    CanonicalEvent,
    EventCategory,
    EventSeverity,
    SourceType,
)
from generator.generate import generate_dataset  # noqa: E402
from generator.linux_events import parse_linux_log_line  # noqa: E402
from generator.validate import DatasetValidationError, validate_dataset  # noqa: E402
from generator.windows_events import parse_windows_jsonl_line  # noqa: E402


@pytest.fixture(scope="module")
def generated_dataset_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """Generate a full 20,000-event dataset once in an isolated temp directory."""
    target = tmp_path_factory.mktemp("sentineldesk_dataset")
    generate_dataset(output_dir=target, seed=42)
    return target


def test_canonical_event_schema_validation() -> None:
    """CanonicalEvent should normalize UTC timestamps, validate IPs, and allow optional None fields."""
    non_utc_offset = timezone(timedelta(hours=5, minutes=30))
    linux_event = CanonicalEvent(
        event_id="evt-001",
        timestamp=datetime(2026, 12, 1, 13, 45, 0, tzinfo=non_utc_offset),
        source_type=SourceType.LINUX,
        source_file="linux_auth.log",
        source_line_number=1,
        hostname="bastion-01",
        event_category=EventCategory.AUTHENTICATION,
        action="login_failure",
        username="ops_admin",
        source_ip="192.168.100.44",
        process_name="sshd",
        process_id=22100,
        event_severity=EventSeverity.LOW,
        raw_event="2026-12-01T08:15:00Z bastion-01 sshd[22100]: Failed password for ops_admin",
    )
    assert linux_event.timestamp.tzinfo == timezone.utc
    assert linux_event.timestamp.hour == 8
    assert linux_event.source_event_id is None
    assert linux_event.parent_process_id is None
    assert linux_event.destination_ip is None

    windows_event = CanonicalEvent(
        event_id="evt-002",
        timestamp="2026-12-01T15:20:22Z",
        source_type=SourceType.WINDOWS,
        source_file="windows_security.jsonl",
        source_line_number=6353,
        source_event_id=4688,
        hostname="WS-FIN-014",
        event_category=EventCategory.PROCESS,
        action="process_created",
        username="alice.morgan",
        process_name="powershell.exe",
        process_id=7844,
        parent_process_id=4112,
        command_line="powershell.exe -NoLogo",
        raw_event='{"EventID":4688}',
    )
    assert windows_event.source_event_id == 4688
    assert windows_event.source_ip is None

    # Naive timestamp must fail.
    with pytest.raises(ValidationError):
        CanonicalEvent(
            event_id="evt-naive",
            timestamp=datetime(2026, 12, 1, 8, 0, 0),
            source_type=SourceType.LINUX,
            source_file="linux_auth.log",
            hostname="bastion-01",
            event_category=EventCategory.SYSTEM,
            action="system_message",
            raw_event="raw",
        )

    # Invalid IP address must fail.
    with pytest.raises(ValidationError):
        CanonicalEvent(
            event_id="evt-bad-ip",
            timestamp=datetime(2026, 12, 1, 8, 0, 0, tzinfo=timezone.utc),
            source_type=SourceType.LINUX,
            source_file="linux_auth.log",
            hostname="bastion-01",
            event_category=EventCategory.AUTHENTICATION,
            action="login_failure",
            source_ip="999.999.1.1",
            raw_event="raw",
        )


def test_canonical_event_rejects_ground_truth_leakage() -> None:
    """CanonicalEvent must reject ground-truth keys both at top level and in additional_fields."""
    base_kwargs = {
        "event_id": "evt-leak",
        "timestamp": datetime(2026, 12, 1, 8, 0, 0, tzinfo=timezone.utc),
        "source_type": SourceType.LINUX,
        "source_file": "linux_auth.log",
        "hostname": "bastion-01",
        "event_category": EventCategory.AUTHENTICATION,
        "action": "login_failure",
        "raw_event": "raw",
    }

    with pytest.raises(ValidationError):
        CanonicalEvent(**base_kwargs, is_malicious=True)  # type: ignore[call-arg]

    with pytest.raises(ValidationError):
        CanonicalEvent(**base_kwargs, additional_fields={"incident_id": "INC-001"})


def test_exact_event_counts_and_unique_ids(generated_dataset_dir: Path) -> None:
    """Generated dataset must have 10,000 Linux + 10,000 Windows events with unique IDs."""
    report = validate_dataset(generated_dataset_dir, check_determinism=False)
    assert report.total_events == 20_000
    assert report.linux_events == 10_000
    assert report.windows_events == 10_000
    assert report.unique_event_ids == 20_000


def test_ground_truth_references_and_planted_incidents(generated_dataset_dir: Path) -> None:
    """All ground-truth references must resolve and planted scenarios must satisfy invariants."""
    gt = json.loads((generated_dataset_dir / "ground_truth.json").read_text(encoding="utf-8"))
    linux_lines = (generated_dataset_dir / "linux_auth.log").read_text(encoding="utf-8").splitlines()
    win_lines = (
        (generated_dataset_dir / "windows_security.jsonl").read_text(encoding="utf-8").splitlines()
    )

    events_by_id = {}
    for idx, line in enumerate(linux_lines, start=1):
        evt = parse_linux_log_line(line, line_number=idx)
        events_by_id[evt.event_id] = evt
    for idx, line in enumerate(win_lines, start=1):
        evt = parse_windows_jsonl_line(line, line_number=idx)
        events_by_id[evt.event_id] = evt

    scenarios = {sc["incident_id"]: sc for sc in gt["scenarios"]}
    assert {"INC-001", "INC-002", "INC-003"}.issubset(scenarios.keys())

    # INC-001: >=5 failed logins then success within 10 minutes, same user + source_ip
    inc1_events = [events_by_id[eid] for eid in scenarios["INC-001"]["relevant_event_ids"]]
    assert len([e for e in inc1_events if e.action == "login_failure"]) >= 5
    assert inc1_events[-1].action == "login_success"
    assert (inc1_events[-1].timestamp - inc1_events[0].timestamp) <= timedelta(minutes=10)
    assert len({(e.username, e.source_ip) for e in inc1_events}) == 1

    # INC-002: 4720 followed by 4732 adding same user to Administrators
    inc2_events = [events_by_id[eid] for eid in scenarios["INC-002"]["relevant_event_ids"]]
    assert [e.source_event_id for e in inc2_events] == [4720, 4732]
    assert inc2_events[0].timestamp <= inc2_events[1].timestamp
    assert inc2_events[0].username == inc2_events[1].username
    assert inc2_events[1].additional_fields["group_name"] == "Administrators"

    # INC-003: Coherent parent-child PID chain ending in suspicious encoded PowerShell
    inc3_events = [events_by_id[eid] for eid in scenarios["INC-003"]["relevant_event_ids"]]
    assert [e.process_name.lower() for e in inc3_events] == [
        "explorer.exe",
        "winword.exe",
        "powershell.exe",
    ]
    assert inc3_events[1].parent_process_id == inc3_events[0].process_id
    assert inc3_events[2].parent_process_id == inc3_events[1].process_id
    assert "-encodedcommand" in (inc3_events[2].command_line or "").lower()


def test_benign_lookalike_events(generated_dataset_dir: Path) -> None:
    """Dataset must include benign lookalikes for false-positive evaluation."""
    gt = json.loads((generated_dataset_dir / "ground_truth.json").read_text(encoding="utf-8"))
    linux_lines = (generated_dataset_dir / "linux_auth.log").read_text(encoding="utf-8").splitlines()
    win_lines = (
        (generated_dataset_dir / "windows_security.jsonl").read_text(encoding="utf-8").splitlines()
    )

    events_by_id = {}
    for idx, line in enumerate(linux_lines, start=1):
        evt = parse_linux_log_line(line, line_number=idx)
        events_by_id[evt.event_id] = evt
    for idx, line in enumerate(win_lines, start=1):
        evt = parse_windows_jsonl_line(line, line_number=idx)
        events_by_id[evt.event_id] = evt

    scenarios = {sc["incident_id"]: sc for sc in gt["scenarios"]}
    assert {"BENIGN-001", "BENIGN-002", "BENIGN-003"}.issubset(scenarios.keys())

    # BENIGN-001: Failed logins without subsequent success for that (username, source_ip)
    b1_events = [events_by_id[eid] for eid in scenarios["BENIGN-001"]["relevant_event_ids"]]
    assert all(e.action == "login_failure" for e in b1_events)
    b1_user, b1_ip = b1_events[0].username, b1_events[0].source_ip
    b1_last_ts = b1_events[-1].timestamp
    later_successes = [
        e
        for e in events_by_id.values()
        if e.source_type == SourceType.LINUX
        and e.action == "login_success"
        and e.username == b1_user
        and e.source_ip == b1_ip
        and e.timestamp >= b1_last_ts
    ]
    assert later_successes == []

    # BENIGN-002: Account creation without Administrators escalation
    b2_events = [events_by_id[eid] for eid in scenarios["BENIGN-002"]["relevant_event_ids"]]
    assert [e.source_event_id for e in b2_events] == [4720, 4732]
    assert b2_events[1].additional_fields["group_name"] != "Administrators"

    # BENIGN-003: Ordinary PowerShell execution without encoded/bypass/hidden flags
    b3_events = [events_by_id[eid] for eid in scenarios["BENIGN-003"]["relevant_event_ids"]]
    b3_ps = b3_events[-1]
    assert (b3_ps.process_name or "").lower() == "powershell.exe"
    cmd_lower = (b3_ps.command_line or "").lower()
    assert "-encodedcommand" not in cmd_lower
    assert "bypass" not in cmd_lower


def test_deterministic_generation_same_and_different_seeds(tmp_path: Path) -> None:
    """Same seed must produce byte-identical files; different seeds must differ."""
    dir_a = tmp_path / "run_a"
    dir_b = tmp_path / "run_b"
    dir_c = tmp_path / "run_c"

    generate_dataset(dir_a, seed=42, linux_count=100, windows_count=100)
    generate_dataset(dir_b, seed=42, linux_count=100, windows_count=100)
    generate_dataset(dir_c, seed=99, linux_count=100, windows_count=100)

    for fname in ("linux_auth.log", "windows_security.jsonl", "ground_truth.json"):
        assert (dir_a / fname).read_bytes() == (dir_b / fname).read_bytes()
    assert (dir_a / "linux_auth.log").read_bytes() != (dir_c / "linux_auth.log").read_bytes()
    assert (dir_a / "windows_security.jsonl").read_bytes() != (
        dir_c / "windows_security.jsonl"
    ).read_bytes()


def test_no_ground_truth_leakage_in_generated_logs(generated_dataset_dir: Path) -> None:
    """Generated event files must never contain ground-truth labels or scenario tags."""
    linux_text = (generated_dataset_dir / "linux_auth.log").read_text(encoding="utf-8").lower()
    win_text = (
        (generated_dataset_dir / "windows_security.jsonl").read_text(encoding="utf-8").lower()
    )

    for forbidden in (
        "incident_id",
        "is_malicious",
        "expected_classification",
        "expected_rule_id",
        "ground_truth",
        "inc-001",
        "inc-002",
        "inc-003",
        "benign-001",
        "benign-002",
        "benign-003",
        "sd-rule-001",
        "sd-rule-002",
        "sd-rule-003",
    ):
        assert forbidden not in linux_text
        assert forbidden not in win_text


def test_validator_catches_tampered_ground_truth(tmp_path: Path) -> None:
    """Validator must raise DatasetValidationError when ground truth references break."""
    generate_dataset(tmp_path, seed=42, linux_count=50, windows_count=50)
    gt_path = tmp_path / "ground_truth.json"
    gt = json.loads(gt_path.read_text(encoding="utf-8"))
    gt["scenarios"][0]["relevant_event_ids"][0] = "00000000-0000-0000-0000-000000000000"
    gt_path.write_text(json.dumps(gt), encoding="utf-8")

    with pytest.raises(DatasetValidationError):
        validate_dataset(
            tmp_path,
            expected_linux_count=50,
            expected_windows_count=50,
            check_determinism=False,
        )
