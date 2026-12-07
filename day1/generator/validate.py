"""Dataset validation CLI and verification logic for SentinelDesk."""

import argparse
from dataclasses import dataclass
from datetime import datetime, timedelta
import json
import logging
from pathlib import Path
import sys
import tempfile
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = REPO_ROOT / "backend"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.schemas.event import (  # noqa: E402
    FORBIDDEN_GROUND_TRUTH_KEYS,
    CanonicalEvent,
    SourceType,
)
from generator.constants import (  # noqa: E402
    DEFAULT_LINUX_COUNT,
    DEFAULT_WINDOWS_COUNT,
    GROUND_TRUTH_FILENAME,
    LINUX_FILENAME,
    WINDOWS_FILENAME,
)
from generator.generate import generate_dataset  # noqa: E402
from generator.linux_events import parse_linux_log_line  # noqa: E402
from generator.windows_events import parse_windows_jsonl_line  # noqa: E402

logger = logging.getLogger("sentineldesk.validator")

REQUIRED_MALICIOUS_SCENARIOS = {
    "INC-001": "brute_force_then_success",
    "INC-002": "new_admin_account",
    "INC-003": "suspicious_powershell_execution",
}


class DatasetValidationError(ValueError):
    """Raised when one or more generated dataset invariants fail."""


@dataclass(frozen=True)
class ValidationReport:
    """Structured summary of successful dataset validation."""

    data_dir: Path
    total_events: int
    linux_events: int
    windows_events: int
    unique_event_ids: int
    scenario_count: int
    malicious_scenarios: int
    benign_scenarios: int
    deterministic_verified: bool


def _check_no_forbidden_keys_in_dict(payload: dict[str, Any], location: str) -> None:
    leaked = FORBIDDEN_GROUND_TRUTH_KEYS.intersection(payload.keys())
    if leaked:
        raise DatasetValidationError(
            f"Ground-truth leakage detected in {location}: {sorted(leaked)}"
        )
    for key, val in payload.items():
        if isinstance(val, dict):
            _check_no_forbidden_keys_in_dict(val, f"{location}.{key}")


def _validate_malicious_scenarios(
    scenarios_by_id: dict[str, dict[str, Any]],
    events_by_id: dict[str, CanonicalEvent],
) -> None:
    for inc_id, expected_type in REQUIRED_MALICIOUS_SCENARIOS.items():
        if inc_id not in scenarios_by_id:
            raise DatasetValidationError(f"Missing required planted incident: {inc_id}")
        sc = scenarios_by_id[inc_id]
        if sc.get("scenario_type") != expected_type:
            raise DatasetValidationError(
                f"{inc_id} scenario_type mismatch: expected {expected_type}, got {sc.get('scenario_type')}"
            )
        if sc.get("expected_classification") != "malicious":
            raise DatasetValidationError(f"{inc_id} must have expected_classification='malicious'")
        if not sc.get("expected_rule_id"):
            raise DatasetValidationError(f"{inc_id} is missing expected_rule_id")

    # INC-001: >=5 failed logins with same username & source_ip within 10 min followed by success
    inc1_events = [events_by_id[eid] for eid in scenarios_by_id["INC-001"]["relevant_event_ids"]]
    inc1_failures = [e for e in inc1_events if e.action == "login_failure"]
    inc1_successes = [e for e in inc1_events if e.action == "login_success"]
    if len(inc1_failures) < 5 or not inc1_successes:
        raise DatasetValidationError(
            f"INC-001 must contain >=5 failures and >=1 success; got {len(inc1_failures)} failures, {len(inc1_successes)} successes"
        )
    if inc1_events[-1].action != "login_success":
        raise DatasetValidationError("INC-001 must end chronologically with a successful login")
    if (inc1_events[-1].timestamp - inc1_events[0].timestamp) > timedelta(minutes=10):
        raise DatasetValidationError("INC-001 attempts exceed 10-minute window")
    if len({e.username for e in inc1_events}) != 1 or len({e.source_ip for e in inc1_events}) != 1:
        raise DatasetValidationError("INC-001 events must share a single username and source_ip")

    # INC-002: 4720 user_created followed chronologically by 4732 Administrators group add
    inc2_events = [events_by_id[eid] for eid in scenarios_by_id["INC-002"]["relevant_event_ids"]]
    if len(inc2_events) < 2:
        raise DatasetValidationError("INC-002 must contain at least 2 correlated events")
    if inc2_events[0].source_event_id != 4720 or inc2_events[1].source_event_id != 4732:
        raise DatasetValidationError("INC-002 must sequence Event ID 4720 before Event ID 4732")
    if inc2_events[0].username != inc2_events[1].username:
        raise DatasetValidationError("INC-002 events must correlate to the same created username")
    if inc2_events[1].additional_fields.get("group_name") != "Administrators":
        raise DatasetValidationError("INC-002 must add the new account to Administrators")

    # INC-003: Coherent process_id -> parent_process_id chain ending in suspicious PowerShell
    inc3_events = [events_by_id[eid] for eid in scenarios_by_id["INC-003"]["relevant_event_ids"]]
    if len(inc3_events) < 2:
        raise DatasetValidationError("INC-003 must contain coherent parent/child process events")
    pids_seen: set[int] = set()
    for idx, evt in enumerate(inc3_events):
        if evt.source_event_id != 4688 or evt.process_id is None:
            raise DatasetValidationError("INC-003 events must be Windows Event ID 4688 with process_id")
        if idx > 0 and evt.parent_process_id not in pids_seen:
            raise DatasetValidationError(
                f"INC-003 event {evt.event_id} parent_process_id={evt.parent_process_id} does not link to prior process_id"
            )
        pids_seen.add(evt.process_id)
    ps_event = inc3_events[-1]
    cmd = (ps_event.command_line or "").lower()
    if (ps_event.process_name or "").lower() != "powershell.exe" or "-encodedcommand" not in cmd:
        raise DatasetValidationError("INC-003 must end with suspicious encoded PowerShell execution")


def validate_dataset(
    data_dir: Path | str,
    expected_linux_count: int = DEFAULT_LINUX_COUNT,
    expected_windows_count: int = DEFAULT_WINDOWS_COUNT,
    check_determinism: bool = True,
) -> ValidationReport:
    """Validate generated dataset files, canonical schemas, ground truth, and determinism."""
    target_dir = Path(data_dir)
    linux_path = target_dir / LINUX_FILENAME
    windows_path = target_dir / WINDOWS_FILENAME
    gt_path = target_dir / GROUND_TRUTH_FILENAME

    for required_file in (linux_path, windows_path, gt_path):
        if not required_file.is_file():
            raise DatasetValidationError(f"Required dataset file not found: {required_file}")

    linux_lines = linux_path.read_text(encoding="utf-8").splitlines()
    windows_lines = windows_path.read_text(encoding="utf-8").splitlines()

    if len(linux_lines) != expected_linux_count:
        raise DatasetValidationError(
            f"Expected {expected_linux_count} Linux events, found {len(linux_lines)}"
        )
    if len(windows_lines) != expected_windows_count:
        raise DatasetValidationError(
            f"Expected {expected_windows_count} Windows events, found {len(windows_lines)}"
        )

    events_by_id: dict[str, CanonicalEvent] = {}
    prev_linux_ts: datetime | None = None
    for line_no, raw_line in enumerate(linux_lines, start=1):
        lowered = raw_line.lower()
        for forbidden in ("incident_id", "is_malicious", "expected_classification", "ground_truth"):
            if forbidden in lowered:
                raise DatasetValidationError(
                    f"Ground-truth marker '{forbidden}' leaked into {LINUX_FILENAME}:{line_no}"
                )
        evt = parse_linux_log_line(raw_line, line_number=line_no, source_file=LINUX_FILENAME)
        if evt.source_type != SourceType.LINUX:
            raise DatasetValidationError(f"Unexpected source_type for Linux event: {evt.source_type}")
        if not evt.raw_event.strip():
            raise DatasetValidationError(f"Missing raw_event at {LINUX_FILENAME}:{line_no}")
        if prev_linux_ts is not None and evt.timestamp < prev_linux_ts:
            raise DatasetValidationError(f"Linux events out of chronological order at line {line_no}")
        prev_linux_ts = evt.timestamp
        if evt.event_id in events_by_id:
            raise DatasetValidationError(f"Duplicate event_id detected: {evt.event_id}")
        events_by_id[evt.event_id] = evt

    prev_win_ts: datetime | None = None
    for line_no, raw_line in enumerate(windows_lines, start=1):
        raw_obj = json.loads(raw_line)
        _check_no_forbidden_keys_in_dict(raw_obj, f"{WINDOWS_FILENAME}:{line_no}")
        evt = parse_windows_jsonl_line(raw_line, line_number=line_no, source_file=WINDOWS_FILENAME)
        if evt.source_type != SourceType.WINDOWS:
            raise DatasetValidationError(f"Unexpected source_type for Windows event: {evt.source_type}")
        if evt.source_event_id is None:
            raise DatasetValidationError(f"Missing source_event_id at {WINDOWS_FILENAME}:{line_no}")
        if not evt.raw_event.strip():
            raise DatasetValidationError(f"Missing raw_event at {WINDOWS_FILENAME}:{line_no}")
        if prev_win_ts is not None and evt.timestamp < prev_win_ts:
            raise DatasetValidationError(f"Windows events out of chronological order at line {line_no}")
        prev_win_ts = evt.timestamp
        if evt.event_id in events_by_id:
            raise DatasetValidationError(f"Duplicate event_id detected: {evt.event_id}")
        events_by_id[evt.event_id] = evt

    expected_total = expected_linux_count + expected_windows_count
    if len(events_by_id) != expected_total:
        raise DatasetValidationError(
            f"Expected {expected_total} unique event_ids, found {len(events_by_id)}"
        )

    gt_data = json.loads(gt_path.read_text(encoding="utf-8"))
    if gt_data.get("total_events") != expected_total:
        raise DatasetValidationError(
            f"ground_truth.json total_events={gt_data.get('total_events')} != {expected_total}"
        )

    scenarios = gt_data.get("scenarios", [])
    if not isinstance(scenarios, list) or not scenarios:
        raise DatasetValidationError("ground_truth.json must contain a non-empty 'scenarios' list")

    scenarios_by_id: dict[str, dict[str, Any]] = {}
    malicious_count = 0
    benign_count = 0
    for sc in scenarios:
        inc_id = sc.get("incident_id")
        if not inc_id or inc_id in scenarios_by_id:
            raise DatasetValidationError(f"Invalid or duplicate scenario incident_id: {inc_id}")
        scenarios_by_id[inc_id] = sc

        classification = sc.get("expected_classification")
        if classification == "malicious":
            malicious_count += 1
        elif classification == "benign":
            benign_count += 1
        else:
            raise DatasetValidationError(
                f"{inc_id} has invalid expected_classification: {classification}"
            )

        rel_ids = sc.get("relevant_event_ids", [])
        refs = sc.get("event_references", [])
        if not rel_ids or len(rel_ids) != len(refs):
            raise DatasetValidationError(
                f"{inc_id} relevant_event_ids and event_references must be non-empty and equal length"
            )

        prev_ts: datetime | None = None
        for eid, ref in zip(rel_ids, refs, strict=True):
            if eid not in events_by_id:
                raise DatasetValidationError(f"{inc_id} references unknown event_id: {eid}")
            evt = events_by_id[eid]
            if ref.get("event_id") != eid:
                raise DatasetValidationError(f"{inc_id} event_reference mismatch for {eid}")
            if ref.get("source_file") != evt.source_file:
                raise DatasetValidationError(f"{inc_id} source_file mismatch for {eid}")
            if ref.get("source_line_number") != evt.source_line_number:
                raise DatasetValidationError(f"{inc_id} source_line_number mismatch for {eid}")
            if ref.get("source_event_id") != evt.source_event_id:
                raise DatasetValidationError(f"{inc_id} source_event_id mismatch for {eid}")
            if prev_ts is not None and evt.timestamp < prev_ts:
                raise DatasetValidationError(f"{inc_id} events are not chronologically ordered")
            prev_ts = evt.timestamp

        tw = sc.get("time_window", {})
        tw_start = datetime.fromisoformat(str(tw["start"]).replace("Z", "+00:00"))
        tw_end = datetime.fromisoformat(str(tw["end"]).replace("Z", "+00:00"))
        if tw_start != events_by_id[rel_ids[0]].timestamp or tw_end != events_by_id[rel_ids[-1]].timestamp:
            raise DatasetValidationError(f"{inc_id} time_window does not match first/last event")

    _validate_malicious_scenarios(scenarios_by_id, events_by_id)
    if benign_count < 3:
        raise DatasetValidationError(f"Expected >=3 benign lookalike scenarios, found {benign_count}")

    deterministic_verified = False
    if check_determinism:
        seed = int(gt_data["seed"])
        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = Path(tmp_dir)
            generate_dataset(
                output_dir=tmp_path,
                seed=seed,
                linux_count=expected_linux_count,
                windows_count=expected_windows_count,
            )
            for fname in (LINUX_FILENAME, WINDOWS_FILENAME, GROUND_TRUTH_FILENAME):
                if (target_dir / fname).read_bytes() != (tmp_path / fname).read_bytes():
                    raise DatasetValidationError(
                        f"Determinism check failed: {fname} differs when regenerated with seed={seed}"
                    )
        deterministic_verified = True

    return ValidationReport(
        data_dir=target_dir,
        total_events=expected_total,
        linux_events=expected_linux_count,
        windows_events=expected_windows_count,
        unique_event_ids=len(events_by_id),
        scenario_count=len(scenarios),
        malicious_scenarios=malicious_count,
        benign_scenarios=benign_count,
        deterministic_verified=deterministic_verified,
    )


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for validating generated SentinelDesk datasets."""
    parser = argparse.ArgumentParser(
        description="Validate generated SentinelDesk synthetic security dataset."
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=REPO_ROOT / "data" / "generated",
        help="Directory containing generated linux_auth.log, windows_security.jsonl, and ground_truth.json.",
    )
    parser.add_argument(
        "--linux-count",
        type=int,
        default=DEFAULT_LINUX_COUNT,
        help=f"Expected Linux event count (default: {DEFAULT_LINUX_COUNT}).",
    )
    parser.add_argument(
        "--windows-count",
        type=int,
        default=DEFAULT_WINDOWS_COUNT,
        help=f"Expected Windows event count (default: {DEFAULT_WINDOWS_COUNT}).",
    )
    parser.add_argument(
        "--skip-determinism",
        action="store_true",
        help="Skip regenerating the dataset in a temp directory to verify determinism.",
    )
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    try:
        report = validate_dataset(
            data_dir=args.data_dir,
            expected_linux_count=args.linux_count,
            expected_windows_count=args.windows_count,
            check_determinism=not args.skip_determinism,
        )
    except DatasetValidationError as exc:
        logger.error("Validation FAILED: %s", exc)
        return 1

    logger.info(
        "Validation PASSED: total=%d (linux=%d, windows=%d), unique_ids=%d, "
        "scenarios=%d (malicious=%d, benign=%d), deterministic=%s",
        report.total_events,
        report.linux_events,
        report.windows_events,
        report.unique_event_ids,
        report.scenario_count,
        report.malicious_scenarios,
        report.benign_scenarios,
        report.deterministic_verified,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
