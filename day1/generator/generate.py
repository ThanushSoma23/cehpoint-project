"""Deterministic synthetic security event dataset generator for SentinelDesk."""

import argparse
from dataclasses import dataclass
from datetime import datetime, timedelta
import json
import logging
from pathlib import Path
import random
from typing import Any

from app.schemas.event import CanonicalEvent
from generator.constants import (
    DEFAULT_LINUX_COUNT,
    DEFAULT_SEED,
    DEFAULT_WINDOWS_COUNT,
    GROUND_TRUTH_FILENAME,
    LINUX_FILENAME,
    WINDOW_SECONDS,
    WINDOW_START,
    WINDOWS_FILENAME,
)
from generator.linux_events import generate_linux_records, parse_linux_log_line
from generator.windows_events import generate_windows_records, parse_windows_jsonl_line

logger = logging.getLogger("sentineldesk.generator")

SCENARIO_METADATA: dict[str, dict[str, Any]] = {
    "INC-001": {
        "scenario_type": "brute_force_then_success",
        "expected_classification": "malicious",
        "expected_rule_id": "SD-RULE-001",
        "source_type": "linux",
        "description": (
            "Eight failed SSH password attempts against ops_admin on bastion-01 "
            "from 192.168.100.44 within a 10-minute window followed by a successful SSH login."
        ),
    },
    "INC-002": {
        "scenario_type": "new_admin_account",
        "expected_classification": "malicious",
        "expected_rule_id": "SD-RULE-002",
        "source_type": "windows",
        "description": (
            "Account temp_maint01 created (Event ID 4720) by svc_deploy on WIN-DC-01 "
            "and subsequently added to the Administrators local group (Event ID 4732)."
        ),
    },
    "INC-003": {
        "scenario_type": "suspicious_powershell_execution",
        "expected_classification": "malicious",
        "expected_rule_id": "SD-RULE-003",
        "source_type": "windows",
        "description": (
            "Coherent process chain explorer.exe -> WINWORD.EXE -> powershell.exe (Event ID 4688) "
            "executing an encoded, hidden PowerShell command with ExecutionPolicy Bypass."
        ),
    },
    "BENIGN-001": {
        "scenario_type": "failed_logins_without_success",
        "expected_classification": "benign",
        "expected_rule_id": None,
        "lookalike_for_rule_id": "SD-RULE-001",
        "source_type": "linux",
        "description": (
            "Four failed SSH login attempts for bob.patel on web-prod-01 from 10.10.25.55 "
            "with no subsequent successful authentication."
        ),
    },
    "BENIGN-002": {
        "scenario_type": "legitimate_non_admin_account_creation",
        "expected_classification": "benign",
        "expected_rule_id": None,
        "lookalike_for_rule_id": "SD-RULE-002",
        "source_type": "windows",
        "description": (
            "Standard onboarding account intern_jdoe created (Event ID 4720) by it_helpdesk "
            "and added to Remote Desktop Users (Event ID 4732) without administrator escalation."
        ),
    },
    "BENIGN-003": {
        "scenario_type": "ordinary_powershell_execution",
        "expected_classification": "benign",
        "expected_rule_id": None,
        "lookalike_for_rule_id": "SD-RULE-003",
        "source_type": "windows",
        "description": (
            "Normal interactive PowerShell invocation from WindowsTerminal.exe running Get-Service."
        ),
    },
}


@dataclass(frozen=True)
class GenerationSummary:
    """Summary metadata returned after dataset generation."""

    output_dir: Path
    seed: int
    linux_count: int
    windows_count: int
    total_count: int
    scenario_count: int
    linux_path: Path
    windows_path: Path
    ground_truth_path: Path


def _iso_z(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%dT%H:%M:%SZ")


def generate_dataset(
    output_dir: Path | str,
    seed: int = DEFAULT_SEED,
    linux_count: int = DEFAULT_LINUX_COUNT,
    windows_count: int = DEFAULT_WINDOWS_COUNT,
) -> GenerationSummary:
    """Generate deterministic Linux, Windows, and ground-truth dataset files."""
    target_dir = Path(output_dir)
    target_dir.mkdir(parents=True, exist_ok=True)

    linux_rng = random.Random(seed)
    windows_rng = random.Random(seed + 10_000)

    linux_records = generate_linux_records(linux_rng, linux_count)
    windows_records = generate_windows_records(windows_rng, windows_count)

    scenario_events: dict[str, list[CanonicalEvent]] = {
        key: [] for key in SCENARIO_METADATA
    }

    linux_lines: list[str] = []
    for line_no, rec in enumerate(linux_records, start=1):
        event = parse_linux_log_line(rec.raw_event, line_number=line_no, source_file=LINUX_FILENAME)
        linux_lines.append(rec.raw_event)
        if rec.scenario_id is not None:
            scenario_events[rec.scenario_id].append(event)

    windows_lines: list[str] = []
    for line_no, rec in enumerate(windows_records, start=1):
        raw_json = json.dumps(rec.payload, separators=(",", ":"))
        event = parse_windows_jsonl_line(raw_json, line_number=line_no, source_file=WINDOWS_FILENAME)
        windows_lines.append(raw_json)
        if rec.scenario_id is not None:
            scenario_events[rec.scenario_id].append(event)

    scenarios_payload: list[dict[str, Any]] = []
    for incident_id, meta in SCENARIO_METADATA.items():
        events = sorted(
            scenario_events[incident_id],
            key=lambda evt: (evt.timestamp, evt.source_line_number or 0),
        )
        if not events:
            raise RuntimeError(f"Scenario {incident_id} produced zero events")

        entry: dict[str, Any] = {
            "incident_id": incident_id,
            "scenario_type": meta["scenario_type"],
            "expected_classification": meta["expected_classification"],
            "expected_rule_id": meta["expected_rule_id"],
            "source_type": meta["source_type"],
            "description": meta["description"],
            "time_window": {
                "start": _iso_z(events[0].timestamp),
                "end": _iso_z(events[-1].timestamp),
            },
            "relevant_event_ids": [evt.event_id for evt in events],
            "event_references": [
                {
                    "event_id": evt.event_id,
                    "source_file": evt.source_file,
                    "source_line_number": evt.source_line_number,
                    "source_event_id": evt.source_event_id,
                    "action": evt.action,
                    "timestamp": _iso_z(evt.timestamp),
                }
                for evt in events
            ],
        }
        if "lookalike_for_rule_id" in meta:
            entry["lookalike_for_rule_id"] = meta["lookalike_for_rule_id"]
        scenarios_payload.append(entry)

    ground_truth_payload = {
        "dataset_version": "0.1.0",
        "seed": seed,
        "generated_window_utc": {
            "start": _iso_z(WINDOW_START),
            "end": _iso_z(WINDOW_START + timedelta(seconds=WINDOW_SECONDS - 1)),
        },
        "total_events": len(linux_lines) + len(windows_lines),
        "counts_by_source_type": {
            "linux": len(linux_lines),
            "windows": len(windows_lines),
        },
        "scenarios": scenarios_payload,
    }

    linux_path = target_dir / LINUX_FILENAME
    windows_path = target_dir / WINDOWS_FILENAME
    ground_truth_path = target_dir / GROUND_TRUTH_FILENAME

    linux_path.write_text("\n".join(linux_lines) + "\n", encoding="utf-8", newline="\n")
    windows_path.write_text("\n".join(windows_lines) + "\n", encoding="utf-8", newline="\n")
    ground_truth_path.write_text(
        json.dumps(ground_truth_payload, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )

    return GenerationSummary(
        output_dir=target_dir,
        seed=seed,
        linux_count=len(linux_lines),
        windows_count=len(windows_lines),
        total_count=len(linux_lines) + len(windows_lines),
        scenario_count=len(scenarios_payload),
        linux_path=linux_path,
        windows_path=windows_path,
        ground_truth_path=ground_truth_path,
    )


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for synthetic dataset generation."""
    parser = argparse.ArgumentParser(
        description="Generate SentinelDesk deterministic synthetic security events."
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=DEFAULT_SEED,
        help=f"Random seed for deterministic generation (default: {DEFAULT_SEED}).",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "data" / "generated",
        help="Destination directory for generated dataset files.",
    )
    parser.add_argument(
        "--linux-count",
        type=int,
        default=DEFAULT_LINUX_COUNT,
        help=f"Number of Linux events to generate (default: {DEFAULT_LINUX_COUNT}).",
    )
    parser.add_argument(
        "--windows-count",
        type=int,
        default=DEFAULT_WINDOWS_COUNT,
        help=f"Number of Windows events to generate (default: {DEFAULT_WINDOWS_COUNT}).",
    )
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    summary = generate_dataset(
        output_dir=args.output_dir,
        seed=args.seed,
        linux_count=args.linux_count,
        windows_count=args.windows_count,
    )
    logger.info(
        "Generated %d total events (%d linux, %d windows) and %d scenarios using seed=%d -> %s",
        summary.total_count,
        summary.linux_count,
        summary.windows_count,
        summary.scenario_count,
        summary.seed,
        summary.output_dir,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
