"""CLI entry point for executing deterministic detection rules against SQLite."""

import argparse
import json
import logging
from pathlib import Path
import sys

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.database import SessionLocal, init_db  # noqa: E402
from app.detection.engine import DetectionEngine  # noqa: E402
from app.detection.rules import get_default_rules  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    """Run registered detection rules against persisted events and print JSON summary."""
    parser = argparse.ArgumentParser(
        description="Run SentinelDesk deterministic detection rules against persisted events."
    )
    parser.add_argument(
        "--failure-threshold",
        type=int,
        default=5,
        help="Minimum failed SSH logins required for SD-RULE-001 (default: 5).",
    )
    parser.add_argument(
        "--window-minutes",
        type=int,
        default=10,
        help="Rolling time window in minutes for SD-RULE-001 (default: 10).",
    )
    parser.add_argument(
        "--admin-window-minutes",
        type=int,
        default=10,
        help="Time window in minutes for SD-RULE-002 (default: 10).",
    )
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    init_db()

    rules = get_default_rules(
        failure_threshold=args.failure_threshold,
        window_minutes=args.window_minutes,
        admin_window_minutes=args.admin_window_minutes,
    )
    engine = DetectionEngine(rules=rules)

    with SessionLocal() as db:
        summary = engine.run(db)

    print(json.dumps(summary.model_dump(mode="json"), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
