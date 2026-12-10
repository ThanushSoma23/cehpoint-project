"""Idempotent sample-dataset loader: generate (if needed), ingest, detect, and link cases."""

import argparse
import json
import logging
from pathlib import Path
import sys

from sqlalchemy import func, select

BACKEND_DIR = Path(__file__).resolve().parents[2]
REPO_ROOT_DAY1 = BACKEND_DIR.parent
for path_entry in (BACKEND_DIR, REPO_ROOT_DAY1):
    if str(path_entry) not in sys.path:
        sys.path.insert(0, str(path_entry))

from app.config import BASE_DIR  # noqa: E402
from app.database import SessionLocal, init_db  # noqa: E402
from app.detection.engine import DetectionEngine  # noqa: E402
from app.ingestion.service import ingest_sample_dataset  # noqa: E402
from app.models.alert import Alert  # noqa: E402
from app.models.case import Case  # noqa: E402
from app.models.event import Event  # noqa: E402
from app.schemas.investigation import CreateCaseRequest  # noqa: E402
from app.services.investigation_service import DuplicateCaseError, create_case_for_alert  # noqa: E402


def load_sample_data(
    *,
    data_dir: Path | None = None,
    batch_size: int = 500,
    seed: int = 42,
) -> dict[str, object]:
    """Ensure sample logs exist, ingest events, run rules, and create missing linked cases."""
    target_dir = data_dir or (BASE_DIR / "data" / "generated")
    linux_path = target_dir / "linux_auth.log"
    windows_path = target_dir / "windows_security.jsonl"

    generated = False
    if not linux_path.is_file() or not windows_path.is_file():
        from generator.generate import generate_dataset  # noqa: E402

        generate_dataset(output_dir=target_dir, seed=seed)
        generated = True

    init_db()
    with SessionLocal() as db:
        ingestion_summaries = ingest_sample_dataset(
            db=db,
            data_dir=target_dir,
            batch_size=batch_size,
        )
        detection_summary = DetectionEngine().run(db)

        alerts = list(db.scalars(select(Alert).order_by(Alert.rule_id.asc())).all())
        cases_created = 0
        cases_existing = 0
        for alert in alerts:
            existing_case = db.scalar(select(Case).where(Case.alert_id == alert.alert_id))
            if existing_case is not None:
                cases_existing += 1
                continue
            try:
                create_case_for_alert(
                    db,
                    CreateCaseRequest(
                        alert_id=alert.alert_id,
                        status="OPEN",
                        notes="Initial case created automatically during sample dataset loading.",
                    ),
                    actor_username="sample_loader",
                )
                cases_created += 1
            except DuplicateCaseError:
                cases_existing += 1

        total_events = int(db.scalar(select(func.count()).select_from(Event)) or 0)
        total_alerts = int(db.scalar(select(func.count()).select_from(Alert)) or 0)
        total_cases = int(db.scalar(select(func.count()).select_from(Case)) or 0)

    return {
        "dataset_generated": generated,
        "data_dir": str(target_dir),
        "ingestion": [s.model_dump(mode="json") for s in ingestion_summaries],
        "detection": {
            "events_evaluated": detection_summary.events_evaluated,
            "alerts_generated": detection_summary.alerts_generated,
            "alerts_persisted": detection_summary.alerts_persisted,
            "duplicate_alerts_skipped": detection_summary.duplicate_alerts_skipped,
        },
        "cases": {
            "cases_created": cases_created,
            "cases_already_present": cases_existing,
        },
        "totals": {
            "events": total_events,
            "alerts": total_alerts,
            "cases": total_cases,
        },
    }


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for idempotent sample data loading."""
    parser = argparse.ArgumentParser(
        description="Idempotently generate, ingest, detect, and initialize sample SentinelDesk data."
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=BASE_DIR / "data" / "generated",
        help="Directory for generated telemetry files.",
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=500,
        help="Batch size for event persistence (default: 500).",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Deterministic dataset seed if files need generation (default: 42).",
    )
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    result = load_sample_data(
        data_dir=args.data_dir,
        batch_size=args.batch_size,
        seed=args.seed,
    )
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
