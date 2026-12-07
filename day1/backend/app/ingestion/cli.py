"""CLI entry point for ingesting telemetry logs into SentinelDesk SQLite."""

import argparse
import json
import logging
from pathlib import Path
import sys

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.config import BASE_DIR  # noqa: E402
from app.database import SessionLocal, init_db  # noqa: E402
from app.ingestion.service import IngestionService, ingest_sample_dataset  # noqa: E402
from app.schemas.event import SourceType  # noqa: E402

logger = logging.getLogger("sentineldesk.ingestion.cli")


def main(argv: list[str] | None = None) -> int:
    """Run telemetry ingestion from CLI arguments and print JSON summary."""
    parser = argparse.ArgumentParser(
        description="Ingest Linux auth.log and Windows Security JSONL telemetry into SentinelDesk."
    )
    parser.add_argument(
        "--sample-dataset",
        action="store_true",
        help="Ingest linux_auth.log and windows_security.jsonl from data/generated/.",
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=BASE_DIR / "data" / "generated",
        help="Directory used with --sample-dataset (default: <repo-root>/data/generated).",
    )
    parser.add_argument(
        "--file",
        type=Path,
        help="Single telemetry file path to ingest (requires --source-type).",
    )
    parser.add_argument(
        "--source-type",
        choices=[SourceType.LINUX.value, SourceType.WINDOWS.value],
        help="Telemetry platform for --file ingestion.",
    )
    parser.add_argument(
        "--batch-size",
        type=int,
        default=500,
        help="Number of events per database insert batch (default: 500).",
    )
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")

    if not args.sample_dataset and args.file is None:
        parser.error("Specify either --sample-dataset or --file with --source-type.")
    if args.file is not None and args.source_type is None:
        parser.error("--file requires --source-type.")

    init_db()
    with SessionLocal() as db:
        if args.sample_dataset:
            summaries = ingest_sample_dataset(
                db=db,
                data_dir=args.data_dir,
                batch_size=args.batch_size,
            )
            payload = [s.model_dump(mode="json") for s in summaries]
        else:
            service = IngestionService(batch_size=args.batch_size)
            summary = service.ingest_file(
                db=db,
                file_path=args.file,
                source_type=args.source_type,
            )
            payload = summary.model_dump(mode="json")

    print(json.dumps(payload, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
