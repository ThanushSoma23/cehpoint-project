"""Incremental, batch-oriented, idempotent ingestion service for SentinelDesk."""

import logging
from pathlib import Path

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.config import BASE_DIR
from app.ingestion.exceptions import IngestionParseError
from app.ingestion.linux_parser import parse_linux_line
from app.ingestion.windows_parser import parse_windows_line
from app.models.event import Event
from app.schemas.event import CanonicalEvent, SourceType

logger = logging.getLogger("sentineldesk.ingestion")


class IngestionErrorDetail(BaseModel):
    """Structured error record captured for a rejected input line."""

    line_number: int
    error_type: str
    message: str
    raw_snippet: str


class IngestionSummary(BaseModel):
    """Structured summary returned after ingesting a telemetry file."""

    source_file: str
    source_type: SourceType
    total_lines: int
    accepted_count: int
    duplicate_count: int
    rejected_count: int
    errors: list[IngestionErrorDetail] = Field(default_factory=list)


class IngestionService:
    """Stream telemetry files into CanonicalEvent batches and persist idempotently."""

    def __init__(self, batch_size: int = 500) -> None:
        if batch_size < 1:
            raise ValueError("batch_size must be at least 1")
        self.batch_size = batch_size

    def ingest_file(
        self,
        db: Session,
        file_path: Path | str,
        source_type: SourceType | str,
    ) -> IngestionSummary:
        """Stream, parse, validate, and persist events from a log file."""
        path = Path(file_path)
        if not path.is_file():
            raise FileNotFoundError(f"Telemetry file not found: {path}")
        if path.name == "ground_truth.json":
            raise ValueError("ground_truth.json must never be ingested as telemetry")

        resolved_type = SourceType(source_type)
        parser = parse_linux_line if resolved_type == SourceType.LINUX else parse_windows_line
        source_file_name = path.name

        total_lines = 0
        accepted_count = 0
        duplicate_count = 0
        rejected_count = 0
        errors: list[IngestionErrorDetail] = []
        batch: list[CanonicalEvent] = []

        with path.open("r", encoding="utf-8") as handle:
            for line_number, raw_line in enumerate(handle, start=1):
                total_lines += 1
                try:
                    event = parser(raw_line, line_number=line_number, source_file=source_file_name)
                    batch.append(event)
                except IngestionParseError as exc:
                    rejected_count += 1
                    logger.warning("Rejected %s:%d: %s", source_file_name, line_number, exc.message)
                    errors.append(
                        IngestionErrorDetail(
                            line_number=line_number,
                            error_type=type(exc).__name__,
                            message=exc.message,
                            raw_snippet=raw_line.rstrip("\r\n")[:200],
                        )
                    )
                    continue

                if len(batch) >= self.batch_size:
                    added, dupes = self._flush_batch(db, batch)
                    accepted_count += added
                    duplicate_count += dupes
                    batch.clear()

        if batch:
            added, dupes = self._flush_batch(db, batch)
            accepted_count += added
            duplicate_count += dupes
            batch.clear()

        return IngestionSummary(
            source_file=source_file_name,
            source_type=resolved_type,
            total_lines=total_lines,
            accepted_count=accepted_count,
            duplicate_count=duplicate_count,
            rejected_count=rejected_count,
            errors=errors,
        )

    def _flush_batch(
        self,
        db: Session,
        batch: list[CanonicalEvent],
    ) -> tuple[int, int]:
        """Insert non-duplicate events for a batch while preserving existing records."""
        unique_events: list[CanonicalEvent] = []
        seen_in_batch: set[str] = set()
        duplicate_count = 0

        for event in batch:
            if event.event_id in seen_in_batch:
                duplicate_count += 1
                continue
            seen_in_batch.add(event.event_id)
            unique_events.append(event)

        if not unique_events:
            return 0, duplicate_count

        candidate_ids = [evt.event_id for evt in unique_events]
        existing_ids = set(
            db.scalars(select(Event.event_id).where(Event.event_id.in_(candidate_ids))).all()
        )

        new_models: list[Event] = []
        for evt in unique_events:
            if evt.event_id in existing_ids:
                duplicate_count += 1
            else:
                new_models.append(Event.from_canonical(evt))

        if not new_models:
            return 0, duplicate_count

        try:
            db.add_all(new_models)
            db.commit()
            return len(new_models), duplicate_count
        except IntegrityError:
            # Handle concurrent duplicate insertions cleanly via per-row savepoints.
            db.rollback()
            accepted = 0
            for model in new_models:
                try:
                    with db.begin_nested():
                        db.add(model)
                        db.flush()
                    accepted += 1
                except IntegrityError:
                    duplicate_count += 1
            db.commit()
            return accepted, duplicate_count
        except SQLAlchemyError:
            db.rollback()
            raise


def ingest_sample_dataset(
    db: Session,
    data_dir: Path | str | None = None,
    batch_size: int = 500,
) -> list[IngestionSummary]:
    """Ingest the generated Linux and Windows telemetry files from data/generated."""
    target_dir = Path(data_dir) if data_dir is not None else BASE_DIR / "data" / "generated"
    service = IngestionService(batch_size=batch_size)
    return [
        service.ingest_file(db, target_dir / "linux_auth.log", SourceType.LINUX),
        service.ingest_file(db, target_dir / "windows_security.jsonl", SourceType.WINDOWS),
    ]
