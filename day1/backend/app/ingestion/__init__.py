"""Log and telemetry ingestion pipelines (Linux auth/syslog, Windows Security JSON)."""

from app.ingestion.exceptions import (
    IngestionParseError,
    compute_deterministic_event_id,
    parse_utc_timestamp,
)
from app.ingestion.linux_parser import parse_linux_line
from app.ingestion.service import (
    IngestionErrorDetail,
    IngestionService,
    IngestionSummary,
    ingest_sample_dataset,
)
from app.ingestion.windows_parser import parse_windows_line, parse_windows_process_id

__all__ = [
    "IngestionErrorDetail",
    "IngestionParseError",
    "IngestionService",
    "IngestionSummary",
    "compute_deterministic_event_id",
    "ingest_sample_dataset",
    "parse_linux_line",
    "parse_utc_timestamp",
    "parse_windows_line",
    "parse_windows_process_id",
]
