"""Shared ingestion exceptions, timestamp parsing, and deterministic event ID helpers."""

from datetime import datetime, timezone
import uuid

# Must match Task 1 deterministic namespace so ingested logs align with generated event IDs.
SENTINELDESK_EVENT_NAMESPACE = uuid.UUID("6d12e87e-2d1a-4b4e-9b4a-948c7e13b0a1")


class IngestionParseError(ValueError):
    """Raised when a raw telemetry record cannot be parsed into CanonicalEvent."""

    def __init__(self, source_file: str, line_number: int, message: str) -> None:
        self.source_file = source_file
        self.line_number = line_number
        self.message = message
        super().__init__(f"{source_file}:{line_number}: {message}")


def compute_deterministic_event_id(
    source_file: str,
    line_number: int,
    raw_event: str,
) -> str:
    """Compute a deterministic UUIDv5 identifier from source coordinates and raw evidence."""
    key = f"{source_file}:{line_number}:{raw_event}"
    return str(uuid.uuid5(SENTINELDESK_EVENT_NAMESPACE, key))


def parse_utc_timestamp(
    raw_timestamp: str,
    source_file: str,
    line_number: int,
) -> datetime:
    """Parse an ISO-8601 timestamp string and enforce timezone-aware UTC normalization."""
    if not isinstance(raw_timestamp, str) or not raw_timestamp.strip():
        raise IngestionParseError(source_file, line_number, "Missing or empty timestamp")

    normalized = raw_timestamp.strip()
    if normalized.endswith("Z"):
        normalized = f"{normalized[:-1]}+00:00"

    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise IngestionParseError(
            source_file, line_number, f"Invalid ISO-8601 timestamp '{raw_timestamp}': {exc}"
        ) from exc

    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise IngestionParseError(
            source_file, line_number, f"Timestamp must include timezone offset: '{raw_timestamp}'"
        )
    return parsed.astimezone(timezone.utc)
