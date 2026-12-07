"""SQLAlchemy ORM model for persisted canonical security events."""

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import JSON, DateTime, Index, Integer, String, Text, TypeDecorator
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base
from app.schemas.event import CanonicalEvent, EventCategory, EventSeverity, SourceType


class UTCDateTime(TypeDecorator[datetime]):
    """Store and return timezone-aware UTC datetimes consistently across SQLite and SQL DBs."""

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Any) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("UTCDateTime requires a timezone-aware datetime")
        return value.astimezone(timezone.utc)

    def process_result_value(self, value: datetime | None, dialect: Any) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None or value.utcoffset() is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)


class Event(Base):
    """Persisted normalized security event record."""

    __tablename__ = "events"

    event_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    timestamp: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, index=True)
    source_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    source_file: Mapped[str] = mapped_column(String(255), nullable=False)
    source_line_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    source_event_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    event_category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    action: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    username: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    source_ip: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    destination_ip: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    process_name: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    process_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    parent_process_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    command_line: Mapped[str | None] = mapped_column(Text, nullable=True)
    event_severity: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    raw_event: Mapped[str] = mapped_column(Text, nullable=False)
    additional_fields: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)

    __table_args__ = (
        Index("ix_events_source_type_timestamp", "source_type", "timestamp"),
        Index("ix_events_hostname_timestamp", "hostname", "timestamp"),
        Index("ix_events_username_source_ip_ts", "username", "source_ip", "timestamp"),
        Index("ix_events_source_file_line", "source_file", "source_line_number"),
    )

    @classmethod
    def from_canonical(cls, canonical: CanonicalEvent) -> "Event":
        """Construct an Event ORM instance from a validated CanonicalEvent."""
        return cls(
            event_id=canonical.event_id,
            timestamp=canonical.timestamp,
            source_type=canonical.source_type.value,
            source_file=canonical.source_file,
            source_line_number=canonical.source_line_number,
            source_event_id=canonical.source_event_id,
            hostname=canonical.hostname,
            event_category=canonical.event_category.value,
            action=canonical.action,
            username=canonical.username,
            source_ip=canonical.source_ip,
            destination_ip=canonical.destination_ip,
            process_name=canonical.process_name,
            process_id=str(canonical.process_id) if canonical.process_id is not None else None,
            parent_process_id=(
                str(canonical.parent_process_id)
                if canonical.parent_process_id is not None
                else None
            ),
            command_line=canonical.command_line,
            event_severity=canonical.event_severity.value,
            raw_event=canonical.raw_event,
            additional_fields=dict(canonical.additional_fields),
        )

    def to_canonical(self) -> CanonicalEvent:
        """Convert this ORM Event back into a validated CanonicalEvent."""
        return CanonicalEvent(
            event_id=self.event_id,
            timestamp=self.timestamp,
            source_type=SourceType(self.source_type),
            source_file=self.source_file,
            source_line_number=self.source_line_number,
            source_event_id=self.source_event_id,
            hostname=self.hostname,
            event_category=EventCategory(self.event_category),
            action=self.action,
            username=self.username,
            source_ip=self.source_ip,
            destination_ip=self.destination_ip,
            process_name=self.process_name,
            process_id=int(self.process_id) if self.process_id is not None else None,
            parent_process_id=(
                int(self.parent_process_id) if self.parent_process_id is not None else None
            ),
            command_line=self.command_line,
            event_severity=EventSeverity(self.event_severity),
            raw_event=self.raw_event,
            additional_fields=dict(self.additional_fields),
        )
