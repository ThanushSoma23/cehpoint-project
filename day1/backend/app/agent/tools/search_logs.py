"""Read-only search_logs investigation tool."""

from datetime import timedelta

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.agent.tools.schemas import LogSearchMatch, SearchLogsInput, SearchLogsOutput
from app.models.alert import Alert
from app.models.event import Event


def _escape_like(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def run_search_logs(db: Session, params: SearchLogsInput) -> SearchLogsOutput:
    """Execute a parameterized, read-only log search over persisted Event rows."""
    alert: Alert | None = None
    if params.alert_id is not None:
        alert = db.scalar(select(Alert).where(Alert.alert_id == params.alert_id))
        if alert is None:
            return SearchLogsOutput(
                matched_count=0,
                returned_count=0,
                truncated=False,
                events=[],
                note=f"Alert '{params.alert_id}' was not found.",
            )

    start_time = params.start_time
    end_time = params.end_time
    if params.timestamp is not None:
        delta = timedelta(minutes=params.window_minutes)
        if start_time is None:
            start_time = params.timestamp - delta
        if end_time is None:
            end_time = params.timestamp + delta

    has_explicit_entity_or_term = any(
        [
            params.source_ip,
            params.username,
            params.hostname,
            params.search_terms,
            start_time,
            end_time,
        ]
    )

    filters = []

    if alert is not None and not has_explicit_entity_or_term:
        window_start = alert.first_seen - timedelta(minutes=10)
        window_end = alert.last_seen + timedelta(minutes=10)
        evidence_ids = list(alert.evidence_event_ids or [])
        if evidence_ids:
            filters.append(
                or_(
                    Event.event_id.in_(evidence_ids),
                    (
                        (func.lower(Event.hostname) == alert.hostname.lower())
                        & (Event.timestamp >= window_start)
                        & (Event.timestamp <= window_end)
                    ),
                )
            )
        else:
            filters.append(func.lower(Event.hostname) == alert.hostname.lower())
            filters.append(Event.timestamp >= window_start)
            filters.append(Event.timestamp <= window_end)
    else:
        if alert is not None and start_time is None and end_time is None:
            start_time = alert.first_seen - timedelta(minutes=30)
            end_time = alert.last_seen + timedelta(minutes=30)

        if start_time is not None:
            filters.append(Event.timestamp >= start_time)
        if end_time is not None:
            filters.append(Event.timestamp <= end_time)
        if params.source_ip is not None:
            filters.append(
                or_(
                    Event.source_ip == params.source_ip,
                    Event.destination_ip == params.source_ip,
                )
            )
        if params.username is not None:
            filters.append(func.lower(Event.username) == params.username.lower())
        if params.hostname is not None:
            filters.append(func.lower(Event.hostname) == params.hostname.lower())
        if params.search_terms:
            for term in params.search_terms:
                pattern = f"%{_escape_like(term)}%"
                filters.append(
                    or_(
                        Event.raw_event.ilike(pattern, escape="\\"),
                        Event.command_line.ilike(pattern, escape="\\"),
                        Event.action.ilike(pattern, escape="\\"),
                        Event.process_name.ilike(pattern, escape="\\"),
                    )
                )

    count_stmt = select(func.count()).select_from(Event)
    query_stmt = select(Event)
    if filters:
        count_stmt = count_stmt.where(*filters)
        query_stmt = query_stmt.where(*filters)

    matched_count = int(db.scalar(count_stmt) or 0)
    rows = list(
        db.scalars(
            query_stmt.order_by(
                Event.timestamp.asc(),
                Event.source_line_number.asc(),
                Event.event_id.asc(),
            ).limit(params.limit)
        ).all()
    )

    matches = [
        LogSearchMatch(
            event_id=evt.event_id,
            timestamp=evt.timestamp,
            hostname=evt.hostname,
            source_type=evt.source_type,
            source_file=evt.source_file,
            source_line_number=evt.source_line_number,
            source_event_id=evt.source_event_id,
            action=evt.action,
            username=evt.username,
            source_ip=evt.source_ip,
            process_name=evt.process_name,
            command_line=evt.command_line,
            raw_event=evt.raw_event,
            source_reference=(
                f"{evt.source_file}:{evt.source_line_number}"
                if evt.source_line_number is not None
                else evt.source_file
            ),
        )
        for evt in rows
    ]

    return SearchLogsOutput(
        matched_count=matched_count,
        returned_count=len(matches),
        truncated=matched_count > len(matches),
        events=matches,
    )
