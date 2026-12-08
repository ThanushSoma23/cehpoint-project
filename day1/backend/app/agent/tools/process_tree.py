"""Read-only get_process_tree investigation tool."""

from collections import deque

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.agent.tools.schemas import (
    GetProcessTreeInput,
    GetProcessTreeOutput,
    MissingParentNotice,
    ProcessNode,
    ProcessRelationship,
)
from app.models.alert import Alert
from app.models.event import Event


def _to_process_node(evt: Event) -> ProcessNode:
    return ProcessNode(
        event_id=evt.event_id,
        timestamp=evt.timestamp,
        hostname=evt.hostname,
        process_name=evt.process_name,
        process_id=evt.process_id,
        parent_process_id=evt.parent_process_id,
        command_line=evt.command_line,
        username=evt.username,
    )


def run_get_process_tree(db: Session, params: GetProcessTreeInput) -> GetProcessTreeOutput:
    """Reconstruct persisted parent-child process trees without inventing missing parents."""
    seed_filters = []

    if params.alert_id is not None:
        alert = db.scalar(select(Alert).where(Alert.alert_id == params.alert_id))
        if alert is None:
            return GetProcessTreeOutput(
                note=f"Alert '{params.alert_id}' was not found.",
            )
        evidence_ids = list(alert.evidence_event_ids or [])
        if evidence_ids:
            seed_filters.append(Event.event_id.in_(evidence_ids))
        elif params.hostname is None:
            seed_filters.append(func.lower(Event.hostname) == alert.hostname.lower())

    if params.event_ids:
        seed_filters.append(Event.event_id.in_(params.event_ids))

    if params.process_id is not None:
        pid_clause = or_(
            Event.process_id == params.process_id,
            Event.parent_process_id == params.process_id,
        )
        if params.hostname is not None:
            seed_filters.append(
                pid_clause & (func.lower(Event.hostname) == params.hostname.lower())
            )
        else:
            seed_filters.append(pid_clause)

    if not seed_filters:
        return GetProcessTreeOutput(note="No seed process criteria matched.")

    seed_stmt = select(Event).where(or_(*seed_filters))
    if params.hostname is not None and params.process_id is None:
        seed_stmt = seed_stmt.where(func.lower(Event.hostname) == params.hostname.lower())

    seed_rows = [
        evt
        for evt in db.scalars(
            seed_stmt.order_by(Event.timestamp.asc(), Event.source_line_number.asc(), Event.event_id.asc())
        ).all()
        if evt.process_id is not None or evt.parent_process_id is not None or evt.event_category == "process"
    ]

    if not seed_rows:
        return GetProcessTreeOutput(note="No persisted process events matched the provided criteria.")

    hostnames = sorted({evt.hostname for evt in seed_rows})
    host_process_events = list(
        db.scalars(
            select(Event)
            .where(
                Event.hostname.in_(hostnames),
                or_(Event.event_category == "process", Event.process_id.is_not(None)),
            )
            .order_by(Event.timestamp.asc(), Event.source_line_number.asc(), Event.event_id.asc())
        ).all()
    )

    events_by_host_pid: dict[tuple[str, str], list[Event]] = {}
    children_by_host_ppid: dict[tuple[str, str], list[Event]] = {}
    for evt in host_process_events:
        if evt.process_id is not None:
            events_by_host_pid.setdefault((evt.hostname, evt.process_id.strip()), []).append(evt)
        if evt.parent_process_id is not None:
            children_by_host_ppid.setdefault(
                (evt.hostname, evt.parent_process_id.strip()), []
            ).append(evt)

    nodes_by_id: dict[str, Event] = {}
    relationships_by_edge: dict[tuple[str, str], ProcessRelationship] = {}
    missing_parents_by_key: dict[tuple[str, str], MissingParentNotice] = {}

    queue: deque[tuple[Event, int]] = deque()
    for evt in seed_rows:
        if evt.event_id not in nodes_by_id:
            nodes_by_id[evt.event_id] = evt
            queue.append((evt, 0))

    while queue:
        current, depth = queue.popleft()
        if depth >= params.max_depth:
            continue

        # Walk upward to chronologically consistent parent on the same host.
        if current.parent_process_id is not None:
            ppid = current.parent_process_id.strip()
            candidates = [
                cand
                for cand in events_by_host_pid.get((current.hostname, ppid), [])
                if cand.event_id != current.event_id and cand.timestamp <= current.timestamp
            ]
            if candidates:
                parent_evt = candidates[-1]
                edge_key = (parent_evt.event_id, current.event_id)
                if edge_key not in relationships_by_edge:
                    relationships_by_edge[edge_key] = ProcessRelationship(
                        parent_event_id=parent_evt.event_id,
                        parent_process_id=ppid,
                        parent_process_name=parent_evt.process_name,
                        child_event_id=current.event_id,
                        child_process_id=current.process_id or "",
                        child_process_name=current.process_name,
                        supporting_event_ids=[parent_evt.event_id, current.event_id],
                    )
                if parent_evt.event_id not in nodes_by_id:
                    nodes_by_id[parent_evt.event_id] = parent_evt
                    queue.append((parent_evt, depth + 1))
            else:
                missing_key = (current.event_id, ppid)
                if missing_key not in missing_parents_by_key:
                    missing_parents_by_key[missing_key] = MissingParentNotice(
                        child_event_id=current.event_id,
                        hostname=current.hostname,
                        missing_parent_process_id=ppid,
                        reason=(
                            f"No persisted parent process event with PID {ppid} on host "
                            f"'{current.hostname}' at or before {current.timestamp.isoformat()}."
                        ),
                    )

        # Walk downward to chronologically consistent child processes on the same host.
        if current.process_id is not None:
            pid = current.process_id.strip()
            for child_evt in children_by_host_ppid.get((current.hostname, pid), []):
                if child_evt.event_id == current.event_id or child_evt.timestamp < current.timestamp:
                    continue
                edge_key = (current.event_id, child_evt.event_id)
                if edge_key not in relationships_by_edge:
                    relationships_by_edge[edge_key] = ProcessRelationship(
                        parent_event_id=current.event_id,
                        parent_process_id=pid,
                        parent_process_name=current.process_name,
                        child_event_id=child_evt.event_id,
                        child_process_id=child_evt.process_id or "",
                        child_process_name=child_evt.process_name,
                        supporting_event_ids=[current.event_id, child_evt.event_id],
                    )
                if child_evt.event_id not in nodes_by_id:
                    nodes_by_id[child_evt.event_id] = child_evt
                    queue.append((child_evt, depth + 1))

    ordered_nodes = sorted(
        nodes_by_id.values(),
        key=lambda evt: (evt.timestamp, evt.source_line_number or 0, evt.event_id),
    )
    ordered_relationships = sorted(
        relationships_by_edge.values(),
        key=lambda rel: (
            nodes_by_id[rel.parent_event_id].timestamp,
            nodes_by_id[rel.child_event_id].timestamp,
            rel.child_event_id,
        ),
    )

    return GetProcessTreeOutput(
        nodes=[_to_process_node(evt) for evt in ordered_nodes],
        relationships=ordered_relationships,
        missing_parents=list(missing_parents_by_key.values()),
    )
