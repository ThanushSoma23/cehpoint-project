"""Deterministic detection engine for querying events and persisting alerts."""

from collections.abc import Sequence
from datetime import datetime
import uuid

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.detection.exceptions import InvalidRuleResultError
from app.detection.rules import AlertCandidate, DetectionRule, get_default_rules
from app.models.alert import Alert
from app.models.event import Event

SENTINELDESK_ALERT_NAMESPACE = uuid.UUID("a3f42c19-9f7e-48ab-8e5c-1f27c1e9b401")


def compute_deterministic_alert_id(candidate: AlertCandidate) -> str:
    """Compute a deterministic UUIDv5 alert identifier for idempotent persistence."""
    evidence_key = ",".join(candidate.evidence_event_ids)
    key = (
        f"{candidate.rule_id}|{candidate.hostname}|"
        f"{candidate.username or ''}|{candidate.source_ip or ''}|{evidence_key}"
    )
    return str(uuid.uuid5(SENTINELDESK_ALERT_NAMESPACE, key))


class AlertSummary(BaseModel):
    """Structured summary of an alert produced by DetectionEngine."""

    alert_id: str
    rule_id: str
    title: str
    severity: str
    status: str
    hostname: str
    username: str | None
    source_ip: str | None
    first_seen: datetime
    last_seen: datetime
    event_count: int
    evidence_event_ids: list[str]


class RuleRunSummary(BaseModel):
    """Per-rule execution counts."""

    rule_id: str
    alerts_matched: int
    alerts_persisted: int
    duplicates_skipped: int


class DetectionRunSummary(BaseModel):
    """Structured summary returned after executing the detection engine."""

    events_evaluated: int
    rules_executed: list[RuleRunSummary] = Field(default_factory=list)
    alerts_generated: int
    alerts_persisted: int
    duplicate_alerts_skipped: int
    alerts: list[AlertSummary] = Field(default_factory=list)


class DetectionEngine:
    """Executes deterministic detection rules against persisted Event records."""

    def __init__(self, rules: Sequence[DetectionRule] | None = None) -> None:
        self.rules: list[DetectionRule] = (
            list(rules) if rules is not None else get_default_rules()
        )

    def run(self, db: Session) -> DetectionRunSummary:
        """Query persisted events, execute rules, validate evidence, and persist new alerts."""
        events = list(
            db.scalars(
                select(Event).order_by(
                    Event.timestamp.asc(),
                    Event.source_line_number.asc(),
                    Event.event_id.asc(),
                )
            ).all()
        )
        events_by_id = {evt.event_id: evt for evt in events}

        all_candidates: list[tuple[str, AlertCandidate]] = []
        rule_counts: dict[str, dict[str, int]] = {}

        for rule in self.rules:
            rule_counts[rule.rule_id] = {
                "alerts_matched": 0,
                "alerts_persisted": 0,
                "duplicates_skipped": 0,
            }
            candidates = rule.evaluate(events)
            for candidate in candidates:
                self._validate_candidate(candidate, events_by_id, db)
                rule_counts[rule.rule_id]["alerts_matched"] += 1
                all_candidates.append((rule.rule_id, candidate))

        if not all_candidates:
            return DetectionRunSummary(
                events_evaluated=len(events),
                rules_executed=[
                    RuleRunSummary(rule_id=rid, **counts)
                    for rid, counts in rule_counts.items()
                ],
                alerts_generated=0,
                alerts_persisted=0,
                duplicate_alerts_skipped=0,
                alerts=[],
            )

        candidate_pairs: list[tuple[str, AlertCandidate, str]] = []
        seen_in_run: set[str] = set()
        for rule_id, candidate in all_candidates:
            alert_id = compute_deterministic_alert_id(candidate)
            if alert_id in seen_in_run:
                rule_counts[rule_id]["duplicates_skipped"] += 1
                continue
            seen_in_run.add(alert_id)
            candidate_pairs.append((rule_id, candidate, alert_id))

        candidate_ids = [alert_id for _, _, alert_id in candidate_pairs]
        existing_alerts_map = {
            alert.alert_id: alert
            for alert in db.scalars(
                select(Alert).where(Alert.alert_id.in_(candidate_ids))
            ).all()
        }

        new_alerts: list[tuple[str, Alert]] = []
        result_alerts: list[Alert] = []
        for rule_id, candidate, alert_id in candidate_pairs:
            if alert_id in existing_alerts_map:
                rule_counts[rule_id]["duplicates_skipped"] += 1
                result_alerts.append(existing_alerts_map[alert_id])
            else:
                model = Alert(
                    alert_id=alert_id,
                    rule_id=candidate.rule_id,
                    title=candidate.title,
                    description=candidate.description,
                    severity=candidate.severity,
                    status="open",
                    hostname=candidate.hostname,
                    username=candidate.username,
                    source_ip=candidate.source_ip,
                    first_seen=candidate.first_seen,
                    last_seen=candidate.last_seen,
                    event_count=len(candidate.evidence_event_ids),
                    evidence_event_ids=list(candidate.evidence_event_ids),
                )
                new_alerts.append((rule_id, model))
                result_alerts.append(model)

        if new_alerts:
            try:
                db.add_all([model for _, model in new_alerts])
                db.commit()
                for rule_id, _ in new_alerts:
                    rule_counts[rule_id]["alerts_persisted"] += 1
            except IntegrityError:
                db.rollback()
                for rule_id, model in new_alerts:
                    try:
                        with db.begin_nested():
                            db.add(model)
                            db.flush()
                        rule_counts[rule_id]["alerts_persisted"] += 1
                    except IntegrityError:
                        rule_counts[rule_id]["duplicates_skipped"] += 1
                db.commit()
            except SQLAlchemyError:
                db.rollback()
                raise

        total_persisted = sum(c["alerts_persisted"] for c in rule_counts.values())
        total_dupes = sum(c["duplicates_skipped"] for c in rule_counts.values())

        alert_summaries = [
            AlertSummary(
                alert_id=alert.alert_id,
                rule_id=alert.rule_id,
                title=alert.title,
                severity=alert.severity,
                status=alert.status,
                hostname=alert.hostname,
                username=alert.username,
                source_ip=alert.source_ip,
                first_seen=alert.first_seen,
                last_seen=alert.last_seen,
                event_count=alert.event_count,
                evidence_event_ids=list(alert.evidence_event_ids),
            )
            for alert in result_alerts
        ]

        return DetectionRunSummary(
            events_evaluated=len(events),
            rules_executed=[
                RuleRunSummary(rule_id=rid, **counts)
                for rid, counts in rule_counts.items()
            ],
            alerts_generated=len(all_candidates),
            alerts_persisted=total_persisted,
            duplicate_alerts_skipped=total_dupes,
            alerts=alert_summaries,
        )

    def _validate_candidate(
        self,
        candidate: AlertCandidate,
        events_by_id: dict[str, Event],
        db: Session,
    ) -> None:
        if not candidate.evidence_event_ids:
            raise InvalidRuleResultError(
                f"Rule {candidate.rule_id} emitted an alert without evidence_event_ids"
            )
        missing_in_memory = [
            eid for eid in candidate.evidence_event_ids if eid not in events_by_id
        ]
        if missing_in_memory:
            persisted = set(
                db.scalars(
                    select(Event.event_id).where(Event.event_id.in_(missing_in_memory))
                ).all()
            )
            unresolved = [eid for eid in missing_in_memory if eid not in persisted]
            if unresolved:
                raise InvalidRuleResultError(
                    f"Rule {candidate.rule_id} referenced non-existent event_ids: {unresolved}"
                )
