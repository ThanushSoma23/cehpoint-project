"""Separate ground-truth evaluation script for all SentinelDesk rules."""

import json
from pathlib import Path
import sys

from sqlalchemy import func, select

REPO_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.config import BASE_DIR  # noqa: E402
from app.database import SessionLocal  # noqa: E402
from app.models.alert import Alert  # noqa: E402
from app.models.event import Event  # noqa: E402


def main() -> int:
    """Evaluate persisted alerts against all six scenarios in ground_truth.json."""
    gt_path = BASE_DIR / "data" / "generated" / "ground_truth.json"
    gt = json.loads(gt_path.read_text(encoding="utf-8"))

    with SessionLocal() as db:
        total_events = db.scalar(select(func.count()).select_from(Event))
        alerts = list(db.scalars(select(Alert).order_by(Alert.rule_id.asc())).all())

        all_evidence_ids = {eid for a in alerts for eid in a.evidence_event_ids}
        resolved_ids = (
            set(
                db.scalars(
                    select(Event.event_id).where(Event.event_id.in_(all_evidence_ids))
                ).all()
            )
            if all_evidence_ids
            else set()
        )

    counts_by_rule: dict[str, int] = {}
    for alert in alerts:
        counts_by_rule[alert.rule_id] = counts_by_rule.get(alert.rule_id, 0) + 1

    scenario_results: list[dict] = []
    all_expected_passed = True

    for sc in gt["scenarios"]:
        sc_id = sc["incident_id"]
        sc_event_ids = set(sc["relevant_event_ids"])
        expected_rule = sc.get("expected_rule_id")
        lookalike_rule = sc.get("lookalike_for_rule_id")

        if sc["expected_classification"] == "malicious":
            matching = [
                a
                for a in alerts
                if a.rule_id == expected_rule and sc_event_ids.issubset(set(a.evidence_event_ids))
            ]
            passed = len(matching) == 1
            if not passed:
                all_expected_passed = False
            scenario_results.append(
                {
                    "scenario_id": sc_id,
                    "classification": "malicious",
                    "expected_rule_id": expected_rule,
                    "detected": passed,
                    "matched_alert_ids": [a.alert_id for a in matching],
                    "evidence_event_ids": matching[0].evidence_event_ids if matching else [],
                }
            )
        else:
            matching = [
                a
                for a in alerts
                if (lookalike_rule is None or a.rule_id == lookalike_rule)
                and bool(sc_event_ids.intersection(set(a.evidence_event_ids)))
            ]
            passed = len(matching) == 0
            if not passed:
                all_expected_passed = False
            scenario_results.append(
                {
                    "scenario_id": sc_id,
                    "classification": "benign",
                    "lookalike_for_rule_id": lookalike_rule,
                    "excluded": passed,
                    "false_positive_alert_ids": [a.alert_id for a in matching],
                }
            )

    # Identify any extra alerts not corresponding to INC-001..INC-003.
    planted_ids = {
        eid
        for sc in gt["scenarios"]
        if sc["expected_classification"] == "malicious"
        for eid in sc["relevant_event_ids"]
    }
    unexpected_alerts = [
        {
            "alert_id": a.alert_id,
            "rule_id": a.rule_id,
            "hostname": a.hostname,
            "username": a.username,
            "source_ip": a.source_ip,
            "first_seen": a.first_seen.isoformat(),
            "last_seen": a.last_seen.isoformat(),
        }
        for a in alerts
        if not set(a.evidence_event_ids).intersection(planted_ids)
    ]

    report = {
        "total_persisted_events": total_events,
        "total_alerts": len(alerts),
        "alerts_by_rule": counts_by_rule,
        "all_evidence_ids_resolve_in_db": all_evidence_ids == resolved_ids,
        "resolved_evidence_count": len(resolved_ids),
        "scenario_results": scenario_results,
        "unexpected_alerts": unexpected_alerts,
        "all_scenarios_passed": all_expected_passed and (all_evidence_ids == resolved_ids),
    }
    print(json.dumps(report, indent=2))
    return 0 if report["all_scenarios_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
