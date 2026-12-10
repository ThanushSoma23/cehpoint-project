"""Independent accuracy evaluation for SentinelDesk detection rules, LLM triage, and evidence citations."""

import argparse
import asyncio
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import tempfile
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

REPO_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = REPO_ROOT / "backend"
for path_entry in (BACKEND_DIR, REPO_ROOT):
    if str(path_entry) not in sys.path:
        sys.path.insert(0, str(path_entry))

from app.agent.graph import SocTriageAgent  # noqa: E402
from app.agent.ollama_client import OllamaClient  # noqa: E402
from app.config import BASE_DIR, settings  # noqa: E402
from app.database import create_db_engine, init_db  # noqa: E402
from app.detection.engine import DetectionEngine  # noqa: E402
from app.ingestion.service import ingest_sample_dataset  # noqa: E402
from app.models.agent_run import AgentRun  # noqa: E402
from app.models.alert import Alert  # noqa: E402
from app.models.case import Case  # noqa: E402
from app.models.event import Event  # noqa: E402

# Independently defined scenario hosts from the synthetic scenario specification (never from agent/detection).
INDEPENDENT_EXPECTED_HOSTS: dict[str, str] = {
    "INC-001": "bastion-01",
    "INC-002": "WIN-DC-01",
    "INC-003": "WS-FIN-014",
    "BENIGN-001": "web-prod-01",
    "BENIGN-002": "WIN-DC-01",
    "BENIGN-003": "WS-FIN-014",
}

ACCEPTABLE_MALICIOUS_VERDICTS = frozenset({"true_positive", "suspicious"})


def _compute_prf(tp: int, fp: int, fn: int) -> dict[str, float | int]:
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (
        (2 * precision * recall / (precision + recall))
        if (precision + recall) > 0
        else 0.0
    )
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
    }


async def _check_ollama_ready(base_url: str, model: str) -> tuple[bool, str]:
    try:
        async with httpx.AsyncClient(base_url=base_url, timeout=3.0) as client:
            resp = await client.get("/api/tags")
            if resp.status_code != 200:
                return False, f"Ollama /api/tags returned HTTP {resp.status_code}"
            models = [m.get("name", "") for m in resp.json().get("models", [])]
            if any(m == model or m.startswith(f"{model}:") for m in models):
                return True, f"Ollama ready with model '{model}'"
            return False, f"Model '{model}' not found in Ollama tags: {models}"
    except Exception as exc:
        return False, f"Ollama unavailable at {base_url}: {exc}"


async def evaluate(
    *,
    data_dir: Path,
    ollama_base_url: str,
    ollama_model: str,
    use_existing_db_url: str | None = None,
) -> dict[str, Any]:
    gt_path = data_dir / "ground_truth.json"
    gt = json.loads(gt_path.read_text(encoding="utf-8"))

    temp_dir_ctx = None
    if use_existing_db_url:
        engine = create_db_engine(use_existing_db_url)
    else:
        temp_dir_ctx = tempfile.TemporaryDirectory(prefix="sentineldesk_eval_")
        eval_db_path = Path(temp_dir_ctx.name) / "eval.db"
        engine = create_db_engine(f"sqlite:///{eval_db_path.as_posix()}")

    try:
        init_db(engine)
        SessionFactory = sessionmaker(autocommit=False, autoflush=False, bind=engine)

        with SessionFactory() as db:
            if not use_existing_db_url:
                ingest_sample_dataset(db, data_dir=data_dir, batch_size=500)
                DetectionEngine().run(db)

            total_events = len(db.scalars(select(Event.event_id)).all())
            alerts = list(db.scalars(select(Alert).order_by(Alert.rule_id.asc())).all())
            all_event_ids = set(db.scalars(select(Event.event_id)).all())

            ollama_ok, ollama_note = await _check_ollama_ready(ollama_base_url, ollama_model)
            if not use_existing_db_url and ollama_ok:
                client = OllamaClient(base_url=ollama_base_url, model=ollama_model)
                for alert in alerts:
                    agent = SocTriageAgent(db, ollama_client=client)
                    await agent.investigate_alert(alert.alert_id)

            cases_by_alert = {
                c.alert_id: c
                for c in db.scalars(select(Case).order_by(Case.created_at.desc())).all()
            }
            runs_by_id = {
                r.run_id: r
                for r in db.scalars(select(AgentRun)).all()
            }

            # 1. Detection evaluation across scenarios
            malicious_scenarios = [
                sc for sc in gt["scenarios"] if sc["expected_classification"] == "malicious"
            ]
            benign_scenarios = [
                sc for sc in gt["scenarios"] if sc["expected_classification"] == "benign"
            ]

            det_tp = 0
            det_fp = 0
            det_fn = 0
            triage_tp = 0
            triage_fp = 0
            triage_fn = 0

            incident_evaluations: list[dict[str, Any]] = []
            matched_alert_ids: set[str] = set()

            for sc in malicious_scenarios:
                inc_id = sc["incident_id"]
                expected_rule = sc["expected_rule_id"]
                expected_host = INDEPENDENT_EXPECTED_HOSTS[inc_id]
                relevant_ids = set(sc["relevant_event_ids"])

                matching_alerts = [
                    a
                    for a in alerts
                    if a.rule_id == expected_rule
                    and relevant_ids.issubset(set(a.evidence_event_ids))
                    and a.hostname == expected_host
                ]
                detected = len(matching_alerts) == 1
                alert = matching_alerts[0] if matching_alerts else None
                if alert is not None:
                    matched_alert_ids.add(alert.alert_id)

                if detected:
                    det_tp += 1
                    det_status = "TP"
                else:
                    det_fn += 1
                    det_status = "FN"

                case = cases_by_alert.get(alert.alert_id) if alert else None
                run = runs_by_id.get(case.latest_run_id) if (case and case.latest_run_id) else None

                ai_verdict = case.ai_verdict if case else None
                ai_confidence = case.ai_confidence if case else None
                run_status = run.status if run else "not_run"

                triage_correct = bool(
                    detected
                    and case is not None
                    and case.status == "TRIAGED"
                    and ai_verdict in ACCEPTABLE_MALICIOUS_VERDICTS
                )

                cited_event_ids: list[str] = []
                if case and case.confirmed_evidence:
                    for finding in case.confirmed_evidence:
                        for ref in finding.get("evidence", []) or []:
                            eid = ref.get("event_id")
                            if isinstance(eid, str):
                                cited_event_ids.append(eid)

                citations_exist_in_db = bool(cited_event_ids) and all(
                    eid in all_event_ids for eid in cited_event_ids
                )
                citations_match_incident = bool(cited_event_ids) and all(
                    eid in relevant_ids for eid in cited_event_ids
                )
                evidence_citation_correct = bool(
                    triage_correct and citations_exist_in_db and citations_match_incident
                )

                if triage_correct:
                    triage_tp += 1
                    triage_status = "TP"
                else:
                    triage_fn += 1
                    triage_status = "FN"

                incident_evaluations.append(
                    {
                        "incident_id": inc_id,
                        "expected_incident_type": sc["scenario_type"],
                        "expected_rule_id": expected_rule,
                        "expected_host": expected_host,
                        "detected": detected,
                        "detection_status": det_status,
                        "matched_alert_id": alert.alert_id if alert else None,
                        "triage_run_status": run_status,
                        "ai_verdict": ai_verdict,
                        "ai_severity": case.ai_severity if case else None,
                        "ai_confidence": ai_confidence,
                        "triage_correct": triage_correct,
                        "triage_fp_fn_status": triage_status,
                        "cited_event_ids": cited_event_ids,
                        "citations_exist_in_db": citations_exist_in_db,
                        "citations_match_ground_truth_events": citations_match_incident,
                        "evidence_citation_correct": evidence_citation_correct,
                    }
                )

            # Evaluate benign lookalike scenarios and unexpected alerts across 20k events
            benign_evaluations: list[dict[str, Any]] = []
            for sc in benign_scenarios:
                sc_ids = set(sc["relevant_event_ids"])
                lookalike_rule = sc.get("lookalike_for_rule_id")
                fp_matches = [
                    a
                    for a in alerts
                    if (lookalike_rule is None or a.rule_id == lookalike_rule)
                    and bool(sc_ids.intersection(set(a.evidence_event_ids)))
                ]
                triggered_fp = len(fp_matches) > 0
                if triggered_fp:
                    det_fp += len(fp_matches)
                benign_evaluations.append(
                    {
                        "incident_id": sc["incident_id"],
                        "scenario_type": sc["scenario_type"],
                        "lookalike_for_rule_id": lookalike_rule,
                        "expected_host": INDEPENDENT_EXPECTED_HOSTS[sc["incident_id"]],
                        "excluded_cleanly": not triggered_fp,
                        "fp_fn_status": "FP" if triggered_fp else "TN",
                        "false_positive_alert_ids": [a.alert_id for a in fp_matches],
                    }
                )

            extra_unexpected_alerts = [
                {
                    "alert_id": a.alert_id,
                    "rule_id": a.rule_id,
                    "hostname": a.hostname,
                    "username": a.username,
                    "source_ip": a.source_ip,
                }
                for a in alerts
                if a.alert_id not in matched_alert_ids
            ]
            det_fp += len(extra_unexpected_alerts)

            # Check if any triaged extra alert would count as triage FP
            for extra in extra_unexpected_alerts:
                c = cases_by_alert.get(extra["alert_id"])
                if c and c.ai_verdict in ACCEPTABLE_MALICIOUS_VERDICTS:
                    triage_fp += 1

            # 2. Event-level detection evaluation across the 20,000-event dataset
            gt_malicious_event_ids = {
                eid
                for sc in malicious_scenarios
                for eid in sc["relevant_event_ids"]
            }
            flagged_event_ids = {
                eid
                for a in alerts
                for eid in (a.evidence_event_ids or [])
            }
            evt_tp = len(gt_malicious_event_ids & flagged_event_ids)
            evt_fp = len(flagged_event_ids - gt_malicious_event_ids)
            evt_fn = len(gt_malicious_event_ids - flagged_event_ids)
            evt_tn = max(0, total_events - evt_tp - evt_fp - evt_fn)

            det_metrics = _compute_prf(det_tp, det_fp, det_fn)
            det_metrics["per_incident_accuracy"] = round(
                det_tp / len(malicious_scenarios), 4
            ) if malicious_scenarios else 0.0

            triage_metrics = _compute_prf(triage_tp, triage_fp, triage_fn)
            triage_metrics["per_incident_accuracy"] = round(
                triage_tp / len(malicious_scenarios), 4
            ) if malicious_scenarios else 0.0

            citation_correct_count = sum(
                1 for item in incident_evaluations if item["evidence_citation_correct"]
            )
            evidence_metrics = {
                "incidents_with_verified_citations": citation_correct_count,
                "total_malicious_incidents": len(malicious_scenarios),
                "citation_accuracy": round(
                    citation_correct_count / len(malicious_scenarios), 4
                ) if malicious_scenarios else 0.0,
            }

            return {
                "evaluated_at": datetime.now(timezone.utc).isoformat(),
                "dataset_total_events": total_events,
                "ground_truth_version": gt.get("dataset_version"),
                "ground_truth_seed": gt.get("seed"),
                "ollama_model": ollama_model,
                "ollama_status": ollama_note,
                "detection_rule_metrics": det_metrics,
                "event_level_20k_metrics": {
                    **_compute_prf(evt_tp, evt_fp, evt_fn),
                    "tn": evt_tn,
                    "total_events": total_events,
                },
                "agent_triage_metrics": triage_metrics,
                "evidence_citation_metrics": evidence_metrics,
                "planted_incident_results": incident_evaluations,
                "benign_lookalike_results": benign_evaluations,
                "unexpected_alerts": extra_unexpected_alerts,
                "limitations": [
                    "Only 3 planted malicious incidents and 3 benign lookalike scenarios exist in the synthetic dataset; precision/recall/F1 on N=3 have wide statistical uncertainty.",
                    "Synthetic logs generated with seed=42 follow fixed templates and do not capture adversarial evasion or noisy multi-host lateral movement.",
                    "Small local 1.5B parameter LLM (qwen2.5:1.5b) performance may vary on ambiguous or novel real-world alerts outside deterministic rule patterns.",
                ],
            }
    finally:
        engine.dispose()
        if temp_dir_ctx is not None:
            temp_dir_ctx.cleanup()


def render_markdown_report(report: dict[str, Any]) -> str:
    det = report["detection_rule_metrics"]
    evt = report["event_level_20k_metrics"]
    tri = report["agent_triage_metrics"]
    cit = report["evidence_citation_metrics"]

    lines = [
        "# SentinelDesk Measured Accuracy Evaluation Report",
        "",
        f"- **Evaluated At (UTC):** `{report['evaluated_at']}`",
        f"- **Dataset Size:** `{report['dataset_total_events']}` events (seed `{report['ground_truth_seed']}`)",
        f"- **Ollama Runtime:** `{report['ollama_status']}` (`{report['ollama_model']}`)",
        "",
        "## 1. Per-Incident Evaluation (Planted Incidents)",
        "",
        "| Incident ID | Expected Type | Expected Host | Detected | Triage Correct | AI Verdict | Confidence | Evidence Citation Valid | Status |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for item in report["planted_incident_results"]:
        conf_str = f"{item['ai_confidence']:.2f}" if item["ai_confidence"] is not None else "N/A"
        lines.append(
            f"| {item['incident_id']} | `{item['expected_incident_type']}` | `{item['expected_host']}` | "
            f"{'Yes' if item['detected'] else 'No'} | {'Yes' if item['triage_correct'] else 'No'} | "
            f"`{item['ai_verdict'] or 'none'}` | {conf_str} | "
            f"{'Yes' if item['evidence_citation_correct'] else 'No'} | "
            f"Det:{item['detection_status']} / Triage:{item['triage_fp_fn_status']} |"
        )

    lines.extend(
        [
            "",
            "## 2. Benign Lookalike Exclusion",
            "",
            "| Scenario ID | Scenario Type | Expected Host | Lookalike Rule | Excluded Cleanly | Status |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
    )
    for b in report["benign_lookalike_results"]:
        lines.append(
            f"| {b['incident_id']} | `{b['scenario_type']}` | `{b['expected_host']}` | "
            f"`{b['lookalike_for_rule_id']}` | {'Yes' if b['excluded_cleanly'] else 'No'} | {b['fp_fn_status']} |"
        )

    lines.extend(
        [
            "",
            "## 3. Separated Performance Metrics",
            "",
            "| Layer | TP | FP | FN | Precision | Recall | F1 Score | Per-Incident / Accuracy |",
            "| --- | --- | --- | --- | --- | --- | --- | --- |",
            f"| **1. Detection Rules (Incident-Level)** | {det['tp']} | {det['fp']} | {det['fn']} | {det['precision']:.4f} | {det['recall']:.4f} | {det['f1_score']:.4f} | {det['per_incident_accuracy']:.4f} |",
            f"| **1b. Detection Rules (20,000-Event Level)** | {evt['tp']} | {evt['fp']} | {evt['fn']} | {evt['precision']:.4f} | {evt['recall']:.4f} | {evt['f1_score']:.4f} | TN={evt['tn']} / {evt['total_events']} |",
            f"| **2. LLM Triage Agent (`{report['ollama_model']}`)** | {tri['tp']} | {tri['fp']} | {tri['fn']} | {tri['precision']:.4f} | {tri['recall']:.4f} | {tri['f1_score']:.4f} | {tri['per_incident_accuracy']:.4f} |",
            f"| **3. Evidence Citation Correctness** | {cit['incidents_with_verified_citations']} | 0 | {cit['total_malicious_incidents'] - cit['incidents_with_verified_citations']} | — | — | — | {cit['citation_accuracy']:.4f} |",
            "",
            "## 4. Limitations",
            "",
        ]
    )
    for lim in report["limitations"]:
        lines.append(f"- {lim}")
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Evaluate SentinelDesk detection, LLM triage, and evidence citation accuracy."
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=BASE_DIR / "data" / "generated",
        help="Path to generated dataset and ground_truth.json.",
    )
    parser.add_argument(
        "--ollama-url",
        default=settings.ollama_base_url,
        help="Local Ollama base URL.",
    )
    parser.add_argument(
        "--model",
        default=settings.ollama_model,
        help="Local Ollama model name.",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        default=BASE_DIR / "reports" / "accuracy_evaluation.json",
        help="Output path for JSON report.",
    )
    parser.add_argument(
        "--md-out",
        type=Path,
        default=BASE_DIR / "reports" / "accuracy_evaluation.md",
        help="Output path for Markdown report.",
    )
    parser.add_argument(
        "--use-existing-db-url",
        default=None,
        help="Evaluate an existing persisted database URL instead of running a fresh isolated evaluation.",
    )
    args = parser.parse_args(argv)

    report = asyncio.run(
        evaluate(
            data_dir=args.data_dir,
            ollama_base_url=args.ollama_url,
            ollama_model=args.model,
            use_existing_db_url=args.use_existing_db_url,
        )
    )

    args.json_out.parent.mkdir(parents=True, exist_ok=True)
    args.md_out.parent.mkdir(parents=True, exist_ok=True)
    args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    md_text = render_markdown_report(report)
    args.md_out.write_text(md_text, encoding="utf-8")

    print(md_text)
    print(f"JSON report written to: {args.json_out}")
    print(f"Markdown report written to: {args.md_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
