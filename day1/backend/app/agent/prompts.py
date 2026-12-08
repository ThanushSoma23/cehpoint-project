"""Exact-schema prompt construction and SOC triage principles for local open-weights models."""

import json
from typing import Any

from app.agent.tools.executor import ToolDefinition, tool_prompt_catalog
from app.models.alert import Alert
from app.models.event import Event


def _compact_dict(data: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in data.items() if v is not None}


def _strip_schema_noise(schema: dict[str, Any]) -> dict[str, Any]:
    """Preserve exact schema structure (properties/types/required) while trimming verbose titles."""
    cleaned: dict[str, Any] = {}
    for key, value in schema.items():
        if key == "title":
            continue
        if isinstance(value, dict):
            cleaned[key] = _strip_schema_noise(value)
        elif isinstance(value, list):
            cleaned[key] = [
                _strip_schema_noise(item) if isinstance(item, dict) else item for item in value
            ]
        else:
            cleaned[key] = value
    return cleaned


def build_system_prompt(registry: dict[str, ToolDefinition], max_tool_calls: int) -> str:
    """Build a structured system prompt supplying exact tool schemas and SOC triage guidance."""
    exact_catalog = [
        {
            "name": item["name"],
            "description": item["description"],
            "parameters_schema": _strip_schema_noise(item["parameters_schema"]),
        }
        for item in tool_prompt_catalog(registry)
    ]

    return (
        "You are SentinelDesk AI, a senior Tier-2 SOC triage analyst.\n"
        "Investigate the alert using the provided alert metadata, persisted evidence events, and the four read-only tools.\n\n"
        "SOC TRIAGE PRINCIPLES:\n"
        "- Base findings strictly on the actual events in ALERT, PERSISTED ALERT EVIDENCE EVENTS, and tool outputs. Describe ONLY the exact activity observed in those events (do NOT invent unrelated attack types).\n"
        "- NEVER classify high-risk security indicators (such as credential brute-force + login success, unverified admin/privilege escalation, or hidden/encoded script execution) as 'false_positive' unless persisted evidence positively proves benign authorized activity.\n"
        "- Choose 'suspicious' when high-risk activity is confirmed in logs but intent/authorization is unverified; 'true_positive' when corroborated evidence establishes unauthorized/malicious activity; 'inconclusive' if evidence is insufficient.\n\n"
        "TOOL PLANNING & EFFICIENCY RULES:\n"
        "1. Review ALERT, PERSISTED ALERT EVIDENCE EVENTS, and ALLOWED_EVENT_IDS first—they ALREADY contain the alert's evidence events.\n"
        "2. Do NOT repeat a tool call with the same or equivalent arguments, and do NOT re-fetch the exact same alert events.\n"
        "3. Call ONLY high-value tools relevant to the alert:\n"
        "   - 'search_logs': omit search_terms or pass 1-2 short single-word log tokens (e.g. ['sudo'], ['Accepted']); NEVER pass multi-word phrases.\n"
        "   - 'check_ip_reputation': call at most ONCE and ONLY if 'source_ip' is explicitly present in ALERT.\n"
        "   - 'get_process_tree': call ONLY when process_id/parent_process_id exist in ALERT or EVENTS, using real event_ids or alert_id.\n"
        "   - 'search_past_cases': call ONLY if historical case comparison materially helps; skip when unnecessary.\n"
        f"4. Hard limit: max {max_tool_calls} tool calls. After 1-2 targeted calls (or 0 if alert evidence suffices), return Option B (action='final').\n"
        "5. ONLY cite exact event_id strings from ALLOWED_EVENT_IDS (or newly discovered tool event_ids). ONLY pass hostname, username, or source_ip values explicitly present in ALERT/EVENTS; OMIT any field not present in ALERT.\n\n"
        "DISTINCT OUTPUT SECTION RULES (DO NOT COPY summary OR REPEAT ITEMS ACROSS SECTIONS):\n"
        "- summary: 1-2 sentence overview of the alert and risk assessment.\n"
        "- confirmed_evidence: structured FindingItem objects citing ONLY exact observed 'event_id' strings and directly observed facts.\n"
        "- inferences: analytical interpretations/hypotheses supported by combining the observed evidence (e.g. potential credential compromise or macro-based execution).\n"
        "- unknowns: specific missing facts that CANNOT be established from logs alone (e.g. missing decoded PowerShell payload, whether a change ticket/authorized activity exists, or external IP owner). NEVER repeat inferences here.\n"
        "- recommendations: concrete analyst investigation, verification, or containment steps (e.g. decode Base64 payload, rotate credentials, check active sessions).\n"
        "- confidence: decimal strictly between 0.0 and 1.0 (e.g. 0.85).\n\n"
        "EXACT TOOL SCHEMAS:\n"
        f"{json.dumps(exact_catalog)}\n\n"
        "RESPONSE FORMAT (single JSON object):\n"
        "Option A (call_tool):\n"
        '{"action":"call_tool","tool_name":"search_logs","arguments":{"hostname":"<alert_hostname>"},"reasoning":"Check surrounding host activity"}\n\n'
        "Option B (final):\n"
        "{\n"
        '  "action": "final",\n'
        '  "result": {\n'
        '    "verdict": "suspicious",\n'
        '    "severity": "high",\n'
        '    "summary": "Concise evidence-grounded summary of observed risk.",\n'
        '    "confirmed_evidence": [\n'
        "      {\n"
        '        "finding": "Observed security event sequence",\n'
        '        "explanation": "Why the cited event_ids directly establish this observation.",\n'
        '        "evidence": [{"event_id": "<exact_uuid_from_events>", "source": "events", "relevant_field": "raw_event"}],\n'
        '        "confidence": 0.9\n'
        "      }\n"
        "    ],\n"
        '    "inferences": ["Reasonable analytical interpretation supported by the evidence."],\n'
        '    "unknowns": ["Specific missing fact that cannot yet be established from logs."],\n'
        '    "recommendations": ["Concrete containment or verification step for the SOC analyst."],\n'
        '    "confidence": 0.85\n'
        "  }\n"
        "}"
    )


def build_alert_context_prompt(alert: Alert, evidence_events: list[Event]) -> str:
    """Serialize alert metadata and compact evidence events for fast local inference."""
    alert_payload = _compact_dict(
        {
            "alert_id": alert.alert_id,
            "rule_id": alert.rule_id,
            "title": alert.title,
            "description": alert.description,
            "severity": alert.severity,
            "hostname": alert.hostname,
            "username": alert.username,
            "source_ip": alert.source_ip,
            "first_seen": alert.first_seen.isoformat(),
            "last_seen": alert.last_seen.isoformat(),
            "event_count": alert.event_count,
        }
    )

    events_payload = [
        _compact_dict(
            {
                "event_id": evt.event_id,
                "timestamp": evt.timestamp.isoformat(),
                "source": (
                    f"{evt.source_file}:{evt.source_line_number}"
                    if evt.source_line_number is not None
                    else evt.source_file
                ),
                "action": evt.action,
                "username": evt.username,
                "source_ip": evt.source_ip,
                "process_name": evt.process_name,
                "process_id": evt.process_id,
                "parent_process_id": evt.parent_process_id,
                "command_line": evt.command_line,
                "raw_event_preview": evt.raw_event[:220] if len(evt.raw_event) > 220 else evt.raw_event,
            }
        )
        for evt in evidence_events
    ]

    allowed_event_ids = [evt.event_id for evt in evidence_events]

    return (
        "ALERT:\n"
        f"{json.dumps(alert_payload)}\n\n"
        "PERSISTED ALERT EVIDENCE EVENTS:\n"
        f"{json.dumps(events_payload)}\n\n"
        "ALLOWED_EVENT_IDS (ONLY cite these or newly discovered tool event_ids):\n"
        f"{json.dumps(allowed_event_ids)}\n\n"
        "Return JSON Option A (call_tool) or Option B (final)."
    )
