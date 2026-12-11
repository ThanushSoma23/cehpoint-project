"""LangGraph-based SOC triage agent workflow with evidence validation and UNTRIAGED fallback."""

import asyncio
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import time
from typing import Any, TypedDict
import uuid

from langgraph.graph import END, START, StateGraph
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.agent.evidence_validator import EvidenceValidationError, validate_investigation_evidence
from app.agent.ollama_client import OllamaClient, OllamaError
from app.agent.prompts import build_alert_context_prompt, build_system_prompt
from app.agent.schemas import (
    FinalResultAction,
    SectionCorrectionPayload,
    StructuredInvestigationResult,
    ToolCallAction,
    build_ollama_response_schema,
    build_section_correction_schema,
)
from app.agent.tools.executor import ToolExecutionRecord, ToolExecutor
from app.config import settings
from app.models.agent_run import AgentRun, AgentToolCall
from app.models.alert import Alert
from app.models.audit_log import AuditLog
from app.models.case import Case
from app.models.event import Event


class AlertNotFoundError(LookupError):
    """Raised when an investigation is requested for a missing alert ID."""


class InvestigationState(TypedDict):
    """Mutable LangGraph workflow state for a single alert investigation."""

    alert_id: str
    run_id: str
    case_id: str
    model_name: str
    started_at: datetime
    alert_snapshot: dict[str, Any]
    alert_evidence_ids: list[str]
    available_event_ids: list[str]
    messages: list[dict[str, str]]
    input_prompt: str
    model_responses: list[dict[str, Any]]
    token_usage: dict[str, int]
    pending_action: dict[str, Any] | None
    pending_candidate: dict[str, Any] | None
    pending_invalid_sections: list[str]
    pending_validation_error: str | None
    tool_calls_used: int
    max_tool_calls: int
    validated_result: dict[str, Any] | None
    verified_evidence_ids: list[str]
    run_status: str
    case_status: str
    failure_reason: str | None
    step_count: int
    correction_attempts: int
    max_correction_attempts: int


@dataclass(frozen=True)
class InvestigationOutcome:
    """Returned summary after persisting the case, agent run, and trace."""

    case_id: str
    run_id: str
    alert_id: str
    case_status: str
    run_status: str
    failure_reason: str | None


def _parse_model_action(parsed_json: dict[str, Any]) -> ToolCallAction | FinalResultAction:
    action_value = parsed_json.get("action")
    if action_value == "call_tool":
        return ToolCallAction.model_validate(parsed_json)
    if action_value == "final":
        return FinalResultAction.model_validate(parsed_json)
    # Allow direct StructuredInvestigationResult JSON from small local models.
    if "verdict" in parsed_json and "summary" in parsed_json:
        result = StructuredInvestigationResult.model_validate(parsed_json)
        return FinalResultAction(action="final", result=result)
    raise ValueError(
        "Model JSON must have action='call_tool' or action='final' (or a valid final result object)."
    )


def _merge_token_usage(total: dict[str, int], delta: dict[str, int]) -> dict[str, int]:
    if not delta:
        return total
    merged = dict(total)
    for key, value in delta.items():
        merged[key] = merged.get(key, 0) + value
    return merged


def _summarize_tool_output_for_model(
    tool_name: str, output: dict[str, Any] | None
) -> dict[str, Any] | None:
    """Keep full tool outputs in DB trace while capping context size sent back to local LLM."""
    if output is None:
        return None
    if tool_name == "search_logs":
        events = output.get("events", [])
        return {
            "matched_count": output.get("matched_count"),
            "returned_count": output.get("returned_count"),
            "note": output.get("note"),
            "events": [
                {
                    "event_id": evt.get("event_id"),
                    "timestamp": evt.get("timestamp"),
                    "source_reference": evt.get("source_reference"),
                    "action": evt.get("action"),
                    "username": evt.get("username"),
                    "source_ip": evt.get("source_ip"),
                    "process_name": evt.get("process_name"),
                    "command_line": evt.get("command_line"),
                }
                for evt in events[:5]
            ],
        }
    return output


class SocTriageAgent:
    """Controlled LangGraph SOC triage workflow powered by local Ollama."""

    def __init__(
        self,
        db: Session,
        *,
        ollama_client: OllamaClient | None = None,
        max_tool_calls: int | None = None,
        tool_timeout_seconds: float | None = None,
        reputation_dir: Path | None = None,
        max_correction_attempts: int = 1,
    ) -> None:
        self.db = db
        self.ollama_client = ollama_client or OllamaClient()
        self.max_tool_calls = (
            max_tool_calls if max_tool_calls is not None else settings.agent_max_tool_calls
        )
        self.tool_timeout_seconds = (
            tool_timeout_seconds
            if tool_timeout_seconds is not None
            else settings.agent_tool_timeout_seconds
        )
        self.reputation_dir = reputation_dir
        self.max_correction_attempts = max(0, max_correction_attempts)

    async def investigate_alert(
        self,
        alert_id: str,
        *,
        run_id: str | None = None,
    ) -> InvestigationOutcome:
        """Run the full investigation workflow for alert_id and persist Case + Trace."""
        alert = self.db.scalar(select(Alert).where(Alert.alert_id == alert_id))
        if alert is None:
            raise AlertNotFoundError(f"Alert '{alert_id}' not found")

        evidence_ids = list(alert.evidence_event_ids or [])
        evidence_events: list[Event] = []
        if evidence_ids:
            evidence_events = list(
                self.db.scalars(
                    select(Event)
                    .where(Event.event_id.in_(evidence_ids))
                    .order_by(
                        Event.timestamp.asc(),
                        Event.source_line_number.asc(),
                        Event.event_id.asc(),
                    )
                ).all()
            )
        persisted_alert_event_ids = [evt.event_id for evt in evidence_events]

        tool_executor = ToolExecutor(
            self.db,
            max_calls=self.max_tool_calls,
            timeout_seconds=self.tool_timeout_seconds,
            reputation_dir=self.reputation_dir,
        )
        system_prompt = build_system_prompt(tool_executor.registry, self.max_tool_calls)
        user_prompt = build_alert_context_prompt(alert, evidence_events)
        combined_input_prompt = f"[SYSTEM]\n{system_prompt}\n\n[USER]\n{user_prompt}"

        resolved_run_id = run_id or str(uuid.uuid4())
        case_id = str(uuid.uuid4())
        started_at = datetime.now(timezone.utc)
        t0 = time.perf_counter()

        initial_state: InvestigationState = {
            "alert_id": alert.alert_id,
            "run_id": resolved_run_id,
            "case_id": case_id,
            "model_name": self.ollama_client.model,
            "started_at": started_at,
            "alert_snapshot": {
                "alert_id": alert.alert_id,
                "rule_id": alert.rule_id,
                "title": alert.title,
                "description": alert.description,
                "severity": alert.severity,
                "status": alert.status,
                "hostname": alert.hostname,
                "username": alert.username,
                "source_ip": alert.source_ip,
            },
            "alert_evidence_ids": persisted_alert_event_ids,
            "available_event_ids": list(persisted_alert_event_ids),
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "input_prompt": combined_input_prompt,
            "model_responses": [],
            "token_usage": {},
            "pending_action": None,
            "pending_candidate": None,
            "pending_invalid_sections": [],
            "pending_validation_error": None,
            "tool_calls_used": 0,
            "max_tool_calls": self.max_tool_calls,
            "validated_result": None,
            "verified_evidence_ids": [],
            "run_status": "running",
            "case_status": "UNTRIAGED",
            "failure_reason": None,
            "step_count": 0,
            "correction_attempts": 0,
            "max_correction_attempts": self.max_correction_attempts,
        }

        graph = self._build_graph(tool_executor, evidence_events=evidence_events)
        try:
            final_state: InvestigationState = await graph.ainvoke(
                initial_state,
                config={"recursion_limit": max(30, self.max_tool_calls * 3 + 15)},
            )
        except Exception as exc:
            final_state = dict(initial_state)  # type: ignore[assignment]
            final_state["validated_result"] = None
            final_state["verified_evidence_ids"] = list(persisted_alert_event_ids)
            final_state["run_status"] = "failed"
            final_state["case_status"] = "UNTRIAGED"
            final_state["failure_reason"] = (
                f"Unexpected agent graph error: {type(exc).__name__}: {exc}"
            )

        completed_at = datetime.now(timezone.utc)
        duration_ms = round((time.perf_counter() - t0) * 1000, 2)

        return self._persist_case_and_trace(
            alert=alert,
            state=final_state,
            tool_records=tool_executor.records,
            completed_at=completed_at,
            duration_ms=duration_ms,
        )

    def _build_graph(
        self,
        tool_executor: ToolExecutor,
        *,
        evidence_events: Sequence[Event] = (),
    ):
        workflow = StateGraph(InvestigationState)

        async def reason_step(state: InvestigationState) -> dict[str, Any]:
            step_num = state["step_count"] + 1
            responses = list(state["model_responses"])
            try:
                chat_res = await self.ollama_client.chat_json(
                    state["messages"],
                    temperature=0.2 if state["correction_attempts"] > 0 else 0.0,
                    response_schema=build_ollama_response_schema(state["available_event_ids"]),
                )
            except OllamaError as exc:
                responses.append(
                    {
                        "step": step_num,
                        "status": exc.status_code,
                        "error": str(exc),
                    }
                )
                return {
                    "step_count": step_num,
                    "model_responses": responses,
                    "pending_action": None,
                    "run_status": exc.status_code,
                    "failure_reason": str(exc),
                }

            responses.append(
                {
                    "step": step_num,
                    "status": "ok",
                    "raw_text": chat_res.raw_text,
                    "parsed_json": chat_res.parsed_json,
                    "token_usage": chat_res.token_usage,
                }
            )
            merged_tokens = _merge_token_usage(state["token_usage"], chat_res.token_usage)

            try:
                action = _parse_model_action(chat_res.parsed_json)
            except (ValidationError, ValueError) as exc:
                return {
                    "step_count": step_num,
                    "model_responses": responses,
                    "token_usage": merged_tokens,
                    "pending_action": None,
                    "run_status": "invalid_output",
                    "failure_reason": f"Invalid structured action JSON from model: {exc}",
                }

            next_messages = list(state["messages"])
            next_messages.append({"role": "assistant", "content": chat_res.raw_text})

            return {
                "step_count": step_num,
                "model_responses": responses,
                "token_usage": merged_tokens,
                "messages": next_messages,
                "pending_action": action.model_dump(mode="json"),
            }

        async def execute_tool(state: InvestigationState) -> dict[str, Any]:
            pending = state["pending_action"] or {}
            tool_name = str(pending.get("tool_name", ""))
            arguments = pending.get("arguments", {})

            if tool_executor.calls_attempted >= state["max_tool_calls"]:
                # Record the rejected call for auditability, then fall back cleanly.
                tool_executor.execute(tool_name, arguments)
                return {
                    "pending_action": None,
                    "tool_calls_used": tool_executor.calls_attempted,
                    "run_status": "tool_limit_exceeded",
                    "failure_reason": (
                        f"Agent exceeded maximum tool-call limit of {state['max_tool_calls']}."
                    ),
                }

            record = await asyncio.to_thread(tool_executor.execute, tool_name, arguments)

            available_event_ids = list(state["available_event_ids"])
            seen_available = set(available_event_ids)
            newly_discovered_ids: list[str] = []
            for eid in record.discovered_event_ids:
                if eid not in seen_available:
                    seen_available.add(eid)
                    available_event_ids.append(eid)
                    newly_discovered_ids.append(eid)

            tool_feedback = {
                "tool_name": record.tool_name,
                "status": record.status,
                "remaining_tool_calls": tool_executor.remaining_calls,
                "new_event_ids": newly_discovered_ids,
                "output": _summarize_tool_output_for_model(record.tool_name, record.output),
                "error_message": record.error_message,
            }
            if record.status == "rejected":
                instruction = (
                    "Duplicate or disallowed tool call was NOT executed. "
                    "Do NOT repeat equivalent tool arguments; use existing evidence or return Option B (action='final')."
                )
            elif tool_executor.remaining_calls == 0:
                instruction = (
                    "0 tool calls remaining. You MUST return Option B (action='final') now; "
                    "another call_tool request will exceed the limit."
                )
            elif tool_executor.remaining_calls == 1:
                instruction = (
                    "Only 1 tool call remaining. Return Option B (action='final') now unless one critical lookup is required."
                )
            else:
                instruction = (
                    "Now return Option B (action='final') if you have enough evidence, or Option A for a distinct non-duplicate tool."
                )

            next_messages = list(state["messages"])
            next_messages.append(
                {
                    "role": "user",
                    "content": (
                        f"TOOL RESULT ({record.tool_name}):\n"
                        f"{json.dumps(tool_feedback)}\n"
                        f"{instruction}"
                    ),
                }
            )

            return {
                "available_event_ids": available_event_ids,
                "messages": next_messages,
                "pending_action": None,
                "tool_calls_used": tool_executor.calls_attempted,
            }

        def validate_final(state: InvestigationState) -> dict[str, Any]:
            pending = state["pending_action"] or {}
            raw_result = pending.get("result")
            try:
                structured = StructuredInvestigationResult.model_validate(raw_result)
                validated = validate_investigation_evidence(
                    self.db,
                    structured,
                    require_confirmed_evidence=True,
                    context_events=evidence_events,
                    tool_records=tool_executor.records,
                    allowed_event_ids=state["available_event_ids"],
                )
            except (ValidationError, EvidenceValidationError) as exc:
                err_str = str(exc)
                responses = list(state["model_responses"])
                if responses:
                    last_resp = dict(responses[-1])
                    last_resp["validation_error"] = err_str
                    responses[-1] = last_resp

                is_fabricated = (
                    isinstance(exc, EvidenceValidationError) and exc.is_fabricated_evidence
                ) or ("non-existent sqlite event_ids" in err_str.lower())
                can_correct = (
                    not is_fabricated
                    and state["correction_attempts"] < state["max_correction_attempts"]
                )
                if (
                    can_correct
                    and isinstance(exc, EvidenceValidationError)
                    and exc.is_section_only_error
                    and exc.invalid_sections
                ):
                    return {
                        "model_responses": responses,
                        "pending_action": None,
                        "pending_candidate": structured.model_dump(mode="json"),
                        "pending_invalid_sections": list(exc.invalid_sections),
                        "pending_validation_error": err_str,
                        "correction_attempts": state["correction_attempts"] + 1,
                        "run_status": "needs_section_correction",
                        "failure_reason": None,
                    }

                if can_correct:
                    next_messages = list(state["messages"])
                    next_messages.append(
                        {
                            "role": "user",
                            "content": (
                                f"VALIDATION FEEDBACK: {err_str}\n"
                                "Fix ONLY the invalid sections and return Option B (action='final') immediately (do NOT call any tools):\n"
                                "- Do NOT copy summary into inferences, unknowns, or recommendations.\n"
                                "- Keep inferences (analytical interpretations), unknowns (facts not established in logs, e.g. missing decoded command or authorization), and recommendations (concrete analyst steps) completely distinct.\n"
                                "- Never classify corroborated high-risk activity as false_positive without verified benign evidence."
                            ),
                        }
                    )
                    return {
                        "messages": next_messages,
                        "model_responses": responses,
                        "pending_action": None,
                        "correction_attempts": state["correction_attempts"] + 1,
                        "run_status": "running",
                        "failure_reason": None,
                    }

                return {
                    "model_responses": responses,
                    "pending_action": None,
                    "run_status": "invalid_output",
                    "failure_reason": f"Evidence/schema validation failed: {exc}",
                }

            return {
                "pending_action": None,
                "pending_candidate": None,
                "pending_invalid_sections": [],
                "pending_validation_error": None,
                "validated_result": validated.result.model_dump(mode="json"),
                "verified_evidence_ids": validated.verified_event_ids,
                "run_status": "completed",
                "case_status": "TRIAGED",
                "failure_reason": None,
            }

        async def correct_sections(state: InvestigationState) -> dict[str, Any]:
            step_num = state["step_count"] + 1
            responses = list(state["model_responses"])
            candidate = dict(state["pending_candidate"] or {})
            invalid_sections = list(state["pending_invalid_sections"])
            validation_err = state["pending_validation_error"] or "Analysis sections must be distinct."

            verified_findings = [
                item.get("finding")
                for item in candidate.get("confirmed_evidence", [])
                if isinstance(item, dict) and item.get("finding")
            ]
            section_guides = {
                "inferences": (
                    "inferences: 1-2 short analytical interpretations explaining what the confirmed evidence likely indicates "
                    "(do NOT copy summary text)."
                ),
                "unknowns": (
                    "unknowns: 1-2 specific missing facts NOT established in the logs yet "
                    "(e.g. 'Whether an approved change ticket exists', 'Decoded script payload or intent', 'Origin of external IP'; "
                    "do NOT restate confirmed facts or summary)."
                ),
                "recommendations": (
                    "recommendations: 1-2 concrete next-step analyst actions "
                    "(e.g. 'Inspect full process/user activity', 'Verify change authorization', 'Contain host/rotate credentials if unauthorized')."
                ),
            }
            requested_guides = "\n".join(
                f"- {section_guides[sec]}" for sec in invalid_sections if sec in section_guides
            )

            correction_messages = [
                {
                    "role": "system",
                    "content": (
                        "You are repairing ONLY invalid SOC triage narrative sections. "
                        "Return ONLY a JSON object containing the requested section keys. "
                        "Every sentence MUST differ clearly from the existing summary and from the other sections."
                    ),
                },
                {
                    "role": "user",
                    "content": (
                        f"ALERT: {state['alert_snapshot'].get('rule_id')} - {state['alert_snapshot'].get('title')}\n"
                        f"EXISTING VERIFIED SUMMARY (DO NOT COPY THIS WORDING): {candidate.get('summary', '')}\n"
                        f"VERIFIED FINDINGS: {json.dumps(verified_findings)}\n"
                        f"VALIDATION ERROR TO FIX: {validation_err}\n\n"
                        f"REWRITE ONLY THESE SECTIONS ({', '.join(invalid_sections)}):\n"
                        f"{requested_guides}\n"
                        "Return ONLY the requested JSON keys with non-empty, distinct items."
                    ),
                },
            ]

            try:
                chat_res = await self.ollama_client.chat_json(
                    correction_messages,
                    temperature=0.2,
                    response_schema=build_section_correction_schema(invalid_sections),
                )
            except OllamaError as exc:
                responses.append(
                    {
                        "step": step_num,
                        "status": exc.status_code,
                        "correction_mode": "targeted_sections",
                        "target_sections": invalid_sections,
                        "error": str(exc),
                    }
                )
                return {
                    "step_count": step_num,
                    "model_responses": responses,
                    "pending_action": None,
                    "run_status": exc.status_code,
                    "failure_reason": str(exc),
                }

            responses.append(
                {
                    "step": step_num,
                    "status": "ok",
                    "correction_mode": "targeted_sections",
                    "target_sections": invalid_sections,
                    "raw_text": chat_res.raw_text,
                    "parsed_json": chat_res.parsed_json,
                    "token_usage": chat_res.token_usage,
                }
            )
            merged_tokens = _merge_token_usage(state["token_usage"], chat_res.token_usage)

            try:
                payload = json.loads(chat_res.raw_text) if chat_res.parsed_json is None else chat_res.parsed_json
                if isinstance(payload, dict) and payload.get("action") == "final":
                    full_action = FinalResultAction.model_validate(payload)
                    merged_result = full_action.result.model_dump(mode="json")
                    # Always preserve previously verified confirmed_evidence unchanged.
                    if candidate.get("confirmed_evidence"):
                        merged_result["confirmed_evidence"] = candidate["confirmed_evidence"]
                else:
                    patch = SectionCorrectionPayload.model_validate(payload)
                    merged_result = dict(candidate)
                    for sec in invalid_sections:
                        patched_val = getattr(patch, sec, None)
                        if patched_val is not None:
                            merged_result[sec] = patched_val
            except (ValidationError, ValueError) as exc:
                responses[-1]["validation_error"] = str(exc)
                return {
                    "step_count": step_num,
                    "model_responses": responses,
                    "token_usage": merged_tokens,
                    "pending_action": None,
                    "run_status": "invalid_output",
                    "failure_reason": f"Section correction schema failed: {exc}",
                }

            return {
                "step_count": step_num,
                "model_responses": responses,
                "token_usage": merged_tokens,
                "pending_action": {"action": "final", "result": merged_result},
                "run_status": "running",
                "failure_reason": None,
            }

        def fallback_untriaged(state: InvestigationState) -> dict[str, Any]:
            run_status = state["run_status"]
            if run_status == "running":
                run_status = "failed"
            failure_reason = state["failure_reason"] or "Agent investigation failed."
            return {
                "validated_result": None,
                "verified_evidence_ids": list(state["alert_evidence_ids"]),
                "run_status": run_status,
                "case_status": "UNTRIAGED",
                "failure_reason": failure_reason,
            }

        def route_after_reason(state: InvestigationState) -> str:
            if state["run_status"] in {
                "model_unavailable",
                "timeout",
                "invalid_output",
                "tool_limit_exceeded",
                "failed",
            }:
                return "fallback_untriaged"
            pending = state["pending_action"] or {}
            if pending.get("action") == "call_tool":
                return "execute_tool"
            if pending.get("action") == "final":
                return "validate_final"
            return "fallback_untriaged"

        def route_after_tool(state: InvestigationState) -> str:
            if state["run_status"] == "tool_limit_exceeded":
                return "fallback_untriaged"
            return "reason_step"

        def route_after_validate(state: InvestigationState) -> str:
            if state["run_status"] == "completed":
                return END
            if state["run_status"] == "needs_section_correction":
                return "correct_sections"
            if state["run_status"] == "running":
                return "reason_step"
            return "fallback_untriaged"

        def route_after_section_correction(state: InvestigationState) -> str:
            if state["run_status"] == "running" and state["pending_action"]:
                return "validate_final"
            return "fallback_untriaged"

        workflow.add_node("reason_step", reason_step)
        workflow.add_node("execute_tool", execute_tool)
        workflow.add_node("validate_final", validate_final)
        workflow.add_node("correct_sections", correct_sections)
        workflow.add_node("fallback_untriaged", fallback_untriaged)

        workflow.add_edge(START, "reason_step")
        workflow.add_conditional_edges(
            "reason_step",
            route_after_reason,
            {
                "execute_tool": "execute_tool",
                "validate_final": "validate_final",
                "fallback_untriaged": "fallback_untriaged",
            },
        )
        workflow.add_conditional_edges(
            "execute_tool",
            route_after_tool,
            {
                "reason_step": "reason_step",
                "fallback_untriaged": "fallback_untriaged",
            },
        )
        workflow.add_conditional_edges(
            "validate_final",
            route_after_validate,
            {
                END: END,
                "correct_sections": "correct_sections",
                "reason_step": "reason_step",
                "fallback_untriaged": "fallback_untriaged",
            },
        )
        workflow.add_conditional_edges(
            "correct_sections",
            route_after_section_correction,
            {
                "validate_final": "validate_final",
                "fallback_untriaged": "fallback_untriaged",
            },
        )
        workflow.add_edge("fallback_untriaged", END)

        return workflow.compile()

    def _persist_case_and_trace(
        self,
        *,
        alert: Alert,
        state: InvestigationState,
        tool_records: list[ToolExecutionRecord],
        completed_at: datetime,
        duration_ms: float,
    ) -> InvestigationOutcome:
        run_status = state["run_status"]
        case_status = state["case_status"]
        failure_reason = state["failure_reason"]
        validated_result = state["validated_result"]

        # Merge verified evidence IDs with alert evidence IDs while preserving order and uniqueness.
        combined_evidence_ids: list[str] = []
        seen_eids: set[str] = set()
        for eid in list(state["verified_evidence_ids"]) + list(state["alert_evidence_ids"]):
            if eid not in seen_eids:
                seen_eids.add(eid)
                combined_evidence_ids.append(eid)

        if validated_result is not None and run_status == "completed":
            case_severity = str(validated_result["severity"])
            case_verdict = str(validated_result["verdict"])
            case_summary = str(validated_result["summary"])
            case_confidence = float(validated_result["confidence"])
            confirmed_evidence = list(validated_result["confirmed_evidence"])
            inferences = list(validated_result["inferences"])
            unknowns = list(validated_result["unknowns"])
            recommendations = list(validated_result["recommendations"])
        else:
            # UNTRIAGED fallback: preserve original alert facts without fabricating AI analysis.
            case_severity = alert.severity
            case_verdict = "unknown"
            case_summary = (
                f"Automated triage could not complete ({run_status}): {failure_reason or 'unknown error'}. "
                f"Original alert preserved for manual analyst review: {alert.description}"
            )
            case_confidence = None
            confirmed_evidence = []
            inferences = []
            unknowns = [
                f"Automated triage failed with status '{run_status}': {failure_reason or 'unknown error'}"
            ]
            recommendations = [
                "Perform manual analyst review of the preserved alert evidence events.",
            ]

        existing_case = self.db.scalar(
            select(Case)
            .where(Case.alert_id == alert.alert_id)
            .order_by(Case.created_at.desc())
        )
        if existing_case is not None:
            case_row = existing_case
            # Preserve existing evidence IDs alongside newly verified evidence IDs.
            merged_eids: list[str] = []
            seen_merged: set[str] = set()
            for eid in list(combined_evidence_ids) + list(existing_case.evidence_event_ids or []):
                if eid not in seen_merged:
                    seen_merged.add(eid)
                    merged_eids.append(eid)

            # Preserve an already-triaged case if a subsequent re-run fails;
            # never let AI overwrite confirmed analyst decisions or CLOSED/ESCALATED states.
            if run_status == "completed":
                case_row.latest_run_id = state["run_id"]
                case_row.title = alert.title
                case_row.ai_verdict = case_verdict
                case_row.ai_severity = case_severity
                case_row.ai_confidence = case_confidence
                case_row.ai_summary = case_summary
                case_row.confidence = case_confidence
                case_row.confirmed_evidence = confirmed_evidence
                case_row.inferences = inferences
                case_row.unknowns = unknowns
                case_row.recommendations = recommendations
                case_row.evidence_event_ids = merged_eids
                case_row.failure_reason = None
                case_row.updated_at = completed_at
                case_row.latest_activity_at = completed_at
                if existing_case.analyst_verdict is None and existing_case.status not in ("CLOSED", "ESCALATED"):
                    case_row.status = case_status
                    case_row.severity = case_severity
                    case_row.verdict = case_verdict
                    case_row.summary = case_summary
                case_action = "case_updated"
            elif (
                existing_case.status in ("UNTRIAGED", "OPEN", "INVESTIGATING")
                and existing_case.ai_verdict is None
                and existing_case.analyst_verdict is None
            ):
                case_row.latest_run_id = state["run_id"]
                case_row.title = alert.title
                case_row.status = case_status
                case_row.severity = case_severity
                case_row.verdict = case_verdict
                case_row.summary = case_summary
                case_row.confirmed_evidence = confirmed_evidence
                case_row.inferences = inferences
                case_row.unknowns = unknowns
                case_row.recommendations = recommendations
                case_row.evidence_event_ids = merged_eids
                case_row.failure_reason = failure_reason
                case_row.updated_at = completed_at
                case_row.latest_activity_at = completed_at
                case_action = "case_updated"
            else:
                case_row.latest_run_id = state["run_id"]
                case_row.updated_at = completed_at
                case_row.latest_activity_at = completed_at
                case_action = "case_preserved_on_rerun_failure"
        else:
            case_row = Case(
                case_id=state["case_id"],
                alert_id=alert.alert_id,
                latest_run_id=state["run_id"],
                title=alert.title,
                status=case_status,
                severity=case_severity,
                verdict=case_verdict,
                summary=case_summary,
                confidence=case_confidence,
                ai_verdict=case_verdict if run_status == "completed" else None,
                ai_severity=case_severity if run_status == "completed" else None,
                ai_confidence=case_confidence if run_status == "completed" else None,
                ai_summary=case_summary if run_status == "completed" else None,
                analyst_verdict=None,
                decision_status="pending_review",
                confirmed_evidence=confirmed_evidence,
                inferences=inferences,
                unknowns=unknowns,
                recommendations=recommendations,
                evidence_event_ids=combined_evidence_ids,
                failure_reason=failure_reason,
                created_at=completed_at,
                updated_at=completed_at,
                latest_activity_at=completed_at,
            )
            self.db.add(case_row)
            case_action = "case_created"
        self.db.flush()

        existing_run = self.db.scalar(
            select(AgentRun).where(AgentRun.run_id == state["run_id"])
        )
        if existing_run is not None:
            existing_run.case_id = case_row.case_id
            existing_run.status = run_status
            existing_run.model_name = state["model_name"]
            existing_run.started_at = state["started_at"]
            existing_run.completed_at = completed_at
            existing_run.duration_ms = duration_ms
            existing_run.max_tool_calls = state["max_tool_calls"]
            existing_run.tool_calls_used = len(
                [rec for rec in tool_records if rec.status != "rejected"]
            )
            existing_run.input_prompt = state["input_prompt"]
            existing_run.model_responses = list(state["model_responses"])
            existing_run.final_result = validated_result
            existing_run.evidence_event_ids = combined_evidence_ids
            existing_run.token_usage = (
                dict(state["token_usage"]) if state["token_usage"] else None
            )
            existing_run.error_message = failure_reason
            run_row = existing_run
        else:
            run_row = AgentRun(
                run_id=state["run_id"],
                alert_id=alert.alert_id,
                case_id=case_row.case_id,
                status=run_status,
                model_name=state["model_name"],
                started_at=state["started_at"],
                completed_at=completed_at,
                duration_ms=duration_ms,
                max_tool_calls=state["max_tool_calls"],
                tool_calls_used=len(
                    [rec for rec in tool_records if rec.status != "rejected"]
                ),
                input_prompt=state["input_prompt"],
                model_responses=list(state["model_responses"]),
                final_result=validated_result,
                evidence_event_ids=combined_evidence_ids,
                token_usage=dict(state["token_usage"]) if state["token_usage"] else None,
                error_message=failure_reason,
            )
            self.db.add(run_row)
        self.db.flush()

        for rec in tool_records:
            self.db.add(
                AgentToolCall(
                    tool_call_id=rec.tool_call_id,
                    run_id=run_row.run_id,
                    sequence_number=rec.sequence_number,
                    tool_name=rec.tool_name,
                    arguments=rec.arguments,
                    output=rec.output,
                    status=rec.status,
                    error_message=rec.error_message,
                    duration_ms=rec.duration_ms,
                    started_at=rec.started_at,
                    completed_at=rec.completed_at,
                )
            )

        if run_status == "completed":
            alert.status = "triaged"

        self.db.add(
            AuditLog(
                audit_id=str(uuid.uuid4()),
                entity_type="agent_run",
                entity_id=run_row.run_id,
                action=f"investigation_{run_status}",
                actor="sentineldesk-agent",
                details={
                    "alert_id": alert.alert_id,
                    "case_id": case_row.case_id,
                    "case_status": case_status,
                    "model_name": state["model_name"],
                    "tool_calls_used": run_row.tool_calls_used,
                    "duration_ms": duration_ms,
                },
                created_at=completed_at,
            )
        )
        self.db.add(
            AuditLog(
                audit_id=str(uuid.uuid4()),
                entity_type="case",
                entity_id=case_row.case_id,
                action=case_action,
                actor="sentineldesk-agent",
                details={
                    "alert_id": alert.alert_id,
                    "run_id": run_row.run_id,
                    "status": case_row.status,
                    "verdict": case_row.verdict,
                    "failure_reason": failure_reason,
                },
                created_at=completed_at,
            )
        )

        self.db.commit()

        return InvestigationOutcome(
            case_id=case_row.case_id,
            run_id=run_row.run_id,
            alert_id=alert.alert_id,
            case_status=case_row.status,
            run_status=run_status,
            failure_reason=failure_reason,
        )
