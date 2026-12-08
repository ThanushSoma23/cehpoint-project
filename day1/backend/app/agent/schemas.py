"""Re-exported Pydantic schemas and Ollama JSON Schema builders for SOC triage."""

from collections.abc import Sequence
import copy
from functools import lru_cache
from typing import Any, Literal, Union

from pydantic import BaseModel, ConfigDict, TypeAdapter

from app.agent.tools.schemas import (
    CheckIpReputationInput,
    GetProcessTreeInput,
    SearchLogsInput,
    SearchPastCasesInput,
)
from app.schemas.agent import (
    EvidenceReference,
    FinalResultAction,
    FindingItem,
    ModelAction,
    RelevantEventField,
    SectionCorrectionPayload,
    StructuredInvestigationResult,
    ToolCallAction,
)


class _SearchLogsToolCall(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: Literal["call_tool"]
    tool_name: Literal["search_logs"]
    arguments: SearchLogsInput
    reasoning: str = ""


class _CheckIpReputationToolCall(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: Literal["call_tool"]
    tool_name: Literal["check_ip_reputation"]
    arguments: CheckIpReputationInput
    reasoning: str = ""


class _GetProcessTreeToolCall(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: Literal["call_tool"]
    tool_name: Literal["get_process_tree"]
    arguments: GetProcessTreeInput
    reasoning: str = ""


class _SearchPastCasesToolCall(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action: Literal["call_tool"]
    tool_name: Literal["search_past_cases"]
    arguments: SearchPastCasesInput
    reasoning: str = ""


OllamaStructuredAction = Union[
    _SearchLogsToolCall,
    _CheckIpReputationToolCall,
    _GetProcessTreeToolCall,
    _SearchPastCasesToolCall,
    FinalResultAction,
]


@lru_cache(maxsize=1)
def _base_ollama_response_schema() -> dict[str, Any]:
    return TypeAdapter(OllamaStructuredAction).json_schema()


def build_ollama_response_schema(
    allowed_event_ids: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Return the Ollama `format` JSON Schema, dynamically constraining event_id when known."""
    schema = copy.deepcopy(_base_ollama_response_schema())
    if allowed_event_ids:
        unique_ids = sorted(
            {eid.strip() for eid in allowed_event_ids if isinstance(eid, str) and eid.strip()}
        )[:50]
        if unique_ids:
            ev_ref = schema.get("$defs", {}).get("EvidenceReference")
            if isinstance(ev_ref, dict):
                props = ev_ref.get("properties")
                if isinstance(props, dict):
                    props["event_id"] = {
                        "type": "string",
                        "enum": unique_ids,
                        "description": "Exact persisted Event.event_id from available evidence.",
                    }
    return schema


def build_section_correction_schema(invalid_sections: Sequence[str]) -> dict[str, Any]:
    """Return a compact JSON Schema requesting only the invalid analysis section arrays."""
    allowed_fields = ("inferences", "unknowns", "recommendations")
    target_fields = [s for s in invalid_sections if s in allowed_fields]
    if not target_fields:
        target_fields = list(allowed_fields)

    descriptions = {
        "inferences": "Array of analytical interpretations derived from the confirmed evidence (distinct from summary and unknowns).",
        "unknowns": "Array of specific missing facts not yet established in logs (e.g. authorization, decoded payload, or external attribution).",
        "recommendations": "Array of concrete investigation or containment steps for the SOC analyst.",
    }
    properties = {
        field: {
            "type": "array",
            "minItems": 1,
            "items": {"type": "string"},
            "description": descriptions[field],
        }
        for field in target_fields
    }
    return {
        "type": "object",
        "additionalProperties": False,
        "properties": properties,
        "required": target_fields,
    }


__all__ = [
    "EvidenceReference",
    "FinalResultAction",
    "FindingItem",
    "ModelAction",
    "OllamaStructuredAction",
    "RelevantEventField",
    "SectionCorrectionPayload",
    "StructuredInvestigationResult",
    "ToolCallAction",
    "build_ollama_response_schema",
    "build_section_correction_schema",
]
