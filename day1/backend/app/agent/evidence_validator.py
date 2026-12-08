"""Deterministic evidence-grounding and post-LLM semantic validation."""

from collections.abc import Sequence
from dataclasses import dataclass
import re

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.agent.schemas import StructuredInvestigationResult
from app.agent.tools.executor import ToolExecutionRecord
from app.models.event import Event

VALID_EVENT_FIELDS = frozenset(
    {
        "event_id",
        "timestamp",
        "source_type",
        "source_file",
        "source_line_number",
        "source_event_id",
        "hostname",
        "event_category",
        "action",
        "username",
        "source_ip",
        "destination_ip",
        "process_name",
        "process_id",
        "parent_process_id",
        "command_line",
        "event_severity",
        "raw_event",
        "additional_fields",
        "message",
    }
)

_MEANINGLESS_ENTRIES = frozenset(
    {"", "...", "n/a", "na", "none", "null", "unknown", "tbd", "todo"}
)

_STOPWORDS = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "by",
        "for",
        "from",
        "has",
        "have",
        "in",
        "is",
        "it",
        "of",
        "on",
        "or",
        "that",
        "the",
        "this",
        "to",
        "was",
        "were",
        "whether",
        "with",
    }
)

_SUSPICIOUS_PARENTS = frozenset(
    {
        "winword.exe",
        "excel.exe",
        "powerpnt.exe",
        "outlook.exe",
        "onenote.exe",
        "msaccess.exe",
        "wscript.exe",
        "cscript.exe",
        "mshta.exe",
        "rundll32.exe",
        "regsvr32.exe",
    }
)

_POWERSHELL_EXES = frozenset({"powershell.exe", "pwsh.exe"})

_PS_EVASION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?:^|\s)[-/](?:encodedcommand|enc|ec)(?:\s|$)", re.IGNORECASE),
    re.compile(r"(?:^|\s)[-/](?:windowstyle|win|w)\s+hidden(?:\s|$)", re.IGNORECASE),
    re.compile(r"(?:^|\s)[-/](?:executionpolicy|ep)\s+bypass(?:\s|$)", re.IGNORECASE),
    re.compile(
        r"(?:downloadstring|downloadfile|frombase64string|invoke-expression|\biex\b)",
        re.IGNORECASE,
    ),
)

_SELF_CONTRADICTORY_BENIGN_TERMS = (
    "encoded_command",
    "encodedcommand",
    "hidden_window",
    "windowstyle hidden",
    "execution_policy_bypass",
    "executionpolicy bypass",
    "brute force",
)

_BENIGN_AUTHORIZATION_TERMS = (
    "change ticket",
    "approved maintenance",
    "authorized maintenance",
    "scheduled maintenance",
    "known_good",
    "verified benign",
)


class EvidenceValidationError(ValueError):
    """Raised when an investigation conclusion fails evidence, quality, or consistency checks."""

    def __init__(
        self,
        message: str,
        *,
        invalid_sections: Sequence[str] = (),
        is_section_only_error: bool = False,
        is_fabricated_evidence: bool = False,
    ) -> None:
        super().__init__(message)
        self.invalid_sections = tuple(dict.fromkeys(invalid_sections))
        self.is_section_only_error = is_section_only_error
        self.is_fabricated_evidence = is_fabricated_evidence


@dataclass(frozen=True)
class ValidatedEvidenceResult:
    """Validated investigation result along with verified persisted Event IDs."""

    result: StructuredInvestigationResult
    verified_event_ids: list[str]
    events_by_id: dict[str, Event]


def _normalize_text(value: str) -> str:
    collapsed = re.sub(r"\s+", " ", value.strip().lower())
    return collapsed.rstrip(".,;:!?")


def _content_tokens(value: str) -> set[str]:
    words = re.findall(r"[a-z0-9_.-]+", value.lower())
    return {w for w in words if w not in _STOPWORDS and len(w) > 1}


def _are_near_duplicates(left: str, right: str) -> bool:
    norm_l = _normalize_text(left)
    norm_r = _normalize_text(right)
    if norm_l == norm_r:
        return True
    if len(norm_l) >= 35 and (norm_l in norm_r or norm_r in norm_l):
        return True
    tok_l = _content_tokens(norm_l)
    tok_r = _content_tokens(norm_r)
    if len(tok_l) >= 5 and len(tok_r) >= 5:
        jaccard = len(tok_l & tok_r) / len(tok_l | tok_r)
        if jaccard >= 0.75:
            return True
    return False


def _validate_analysis_sections(result: StructuredInvestigationResult) -> None:
    """Reject empty, meaningless, or repeated analysis sections, tagging exact invalid sections."""
    if not result.recommendations:
        raise EvidenceValidationError(
            "Investigation conclusion must provide at least one concrete analyst recommendation.",
            invalid_sections=("recommendations",),
            is_section_only_error=True,
        )
    if not result.inferences and not result.unknowns:
        raise EvidenceValidationError(
            "Investigation conclusion must separate inferences and unknowns from confirmed evidence.",
            invalid_sections=("inferences", "unknowns"),
            is_section_only_error=True,
        )

    explanation_texts = [item.explanation for item in result.confirmed_evidence]
    invalid_sections: list[str] = []
    error_reasons: list[str] = []

    for section_name, entries in (
        ("inferences", result.inferences),
        ("unknowns", result.unknowns),
        ("recommendations", result.recommendations),
    ):
        seen_entries: list[str] = []
        for entry in entries:
            norm = _normalize_text(entry)
            if norm in _MEANINGLESS_ENTRIES or len(norm) < 8:
                invalid_sections.append(section_name)
                error_reasons.append(
                    f"Section '{section_name}' contains a meaningless placeholder entry: '{entry}'."
                )
                break
            if any(_are_near_duplicates(entry, prev) for prev in seen_entries):
                invalid_sections.append(section_name)
                error_reasons.append(
                    f"Section '{section_name}' contains duplicate statements."
                )
                break
            seen_entries.append(entry)

            if _are_near_duplicates(entry, result.summary):
                invalid_sections.append(section_name)
                error_reasons.append(
                    f"Section '{section_name}' repeats the investigation summary instead of distinct analysis."
                )
                break
            if any(_are_near_duplicates(entry, exp) for exp in explanation_texts):
                invalid_sections.append(section_name)
                error_reasons.append(
                    f"Section '{section_name}' repeats confirmed_evidence explanation instead of distinct analysis."
                )
                break

    pairs = (
        ("inferences", result.inferences, "unknowns", result.unknowns),
        ("inferences", result.inferences, "recommendations", result.recommendations),
        ("unknowns", result.unknowns, "recommendations", result.recommendations),
    )
    for left_name, left_items, right_name, right_items in pairs:
        for l_item in left_items:
            if any(_are_near_duplicates(l_item, r_item) for r_item in right_items):
                invalid_sections.extend([left_name, right_name])
                error_reasons.append(
                    f"Sections '{left_name}' and '{right_name}' contain identical or near-identical repeated statements."
                )
                break

    if error_reasons:
        raise EvidenceValidationError(
            " ".join(dict.fromkeys(error_reasons)),
            invalid_sections=invalid_sections,
            is_section_only_error=True,
        )


def _detect_corroborated_high_risk_signals(events: Sequence[Event]) -> list[str]:
    """Detect corroborated multi-event / multi-indicator high-risk patterns in persisted telemetry."""
    signals: list[str] = []

    has_user_created = any(
        evt.source_event_id == 4720 or evt.action == "user_created" for evt in events
    )
    has_admin_group_add = any(
        (evt.source_event_id == 4732 or evt.action == "group_member_added")
        and isinstance((evt.additional_fields or {}).get("group_name"), str)
        and (evt.additional_fields or {})["group_name"].strip().lower() == "administrators"
        for evt in events
    )
    if has_user_created and has_admin_group_add:
        signals.append("account_creation_plus_local_administrators_escalation")

    has_suspicious_parent = any(
        evt.process_name and evt.process_name.strip().lower() in _SUSPICIOUS_PARENTS
        for evt in events
    )
    has_evasive_powershell = False
    for evt in events:
        if evt.process_name and evt.process_name.strip().lower() in _POWERSHELL_EXES:
            cli = evt.command_line or ""
            matched_flags = sum(1 for pat in _PS_EVASION_PATTERNS if pat.search(cli))
            if matched_flags >= 2:
                has_evasive_powershell = True
                break
    if has_suspicious_parent and has_evasive_powershell:
        signals.append("suspicious_parent_spawning_evasive_powershell")

    failure_count = sum(
        1
        for evt in events
        if evt.action in {"login_failure", "invalid_user_login_failure"}
    )
    has_login_success = any(evt.action == "login_success" for evt in events)
    if failure_count >= 5 and has_login_success:
        signals.append("multi_failure_brute_force_followed_by_login_success")

    return signals


def _has_verified_exculpatory_tool_evidence(
    result: StructuredInvestigationResult,
    tool_records: Sequence[ToolExecutionRecord],
) -> bool:
    """Return True only when read-only tools positively establish benign/authorized context."""
    for rec in tool_records:
        if rec.status != "success" or not rec.output:
            continue
        if rec.tool_name == "check_ip_reputation" and rec.output.get("verdict") == "known_good":
            return True
        if rec.tool_name == "search_past_cases":
            for case in rec.output.get("cases", []):
                if case.get("verdict") == "false_positive" and case.get("status") == "TRIAGED":
                    return True

    combined_text = " ".join(
        [result.summary] + [item.explanation for item in result.confirmed_evidence]
    ).lower()
    return any(term in combined_text for term in _BENIGN_AUTHORIZATION_TERMS)


def _validate_telemetry_claim_alignment(
    result: StructuredInvestigationResult,
    persisted_events: Sequence[Event],
) -> None:
    """Reject summary/confirmed_evidence claims about event types absent from persisted telemetry."""
    if not persisted_events:
        return

    observed_text = " ".join(
        [
            result.summary,
            *[f"{item.finding} {item.explanation}" for item in result.confirmed_evidence],
        ]
    ).lower()

    categories = {evt.event_category for evt in persisted_events}
    actions = {evt.action for evt in persisted_events}
    source_event_ids = {evt.source_event_id for evt in persisted_events if evt.source_event_id is not None}
    process_names = {
        (evt.process_name or "").strip().lower() for evt in persisted_events if evt.process_name
    }

    if (
        "administrators" in observed_text or "group_member_added" in observed_text
    ) and "account_management" not in categories and 4720 not in source_event_ids and 4732 not in source_event_ids:
        raise EvidenceValidationError(
            "Unsupported claim: summary/confirmed_evidence references account or Administrators "
            "group escalation not present in persisted SQLite events."
        )

    if (
        "powershell" in observed_text and "process" not in categories and not any("powershell" in p for p in process_names)
    ):
        raise EvidenceValidationError(
            "Unsupported claim: summary/confirmed_evidence references PowerShell execution "
            "not present in persisted SQLite events."
        )

    if (
        "ssh brute force" in observed_text
        and "authentication" not in categories
        and "login_failure" not in actions
        and "invalid_user_login_failure" not in actions
    ):
        raise EvidenceValidationError(
            "Unsupported claim: summary/confirmed_evidence references SSH brute force "
            "not present in persisted SQLite events."
        )


def _validate_semantic_consistency(
    result: StructuredInvestigationResult,
    persisted_events: Sequence[Event],
    tool_records: Sequence[ToolExecutionRecord],
) -> None:
    """Reject contradictory or unsupported verdicts against persisted SQLite telemetry."""
    _validate_telemetry_claim_alignment(result, persisted_events)

    combined_claim = " ".join(
        [result.summary]
        + [item.finding + " " + item.explanation for item in result.confirmed_evidence]
    ).lower()

    has_exculpatory = _has_verified_exculpatory_tool_evidence(result, tool_records)

    if result.verdict == "false_positive" and not has_exculpatory:
        if any(term in combined_claim for term in _SELF_CONTRADICTORY_BENIGN_TERMS):
            raise EvidenceValidationError(
                "Contradictory conclusion: verdict 'false_positive' cites high-risk attack/evasion "
                "indicators without verified benign authorization evidence."
            )

    high_risk_signals = _detect_corroborated_high_risk_signals(persisted_events)
    if high_risk_signals:
        if result.verdict == "false_positive" and not has_exculpatory:
            raise EvidenceValidationError(
                "Unsupported false_positive verdict: persisted SQLite events establish corroborated "
                f"high-risk telemetry ({', '.join(high_risk_signals)}) with no verified benign evidence."
            )
        if result.severity == "low":
            raise EvidenceValidationError(
                "Contradictory severity 'low' for corroborated high-risk telemetry "
                f"({', '.join(high_risk_signals)})."
            )


def validate_investigation_evidence(
    db: Session,
    result: StructuredInvestigationResult,
    *,
    require_confirmed_evidence: bool = True,
    context_events: Sequence[Event] = (),
    tool_records: Sequence[ToolExecutionRecord] = (),
    allowed_event_ids: Sequence[str] | None = None,
) -> ValidatedEvidenceResult:
    """Verify SQLite event references, non-repetitive sections, and verdict consistency."""
    if require_confirmed_evidence and not result.confirmed_evidence:
        raise EvidenceValidationError(
            "Investigation conclusion must include at least one evidence-grounded finding in confirmed_evidence."
        )

    allowed_set = set(allowed_event_ids) if allowed_event_ids is not None else None
    ordered_ids: list[str] = []
    seen_ids: set[str] = set()
    for finding in result.confirmed_evidence:
        if not finding.evidence:
            raise EvidenceValidationError(
                f"Finding '{finding.finding}' has no supporting evidence references."
            )
        for ref in finding.evidence:
            if ref.relevant_field not in VALID_EVENT_FIELDS:
                raise EvidenceValidationError(
                    f"Evidence reference for event '{ref.event_id}' cites unknown field '{ref.relevant_field}'."
                )
            if allowed_set is not None and ref.event_id not in allowed_set:
                raise EvidenceValidationError(
                    f"Investigation referenced event_id '{ref.event_id}' not present in retrieved or alert evidence.",
                    is_fabricated_evidence=True,
                )
            if ref.event_id not in seen_ids:
                seen_ids.add(ref.event_id)
                ordered_ids.append(ref.event_id)

    events_by_id: dict[str, Event] = {}
    if ordered_ids:
        persisted_events = list(
            db.scalars(select(Event).where(Event.event_id.in_(ordered_ids))).all()
        )
        events_by_id = {evt.event_id: evt for evt in persisted_events}

        missing_ids = [eid for eid in ordered_ids if eid not in events_by_id]
        if missing_ids:
            raise EvidenceValidationError(
                f"Investigation referenced non-existent SQLite event_ids: {missing_ids}",
                is_fabricated_evidence=True,
            )

    combined_events_by_id = {evt.event_id: evt for evt in context_events}
    combined_events_by_id.update(events_by_id)
    _validate_semantic_consistency(
        result,
        list(combined_events_by_id.values()),
        tool_records,
    )

    _validate_analysis_sections(result)

    return ValidatedEvidenceResult(
        result=result,
        verified_event_ids=ordered_ids,
        events_by_id=events_by_id,
    )
