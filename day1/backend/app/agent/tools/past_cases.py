"""Read-only search_past_cases investigation tool."""

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.agent.tools.schemas import PastCaseMatch, SearchPastCasesInput, SearchPastCasesOutput
from app.models.alert import Alert
from app.models.case import Case


def _escape_like(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def run_search_past_cases(db: Session, params: SearchPastCasesInput) -> SearchPastCasesOutput:
    """Search historical cases for contextual similarity without treating it as proof."""
    stmt = select(Case, Alert).join(Alert, Case.alert_id == Alert.alert_id)

    if params.exclude_case_id is not None:
        stmt = stmt.where(Case.case_id != params.exclude_case_id)
    if params.exclude_alert_id is not None:
        stmt = stmt.where(Case.alert_id != params.exclude_alert_id)

    match_clauses = []
    if params.ip_address is not None:
        match_clauses.append(Alert.source_ip == params.ip_address)
    if params.username is not None:
        match_clauses.append(func.lower(Alert.username) == params.username.lower())
    if params.detection_rule is not None:
        match_clauses.append(func.lower(Alert.rule_id) == params.detection_rule.lower())
    if params.incident_pattern is not None:
        pattern = f"%{_escape_like(params.incident_pattern)}%"
        match_clauses.append(
            or_(
                Case.title.ilike(pattern, escape="\\"),
                Case.summary.ilike(pattern, escape="\\"),
                Alert.description.ilike(pattern, escape="\\"),
            )
        )

    stmt = stmt.where(or_(*match_clauses)).order_by(Case.created_at.desc())
    rows = db.execute(stmt).all()

    scored_matches: list[PastCaseMatch] = []
    criteria_count = sum(
        1
        for flag in (
            params.ip_address,
            params.username,
            params.detection_rule,
            params.incident_pattern,
        )
        if flag is not None
    )

    for case_row, alert_row in rows:
        reasons: list[str] = []
        matched_dims = 0

        if params.ip_address is not None and alert_row.source_ip == params.ip_address:
            reasons.append(f"matching source IP ({alert_row.source_ip})")
            matched_dims += 1
        if (
            params.username is not None
            and alert_row.username is not None
            and alert_row.username.lower() == params.username.lower()
        ):
            reasons.append(f"matching username ({alert_row.username})")
            matched_dims += 1
        if (
            params.detection_rule is not None
            and alert_row.rule_id.lower() == params.detection_rule.lower()
        ):
            reasons.append(f"same detection rule ({alert_row.rule_id})")
            matched_dims += 1
        if params.incident_pattern is not None:
            needle = params.incident_pattern.lower()
            haystack = f"{case_row.title} {case_row.summary} {alert_row.description}".lower()
            if needle in haystack:
                reasons.append(f"incident pattern match ('{params.incident_pattern}')")
                matched_dims += 1

        if not reasons:
            continue

        score = round(matched_dims / max(1, criteria_count), 2)
        scored_matches.append(
            PastCaseMatch(
                case_id=case_row.case_id,
                alert_id=case_row.alert_id,
                rule_id=alert_row.rule_id,
                title=case_row.title,
                status=case_row.status,
                verdict=case_row.verdict,
                severity=case_row.severity,
                hostname=alert_row.hostname,
                username=alert_row.username,
                source_ip=alert_row.source_ip,
                similarity_explanation="Matched on: " + ", ".join(reasons),
                similarity_score=score,
                created_at=case_row.created_at,
            )
        )

    scored_matches.sort(key=lambda item: (-item.similarity_score, -item.created_at.timestamp()))
    limited = scored_matches[: params.limit]

    return SearchPastCasesOutput(
        total_matches=len(scored_matches),
        cases=limited,
    )
