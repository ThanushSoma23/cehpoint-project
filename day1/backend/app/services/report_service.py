"""Daily client-facing SOC security report generation service (JSON, HTML, PDF)."""

from datetime import date, datetime, timedelta, timezone
from html import escape

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.alert import Alert
from app.models.case import Case
from app.schemas.report import DailyReportIncidentItem, DailySecurityReportResponse
from app.services.pdf_generator import SimplePdfBuilder

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}


def _in_window(ts: datetime | None, start: datetime, end: datetime) -> bool:
    if ts is None:
        return False
    aware = ts if ts.tzinfo is not None else ts.replace(tzinfo=timezone.utc)
    aware_utc = aware.astimezone(timezone.utc)
    return start <= aware_utc < end


def build_daily_security_report(
    db: Session,
    report_date: date | None = None,
) -> DailySecurityReportResponse:
    """Compute a daily security summary strictly from persisted SQLite alerts and cases."""
    target_date = report_date or datetime.now(timezone.utc).date()
    period_start = datetime(
        target_date.year, target_date.month, target_date.day, 0, 0, 0, tzinfo=timezone.utc
    )
    period_end = period_start + timedelta(days=1)
    generated_at = datetime.now(timezone.utc)

    all_alerts = list(db.scalars(select(Alert)).all())
    all_cases = list(db.scalars(select(Case)).all())

    available_dates_set: set[str] = set()
    for a in all_alerts:
        available_dates_set.add(a.created_at.astimezone(timezone.utc).date().isoformat())
        available_dates_set.add(a.last_seen.astimezone(timezone.utc).date().isoformat())
    for c in all_cases:
        available_dates_set.add(c.created_at.astimezone(timezone.utc).date().isoformat())
        if c.latest_activity_at is not None:
            available_dates_set.add(c.latest_activity_at.astimezone(timezone.utc).date().isoformat())

    period_alerts = [
        a
        for a in all_alerts
        if _in_window(a.created_at, period_start, period_end)
        or _in_window(a.last_seen, period_start, period_end)
    ]
    period_alert_ids = {a.alert_id for a in period_alerts}
    alert_by_id = {a.alert_id: a for a in all_alerts}

    alerts_by_severity: dict[str, int] = {}
    for a in period_alerts:
        sev = a.severity.lower()
        alerts_by_severity[sev] = alerts_by_severity.get(sev, 0) + 1

    cases_opened = sum(1 for c in all_cases if _in_window(c.created_at, period_start, period_end))
    cases_closed = sum(
        1
        for c in all_cases
        if _in_window(c.closed_at, period_start, period_end)
        or (
            c.closed_at is None
            and c.status == "CLOSED"
            and _in_window(c.updated_at, period_start, period_end)
        )
    )

    period_cases = [
        c
        for c in all_cases
        if c.alert_id in period_alert_ids
        or _in_window(c.created_at, period_start, period_end)
        or _in_window(c.closed_at, period_start, period_end)
        or _in_window(c.latest_activity_at or c.updated_at, period_start, period_end)
    ]

    # Analyst-confirmed dispositions vs AI-proposed assessments kept distinct.
    confirmed_suspicious_cases = sum(
        1 for c in period_cases if c.analyst_verdict in ("suspicious", "true_positive")
    )
    false_positive_cases = sum(
        1 for c in period_cases if c.analyst_verdict == "false_positive"
    )
    untriaged_cases = sum(
        1
        for c in period_cases
        if c.status in ("UNTRIAGED", "OPEN")
        or (c.decision_status == "pending_review" and c.status != "CLOSED")
    )
    ai_assessed_suspicious = sum(
        1 for c in period_cases if c.ai_verdict in ("suspicious", "true_positive")
    )
    ai_assessed_false_positive = sum(
        1 for c in period_cases if c.ai_verdict == "false_positive"
    )

    affected_hosts_set: set[str] = {a.hostname for a in period_alerts}
    for c in period_cases:
        linked_alert = alert_by_id.get(c.alert_id)
        if linked_alert is not None:
            affected_hosts_set.add(linked_alert.hostname)
    affected_hosts = sorted(affected_hosts_set)

    case_by_alert = {c.alert_id: c for c in period_cases}
    incident_items: list[DailyReportIncidentItem] = []
    seen_case_ids: set[str] = set()

    for alert in period_alerts:
        linked_case = case_by_alert.get(alert.alert_id)
        if linked_case is not None:
            seen_case_ids.add(linked_case.case_id)
        incident_items.append(
            DailyReportIncidentItem(
                case_id=linked_case.case_id if linked_case else None,
                alert_id=alert.alert_id,
                rule_id=alert.rule_id,
                title=linked_case.title if linked_case else alert.title,
                hostname=alert.hostname,
                username=alert.username,
                source_ip=alert.source_ip,
                severity=(linked_case.severity if linked_case else alert.severity).lower(),
                status=linked_case.status if linked_case else alert.status.upper(),
                ai_verdict=linked_case.ai_verdict if linked_case else None,
                analyst_verdict=linked_case.analyst_verdict if linked_case else None,
                decision_status=linked_case.decision_status if linked_case else "pending_review",
                last_seen=alert.last_seen,
            )
        )

    for c in period_cases:
        if c.case_id in seen_case_ids:
            continue
        linked_alert = alert_by_id.get(c.alert_id)
        incident_items.append(
            DailyReportIncidentItem(
                case_id=c.case_id,
                alert_id=c.alert_id,
                rule_id=linked_alert.rule_id if linked_alert else "CASE",
                title=c.title,
                hostname=linked_alert.hostname if linked_alert else "unknown-host",
                username=linked_alert.username if linked_alert else None,
                source_ip=linked_alert.source_ip if linked_alert else None,
                severity=c.severity.lower(),
                status=c.status,
                ai_verdict=c.ai_verdict,
                analyst_verdict=c.analyst_verdict,
                decision_status=c.decision_status,
                last_seen=linked_alert.last_seen if linked_alert else c.created_at,
            )
        )

    incident_items.sort(
        key=lambda item: (
            _SEVERITY_ORDER.get(item.severity.lower(), 9),
            -item.last_seen.timestamp(),
            item.alert_id,
        )
    )

    key_findings: list[str] = []
    for inc in incident_items[:8]:
        c = case_by_alert.get(inc.alert_id) or next(
            (row for row in period_cases if row.case_id == inc.case_id), None
        )
        verdict_label = (
            f"Analyst confirmed: {inc.analyst_verdict}"
            if inc.analyst_verdict
            else f"AI assessment (unconfirmed): {inc.ai_verdict or 'pending'}"
        )
        if c is not None and c.confirmed_evidence:
            first_ev = c.confirmed_evidence[0]
            key_findings.append(
                f"[{inc.severity.upper()}] {inc.hostname} ({inc.rule_id}) - {first_ev.get('finding', inc.title)} ({verdict_label})."
            )
        else:
            key_findings.append(
                f"[{inc.severity.upper()}] {inc.hostname} ({inc.rule_id}) - {inc.title} ({verdict_label})."
            )

    if not key_findings:
        key_findings.append(
            f"No security alerts or case activity recorded during {target_date.isoformat()} (00:00:00Z - 23:59:59Z)."
        )

    recommended_actions: list[str] = []
    seen_recs: set[str] = set()
    for c in period_cases:
        for rec in c.recommendations or []:
            cleaned = str(rec).strip()
            if cleaned and cleaned not in seen_recs:
                seen_recs.add(cleaned)
                recommended_actions.append(cleaned)
    if untriaged_cases > 0:
        msg = f"Review and adjudicate {untriaged_cases} pending/untriaged case(s) with analyst confirmation."
        if msg not in seen_recs:
            recommended_actions.insert(0, msg)
    if not recommended_actions:
        recommended_actions.append(
            f"Continue routine telemetry monitoring; no pending remediation actions for {target_date.isoformat()}."
        )

    return DailySecurityReportResponse(
        report_date=target_date.isoformat(),
        period_start=period_start,
        period_end=period_end - timedelta(seconds=1),
        generated_at=generated_at,
        total_alerts=len(period_alerts),
        alerts_by_severity=alerts_by_severity,
        cases_opened=cases_opened,
        cases_closed=cases_closed,
        confirmed_suspicious_cases=confirmed_suspicious_cases,
        false_positive_cases=false_positive_cases,
        untriaged_cases=untriaged_cases,
        ai_assessed_suspicious=ai_assessed_suspicious,
        ai_assessed_false_positive=ai_assessed_false_positive,
        affected_hosts=affected_hosts,
        important_incidents=incident_items,
        key_findings=key_findings,
        recommended_actions=recommended_actions,
        available_dates=sorted(available_dates_set, reverse=True),
    )


def render_daily_report_html(report: DailySecurityReportResponse) -> str:
    """Render a clean, client-facing HTML daily security incident report."""
    sev_rows = "".join(
        f"<tr><td>{escape(sev.upper())}</td><td>{count}</td></tr>"
        for sev, count in sorted(
            report.alerts_by_severity.items(),
            key=lambda kv: _SEVERITY_ORDER.get(kv[0], 9),
        )
    ) or "<tr><td colspan='2'>No alerts recorded in this period.</td></tr>"

    incident_rows = "".join(
        "<tr>"
        f"<td>{escape(item.severity.upper())}</td>"
        f"<td>{escape(item.rule_id)}</td>"
        f"<td>{escape(item.title)}</td>"
        f"<td><code>{escape(item.hostname)}</code></td>"
        f"<td>{escape(item.status)}</td>"
        f"<td>{escape(item.ai_verdict or '—')}</td>"
        f"<td><strong>{escape(item.analyst_verdict or 'Pending Review')}</strong></td>"
        "</tr>"
        for item in report.important_incidents
    ) or "<tr><td colspan='7'>No incidents or alerts recorded for this reporting date.</td></tr>"

    findings_html = "".join(f"<li>{escape(item)}</li>" for item in report.key_findings)
    recs_html = "".join(f"<li>{escape(item)}</li>" for item in report.recommended_actions)
    hosts_html = (
        ", ".join(f"<code>{escape(h)}</code>" for h in report.affected_hosts)
        if report.affected_hosts
        else "None"
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>SentinelDesk Daily Security Report - {escape(report.report_date)}</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; color: #16231e; margin: 0; padding: 32px; background: #f5f7f6; }}
    .sheet {{ max-width: 960px; margin: 0 auto; background: #ffffff; border: 1px solid #d7e0dc; border-radius: 8px; overflow: hidden; }}
    .banner {{ background: #10201a; color: #ffffff; padding: 24px 28px; border-bottom: 4px solid #00c853; }}
    .banner h1 {{ margin: 0 0 6px; font-size: 22px; }}
    .banner p {{ margin: 2px 0; color: #cde0d8; font-size: 13px; }}
    .content {{ padding: 24px 28px; }}
    .kpi-grid {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; margin-bottom: 22px; }}
    .kpi {{ border: 1px solid #d7e0dc; border-radius: 6px; padding: 12px 14px; background: #fafcfb; }}
    .kpi .label {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: #54665f; }}
    .kpi .value {{ font-size: 22px; font-weight: 700; margin-top: 4px; color: #10201a; }}
    h2 {{ font-size: 15px; border-bottom: 1px solid #d7e0dc; padding-bottom: 6px; margin: 22px 0 10px; color: #10201a; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 13px; margin-bottom: 14px; }}
    th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #e4ebe8; }}
    th {{ background: #f2f6f4; font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; color: #4a5c55; }}
    ul {{ margin: 8px 0 14px; padding-left: 20px; font-size: 13.5px; line-height: 1.5; }}
    .note {{ background: #f2f8f5; border-left: 3px solid #00c853; padding: 10px 12px; font-size: 12.5px; color: #2b3d36; margin-bottom: 16px; }}
    .footer {{ padding: 14px 28px; background: #f5f7f6; border-top: 1px solid #d7e0dc; font-size: 12px; color: #5b6d66; display: flex; justify-content: space-between; }}
    code {{ font-family: ui-monospace, Consolas, monospace; background: #eff3f1; padding: 1px 5px; border-radius: 3px; font-size: 12px; }}
  </style>
</head>
<body>
  <div class="sheet">
    <header class="banner">
      <h1>SentinelDesk Daily Security Incident Report</h1>
      <p>Reporting Date: <strong>{escape(report.report_date)}</strong> &nbsp;|&nbsp; Period: {escape(report.period_start.isoformat())} to {escape(report.period_end.isoformat())}</p>
      <p>Generated At: {escape(report.generated_at.isoformat())}</p>
    </header>
    <div class="content">
      <div class="note">
        <strong>Governance Notice:</strong> Analyst-confirmed verdicts are reported separately from advisory AI triage assessments. No figures are estimated or fabricated.
      </div>
      <div class="kpi-grid">
        <div class="kpi"><div class="label">Total Alerts</div><div class="value">{report.total_alerts}</div></div>
        <div class="kpi"><div class="label">Cases Opened</div><div class="value">{report.cases_opened}</div></div>
        <div class="kpi"><div class="label">Cases Closed</div><div class="value">{report.cases_closed}</div></div>
        <div class="kpi"><div class="label">Analyst Confirmed Suspicious</div><div class="value">{report.confirmed_suspicious_cases}</div></div>
        <div class="kpi"><div class="label">Analyst Confirmed False Positives</div><div class="value">{report.false_positive_cases}</div></div>
        <div class="kpi"><div class="label">Untriaged / Pending Cases</div><div class="value">{report.untriaged_cases}</div></div>
      </div>

      <h2>AI Assessment vs Analyst Confirmation Summary</h2>
      <table>
        <thead><tr><th>Metric</th><th>Count</th></tr></thead>
        <tbody>
          <tr><td>AI-Assessed Suspicious / True Positive (Advisory)</td><td>{report.ai_assessed_suspicious}</td></tr>
          <tr><td>AI-Assessed False Positive (Advisory)</td><td>{report.ai_assessed_false_positive}</td></tr>
          <tr><td>Analyst-Confirmed Suspicious / True Positive</td><td>{report.confirmed_suspicious_cases}</td></tr>
          <tr><td>Analyst-Confirmed False Positive</td><td>{report.false_positive_cases}</td></tr>
          <tr><td>Untriaged / Pending Analyst Review</td><td>{report.untriaged_cases}</td></tr>
        </tbody>
      </table>

      <h2>Alerts by Severity</h2>
      <table>
        <thead><tr><th>Severity</th><th>Alert Count</th></tr></thead>
        <tbody>{sev_rows}</tbody>
      </table>

      <h2>Affected Hosts</h2>
      <p style="font-size: 13.5px;">{hosts_html}</p>

      <h2>Important Incidents &amp; Case Dispositions</h2>
      <table>
        <thead>
          <tr>
            <th>Severity</th><th>Rule</th><th>Incident</th><th>Host</th><th>Status</th><th>AI Verdict (Advisory)</th><th>Analyst Verdict</th>
          </tr>
        </thead>
        <tbody>{incident_rows}</tbody>
      </table>

      <h2>Key Findings</h2>
      <ul>{findings_html}</ul>

      <h2>Recommended Actions</h2>
      <ul>{recs_html}</ul>
    </div>
    <footer class="footer">
      <span>SentinelDesk Local-First SOC Triage Console</span>
      <span>Report Date: {escape(report.report_date)}</span>
    </footer>
  </div>
</body>
</html>
"""


def render_daily_report_pdf(report: DailySecurityReportResponse) -> bytes:
    """Render a client-facing PDF 1.4 daily security incident report."""
    pdf = SimplePdfBuilder()
    pdf.draw_header_banner(
        "SentinelDesk Daily Security Incident Report",
        f"Reporting Date: {report.report_date}  |  Period: {report.period_start.strftime('%Y-%m-%d %H:%MZ')} - {report.period_end.strftime('%Y-%m-%d %H:%MZ')}",
        f"Generated At: {report.generated_at.strftime('%Y-%m-%d %H:%M:%S UTC')}  |  Source: Local SQLite Database",
    )

    pdf.draw_kpi_row(
        [
            ("TOTAL ALERTS", str(report.total_alerts)),
            ("CASES OPENED", str(report.cases_opened)),
            ("CASES CLOSED", str(report.cases_closed)),
            ("CONFIRMED SUSPICIOUS", str(report.confirmed_suspicious_cases)),
            ("FALSE POSITIVES", str(report.false_positive_cases)),
            ("UNTRIAGED / PENDING", str(report.untriaged_cases)),
        ]
    )

    pdf.draw_section_heading("AI Assessments vs Analyst-Confirmed Findings")
    pdf.draw_paragraph(
        "Governance Notice: AI-proposed verdicts remain advisory and are separated below from human analyst decisions.",
        font_size=8.8,
    )
    pdf.draw_key_value_table(
        [
            ("AI-Assessed Suspicious / True Positive (Advisory)", str(report.ai_assessed_suspicious)),
            ("AI-Assessed False Positive (Advisory)", str(report.ai_assessed_false_positive)),
            ("Analyst-Confirmed Suspicious / True Positive", str(report.confirmed_suspicious_cases)),
            ("Analyst-Confirmed False Positive", str(report.false_positive_cases)),
            ("Untriaged / Pending Analyst Review", str(report.untriaged_cases)),
        ]
    )

    pdf.draw_section_heading("Alerts by Severity")
    sev_rows = [
        (sev.upper(), str(cnt))
        for sev, cnt in sorted(
            report.alerts_by_severity.items(),
            key=lambda kv: _SEVERITY_ORDER.get(kv[0], 9),
        )
    ] or [("No alerts recorded in reporting period", "0")]
    pdf.draw_key_value_table(sev_rows)

    pdf.draw_section_heading("Affected Hosts")
    hosts_text = ", ".join(report.affected_hosts) if report.affected_hosts else "No affected hosts recorded for this date."
    pdf.draw_paragraph(hosts_text)

    pdf.draw_section_heading("Important Incidents")
    if not report.important_incidents:
        pdf.draw_paragraph("No security incidents or alerts recorded for this reporting date.")
    else:
        for inc in report.important_incidents:
            analyst_str = inc.analyst_verdict or "Pending Review"
            ai_str = inc.ai_verdict or "none"
            pdf.draw_paragraph(
                f"[{inc.severity.upper()}] {inc.title} ({inc.rule_id}) on {inc.hostname}",
                bold=True,
                font_size=9.4,
            )
            pdf.draw_paragraph(
                f"Status: {inc.status}  |  AI Verdict (Advisory): {ai_str}  |  Analyst Verdict: {analyst_str}",
                indent=10.0,
                font_size=8.8,
            )

    pdf.draw_section_heading("Key Findings")
    for finding in report.key_findings:
        pdf.draw_bullet(finding)

    pdf.draw_section_heading("Recommended Actions")
    for rec in report.recommended_actions:
        pdf.draw_bullet(rec)

    return pdf.build_bytes()
