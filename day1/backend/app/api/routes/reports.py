"""Daily security incident report API endpoints under /api/v1/reports."""

from datetime import date

from fastapi import APIRouter, Depends, Query
from fastapi.responses import HTMLResponse, Response
from sqlalchemy.orm import Session

from app.database import get_db
from app.schemas.report import DailySecurityReportResponse
from app.services.report_service import (
    build_daily_security_report,
    render_daily_report_html,
    render_daily_report_pdf,
)

router = APIRouter(prefix="/reports", tags=["reports"])


@router.get("/daily", response_model=DailySecurityReportResponse)
def get_daily_report_endpoint(
    report_date: date | None = Query(
        default=None,
        alias="date",
        description="UTC reporting date (YYYY-MM-DD). Defaults to today UTC.",
    ),
    db: Session = Depends(get_db),
) -> DailySecurityReportResponse:
    """Return structured daily security incident report metrics and findings from SQLite."""
    return build_daily_security_report(db, report_date=report_date)


@router.get("/daily.html", response_class=HTMLResponse)
def get_daily_report_html_endpoint(
    report_date: date | None = Query(
        default=None,
        alias="date",
        description="UTC reporting date (YYYY-MM-DD).",
    ),
    download: bool = Query(default=False, description="Set true to send Content-Disposition attachment."),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    """Return or download the daily security incident report rendered as HTML."""
    report = build_daily_security_report(db, report_date=report_date)
    html_content = render_daily_report_html(report)
    headers = {}
    if download:
        headers["Content-Disposition"] = (
            f'attachment; filename="sentineldesk-daily-report-{report.report_date}.html"'
        )
    return HTMLResponse(content=html_content, headers=headers)


@router.get("/daily.pdf")
def get_daily_report_pdf_endpoint(
    report_date: date | None = Query(
        default=None,
        alias="date",
        description="UTC reporting date (YYYY-MM-DD).",
    ),
    download: bool = Query(default=True, description="Set true to send Content-Disposition attachment."),
    db: Session = Depends(get_db),
) -> Response:
    """Return or download the daily security incident report rendered as PDF."""
    report = build_daily_security_report(db, report_date=report_date)
    pdf_bytes = render_daily_report_pdf(report)
    headers = {}
    if download:
        headers["Content-Disposition"] = (
            f'attachment; filename="sentineldesk-daily-report-{report.report_date}.pdf"'
        )
    return Response(content=pdf_bytes, media_type="application/pdf", headers=headers)
