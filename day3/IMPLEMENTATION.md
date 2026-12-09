# Day 3 Implementation Architecture & Reference

## 1. Database Changes & Safe Migration

### Updated Model: `cases` (`day1/backend/app/models/case.py`)
Added Day 3 columns while preserving all Day 1 and Day 2 fields:
- Preserved AI assessment fields (never overwritten by analyst actions):
  - `ai_verdict` (`VARCHAR(32)`, indexed)
  - `ai_severity` (`VARCHAR(32)`)
  - `ai_confidence` (`FLOAT`)
  - `ai_summary` (`TEXT`)
- Analyst workflow & decision fields:
  - `analyst_verdict` (`VARCHAR(32)`, indexed)
  - `decision_status` (`VARCHAR(32)`, default `"pending_review"`, indexed)
  - `decision_actor` (`VARCHAR(64)`)
  - `decision_reason` (`TEXT`)
  - `decided_at` (`UTCDateTime`)
  - `assigned_analyst` (`VARCHAR(64)`, indexed)
- Closure & reopen preservation fields:
  - `closed_at` (`UTCDateTime`)
  - `closed_by` (`VARCHAR(64)`)
  - `closure_reason` (`VARCHAR(128)`)
  - `closing_notes` (`TEXT`)
  - `closure_history` (`JSON`, default `[]`)
  - `latest_activity_at` (`UTCDateTime`, indexed)

### New Model: `case_comments` (`day1/backend/app/models/case_comment.py`)
- `comment_id` (`VARCHAR(64)`, PK)
- `case_id` (`VARCHAR(64)`, FK -> `cases.case_id`, `ON DELETE CASCADE`, indexed)
- `author` (`VARCHAR(64)`, non-null)
- `content` (`TEXT`, non-null)
- `created_at` (`UTCDateTime`, indexed)
- Index `ix_case_comments_case_created` on `(case_id, created_at)`

### Idempotent SQLite Migration (`day1/backend/app/database.py`)
`init_db()` calls `_migrate_sqlite_cases_table(target_engine)` which inspects `PRAGMA table_info(cases)`, issues `ALTER TABLE cases ADD COLUMN ...` for any missing Day 3 columns, backfills `ai_verdict`/`ai_severity`/`ai_confidence`/`ai_summary` for pre-existing triaged Day 2 cases, backfills `latest_activity_at`, initializes `closure_history = '[]'`, and creates `ix_cases_latest_activity`.

---

## 2. Backend API Endpoints

### Case Management (`day1/backend/app/api/routes/cases.py`)
- `POST /api/v1/cases` — Create a case linked to an `alert_id` (`201 Created`). Returns `404` for missing alerts and `409 Conflict` if a case already exists for that `alert_id`.
- `GET /api/v1/cases` — Paginated case listing with filters (`status`, `verdict`, `severity`, `assigned_analyst`, `alert_id`, `search`) sorted by `latest_activity_at DESC`.
- `GET /api/v1/cases/{case_id}` — Full case workspace payload including preserved AI assessment, analyst decision, linked alert metadata, comments, and `closure_history`.
- `PATCH /api/v1/cases/{case_id}` — Auditable analyst verdict acceptance (`decision_action="accept_ai"`), verdict override (requires non-empty `reason`), status updates (`OPEN`, `INVESTIGATING`, `TRIAGED`, `ESCALATED`, `CLOSED`, `UNTRIAGED`), or assignment updates. Rejects direct edits on `CLOSED` cases (`400 Bad Request`).
- `POST /api/v1/cases/{case_id}/close` — Requires `closure_reason`, `final_verdict`, `closing_notes`, and `actor`. Synchronizes linked alert status to `closed` and records `case_closed` in `audit_logs`.
- `POST /api/v1/cases/{case_id}/reopen` — Allowed only for `CLOSED` cases (`400` otherwise). Archives the previous closure into `closure_history`, transitions to `OPEN` / `INVESTIGATING` / `TRIAGED`, and records `case_reopened` in `audit_logs`.
- `GET /api/v1/cases/{case_id}/comments` & `POST /api/v1/cases/{case_id}/comments` — Permanent chronological analyst notes with `comment_added` audit logging.
- `GET /api/v1/cases/{case_id}/timeline` — Chronological timeline constructed strictly from persisted `AgentRun`, `AuditLog`, and `CaseComment` rows, tagged with `source` (`ai_system`, `analyst`, `system`).
- `GET /api/v1/cases/{case_id}/evidence` — Chronological SQLite events plus `ai_importance_by_event` notes linking cited events to AI findings.

### Events (`day1/backend/app/api/routes/events.py`)
- `GET /api/v1/events/{event_id}` — Direct SQLite lookup of a persisted event record (`404` if missing).

### Daily Security Reports (`day1/backend/app/api/routes/reports.py`)
- `GET /api/v1/reports/daily?date=YYYY-MM-DD` — Structured JSON report built strictly from persisted SQLite alerts and cases.
- `GET /api/v1/reports/daily.html?date=YYYY-MM-DD&download=1` — Client-facing HTML report.
- `GET /api/v1/reports/daily.pdf?date=YYYY-MM-DD&download=1` — Zero-dependency pure-Python PDF 1.4 (`SimplePdfBuilder` in `app/services/pdf_generator.py`) client-facing report.

---

## 3. Agent Persistence Safeguards (`day1/backend/app/agent/graph.py`)

`SocTriageAgent._persist_case_and_trace` writes AI results into `ai_verdict`, `ai_severity`, `ai_confidence`, and `ai_summary` with `analyst_verdict = None` and `decision_status = "pending_review"`. On re-investigation of an existing case that already has an analyst decision or is `CLOSED`/`ESCALATED`, AI updates its advisory fields and merges evidence IDs without overwriting `analyst_verdict`, `decision_status`, `verdict`, or `status`.

---

## 4. Frontend Components & Pages (`day1/frontend/src/`)

- `src/pages/CasesPage.tsx` (`#/cases`) — Filterable SOC Cases Queue displaying severity, status, host/rule, AI verdict vs analyst verdict, assignment, and latest activity.
- `src/pages/CaseDetailPage.tsx` (`#/cases/{case_id}`) — Complete analyst investigation workspace with case summary, linked alert details, AI vs Analyst decision panel, structured findings, execution trace, process chain, evidence viewer, closure history, comments, and timeline.
- `src/components/AnalystDecisionPanel.tsx` — Read-only AI System Assessment card side-by-side with Analyst Decision controls, Accept AI / Override forms, and Close / Reopen confirmation modals.
- `src/components/CaseEvidencePanel.tsx` & `src/components/EvidenceViewerModal.tsx` — Evidence inspection with clickable Event IDs querying `GET /api/v1/events/{event_id}` and displaying AI importance notes without inventing missing fields.
- `src/components/CaseCommentsPanel.tsx` & `src/components/CaseTimelinePanel.tsx` — Permanent comment stream and filterable (`All` / `AI System` / `Analyst`) chronological audit timeline.
- `src/pages/ReportsPage.tsx` (`#/reports`) — Daily report viewer with UTC date picker, database-activity quick-select dates, AI vs Analyst summary table, incident list, and PDF/HTML download links.
- Updated `AgentTriagePanel.tsx`, `AlertDetailPage.tsx`, `Sidebar.tsx`, `Topbar.tsx`, `StatusBadge.tsx`, `SystemHealthPage.tsx`, `App.tsx`, `App.css`, `types/soc.ts`, and `api/client.ts`.

---

## 5. Known Limitations

1. **Single-User Local Authentication Model:** SentinelDesk is a local-first single-office workbench; analyst identity (`actor`/`author`) is supplied in the UI workflow controls rather than backed by an external SSO/RBAC identity provider.
2. **PDF Renderer Scope:** `SimplePdfBuilder` uses Type1 WinAnsi fonts (`Helvetica` / `Helvetica-Bold`) for zero external OS dependencies; non-Latin-1 Unicode glyphs in free-text fields are safely transliterated or replaced rather than failing PDF export.
3. **Daily Report Date Semantics:** Alerts matched for a report date include records whose `created_at` or `last_seen` falls within that UTC calendar day so both historical telemetry dates and ingestion/triage dates are surfaceable cleanly.
