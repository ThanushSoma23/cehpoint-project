# SentinelDesk — Day 3: SOC Case Management & Analyst Workflow

This directory (`day3/`) documents the **Day 3 SOC Case Management, Analyst Workflow, Evidence Inspection, Audit Timeline, and Daily Security Reporting** extension for **SentinelDesk**. In keeping with project guidelines, runtime application code remains integrated inside `day1/backend/` and `day1/frontend/`.

---

## 1. Day 3 Objectives

- Deliver a complete human-in-the-loop **SOC Case Management Workflow** supporting `OPEN`, `INVESTIGATING`, `TRIAGED`, `ESCALATED`, `CLOSED`, and `UNTRIAGED` statuses with duplicate-case prevention per alert.
- Separate **AI System Assessments** (`ai_verdict`, `ai_severity`, `ai_confidence`, `ai_summary`) from **Analyst Decisions** (`analyst_verdict`, `decision_status`, `decision_actor`, `decision_reason`, `decided_at`) so AI output never silently becomes a confirmed analyst decision or overwrites human overrides.
- Provide a dedicated **Case Detail Workspace** (`#/cases/{case_id}`), **Cases Queue** (`#/cases`), **SQLite Evidence Viewer Modal** (`GET /api/v1/events/{event_id}`), **Permanent Analyst Comments** (`case_comments`), and a **Chronological Case Timeline** built strictly from persisted SQLite records.
- Support **Explicit Case Closure** (`POST /api/v1/cases/{case_id}/close`) with mandatory closure reason, final verdict, and closing notes, plus **Case Reopening** (`POST /api/v1/cases/{case_id}/reopen`) preserving prior closure snapshots in `closure_history`.
- Generate **Daily Client-Facing Security Incident Reports** in JSON, HTML, and zero-dependency pure-Python PDF 1.4 (`GET /api/v1/reports/daily`, `/daily.html`, `/daily.pdf`) with empty-date handling and clear separation of AI assessments vs analyst-confirmed findings.

---

## 2. Quick Start & Commands

From `day1/backend/`:
```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

From `day1/frontend/`:
```powershell
npm run dev -- --host 127.0.0.1 --port 5173
```

### Verification Commands
```powershell
# Backend test suite (97 passed: Day 1 + Day 2 + Day 3)
cd day1/backend
.\.venv\Scripts\python.exe -m pytest -v

# Frontend unit tests, lint, and production build
cd ..\frontend
npm test
npm run lint
npm run build
```

---

## 3. Documentation Index

- [`day3/IMPLEMENTATION.md`](./IMPLEMENTATION.md) — Architecture, SQLite schema migrations, API endpoints, status transition rules, UI workflow, and known limitations.
- [`day3/TEST_RESULTS.md`](./TEST_RESULTS.md) — Automated backend (`97` tests) and frontend (`3` tests, `oxlint`, `tsc -b && vite build`) verification plus live browser UI inspection summary.
