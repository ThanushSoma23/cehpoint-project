# Changelog

All notable changes to **SentinelDesk** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.2.0] - 2026-12-11 (Self-Service Analyst Registration)

### Added

- **Self-Service Team Registration (`POST /api/v1/auth/register` & `#/register`):**
  - Added **Create Account** link on `LoginPage.tsx` and dedicated `RegisterPage.tsx` with Full Name, Email, Password, and Confirm Password fields, client/server validation, loading states, and navigation back to Sign In with pre-filled email.
  - Added nullable unique `email` column to `AnalystUser` (`day1/backend/app/models/analyst.py`) with non-destructive `init_db()` schema migration (`_migrate_analysts_table` in `database.py`) and dual email/username login support.
  - Added atomic, race-condition-safe initial-admin role assignment (`admin` for first account, `analyst` for all subsequent accounts; rejects client-supplied roles via `extra="forbid"`), Argon2id password hashing, strong password complexity validation, `analyst_registered` audit logging, and trusted deployment origin/domain controls (`ALLOW_SELF_REGISTRATION`, `REGISTRATION_ALLOWED_EMAIL_DOMAINS`).
  - Added backend registration tests (`day1/backend/tests/test_self_registration.py`) and frontend validation tests (`day1/frontend/tests/day3_frontend.test.ts`), and updated installation/security docs.

## [1.1.0] - 2026-12-11 (Day 5: Quality Audit, Reliability & Final Submission)

### Fixed

- **Failure Handling on Pre-Created `OPEN` / `INVESTIGATING` Cases:** Updated `day1/backend/app/agent/graph.py` (`_persist_case_and_trace`) and `day1/backend/app/services/investigation_service.py` (`execute_background_investigation`) so cases without a prior `ai_verdict` or `analyst_verdict` transition cleanly to `UNTRIAGED` with `failure_reason`, `unknowns`, and manual-review `recommendations` when local Ollama is unavailable or times out (instead of remaining `OPEN`).
- **UI Label Consistency:** Replaced stale hardcoded `"SQLite"` labels across 10 frontend components/pages (`DashboardPage`, `AlertDetailPage`, `CaseDetailPage`, `CaseEvidencePanel`, `CaseTimelinePanel`, `CaseCommentsPanel`, `EvidenceViewerModal`, `Topbar`, `ReportsPage`, `SystemHealthPage`, `AnalystDecisionPanel`) with database-agnostic copy, updated `SystemHealthPage` readiness badge (`All Core Modules Active`), and aligned `AgentTriagePanel` button labels (`Investigate with AI` / `Re-run AI Triage`) with `CaseDetailPage`.
- **Sample Dataset Documentation Accuracy:** Corrected `day4/INSTALLATION.md` and `day4/DEMO_GUIDE.md` planted incident metadata (`ops_admin`, `192.168.100.44`, `9` events; `svc_deploy`; `alice.morgan`, PIDs `2048 -> 4112 -> 7844`, `3` events) and trace button/audit event names to match the verified implementation.

### Added

- Regression test `test_failed_triage_on_open_case_transitions_to_untriaged` in `day1/backend/tests/test_day4_security_and_coverage.py` (`125` total backend tests passing).
- Day 5 final quality audit & completion report in `day5/README.md` and release archive `day5/release/sentineldesk-v1.1.0-day5.zip` (preserving `day4/release/sentineldesk-v1.0.0-day4.zip`).

## [1.0.0] - 2026-12-10 (Day 4: Packaging, Security & Testing)

### Added

- **Production-Style Local Docker Compose Packaging:**
  - Multi-stage `day1/Dockerfile` (Node 24 frontend build + Python 3.11 slim runtime running as non-root `sentineldesk` user) and `day1/docker-entrypoint.sh` for automatic DB initialization.
  - Root `docker-compose.yml` (and aligned `day1/docker-compose.yml`) orchestrating `db` (PostgreSQL 16, internal network only), `ollama` (`127.0.0.1:11434`, persistent model volume), and `app` (`127.0.0.1:8000`, healthchecks, `depends_on` health conditions).
  - Added `psycopg[binary]` and PostgreSQL read-only `SET TRANSACTION READ ONLY` `NullPool` isolation in `ToolExecutor` while preserving full SQLite compatibility.
- **One-Command Installation & Idempotent Sample Loader:**
  - `setup.ps1` (Windows) and `setup.sh` (Linux/macOS) validating Docker, Compose v2, and disk space, generating CSPRNG secrets in `.env`, pulling `qwen2.5:1.5b` only when absent, loading sample data, provisioning the initial analyst securely, and verifying `/api/v1/health`.
  - `day1/backend/app/ingestion/load_sample.py` (`python -m app.ingestion.load_sample`) idempotently generating (if absent), ingesting, detecting, and linking initial `OPEN` cases without duplicates.
- **Analyst Authentication & Security Hardening:**
  - `AnalystUser` and `AnalystSession` SQLAlchemy models (`day1/backend/app/models/analyst.py`).
  - Argon2id password hashing (`argon2-cffi`), constant-time unknown-user verification, account lockout after repeated failures (`429`), signed HS256 JWT `HttpOnly`/`SameSite=Lax` cookie sessions (`PyJWT`) with DB-tracked revocation on logout/password rotation, and secure provisioning CLI (`app.auth.cli`).
  - Protected all `/api/v1/alerts`, `/cases`, `/events`, `/agent-runs`, `/reports`, `/dashboard/stats`, and `/auth/me|logout|change-password` endpoints; bound `AuditLog.actor`, `CaseComment.author`, `decision_actor`, `closed_by`, and `reopened_by` to the authenticated analyst identity.
  - Added restrictive CORS methods/headers, defensive HTTP security headers, `InvestigateAlertRequest` `extra="forbid"` + model format validation, and local-only `OLLAMA_BASE_URL` enforcement.
  - Frontend `LoginPage.tsx`, `Topbar.tsx` analyst identity + Logout control, `credentials: 'include'` cookie transport, and automatic `401` session expiry redirect.
- **Expanded Tests & Measured Accuracy Evaluation:**
  - Added `day1/backend/tests/test_day4_security_and_coverage.py` (27 new tests covering parser edge cases, detection boundaries/stability, agent/tool safety, auth/lockout/revocation/spoofing prevention, idempotent sample loading, and password reset CLI; 124 total backend tests passing).
  - Added `day1/scripts/evaluate_accuracy.py` generating Markdown and JSON reports separating detection accuracy (incident & 20k-event level), LLM triage accuracy, and evidence citation accuracy against independent `ground_truth.json`.
- **Documentation:**
  - Added `SECURITY.md`, `.env.example`, `day1/docs/installation.md`, `day1/docs/testing.md`, `day1/docs/security.md`, and updated `README.md`, `.gitignore`, `day1/.env.example`, and `day1/CHANGELOG.md`.

## [0.3.0] - 2026-12-09 (Day 3: Case Management, Lifecycle & Daily Reports)

- Full SOC case lifecycle (`OPEN`, `INVESTIGATING`, `TRIAGED`, `ESCALATED`, `CLOSED`, `UNTRIAGED`), analyst accept/override preserving AI assessments, closure history on reopen, permanent `case_comments`, chronological case timeline, and JSON/HTML/PDF daily security reports.

## [0.2.0] - 2026-12-08 (Day 2: LangGraph SOC Triage Agent)

- Local LangGraph + Ollama (`qwen2.5:1.5b`) SOC triage agent, four read-only tools, dynamic `event_id` JSON Schema grounding, deterministic post-LLM validation & section correction, execution traces, and `UNTRIAGED` fallback.

## [0.1.0] - 2026-12-04 (Day 1: Foundation, Ingestion & Deterministic Detection)

- Canonical event schema, 20,000-event deterministic generator, streaming Linux/Windows ingestion, SQLite persistence, deterministic rules `SD-RULE-001`–`003`, REST API, and dark SOC Operations Terminal UI.
