# SentinelDesk — Final Project Summary (Cehpoint Submission)

- **Project:** SentinelDesk — Local-First Agentic AI Security Operations Center (SOC) Triage Console
- **Release Version:** `v1.2.0` (`sentineldesk-v1.2.0.zip`)
- **Latest Commit Hash:** `05c5ea7b6c81cf6fa61a0c2b8ec1c43c793a1280`
- **GitHub Repository:** https://github.com/ThanushSoma23/cehpoint-project

---

## 1. Project Purpose

Small offices and lean IT teams often lack the budget, infrastructure, and dedicated staff needed to operate enterprise SIEM/SOAR platforms, and they frequently cannot transmit sensitive authentication or endpoint logs to third-party cloud LLM services due to privacy and compliance constraints.

**SentinelDesk** addresses this gap as a self-contained, local-first SOC triage console. It combines deterministic log correlation with a bounded local AI triage agent (`LangGraph` + `Ollama qwen2.5:1.5b`) and an authenticated analyst workbench—allowing teams to ingest telemetry, detect multi-event security incidents, review verified evidence-backed AI assessments, record human decisions with full audit trails, and export daily security reports without external cloud dependencies.

---

## 2. System Architecture

SentinelDesk follows a modular, layered local-first architecture packaged for single-command Docker Compose deployment:

1. **Telemetry Generation & Ingestion Layer (`day1/generator/`, `day1/backend/app/ingestion/`)**
   - Deterministic `20,000`-event synthetic telemetry generator (`seed=42`, `10,000` Linux SSH syslog events + `10,000` Windows Security JSONL events) with separate ground truth (`ground_truth.json`) for evaluation.
   - Streaming parsers (`linux_parser.py`, `windows_parser.py`) that normalize heterogeneous logs into a canonical `Event` schema while preserving raw event lines and line references (`raw_line`, `line_number`).
   - Idempotent sample loader (`python -m app.ingestion.load_sample`) and CLI ingestion (`python -m app.ingestion.cli`).

2. **Deterministic Detection Engine (`day1/backend/app/detection/`)**
   - Evaluates normalized events with deterministic correlation rules (`SD-RULE-001` through `SD-RULE-003`) to generate deduplicated `Alert` records linked to source `event_id`s.

3. **Bounded Agentic Triage Layer (`day1/backend/app/agent/`)**
   - `LangGraph` workflow backed by local `Ollama` (`qwen2.5:1.5b`), strictly bounded to `6` tool calls per run and `5.0s` per tool call (`120.0s` default model timeout).
   - Exposes four read-only investigative tools (`tools/`): `search_logs`, `check_ip_reputation`, `get_process_tree`, and `search_past_cases`, each enforced with `extra="forbid"` Pydantic schemas and read-only database transactions.
   - Post-LLM deterministic validation (`evidence_validator.py`) verifies every cited `event_id` in `confirmed_evidence` against database rows and retrieved evidence, prevents unsupported `false_positive` overrides on corroborated attacks, and falls back safely to `UNTRIAGED` (with `failure_reason`, `unknowns`, and manual-review recommendations) when Ollama is unavailable or times out.

4. **Case Management, Audit & Reporting API (`day1/backend/app/api/`, `app/services/`, `app/models/`)**
   - FastAPI REST API (`/api/v1/*`) covering authentication, alert queues, case lifecycle management (`OPEN`, `INVESTIGATING`, `TRIAGED`, `ESCALATED`, `CLOSED`, `UNTRIAGED`), human accept/override decisions, permanent `case_comments`, chronological `audit_logs`, execution traces (`agent_runs`), dashboard metrics, and daily JSON/HTML/PDF report generation (`pdf_generator.py`, pure-Python PDF 1.4).
   - Dual database compatibility: **PostgreSQL 16** (`postgres:16-alpine` via `psycopg`) in Docker Compose production deployments and **SQLite** for local development and automated testing.

5. **Authenticated Analyst Console (`day1/frontend/`)**
   - React 19 + TypeScript + Vite single-page application served directly by FastAPI in Docker (`SERVE_FRONTEND=true`), providing Login (`#/login`), Self-Service Registration (`#/register`), Dashboard, Alerts Queue, Cases Workbench, Evidence Viewer, Process Chain visualization, AI Execution Trace inspection, Daily Reports export, and System Health views.

6. **Container & Installation Layer (`docker-compose.yml`, `day1/Dockerfile`, `setup.ps1`, `setup.sh`)**
   - Multi-stage `day1/Dockerfile` (Node 24 Vite builder + Python 3.11-slim non-root runtime user `sentineldesk`, UID `10001`).
   - Root `docker-compose.yml` orchestrating `db` (internal-only PostgreSQL 16), `ollama` (`127.0.0.1:11434`), and `app` (`127.0.0.1:8000`) over private bridge network `sentineldesk_net` with persistent volumes (`sentineldesk_pgdata`, `sentineldesk_ollama`, `sentineldesk_data`, `sentineldesk_reports`).

---

## 3. Key Features

- **Deterministic Multi-Event Correlation:**
  - `SD-RULE-001`: Linux SSH brute-force failures followed by a successful login (`ops_admin` from `192.168.100.44` on `bastion-01` in sample dataset).
  - `SD-RULE-002`: Windows new account creation (`4720`) followed by local `Administrators` group escalation (`4732`) on `WIN-DC-01`.
  - `SD-RULE-003`: Windows suspicious PowerShell process ancestry (`4688`, e.g., `explorer.exe -> WINWORD.EXE -> powershell.exe` with encoded/hidden/bypass indicators) on `WS-FIN-014`.
- **Evidence-Grounded Local AI Triage:** Structured AI assessments (`ai_verdict`, severity, confidence, narrative summary, `unknowns`, `recommendations`) plus step-by-step tool execution traces (`agent_runs`) where fabricated or unretrieved `event_id` citations are deterministically rejected.
- **Human-in-the-Loop SOC Workflow:** Analysts can accept or override AI verdicts without mutating the original AI assessment, add immutable case comments, escalate or close/reopen cases with preserved `closure_history`, and inspect a unified chronological audit timeline.
- **Self-Service Team Registration (`v1.2.0`):** `POST /api/v1/auth/register` and `#/register` allow team members to create accounts with atomic initial-admin assignment (`admin` for the very first account, `analyst` for all subsequent accounts) alongside email/username sign-in.
- **Daily Security Reporting:** On-demand generation and download of daily SOC summary reports in JSON, HTML, and zero-dependency PDF 1.4 formats.
- **One-Command Installers:** `setup.ps1` (Windows PowerShell) and `setup.sh` (Linux/macOS Bash) supporting both bundled Docker Ollama and host Ollama modes, CSPRNG secret generation, non-redundant model pulls, idempotent sample loading, and health verification.

---

## 4. Technologies Used

| Layer | Technologies & Libraries |
| --- | --- |
| **Frontend** | React `19.3`, TypeScript `~7.0`, Vite `8.4`, Oxlint `1.94`, Node built-in test runner (`node --test`) |
| **Backend** | Python `3.11`, FastAPI, Uvicorn, SQLAlchemy `2.1`, Pydantic `v2` & `pydantic-settings`, HTTPX, PyYAML |
| **AI / Agent Runtime** | LangGraph, local Ollama (`qwen2.5:1.5b`) |
| **Database** | PostgreSQL `16` (`postgres:16-alpine` + `psycopg[binary]`), SQLite (dev & tests) |
| **Authentication & Security** | `argon2-cffi` (Argon2id), `PyJWT` (HS256 `HttpOnly` cookies), `pg_advisory_xact_lock` + process lock |
| **Testing & Packaging** | `pytest`, Docker & Docker Compose v2, PowerShell (`setup.ps1`), Bash (`setup.sh`) |

---

## 5. Security Measures

- **Authentication & Password Hygiene:** Passwords are hashed with **Argon2id** using per-user cryptographic salts, with constant-time dummy verification for unknown accounts, strong password complexity validation (`12+` characters with upper, lower, digit, and symbol for registration), and zero hardcoded credentials in source or `.env.example`.
- **Session Management & Revocation:** Login issues an `HttpOnly`, `SameSite=Lax` signed HS256 JWT cookie tied to a server-side `analyst_sessions` record (`jti`). Logout and password rotation immediately set `revoked_at` on the session.
- **Brute-Force & Registration Protections:** Consecutive failed logins trigger temporary account lockout (`429 Too Many Requests`, default `5` attempts / `5` minutes). Self-registration (`ALLOW_SELF_REGISTRATION`) enforces same-origin / configured `CORS_ORIGINS` checks, optional `REGISTRATION_ALLOWED_EMAIL_DOMAINS`, unique email addresses, `extra="forbid"` rejection of client-supplied roles, and atomic `pg_advisory_xact_lock` serialization for initial `admin` assignment.
- **Actor Spoofing Prevention:** Case decisions, comments, closures, and reopens derive `actor` / `author` / `closed_by` / `reopened_by` strictly from the authenticated session user rather than request payload fields.
- **Local-First Network & Container Hardening:** Docker Compose binds `app` (`127.0.0.1:8000`) and `ollama` (`127.0.0.1:11434`) to loopback only; PostgreSQL (`db`) exposes no host ports; the app container runs as non-root `sentineldesk` (UID `10001`); HTTP responses include `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Permissions-Policy`; and `Settings` rejects non-local `OLLAMA_BASE_URL` values.
- **Fail-Closed Production Config & Read-Only Agent Isolation:** Startup in `ENVIRONMENT=production` fails closed if `AUTH_SECRET_KEY` is missing, weak (`< 32` chars), or placeholder. Agent DB tools execute inside `NullPool` read-only transactions (`SET TRANSACTION READ ONLY` on PostgreSQL / `PRAGMA query_only=ON` on SQLite) with no shell or arbitrary filesystem access.

---

## 6. Testing & Verification Results

### Current `v1.2.0` Automated Test Suite (Verified on Windows 11)

| Check | Command | Result | Scope |
| --- | --- | --- | --- |
| **Backend Unit & Integration (`pytest`)** | `.\day1\backend\.venv\Scripts\python.exe -m pytest day1/backend/tests -q` | **`129 passed`**, `0 failed`, `0 skipped` (`58.56s`, `1` Starlette `BlockingPortal` deprecation warning) | Offline suite (mocked Ollama transport) covering ingestion, rules `SD-RULE-001`–`003`, LangGraph agent/tools/evidence validation, Day 3 case lifecycle & PDF/HTML reports, Day 4 auth/lockout/revocation/spoofing, Day 5 `OPEN` -> `UNTRIAGED` fallback, and `v1.2.0` self-registration (`test_self_registration.py`). |
| **Frontend Lint (`oxlint`)** | `npm run lint` (in `day1/frontend`) | **`0` warnings, `0` errors** (`153ms`) | `31` TypeScript/React files checked against `116` rules. |
| **Frontend Unit Tests (`node --test`)** | `npm test` (in `day1/frontend`) | **`4 passed`**, `0` failed (`211.12ms`) | URL builder, daily report URL helpers, UTC/duration/severity formatters, and `authValidation.ts` login/registration rules. |

### Prior End-to-End Docker, Live LLM & Accuracy Baseline (Day 4 / Day 5)

Before the `v1.2.0` self-registration additions, full live-stack verification was executed on **Windows 11 + Docker Desktop (`Compose v2`) + PostgreSQL 16 + native Windows Ollama (`qwen2.5:1.5b`)**:

- **Measured Accuracy (`day1/scripts/evaluate_accuracy.py`, `20,000`-event `seed=42` dataset):**
  - Detection Rules (Incident-Level, `N=3` planted + `3` benign controls): `TP=3, FP=0, FN=0` (`Precision=1.0000, Recall=1.0000, F1=1.0000`)
  - Detection Rules (`20,000`-Event Level): `TP=14, FP=0, FN=0, TN=19986` (`Precision=1.0000, Recall=1.0000, F1=1.0000`)
  - Live LLM Triage Agent (`qwen2.5:1.5b`): `TP=3, FP=0, FN=0` (`1.0000`, all `suspicious` / `high` / `0.85`)
  - Evidence Citation Correctness: `3 / 3` (`1.0000`, all `confirmed_evidence` UUIDs verified against DB & `ground_truth.json`)
- **Day 5 Live Incident & Failure-Recovery Verification:** Verified all 3 incidents (`SD-RULE-001` `62.90s`, `SD-RULE-002` `43.91s`, `SD-RULE-003` `44.80s`), `OPEN` -> `UNTRIAGED` transitions on `0.2s` timeout and HTTP `404` model unavailability followed by `TRIAGED` recovery, and CLI ingestion of `7` new Linux SSH events (`20,000 -> 20,007` events, `4` alerts).
- **Clean-Install & Build Verification (Day 4/Day 5):** Verified `docker compose config --quiet`, `tsc -b && vite build` (`41` modules), PowerShell AST (`setup.ps1`), Bash syntax (`bash -n setup.sh`), and clean archive extraction.

---

## 7. Known Limitations

1. **Windows-Only Runtime Verification:** All live Docker Compose, PostgreSQL 16, and Ollama executions were performed on **Windows 11**. Physical Linux and macOS host runs of `setup.sh` have not been executed (verified via `bash -n` syntax check only).
2. **Small-Sample Synthetic Benchmark (`N=3`):** `1.0000` precision/recall/F1 on `3` planted malicious scenarios and `3` benign lookalike controls (`seed=42`) does not establish broad generalization across real-world enterprise attacks or noisy production telemetry.
3. **Rule Coverage & CLI-Only New Ingestion:** Only three deterministic rules (`SD-RULE-001`–`003`) are implemented, `linux_parser.py` strictly expects `<ISO8601-UTC> <hostname> <process>[<pid>]: <message>` format, and new external log ingestion is performed via CLI (`python -m app.ingestion.cli` + `python -m app.detection.cli`) rather than a web upload endpoint.
4. **Local 1.5B Model & Untrusted Log Content:** `qwen2.5:1.5b` keeps resource footprints small enough for local hardware but can produce occasional extra optional tool arguments or less nuanced prose on ambiguous alerts. Raw telemetry text passed to the model is untrusted input; while `evidence_validator.py` blocks fabricated event IDs and unsupported `false_positive` overrides, adversarial log text could still degrade summary prose.
5. **Localhost Prototype Security Defaults:** Default local HTTP deployment uses `AUTH_COOKIE_SECURE=false` for `http://127.0.0.1:8000` usability (set `AUTH_COOKIE_SECURE=true` behind an HTTPS reverse proxy). Rate limiting relies on persisted account lockout and constant-time Argon2 verification rather than distributed IP throttling, and Docker volumes rely on host disk encryption rather than application-level DB column encryption.
6. **Fresh Live Docker E2E on `v1.2.0`:** In the current `v1.2.0` workspace pass, automated backend (`129 passed`) and frontend (`oxlint` + `4 passed`) suites were re-verified; live Docker Compose + Ollama E2E runs were executed during the Day 4/Day 5 baseline prior to `v1.2.0` self-registration.
