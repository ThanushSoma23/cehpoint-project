# SentinelDesk

**SentinelDesk** is an installable, local-first **Agentic AI Security Operations Center (SOC) Triage Console** built for small offices and lean IT teams.

## Overview

SentinelDesk ingests Linux authentication logs and Windows Security JSONL events, runs deterministic multi-event correlation rules, executes a bounded local LangGraph + Ollama (`qwen2.5:1.5b`) triage agent with verified evidence citations, and provides an authenticated SOC analyst workbench for case review, overrides, audit timelines, and daily PDF/HTML security reporting.

> **Evaluator Quick Links:** See [day5/README.md](day5/README.md) for the Day 5 final quality audit & completion report, [day4/README.md](day4/README.md) for the Day 4 release folder, [day4/INSTALLATION.md](day4/INSTALLATION.md) for step-by-step Windows/Linux/macOS installation, [day4/DEMO_GUIDE.md](day4/DEMO_GUIDE.md) for the 13-step walkthrough, [day4/TEST_REPORT.md](day4/TEST_REPORT.md), and [day4/ACCURACY_REPORT.md](day4/ACCURACY_REPORT.md).

## Architecture & Tech Stack

- **Frontend:** React 19, TypeScript, Vite, Oxlint
- **Backend:** FastAPI, Uvicorn, SQLAlchemy 2.1, Pydantic v2
- **Database:** PostgreSQL 16 (production Docker Compose) / SQLite (local development & pytest)
- **Agent & Local LLM:** LangGraph + Ollama (`qwen2.5:1.5b`) — 100% local, zero cloud LLM calls
- **Security:** Argon2id password hashing, `HttpOnly` signed JWT sessions with DB revocation, account lockout, actor-bound audit logs, localhost-only port bindings (`127.0.0.1`)

## Prerequisites

- **Docker** & **Docker Compose v2** (`docker compose`)
- At least **6 GB** recommended free disk space (minimum **2.5 GB**) and **6 GB+ Docker VM RAM** recommended for smooth in-container `qwen2.5:1.5b` inference
- For local non-Docker development: **Python 3.11+**, **Node.js 20+**

## Quick Start (One-Command Docker Installation)

**Windows (PowerShell):**
```powershell
.\setup.ps1
# Optional: .\setup.ps1 -OllamaMode docker | host
```

**Linux / macOS:**
```bash
chmod +x setup.sh
./setup.sh
# Optional: ./setup.sh --ollama-mode docker | host
```

The installer:
1. Checks Docker, Docker Compose v2, and free disk space.
2. Generates `.env` from `.env.example` with fresh CSPRNG `POSTGRES_PASSWORD` and `AUTH_SECRET_KEY`.
3. Builds and starts `db` (PostgreSQL, internal-only), `ollama` (`127.0.0.1:11434`), and `app` (`127.0.0.1:8000`).
4. Automatically initializes database tables.
5. Pulls `qwen2.5:1.5b` once into persistent volume `sentineldesk_ollama` (skipped on subsequent restarts).
6. Idempotently generates/ingests the 20,000-event sample dataset, runs `SD-RULE-001`..`003`, and links initial `OPEN` cases.
7. Securely initializes the first analyst account (masked prompt, `SENTINELDESK_ADMIN_PASSWORD`, or one-time generated password — never hardcoded).
8. Verifies `/api/v1/health` and prints `http://127.0.0.1:8000`.

## Login, Self-Service Registration & Initial Admin

- Open `http://127.0.0.1:8000` (or your company deployment URL) to sign in or click **Create Account** (`#/register`).
- **Role assignment on registration:**
  - If no accounts exist yet on a fresh installation, the **first registered account atomically becomes `admin`**.
  - All subsequent self-registered team members receive the **`analyst`** role (client-supplied roles are rejected).
  - If `setup.ps1` / `setup.sh` initialized `soc_analyst` (`admin`) during setup, all team members who register afterward via **Create Account** automatically receive `analyst`.
- **Trusted deployment controls:** Registration enforces `ALLOW_SELF_REGISTRATION=true`, same-origin / configured `CORS_ORIGINS` verification, optional `REGISTRATION_ALLOWED_EMAIL_DOMAINS`, unique email addresses, Argon2id hashing, and strong passwords (`12+` chars with upper, lower, digit, symbol).
- You can also provision or manage accounts via CLI:
  ```bash
  docker compose exec app python -m app.auth.cli create-analyst --username analyst.maya --role analyst
  ```

## Sample Data & Model Operations

- **Idempotent sample loader:**
  ```bash
  docker compose exec app python -m app.ingestion.load_sample
  ```
- **Model check:**
  ```bash
  docker compose exec ollama ollama list
  ```
- **Stopping & restarting:**
  ```bash
  docker compose stop
  docker compose start
  ```
- **Persistent Docker volumes:** `sentineldesk_pgdata`, `sentineldesk_ollama`, `sentineldesk_data`, `sentineldesk_reports`.

## Running Tests & Accuracy Evaluation

- **Backend tests (125 tests, offline, mocked Ollama):**
  ```powershell
  .\day1\backend\.venv\Scripts\python.exe -m pytest day1/backend/tests -v
  ```
- **Frontend lint, unit tests & production build:**
  ```bash
  cd day1/frontend && npm run lint && npm test && npm run build
  ```
- **Measured accuracy evaluation (detection + live `qwen2.5:1.5b` triage + evidence citations):**
  ```powershell
  .\day1\backend\.venv\Scripts\python.exe day1/scripts/evaluate_accuracy.py
  ```

## Measured Accuracy Summary (20,000-Event Dataset, `seed=42`, `qwen2.5:1.5b`)

| Layer | TP | FP | FN | Precision | Recall | F1 | Accuracy |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Detection Rules (Incident-Level, N=3 malicious + 3 benign lookalikes) | 3 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| Detection Rules (20,000-Event Level) | 14 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 | TN=19986/20000 |
| LLM Triage Agent (`qwen2.5:1.5b`) | 3 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |
| Evidence Citation Correctness | 3 | 0 | 0 | — | — | — | 1.0000 |

*Limitation:* Only 3 planted malicious incidents and 3 benign lookalike scenarios exist in the synthetic benchmark; real-world generalization requires larger, non-templated telemetry evaluation.

## Troubleshooting

- **Docker daemon not running:** Start Docker Desktop / Docker daemon before running `setup.ps1` / `setup.sh`.
- **Port conflict on 8000 or 11434:** Update `APP_PORT` or `OLLAMA_PORT` in `.env` (and matching `CORS_ORIGINS`), then run `docker compose up -d`.
- **Account locked (`429`):** Wait 5 minutes (`AUTH_LOCKOUT_MINUTES`) after 5 consecutive failed logins.

## Documentation Index

- [SECURITY.md](SECURITY.md) — Authentication, session revocation, network isolation, and limitations
- [CHANGELOG.md](CHANGELOG.md) — Release history across Days 1–5
- [day1/docs/installation.md](day1/docs/installation.md) — Detailed installation & Docker operations guide
- [day1/docs/testing.md](day1/docs/testing.md) — Test suite & accuracy evaluation instructions
- [day1/docs/ingestion.md](day1/docs/ingestion.md) — Log ingestion & canonical normalization
- [day1/docs/detection.md](day1/docs/detection.md) — Deterministic detection rules `SD-RULE-001`–`003`
