# SentinelDesk — Day 1 Implementation Report

**SentinelDesk** is a local-first Security Operations Center (SOC) triage console built for the **Cehpoint AI Engineering Internship** assessment. This directory (`day1/`) contains the complete, verified Day 1 implementation.

---

## 1. Day 1 Overview

Day 1 establishes the end-to-end deterministic security pipeline and analyst console—from synthetic telemetry generation and normalized ingestion into SQLite to multi-event correlation rules, REST APIs, and a responsive SOC Operations Terminal UI.

---

## 2. Features Implemented

- **Canonical Event Schema (`backend/app/schemas/event.py`):** Pydantic v2 `CanonicalEvent` schema enforcing timezone-aware UTC timestamps, validated IP addresses, preserved unmodified `raw_event`, and explicit rejection of any leaked ground-truth fields.
- **Deterministic Synthetic Event Generator & Validator (`generator/`):** Produces `20,000` events (`10,000` Linux `auth.log` + `10,000` Windows Security JSONL) with `seed=42`, three planted malicious incidents, three benign lookalike scenarios, and separated `ground_truth.json`.
- **Streaming Idempotent Ingestion (`backend/app/ingestion/`):** Self-contained Linux and Windows parsers, batch SQLite inserts, duplicate-safe UUIDv5 `event_id` deduplication, hexadecimal/decimal Windows PID normalization, and structured error reporting.
- **SQLite Persistence (`backend/app/models/`):** Indexed `events` and `alerts` tables with `UTCDateTime` enforcement and `PRAGMA foreign_keys=ON`.
- **Deterministic Detection Engine (`backend/app/detection/`):** Evaluates persisted events cleanly without touching `ground_truth.json`, validating every `evidence_event_id` against SQLite and persisting idempotent alerts for `SD-RULE-001`, `SD-RULE-002`, and `SD-RULE-003`.
- **Versioned REST API (`backend/app/api/routes/`):** `/api/v1/alerts`, `/api/v1/alerts/{alert_id}`, `/api/v1/alerts/{alert_id}/evidence`, `/api/v1/dashboard/stats`, and `/api/v1/health`.
- **SOC Operations Terminal Frontend (`frontend/`):** React + TypeScript + Vite console with a dark operational theme (`#080C0B` / `#00E676`), Dashboard KPIs and breakdowns, filterable Alert Queue, split-screen Alert Investigation Workspace with process ancestry visualization and expandable raw evidence, and System Health status.

---

## 3. Architecture and Technology Stack

- **Backend:** Python `3.11.9`, FastAPI `0.128.8`, Uvicorn `0.55.0`, SQLAlchemy `2.1.9`, SQLite, Pydantic `2.14.4`, Pydantic Settings `2.16.4`, PyYAML `6.0.4`
- **Frontend:** React `19.3.1`, TypeScript `7.0.2`, Vite `8.4.1`, Oxlint `1.96.0`
- **Testing:** Pytest `9.2.0`, HTTPX `0.29.0`

```text
day1/
├── backend/
│   ├── app/
│   │   ├── api/routes/         # FastAPI /api/v1/alerts & /dashboard endpoints
│   │   ├── detection/          # DetectionEngine, SD-RULE-001..003, CLI
│   │   ├── ingestion/          # Linux & Windows parsers, IngestionService, CLI
│   │   ├── models/             # SQLAlchemy Event & Alert ORM models
│   │   ├── schemas/            # CanonicalEvent & API response Pydantic schemas
│   │   ├── config.py           # Repo-root path resolution & Settings
│   │   ├── database.py         # SQLAlchemy engine, PRAGMA foreign_keys, init_db
│   │   └── main.py             # FastAPI app & lifespan initialization
│   ├── tests/                  # 62 automated backend tests
│   └── requirements.txt        # Bounded Python 3.11 dependencies
├── frontend/                   # React + TypeScript + Vite SOC Operations Terminal
├── generator/                  # Deterministic 20k-event generator & validator
├── data/                       # Gitignored runtime data & generated logs (.gitkeep preserved)
├── docs/                       # Detailed ingestion & detection documentation
├── reports/                    # Reserved for future daily reports (.gitkeep)
├── scripts/                    # Separate ground-truth evaluation script
├── screenshots/                # Verified UI screenshots
├── .env.example                # Safe portable environment template
├── CHANGELOG.md                # Detailed change log
└── docker-compose.yml          # Syntax-validated placeholder (no Dockerfiles yet)
```

---

## 4. Detection Rules and Logic

All rules operate exclusively on persisted `Event` rows in SQLite and never access `ground_truth.json`:

1. **`SD-RULE-001` — SSH Brute Force Followed by Successful Login (`high`)**
   - Filters to Linux `sshd` authentication events (`login_failure`, `invalid_user_login_failure`, `login_success`) grouped by `(hostname, username, source_ip)`.
   - Triggers when at least `5` failed attempts occur within a rolling `10`-minute window immediately preceding a `login_success`.
2. **`SD-RULE-002` — New Account Added to Local Administrators (`high`)**
   - Correlates Windows Event ID `4720` (`user_created`) followed by Event ID `4732` (`group_member_added`) on the same `hostname` for the same target account (distinguishing target account from `subject_user_name` actor) within `10` minutes, specifically when the target group is `Administrators`.
   - Excludes benign onboarding (such as `Remote Desktop Users`).
3. **`SD-RULE-003` — Suspicious PowerShell Execution (`high`)**
   - Evaluates Windows Event ID `4688` (`process_created`) per `hostname`, checking for `powershell.exe` / `pwsh.exe` with suspicious command-line flags (`-EncodedCommand`/`-enc`, `-WindowStyle Hidden`, `-ExecutionPolicy Bypass`, or download/eval cradles) **and** a chronologically valid persisted parent ancestry chain (`parent.timestamp <= child.timestamp`) containing a suspicious parent (e.g., `WINWORD.EXE`, `excel.exe`, `wscript.exe`).
   - Preserves the full process chain (`explorer.exe → WINWORD.EXE → powershell.exe`) as evidence and excludes ordinary commands such as `Get-Service -Name wuauserv`.

---

## 5. Synthetic Dataset Details

- **Default seed:** `42` (`--seed` CLI argument supported; byte-for-byte deterministic).
- **Volume:** `20,000` events total — `10,000` Linux (`data/generated/linux_auth.log`) and `10,000` Windows (`data/generated/windows_security.jsonl`).
- **Planted malicious scenarios:**
  - `INC-001` (`SD-RULE-001`): 8 SSH failures + 1 success for `ops_admin` from `192.168.100.44` on `bastion-01` (`9` events).
  - `INC-002` (`SD-RULE-002`): `temp_maint01` created (`4720`) by `svc_deploy` on `WIN-DC-01` and added to `Administrators` (`4732`) (`2` events).
  - `INC-003` (`SD-RULE-003`): `explorer.exe` → `WINWORD.EXE` → encoded hidden `powershell.exe` on `WS-FIN-014` (`3` events).
- **Planted benign lookalikes:** `BENIGN-001` (4 failed SSH attempts without success), `BENIGN-002` (account added to `Remote Desktop Users`), and `BENIGN-003` (ordinary `Get-Service` PowerShell from `WindowsTerminal.exe`).
- **Git safety & ground-truth separation:** Multi-megabyte generated logs (`~5.86 MB`) and `sentineldesk.db` (`~24.9 MB`) are excluded via `.gitignore` and reproduced locally with `generator/generate.py`. `ground_truth.json` is kept strictly separate from ingestion and detection.

---

## 6. How to Install and Run

### Prerequisites

- **Python:** `3.11.x`
- **Node.js:** `20+` (verified with `v24.17.0` and `npm 12.0.2`)

### Backend Setup, Dataset Generation, Ingestion & Detection

From `day1/`:

```powershell
# 1. Create Python 3.11 virtual environment and install dependencies
cd backend
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
cd ..

# 2. Generate and validate the 20,000-event synthetic dataset
.\backend\.venv\Scripts\python.exe -m generator.generate --seed 42 --output-dir data/generated
.\backend\.venv\Scripts\python.exe -m generator.validate --data-dir data/generated

# 3. Ingest Linux and Windows logs into SQLite (data/sentineldesk.db)
cd backend
.\.venv\Scripts\python.exe -m app.ingestion.cli --sample-dataset

# 4. Run deterministic detection rules (SD-RULE-001, SD-RULE-002, SD-RULE-003)
.\.venv\Scripts\python.exe -m app.detection.cli

# 5. Start the FastAPI server
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Optionally evaluate detection output against `ground_truth.json` from `day1/`:

```powershell
.\backend\.venv\Scripts\python.exe scripts/evaluate_detection.py
```

### Frontend Setup & Run

In a second terminal from `day1/frontend/`:

```powershell
npm install
npm run dev -- --host 127.0.0.1 --port 5173
```

Open `http://127.0.0.1:5173/` in your browser. Vite proxies `/api` and `/health` requests to `http://127.0.0.1:8000` (configurable via `VITE_API_BASE_URL`).

> **Docker Note:** `docker-compose.yml` has been syntax-validated (`docker compose config --quiet`), **but full Docker startup has not been tested** because service `Dockerfile`s are not implemented yet.

---

## 7. API Endpoints

| Method & Path | Description |
| --- | --- |
| `GET /health` | Basic FastAPI service health check |
| `GET /api/v1/health` | API and live SQLite connectivity check (`SELECT 1`) |
| `GET /api/v1/dashboard/stats` | Database-backed counts (`total_events`, `total_alerts`, status counts, severity and rule breakdowns) |
| `GET /api/v1/alerts` | Paginated alert queue sorted newest first with `severity`, `status`, `rule_id`, `hostname`, `username`, and `search` |
| `GET /api/v1/alerts/{alert_id}` | Full alert metadata, `evidence_event_ids`, and `rule_metadata` (`404` for unknown IDs) |
| `GET /api/v1/alerts/{alert_id}/evidence` | Chronological persisted events referenced by the alert (`raw_event`, `source_file`, `source_line_number`, `additional_fields`) |

---

## 8. Running Tests and Checks

From `day1/backend/`:

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

From `day1/frontend/`:

```powershell
npm run lint
npm run build
```

---

## 9. Verification & Test Results

- **Synthetic dataset:** `20,000` generated events (`10,000` Linux and `10,000` Windows) verified by `generator.validate` (`deterministic=True`).
- **Detection evaluation (`scripts/evaluate_detection.py`):**
  - `3` planted malicious scenarios (`INC-001`, `INC-002`, `INC-003`) detected (`SD-RULE-001`: 1, `SD-RULE-002`: 1, `SD-RULE-003`: 1).
  - `3` benign lookalike scenarios (`BENIGN-001`, `BENIGN-002`, `BENIGN-003`) excluded (`0` false positives).
  - `14` evidence event references (`9 + 2 + 3`) resolved cleanly in SQLite.
- **Backend test suite (`pytest -v`):** `62` backend tests passed, `0` failed.
- **Frontend checks:** `npm run lint` (`oxlint`) passed (`0` warnings, `0` errors); `npm run build` (`tsc -b && vite build`) passed.
- **Browser smoke tests:** Verified live across `1920×1080`, `1440×900`, `1366×768`, `768×1024`, and `390×844` viewports—covering Dashboard, Alerts Queue search/filters/clear, all three Alert Detail pages (`9`, `2`, `3` evidence events), `Expand All` / `Collapse All` raw evidence, System Health, backend-stop error states (`HTTP 502` + `Retry`), and backend-restart `Retry` recovery with `0` uncaught browser errors.

---

## 10. Current Limitations and Unfinished Features

- **Day 2+ modules not yet implemented:** LangGraph investigation agent, four read-only investigation tools, analyst case management status mutations, daily reports, Sigma YAML rule loader, and `Detection Rules` / `Event Search` UI pages.
- **Docker packaging:** `docker-compose.yml` is currently a placeholder without `Dockerfile`s; full Docker installation/startup has not been run.
- **Detection scaling:** `DetectionEngine.run()` evaluates persisted events in memory; larger multi-hundred-thousand-event deployments will benefit from SQL pre-filtering.

---

## 11. Screenshots

### Dashboard (`1920×1080`)
![SentinelDesk Dashboard](screenshots/dashboard-desktop.png)

### Alerts Queue (`1440×900`)
![SentinelDesk Alerts Queue](screenshots/alerts-queue.png)

### Alert Detail & Evidence Timeline (`SD-RULE-003`, `1440×900`)
![SentinelDesk Alert Detail and Process Ancestry](screenshots/alert-detail-evidence.png)

### System Health (`1440×900`)
![SentinelDesk System Health](screenshots/system-health.png)

### Mobile Views (`390×844`)
| Mobile Dashboard | Mobile Alert Detail |
| --- | --- |
| ![Mobile Dashboard](screenshots/dashboard-mobile.png) | ![Mobile Alert Detail](screenshots/alert-detail-mobile.png) |
