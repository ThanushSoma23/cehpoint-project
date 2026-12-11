# SentinelDesk — Day 4 Test & Verification Report

**Report Date (UTC):** `2026-12-11`  
**Verified Environment:** Windows 11 (`win32`), Python `3.11.9`, Node.js / Vite `v8.4.1`, Docker Desktop (`Compose v2`), native Windows Ollama (`qwen2.5:1.5b`)

---

## 1. Automated Backend Tests (`pytest`)

- **Command:** `.\day1\backend\.venv\Scripts\python.exe -m pytest day1/backend/tests -v`
- **Result:** **`124 passed`, `0 failed`, `0 skipped` (`1` Starlette `BlockingPortal` deprecation warning) in `61.43s`**
- **LLM / Network Dependency:** Offline (uses mocked `OllamaClient` / `httpx` transport; zero external calls).

| Test Suite File | Test Cases | Status | Coverage Scope |
| --- | --- | --- | --- |
| `test_agent_and_api.py` | `21` | `PASSED` | LangGraph triage runs, tool/execution traces, fallback to `UNTRIAGED`, fabricated/unretrieved `event_id` rejection, unsupported `false_positive` rejection, targeted section correction |
| `test_agent_tools.py` | `7` | `PASSED` | `search_logs`, `check_ip_reputation`, `get_process_tree`, `search_past_cases`, strict input validation, SQLite/PostgreSQL read-only isolation, 5s timeout & 6-call limit |
| `test_api.py` | `5` | `PASSED` | Alert queue pagination/filtering/search/sorting, detail & evidence integrity, dashboard counts, `/api/v1/health` |
| `test_day3_cases.py` | `5` | `PASSED` | Case creation/alert linking/duplicate prevention, status transitions, accept/override, comments, closure/reopen history, SQLite Day 2 -> Day 3 migration |
| `test_day3_reports.py` | `2` | `PASSED` | Daily JSON, HTML, and PDF report generation and date validation |
| `test_day4_security_and_coverage.py` | `27` | `PASSED` | Linux/Windows parser edge cases & raw line preservation, rule boundary/idempotent ID/false-positive regressions, unknown IP & empty case tools, agent fallbacks, Argon2id login/logout/revocation/lockout, actor spoofing prevention, fail-closed `AUTH_SECRET_KEY`, idempotent `load_sample`, and `reset-password` CLI (`3` tests for reset, missing user, mismatch, lockout reset & audit log) |
| `test_detection_rule_001.py` | `14` | `PASSED` | `SD-RULE-001` SSH brute-force + success correlation, rolling window, entity isolation, idempotency |
| `test_detection_rules_002_003.py` | `16` | `PASSED` | `SD-RULE-002` (4720 -> 4732 Administrators) and `SD-RULE-003` (4688 ancestry chains) positive/negative/boundary tests |
| `test_event_schema_and_generator.py` | `8` | `PASSED` | Canonical `Event` schema, `20,000`-event generator determinism, zero ground-truth leakage |
| `test_foundation.py` | `7` | `PASSED` | Health check, settings validation, SQLite/Postgres URL resolution, DB session lifecycle |
| `test_ingestion.py` | `12` | `PASSED` | Linux auth & Windows Security parsing (4624/4625/4688/4720/4732), malformed input isolation, idempotency, raw evidence & line references |

---

## 2. Frontend Lint, Unit Tests & Production Build

Executed inside `day1/frontend/`:

| Check | Command | Observed Result |
| --- | --- | --- |
| **Lint** | `npm run lint` (`oxlint`) | **`0` warnings, `0` errors** (`29` files, `116` rules in `182ms`) |
| **Unit Tests** | `npm test` (`node --test tests/day3_frontend.test.ts`) | **`3` passed, `0` failed** (`buildUrl`, `getDailyReportDownloadUrl`, `format` helpers; `430ms`) |
| **Production Build** | `npm run build` (`tsc -b && vite build`) | **Passed** in `432ms` (`41` modules -> `dist/index.html`, `dist/assets/*.css`, `dist/assets/*.js`) |

---

## 3. Infrastructure, Configuration & Script Syntax Checks

| Check | Command | Observed Result |
| --- | --- | --- |
| **Docker Compose Validation** | `docker compose config --quiet` | **Passed** (exit `0`) |
| **Windows Setup Script AST** | `[System.Management.Automation.Language.Parser]::ParseFile("setup.ps1", ...)` | **Passed** (`0` parse errors) |
| **Linux/macOS Setup Script Syntax** | `bash -n setup.sh` (Git Bash) | **Passed** (exit `0`) |
| **Release ZIP Audit** | Python `zipfile` verification of `day4/release/sentineldesk-v1.0.0-day4.zip` | **Passed** (`190` files, `0` `.env`, secret, `.venv`, `node_modules`, `__pycache__`, `.db`, or `.git` files inside archive) |

---

## 4. Measured Accuracy & Live Ollama Evaluation

- **Command:** `.\day1\backend\.venv\Scripts\python.exe day1/scripts/evaluate_accuracy.py --ollama-url http://127.0.0.1:11434`
- **Result:** **Completed in `3m20s` against live native Windows Ollama (`qwen2.5:1.5b`)**
  - Detection Rules (Incident-Level, `N=3` + `3` benign controls): `TP=3, FP=0, FN=0` (`Precision=1.0000, Recall=1.0000, F1=1.0000`)
  - Detection Rules (`20,000`-Event Level): `TP=14, FP=0, FN=0, TN=19986`
  - Live LLM Triage Agent (`qwen2.5:1.5b`): `TP=3, FP=0, FN=0` (`Precision=1.0000, Recall=1.0000, F1=1.0000`, all `suspicious`, `high`, `0.85`)
  - Evidence Citation Correctness: `3 / 3` (`1.0000`, all `confirmed_evidence` UUIDs verified against DB & ground truth)
- Full breakdown: [ACCURACY_REPORT.md](ACCURACY_REPORT.md) and [`evidence/accuracy_evaluation.json`](evidence/accuracy_evaluation.json).

---

## 5. Isolated Clean-Installation Validation (`sentineldesk_eval_clean`)

Tested on the Windows host by extracting `day4/release/sentineldesk-v1.0.0-day4.zip` to an isolated temp directory and running `.\setup.ps1 -NonInteractive` under isolated Compose project `sentineldesk_eval_clean` (preserving existing development containers and volumes):

| Step | Observed Status | Details |
| --- | --- | --- |
| **Archive extraction & audit** | `PASSED` | Extracted `190` clean release files with zero `.env`, dev caches, or SQLite DBs |
| **Step 1–3 (`setup.ps1`)** | `PASSED` | Checked disk space (`25.12 GB`), created `.env` from `.env.example`, generated CSPRNG `POSTGRES_PASSWORD` & `AUTH_SECRET_KEY`, detected native Ollama (`http://host.docker.internal:11434`), auto-selected free `APP_PORT=8002` (avoiding busy `8000`/`8001`) |
| **Step 4–6 (`db` + `app` + model)** | `PASSED` | Built non-root `app` image, started PostgreSQL 16 (`sentineldesk_eval_clean-db` healthy) & `sentineldesk_eval_clean-app` (healthy), confirmed `qwen2.5:1.5b` available |
| **Step 7–10 (sample load, analyst & health)** | `PASSED` | `load_sample` generated & ingested `20,000` events (`10,000` Linux + `10,000` Windows, `0` errors), detected `3` alerts, linked `3` `OPEN` cases; provisioned `soc_analyst` with one-time password; `/api/v1/health` returned `{"status":"ok","database":"connected"}` |
| **HTTP Auth & API Protection E2E** | `PASSED` | Unauthenticated `/api/v1/alerts` returned `401`; login set `HttpOnly` cookie session; `/api/v1/auth/me` returned `soc_analyst`; `/api/v1/dashboard/stats` confirmed `20,000` events & `3` alerts; `POST /api/v1/auth/logout` revoked session (`401` afterward) |
| **Live Triage, Evidence & Trace E2E** | `PASSED` | Executed live `qwen2.5:1.5b` triage on `SD-RULE-003` -> `TRIAGED` (`suspicious`, confidence `0.85`), `3` `confirmed_evidence` UUIDs verified against `/api/v1/cases/{id}/evidence`, execution trace retrieved (`/api/v1/agent-runs/{run_id}/trace`, `tool_calls_used=1`), analyst `accept_ai` bound actor to `soc_analyst` (ignoring spoofed actor), timeline showed `8` entries |

---

## 6. Cross-Platform Coverage Matrix

| Platform | Verification Status | Notes |
| --- | --- | --- |
| **Windows 11 + Docker Desktop + Native Windows Ollama** | **Tested & Verified** | Backend `pytest` (`124`), frontend lint/test/build, live `qwen2.5:1.5b` `evaluate_accuracy.py`, Compose startup & healthchecks |
| **Linux (Ubuntu/Debian/Fedora + `setup.sh`)** | **Not executed on physical Linux host** | `setup.sh` syntax (`bash -n`), `docker-compose.yml` (`host-gateway`), and `.env.example` portable `http://ollama:11434` defaults verified on Windows |
| **macOS (Docker Desktop + `setup.sh`)** | **Not executed on physical macOS host** | `setup.sh` `Darwin` Metal Ollama detection implemented by design; untested on macOS hardware |

---

## 7. Day 5 Post-Release Quality Audit Addendum (`2026-12-11`)

The sections above preserve the verified Day 4 release (`v1.0.0-day4`) test baseline (`124` backend tests, `day4/release/sentineldesk-v1.0.0-day4.zip`). Subsequent Day 5 quality assurance (`v1.1.0-day5`, see [`../day5/README.md`](../day5/README.md)) verified:

- **Backend `pytest` (Post-Day-5 Fixes):** **`125 passed`**, `0 failed`, `0 skipped` (added `test_failed_triage_on_open_case_transitions_to_untriaged` in `test_day4_security_and_coverage.py`).
- **Frontend (Post-Day-5 UI Polish):** `oxlint` (`0` warnings/errors), `node --test` (`3` passed), and `vite build` (`41` modules) all passed.
- **Live 3-Incident Native Ollama Triage (`qwen2.5:1.5b`):** All three sample alerts (`SD-RULE-001` in `62.90s`, `SD-RULE-002` in `43.91s`, `SD-RULE-003` in `44.80s`) completed with `suspicious` / `high` / `0.85` verdicts, verified DB evidence UUIDs, and persisted execution traces.
- **`OPEN` -> `UNTRIAGED` Failure Handling Fix:** Verified live against isolated PostgreSQL + Docker Compose on both `0.2s` timeout and nonexistent-model `404`, followed by clean recovery to `TRIAGED`.
- **New Event Ingestion E2E:** Verified CLI ingestion of 7 new ISO8601-UTC Linux SSH events (`app-gw-09`), detection (`4` alerts total), live `qwen2.5:1.5b` triage, and actor-bound analyst override/audit timeline.
