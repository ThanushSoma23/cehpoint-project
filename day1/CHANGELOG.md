# Changelog

All notable changes to **SentinelDesk** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-10

### Added

- **Day 4 Packaging, Security & Testing:** See repository-root [CHANGELOG.md](../CHANGELOG.md) and [SECURITY.md](../SECURITY.md) for complete details on PostgreSQL Docker Compose packaging, `setup.ps1`/`setup.sh` installers, idempotent `app.ingestion.load_sample`, Argon2id + JWT session authentication, 25 new security/coverage pytest tests (`122` total passing), and `scripts/evaluate_accuracy.py`.

## [Unreleased]

### Added

- **Day 2 SOC Triage Agent & Persistence:**
  - SQLAlchemy ORM models (`backend/app/models/case.py`, `agent_run.py`, `audit_log.py`, `source.py`) for `sources`, `cases`, `agent_runs`, `agent_tool_calls`, and `audit_logs`.
  - Four read-only investigation tools (`backend/app/agent/tools/`): `search_logs`, `check_ip_reputation`, `get_process_tree`, and `search_past_cases` with strict Pydantic input validation, `NullPool` SQLite `PRAGMA query_only=ON` isolation, ~5s execution timeouts, canonical duplicate tool-call prevention, and hard 6-call limit enforcement.
  - LangGraph investigation workflow (`backend/app/agent/graph.py`), local Ollama REST client (`backend/app/agent/ollama_client.py`) with dynamic per-investigation `event_id` JSON Schema `enum` constraints (`build_ollama_response_schema(allowed_event_ids)`), deterministic post-LLM evidence & near-duplicate consistency validator (`backend/app/agent/evidence_validator.py`), targeted `SectionCorrectionPayload` 1-attempt correction node (`correct_sections`) preserving verified `confirmed_evidence`, telemetry-claim alignment checks, and fail-safe `UNTRIAGED` fallback.
  - Investigation, case, execution trace, and auditable analyst override APIs (`POST /api/v1/alerts/{alert_id}/investigate`, `GET /api/v1/cases`, `GET /api/v1/cases/{case_id}`, `PATCH /api/v1/cases/{case_id}`, `GET /api/v1/cases/{case_id}/evidence`, `GET /api/v1/agent-runs/{run_id}`, `GET /api/v1/agent-runs/{run_id}/trace`).
  - Additive `AgentTriagePanel` UI (`frontend/src/components/AgentTriagePanel.tsx`) and updated `SystemHealthPage` module readiness.
  - 28 Day 2 automated backend tests across `backend/tests/test_agent_tools.py` and `backend/tests/test_agent_and_api.py` (90 total backend tests passing).

- Versioned `/api/v1` REST endpoints (`backend/app/api/routes/alerts.py`, `backend/app/api/routes/dashboard.py`, `backend/app/api/__init__.py`) with Pydantic response schemas (`backend/app/schemas/alert.py`) wired into `backend/app/main.py`.
- SentinelDesk SOC Analyst Console frontend (`frontend/src/`) with `Dashboard`, `Alerts` queue (search, filters, pagination), `Alert Detail` chronological evidence timeline with raw log inspection, `System Health`, typed API client (`frontend/src/api/client.ts`), and Vite `/api` proxy (`frontend/vite.config.ts`).
- Five backend API integration tests in `backend/tests/test_api.py`.
- `SD-RULE-002` (`NewAdminAccountRule`: Windows 4720 -> 4732 local Administrators escalation) and `SD-RULE-003` (`SuspiciousPowerShellRule`: Windows 4688 process-ancestry + suspicious PowerShell CLI indicators) in `backend/app/detection/rules.py`.
- `--admin-window-minutes` CLI option in `backend/app/detection/cli.py`, expanded six-scenario ground-truth evaluation in `scripts/evaluate_detection.py`, and 17 new unit/cross-rule tests in `backend/tests/test_detection_rules_002_003.py`.
- SQLAlchemy `Alert` ORM model (`backend/app/models/alert.py`) exported via `backend/app/models/__init__.py` for idempotent alert persistence with `evidence_event_ids`.
- Deterministic detection engine (`backend/app/detection/engine.py`), rule exceptions (`backend/app/detection/exceptions.py`), CLI runner (`backend/app/detection/cli.py`), and `SD-RULE-001` (`SshBruteForceSuccessRule` in `backend/app/detection/rules.py`).
- Separate ground-truth evaluation script (`scripts/evaluate_detection.py`) and 14 detection tests (`backend/tests/test_detection_rule_001.py`), plus documentation in `docs/detection.md`.
- SQLAlchemy `Event` ORM model and `UTCDateTime` UTC-enforcing type decorator (`backend/app/models/event.py`), exported via `backend/app/models/__init__.py` and wired into `init_db()` (`backend/app/database.py`).
- Self-contained production parsers for Linux auth/syslog (`backend/app/ingestion/linux_parser.py`) and Windows Security JSONL (`backend/app/ingestion/windows_parser.py`, supporting both decimal and hexadecimal PIDs while preserving raw values).
- Streaming, batch-oriented, duplicate-safe `IngestionService` and `ingest_sample_dataset()` (`backend/app/ingestion/service.py`) plus CLI runner (`backend/app/ingestion/cli.py`).
- Twelve ingestion, persistence, rollback, idempotency, and full-dataset automated tests (`backend/tests/test_ingestion.py`).
- Ingestion and persistence documentation (`docs/ingestion.md`).
- Canonical normalized security event schema (`backend/app/schemas/event.py`) with `CanonicalEvent`, `SourceType`, `EventCategory`, `EventSeverity`, strict UTC timestamp enforcement, IP validation, and ground-truth leakage guards.
- Deterministic synthetic dataset generator (`generator/generate.py`, `generator/linux_events.py`, `generator/windows_events.py`, `generator/constants.py`) producing 10,000 Linux auth/syslog events (`data/generated/linux_auth.log`), 10,000 Windows Security JSONL events (`data/generated/windows_security.jsonl`), and separated evaluation labels (`data/generated/ground_truth.json`).
- Three planted malicious incident scenarios (`INC-001`, `INC-002`, `INC-003`) and three benign lookalike scenarios (`BENIGN-001`, `BENIGN-002`, `BENIGN-003`).
- Dataset validation CLI (`generator/validate.py`) and automated tests (`backend/tests/test_foundation.py`, `backend/tests/test_event_schema_and_generator.py`).
- Detailed generator, schema, and validation documentation in `generator/README.md`.

### Changed

- Configured SQLite `PRAGMA busy_timeout=5000` and `WAL` mode in `backend/app/database.py`, isolated read-only tool execution via `NullPool` to prevent `QueuePool` poisoning, added per-alert investigation serialization and case upsert semantics, introduced content-token Jaccard near-duplicate detection (`>= 0.75`) plus telemetry-claim alignment validation in `backend/app/agent/evidence_validator.py`, and tightened SOC triage prompts in `backend/app/agent/prompts.py`.
- Anchored `config.py` `.env` and SQLite paths to the repository root (`BASE_DIR`), resolved relative file-backed SQLite URLs consistently, ensured parent directory creation, and enabled `PRAGMA foreign_keys=ON` for SQLite in `database.py`.
- Bounded `backend/requirements.txt` package versions, updated `frontend/index.html` title to `SentinelDesk`, enabled TypeScript `strict` mode, clarified `docker-compose.yml` placeholder status, and fixed root-anchored `/models/` in `.gitignore`.

## [0.1.0] - 2026-12-04

### Added

- Initial repository layout for `backend/`, `frontend/`, `generator/`, `data/`, `reports/`, `scripts/`, and `docs/`.
- Python 3.11 backend foundation (`app/main.py`, `app/config.py`, `app/database.py`, package modules, and `requirements.txt`).
- React + TypeScript + Vite frontend scaffold in `frontend/`.
- Root configuration and documentation: `.gitignore`, `.env.example`, `README.md`, `CHANGELOG.md`, `docker-compose.yml`, and `LICENSE`.
