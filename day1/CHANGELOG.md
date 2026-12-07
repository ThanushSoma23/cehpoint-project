# Changelog

All notable changes to **SentinelDesk** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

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

- Anchored `config.py` `.env` and SQLite paths to the repository root (`BASE_DIR`), resolved relative file-backed SQLite URLs consistently, ensured parent directory creation, and enabled `PRAGMA foreign_keys=ON` for SQLite in `database.py`.
- Bounded `backend/requirements.txt` package versions, updated `frontend/index.html` title to `SentinelDesk`, enabled TypeScript `strict` mode, clarified `docker-compose.yml` placeholder status, and fixed root-anchored `/models/` in `.gitignore`.

## [0.1.0] - 2026-12-04

### Added

- Initial repository layout for `backend/`, `frontend/`, `generator/`, `data/`, `reports/`, `scripts/`, and `docs/`.
- Python 3.11 backend foundation (`app/main.py`, `app/config.py`, `app/database.py`, package modules, and `requirements.txt`).
- React + TypeScript + Vite frontend scaffold in `frontend/`.
- Root configuration and documentation: `.gitignore`, `.env.example`, `README.md`, `CHANGELOG.md`, `docker-compose.yml`, and `LICENSE`.
