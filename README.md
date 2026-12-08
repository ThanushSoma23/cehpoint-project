# SentinelDesk

**SentinelDesk** is an installable, local-first **Agentic AI Security Operations Center (SOC) Triage Console** designed for small offices and lean IT teams, developed for the **Cehpoint AI Engineering Internship** assessment.

## Problem Statement

Small offices and growing engineering teams generate critical Linux authentication logs and Windows Security events every day, yet enterprise SIEM and SOAR platforms are often too expensive, complex, or cloud-dependent for small environments. Without a lightweight local triage console, multi-step security incidents—such as brute-force logins that eventually succeed, unauthorized administrator account creation, or suspicious PowerShell launches from Office documents—go unnoticed or require slow manual log inspection.

## Main Features

- **Canonical Event Normalization:** Strict Pydantic v2 `CanonicalEvent` schema enforcing UTC timestamps, validated network addresses, unmodified `raw_event` preservation, and ground-truth isolation.
- **Deterministic Synthetic Data & Validation:** Reproducible `20,000`-event dataset generator (`10,000` Linux auth/syslog + `10,000` Windows Security JSONL) with three planted malicious incidents, three benign lookalike scenarios, and separated `ground_truth.json`.
- **Streaming, Idempotent Ingestion & SQLite Persistence:** Incremental batch ingestion into SQLite (`events` table) with deterministic UUIDv5 event IDs and full `raw_event` preservation.
- **Deterministic Detection Rules (`SD-RULE-001`–`003`):**
  - `SD-RULE-001`: SSH brute force followed by successful login
  - `SD-RULE-002`: New Windows account creation followed by local Administrators escalation
  - `SD-RULE-003`: Suspicious PowerShell execution with validated parent process ancestry
- **FastAPI REST API & SOC Operations Terminal UI:** Versioned `/api/v1` endpoints paired with a dark React + TypeScript console featuring a live Dashboard, filterable Alert Queue, split-screen Alert Investigation Workspace with process ancestry and raw log inspection, and System Health view.

## Technology Stack

- **Backend:** Python 3.11.9, FastAPI, Uvicorn, SQLAlchemy, SQLite, Pydantic v2, Pydantic Settings, PyYAML
- **Frontend:** React 19, TypeScript, Vite, Oxlint
- **Testing:** Pytest, HTTPX
- **Containerization (Planned):** Docker Compose (placeholder configuration present; Dockerfiles scheduled for upcoming packaging)

## Day-Wise Development

| Phase | Scope | Report & Code | Status |
| --- | --- | --- | --- |
| **Day 1** | Foundation, canonical schema, 20k synthetic generator, Linux/Windows ingestion, SQLite persistence, `SD-RULE-001`–`003`, `/api/v1` REST API, and SOC Operations Terminal UI | [day1/README.md](day1/README.md) | Completed & Verified |
| **Day 2** | LangGraph SOC triage agent (`qwen2.5:1.5b` via Ollama), four read-only `NullPool`-isolated tools, dynamic `event_id` enum JSON Schema grounding, deterministic post-LLM validation & targeted section repair, `UNTRIAGED` fallback, execution trace APIs, and auditable analyst overrides | [day2/README.md](day2/README.md) | Completed & Verified |
| **Day 3+** | Daily SOC triage reports, Sigma YAML rule loader, and runnable Docker packaging | *Upcoming* | Planned |

## Current Project Status

Day 1 and Day 2 are complete and verified (`90` backend tests passing, frontend `oxlint` and Vite production build passing, and sequential live 3-alert evaluation on local Ollama `qwen2.5:1.5b` achieving `3/3` grounded `TRIAGED` outcomes with `0` fabricated evidence IDs). See [day1/README.md](day1/README.md) for the Day 1 foundation report and [day2/README.md](day2/README.md) for the Day 2 triage agent report, validation architecture, and live test results.
