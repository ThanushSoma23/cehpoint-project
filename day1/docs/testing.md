# SentinelDesk Testing & Evaluation Guide

## 1. Backend Automated Tests (`pytest`)

All backend unit, integration, parser, detection, agent/tool (mocked Ollama), and authentication/security tests run offline without requiring a running Ollama instance:

```powershell
# From repository root (Windows)
.\day1\backend\.venv\Scripts\python.exe -m pytest day1/backend/tests -v
```

```bash
# Linux / macOS
day1/backend/.venv/bin/python -m pytest day1/backend/tests -v
```

Test suites:
- `test_foundation.py` — Settings, database engine resolution, health endpoint
- `test_event_schema_and_generator.py` — Canonical schema, deterministic 20k generator, ground-truth isolation
- `test_ingestion.py` — Linux/Windows parsers, batch persistence, duplicate idempotency
- `test_detection_rule_001.py` & `test_detection_rules_002_003.py` — Detection rules `SD-RULE-001`..`003`, false-positive exclusions
- `test_api.py` — `/api/v1/alerts`, `/evidence`, `/dashboard/stats`, `/health`
- `test_agent_tools.py` — `search_logs`, `check_ip_reputation`, `get_process_tree`, `search_past_cases`, read-only `NullPool`, call limits, timeouts
- `test_agent_and_api.py` — LangGraph triage agent, dynamic `event_id` enum grounding, section repair, `UNTRIAGED` fallback, concurrency
- `test_day3_cases.py` & `test_day3_reports.py` — Case lifecycle, overrides, closure/reopen, timeline, HTML/PDF daily reports
- `test_day4_security_and_coverage.py` — Parser edge cases, rule boundaries, auth/session revocation, lockout, actor-spoofing prevention, idempotent sample loader

## 2. Frontend Lint, Unit Tests & Production Build

From `day1/frontend/`:

```bash
npm run lint
npm test
npm run build
```

## 3. Measured Triage Accuracy Evaluation

Evaluate detection rules, LLM triage classification (`qwen2.5:1.5b`), and evidence citation accuracy against independent ground truth (`day1/data/generated/ground_truth.json`):

```powershell
.\day1\backend\.venv\Scripts\python.exe day1/scripts/evaluate_accuracy.py
```

Outputs:
- `day1/reports/accuracy_evaluation.md`
- `day1/reports/accuracy_evaluation.json`

Detection-only quick evaluation:
```powershell
.\day1\backend\.venv\Scripts\python.exe day1/scripts/evaluate_detection.py
```
