# Day 2 Changelog & Implementation Notes

Detailed summary of Day 2 additions, reliability audit fixes, and triage accuracy improvements integrated into SentinelDesk (`day1/backend/` and `day1/frontend/`).

## Added

- **LangGraph Agent & Local Ollama Client (`day1/backend/app/agent/`):**
  - Implemented `SocTriageAgent` state graph (`graph.py`) with `reason_step`, `execute_tool`, `validate_final`, `correct_sections`, and `fallback_untriaged`.
  - Implemented `OllamaClient` (`ollama_client.py`) using strict JSON Schema `format` outputs and resilience classification (`model_unavailable`, `timeout`, `invalid_output`).
  - Added dynamic per-investigation `event_id` `enum` schema construction (`build_ollama_response_schema(allowed_event_ids)`) and targeted section-repair schema generation (`build_section_correction_schema`) in `day1/backend/app/agent/schemas.py`.
- **Four Read-Only Investigation Tools (`day1/backend/app/agent/tools/`):**
  - `search_logs`, `check_ip_reputation`, `get_process_tree`, and `search_past_cases` with strict Pydantic v2 `extra="forbid"` schemas, `NullPool` SQLite `PRAGMA query_only=ON` isolation, ~5s execution timeouts, canonical deduplication keys, and a hard 6-call ceiling.
- **Deterministic Evidence & Narrative Validator (`day1/backend/app/agent/evidence_validator.py`):**
  - Enforces every cited `event_id` exists in SQLite and belongs to retrieved/alert context (`allowed_event_ids`).
  - Rejects unsupported `false_positive` classifications on corroborated high-risk telemetry unless benign authorization is observed.
  - Detects identical or high-Jaccard (`>= 0.75`) near-duplicate phrasing across `summary`, `confirmed_evidence`, `inferences`, `unknowns`, and `recommendations`.
  - Validates telemetry-claim alignment (preventing cross-rule claims such as mentioning `Administrators` on SSH alerts).
- **Persistence, Trace & Override APIs (`day1/backend/app/`):**
  - Added SQLAlchemy models for `Case`, `AgentRun`, `AgentToolCall`, `AuditLog`, and `Source`.
  - Added `POST /api/v1/alerts/{alert_id}/investigate`, `/investigate/async`, `/cases`, `/cases/{case_id}`, `PATCH /api/v1/cases/{case_id}` (auditable override preserving original evidence & traces), `/cases/{case_id}/evidence`, `/agent-runs/{run_id}`, and `/agent-runs/{run_id}/trace`.
- **Frontend Triage Workspace (`day1/frontend/src/components/AgentTriagePanel.tsx`):**
  - Added interactive AI investigation trigger, structured evidence/finding display, execution trace inspector, and analyst override form.
- **Regression Tests (`day1/backend/tests/`):**
  - Added 28 Day 2 backend tests in `test_agent_tools.py` and `test_agent_and_api.py` covering tool safety, validation, fallbacks, targeted section correction, sequential execution, and analyst overrides.

## Reliability & Accuracy Hardening Applied

- **Targeted Section Repair (`SectionCorrectionPayload`):** Replaced full-schema correction retries (which caused `qwen2.5:1.5b` at `temperature=0.0` to copy previous JSON verbatim) with a focused 2-message repair prompt at `temperature=0.2` returning ONLY invalid sections while preserving verified `confirmed_evidence` unchanged.
- **SQLite Concurrency Safety:** Enabled `WAL` mode and `PRAGMA busy_timeout=5000` in `database.py`, separated read-only tool queries onto `NullPool`, and added per-alert investigation locks + case upsert semantics.
- **Cross-Rule Prompt Isolation:** Refactored `prompts.py` to remove rule-specific sample templates that leaked into unrelated alerts and explicitly injected `ALLOWED_EVENT_IDS` into user context.
