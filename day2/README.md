# SentinelDesk — Day 2 Implementation: Evidence-Grounded AI SOC Triage Agent

This directory (`day2/`) documents and indexes the **Day 2 Agentic SOC Triage** extension for **SentinelDesk**. In accordance with project structure guidelines, shared FastAPI, SQLAlchemy, LangGraph, and React/Vite runtime modules remain integrated inside `day1/backend/` and `day1/frontend/` so the full application builds, tests, and executes seamlessly without duplicating application source files.

---

## 1. Day 2 Objectives

- Implement a **local-first, evidence-grounded AI SOC triage agent** powered by **LangGraph** and local **Ollama (`qwen2.5:1.5b` Q4_K_M)**.
- Expose **four read-only SQLite investigation tools** (`search_logs`, `check_ip_reputation`, `get_process_tree`, `search_past_cases`) with strict Pydantic v2 input schemas, read-only `NullPool` connection isolation, ~5-second timeouts, canonical duplicate suppression, and a hard **6-tool-call** cap.
- Enforce **strict structured outputs** via Ollama JSON Schema `format` constraints, dynamic `event_id` enum grounding, and deterministic post-LLM validation so fabricated evidence IDs, unsupported `false_positive` conclusions, or copy-pasted analysis sections never pass silently.
- Implement a **bounded 1-attempt targeted correction mechanism** (`correct_sections` / `SectionCorrectionPayload`) and fail-safe **`UNTRIAGED` fallback** preserving original alert evidence IDs.
- Persist full **execution traces** (`agent_runs`, `agent_tool_calls`, `audit_logs`) and provide **auditable analyst overrides** (`PATCH /api/v1/cases/{case_id}`) alongside an interactive frontend `AgentTriagePanel`.

---

## 2. Architecture & File Organization

### Runtime Implementation Locations (in `day1/`)

To preserve the working Day 1 application and avoid duplicating shared modules, the Day 2 code resides inside `day1/backend/` and `day1/frontend/`:

#### Added Day 2 Backend & Test Modules (`day1/backend/`)
- **LangGraph Agent & Ollama Integration:**
  - `day1/backend/app/agent/graph.py` — `SocTriageAgent` LangGraph workflow (`reason_step`, `execute_tool`, `validate_final`, `correct_sections`, `fallback_untriaged`), per-alert investigation serialization, case upsert logic, and trace persistence.
  - `day1/backend/app/agent/ollama_client.py` — Async Ollama `/api/chat` client enforcing JSON Schema `format` outputs, configurable timeout handling, and fallback error classification (`model_unavailable`, `timeout`, `invalid_output`).
  - `day1/backend/app/agent/prompts.py` — Compact, rule-agnostic SOC triage system prompt and `build_alert_context_prompt()` exposing explicit `ALLOWED_EVENT_IDS`.
  - `day1/backend/app/agent/schemas.py` — Dynamic `build_ollama_response_schema(allowed_event_ids)` (`EvidenceReference.event_id` enum constraint) and `build_section_correction_schema(invalid_sections)`.
  - `day1/backend/app/agent/evidence_validator.py` — Deterministic post-LLM verification against SQLite (`allowed_event_ids`, unsupported `false_positive` rejection, content-token Jaccard `>= 0.75` near-duplicate section detection, and telemetry-claim alignment).
- **Read-Only Investigation Tools:**
  - `day1/backend/app/agent/tools/schemas.py` — Strict Pydantic v2 input schemas (`extra="forbid"`) rejecting invalid IPv4/IPv6 values (such as hostnames passed into `source_ip`) before execution.
  - `day1/backend/app/agent/tools/executor.py` — `ToolExecutor` enforcing `NullPool` SQLite `PRAGMA query_only=ON`, worker-thread timeouts, canonical deduplication, discovered `event_id` tracking, and a hard 6-call ceiling.
  - `day1/backend/app/agent/tools/search_logs.py` — Bounded event/raw-log search scoped by alert, host, IP, user, time window, and terms.
  - `day1/backend/app/agent/tools/reputation.py` — Offline/local reputation feed lookup returning `unknown` when no local intelligence matches (never fabricating threat intelligence).
  - `day1/backend/app/agent/tools/process_tree.py` — Reconstructs persisted parent-child Windows process chains (`4688`) with explicit `event_id` links and never fabricates missing parents.
  - `day1/backend/app/agent/tools/past_cases.py` — Deterministic similarity matching against persisted historical cases (`advisory` context only).
- **ORM Models, API Schemas, Services & Routes:**
  - `day1/backend/app/models/case.py`, `agent_run.py`, `audit_log.py`, `source.py` — SQLite persistence for `cases`, `agent_runs`, `agent_tool_calls`, `audit_logs`, and `sources`.
  - `day1/backend/app/schemas/agent.py`, `day1/backend/app/schemas/investigation.py` — Pydantic v2 schemas including `FinalResultAction`, `FindingItem`, `EvidenceReference`, `SectionCorrectionPayload`, and API DTOs.
  - `day1/backend/app/services/investigation_service.py` — Sync and async background investigation orchestration guaranteeing `agent_runs` never remain stuck in `running`.
  - `day1/backend/app/api/routes/cases.py`, `day1/backend/app/api/routes/agent_runs.py` — Case retrieval, evidence verification, auditable `PATCH /api/v1/cases/{case_id}` override, and full execution trace endpoints.
- **Day 2 Automated Test Suites:**
  - `day1/backend/tests/test_agent_tools.py` — Read-only `PRAGMA query_only=ON`, `NullPool` isolation, timeout behavior, invalid tool argument validation, process tree integrity, and offline IP reputation tests.
  - `day1/backend/tests/test_agent_and_api.py` — LangGraph workflow tests, fabricated/`unretrieved` ID rejection, Ollama unavailable/timeout fallbacks, 6-call cap & duplicate suppression, near-duplicate section rejection, targeted section repair preserving verified `confirmed_evidence`, telemetry-claim checks, sequential API runs, and auditable overrides.

#### Added Day 2 Frontend Components (`day1/frontend/`)
- `day1/frontend/src/components/AgentTriagePanel.tsx` — Displays automated case verdict, severity, confidence, structured `confirmed_evidence` with clickable SQLite event references, `inferences`, `unknowns`, `recommendations`, execution trace viewer, `Investigate with AI` button, and auditable analyst override form.

#### Shared Day 1 Files Updated for Day 2
- `day1/backend/app/config.py`, `day1/backend/app/database.py`, `day1/backend/requirements.txt`, `day1/.env.example` — Added Ollama/agent runtime settings, SQLite `WAL` mode + `PRAGMA busy_timeout=5000`, `NullPool` read-only tool isolation, and LangGraph dependencies.
- `day1/backend/app/models/__init__.py`, `app/schemas/__init__.py`, `app/services/__init__.py`, `app/api/__init__.py`, `app/agent/__init__.py`, `app/agent/tools/__init__.py` — Exported Day 2 models, schemas, services, routes, and tools.
- `day1/backend/app/api/routes/alerts.py` — Added `POST /api/v1/alerts/{alert_id}/investigate` and `POST /api/v1/alerts/{alert_id}/investigate/async` without altering existing Day 1 alert read endpoints.
- `day1/frontend/src/api/client.ts`, `src/types/soc.ts`, `src/pages/AlertDetailPage.tsx`, `src/pages/SystemHealthPage.tsx` — Integrated `AgentTriagePanel`, investigation API calls, typed trace DTOs, and Day 2 readiness checks.
- `day1/CHANGELOG.md` and root `README.md` — Recorded Day 2 changelog entries and status link to `day2/README.md`.

---

## 3. Agent Workflow (`LangGraph`)

```text
START ─▶ reason_step ─(call_tool)─▶ execute_tool ─▶ reason_step
              │
         (action='final')
              ▼
        validate_final ─(valid)────────────────────────▶ END (TRIAGED)
              │
   ┌──────────┴──────────┐
   │ (section-only dup   │ (other semantic error,
   │  & attempts < 1)    │  attempts < 1, not fabricated)
   ▼                     ▼
correct_sections    reason_step (1 retry at temp=0.2)
   │
   └─▶ validate_final ─(still invalid / limit / error)─▶ fallback_untriaged ─▶ END (UNTRIAGED)
```

1. **`reason_step`**: Invokes Ollama `/api/chat` with `build_ollama_response_schema(state["available_event_ids"])` (`temperature=0.0` initially, `0.2` on non-section retry) and parses either `ToolCallAction` (`call_tool`) or `FinalResultAction` (`final`).
2. **`execute_tool`**: Runs validated read-only tools off the event loop (`asyncio.to_thread`), updates `available_event_ids` with newly discovered event IDs, records every call (including rejected duplicates/validation errors and timeouts) to `agent_tool_calls`, and enforces the 6-call ceiling.
3. **`validate_final`**: Runs strict Pydantic `StructuredInvestigationResult` validation plus `validate_investigation_evidence()`.
4. **`correct_sections`**: On section-only repetition/near-duplicate errors, isolates ONLY invalid sections in a fresh 2-message prompt (`temperature=0.2`, `build_section_correction_schema`), preserves previously verified `confirmed_evidence` and `event_id` citations untouched, and routes back to `validate_final`.
5. **`fallback_untriaged`**: Guarantees fail-closed safety (`UNTRIAGED`, preserved `alert.evidence_event_ids`, explicit `failure_reason`) on unavailable/timed-out Ollama, malformed JSON, fabricated evidence, tool limit exceeded, or exhausted correction attempts.

---

## 4. Evidence Validation, Tool Limits & Correction Safeguards

- **Dynamic Event ID Enum Grounding:** `build_ollama_response_schema(allowed_event_ids)` injects persisted alert + tool-discovered `event_id`s into the JSON Schema `"enum"` field of `EvidenceReference.event_id` (capped cleanly for grammar stability).
- **Zero-Fabrication Rule:** Any cited `event_id` missing from SQLite or outside `allowed_event_ids` immediately fails validation (`is_fabricated_evidence=True`) and falls back to `UNTRIAGED`—identifiers are never silently swapped or repaired.
- **Semantic & Section Quality Checks:** Rejects empty/placeholder statements, cross-section copies or high-Jaccard (`>= 0.75`) near-duplicates across `summary`, `confirmed_evidence`, `inferences`, `unknowns`, and `recommendations`, unsupported telemetry claims (e.g., claiming Windows `Administrators` escalation on SSH alerts), and unsupported `false_positive` classifications without benign authorization proof.
- **Tool Limits & Isolation:** Maximum `6` calls per investigation (`max_tool_calls=6`), ~5s timeout per call, canonical argument normalization to prevent duplicate tool execution, and separate `NullPool` SQLite connections with `PRAGMA query_only=ON`.
- **Bounded 1-Attempt Correction:** Strictly `max_correction_attempts=1`; if the single correction output fails full schema + evidence validation, the investigation terminates safely as `UNTRIAGED`.

---

## 5. Verification & Live Evaluation Results

### Automated Checks
- **Backend Test Suite (`cd day1/backend; .\.venv\Scripts\python.exe -m pytest -v`):** **`90 passed, 0 failed`** (`62` Day 1 tests + `28` Day 2 tool/agent/API tests).
- **Frontend Lint & Build (`cd day1/frontend; npm run lint; npm run build`):**
  - `oxlint`: **0 warnings, 0 errors** (`19` files, `116` rules).
  - `tsc -b && vite build`: **succeeded cleanly**.

### Live Local Ollama (`qwen2.5:1.5b`) Sequential 3-Alert Evaluation
Executed against `POST http://127.0.0.1:8000/api/v1/alerts/{alert_id}/investigate`:
- **`SD-RULE-001` (SSH Brute Force + Success):** `HTTP 200`, **`TRIAGED`** (`suspicious`, `high`, confidence `0.85`), `1` tool call (`check_ip_reputation`), `3` model steps (Step 2 flagged near-duplicate `inferences`/`unknowns`; Step 3 repaired cleanly via `correct_sections`), `1` cited real `event_id` + all `9` original alert IDs preserved, `40.85s`.
- **`SD-RULE-002` (New Account Added to Local Administrators):** `HTTP 200`, **`TRIAGED`** (`suspicious`, `high`, confidence `0.85`), `1` tool call (`search_logs`), `2` model steps, both real `event_id`s cited (`68320dff...`, `df3d9ba7...`), `52.00s`.
- **`SD-RULE-003` (Suspicious PowerShell Execution):** `HTTP 200`, **`TRIAGED`** (`suspicious`, `high`, confidence `0.85`), `1` tool call (`search_logs`), `2` model steps, all `3` real `event_id`s cited (`4fbd2217...`, `894131ef...`, `07e89eeb...`), `47.52s`.
- Across all three runs: `0` fabricated `event_id`s, `0` duplicate tool executions, `0` HTTP 500 errors, and `0` SQLite locking/read-only errors.

---

## 6. Known Limitations

- **Small-Model Reasoning Boundaries (`qwen2.5:1.5b`):** While `qwen2.5:1.5b` executes offline on CPU hardware and produces grounded `TRIAGED` cases within 40–55s per alert, it occasionally chooses conservative single-finding summaries (`SD-RULE-001` cited the unverified external IP event rather than enumerating all 8 failed login attempts) or passes speculative optional filter values (`source_ip` in `SD-RULE-002`'s `search_logs` query) without affecting persisted evidence integrity.
- **Offline IP Intelligence:** Without an external threat-intel feed or local IOC dataset populated, `check_ip_reputation` intentionally returns `unknown` to avoid fabricating threat classifications.
- **Day 3+ Scope Pending:** Daily summary report generation, Sigma YAML rule ingestion, and production `Dockerfile` / Docker Compose orchestration remain out of scope for Day 2.

---

## 7. Instructions to Run and Test

### Prerequisites
- Python `3.11.x` (`day1/backend/.venv` already configured or recreate via `py -3.11 -m venv .venv`)
- Node.js `20+` (`npm install` inside `day1/frontend`)
- Local [Ollama](https://ollama.com/) running on `http://127.0.0.1:11434` with `qwen2.5:1.5b` pulled (`ollama pull qwen2.5:1.5b`)

### Run Backend & Frontend
From `day1/backend/`:
```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```
From `day1/frontend/`:
```powershell
npm run dev -- --host 127.0.0.1 --port 5173
```
- Console UI: `http://127.0.0.1:5173/`
- Swagger API Docs: `http://127.0.0.1:8000/docs`

### Execute Tests & Builds
```powershell
# Backend (expected: 90 passed)
cd day1/backend
.\.venv\Scripts\python.exe -m pytest -v

# Frontend (expected: 0 lint warnings/errors, clean Vite build)
cd ..\frontend
npm run lint
npm run build
```
