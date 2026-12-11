# SentinelDesk — Day 5 Final Quality Audit & Submission Report

**Release Version:** `1.1.0-day5`  
**Audit Date (UTC):** `2026-12-11`  
**Baseline Reviewed:** Day 4 Release `v1.0.0-day4` (commit `3fc52dc5d05cd79c015d187465a23c8bcb22469e`, archive [`../day4/release/sentineldesk-v1.0.0-day4.zip`](../day4/release/sentineldesk-v1.0.0-day4.zip) preserved unchanged)  
**Verified Host Environment:** Windows 11 (`win32`), Python `3.11.9`, Node.js / Vite `v8.4.1`, Docker Desktop (`Compose v2`), PostgreSQL 16 (`postgres:16-alpine`), native Windows Ollama (`qwen2.5:1.5b`)

---

## 1. Day 4 vs. Day 5 Scope Distinction

| Stage | Release / Commit | Focus & Status |
| --- | --- | --- |
| **Day 4 (`v1.0.0-day4`)** | Commit `3fc52dc` / [`day4/release/sentineldesk-v1.0.0-day4.zip`](../day4/release/sentineldesk-v1.0.0-day4.zip) | Production-style Docker Compose packaging, `setup.ps1`/`setup.sh`, Argon2id + JWT cookie auth, `124` backend tests, `evaluate_accuracy.py`, clean-install validation, and evaluator docs (preserved untouched). |
| **Day 5 (`v1.1.0-day5`)** | [`day5/release/sentineldesk-v1.1.0-day5.zip`](release/sentineldesk-v1.1.0-day5.zip) | End-to-end reliability & failure-handling audit across all 3 incidents, `OPEN` -> `UNTRIAGED` fallback bug fix + regression test (`125` backend tests), new-event ingestion E2E, analyst/spoof-prevention audit, frontend label consistency polish, and doc accuracy corrections. |

---

## 2. Bugs Discovered and Fixed in Day 5

| ID | Severity | Finding | Fix Implemented & Verified |
| --- | --- | --- | --- |
| **BUG-01** | **High** | **Pre-created `OPEN` / `INVESTIGATING` cases stayed `OPEN` on AI failure:** Because `load_sample.py` pre-creates `OPEN` cases for all 3 sample alerts, a model timeout (`0.2s`) or unavailable model (`HTTP 404`) left `case.status == "OPEN"` instead of transitioning to `"UNTRIAGED"` in `_persist_case_and_trace` and `execute_background_investigation`. | Updated [`day1/backend/app/agent/graph.py`](../day1/backend/app/agent/graph.py#L811-L826) and [`day1/backend/app/services/investigation_service.py`](../day1/backend/app/services/investigation_service.py#L341-L355) so `OPEN`/`INVESTIGATING` cases with `ai_verdict is None` and `analyst_verdict is None` transition to `UNTRIAGED` with `failure_reason`, `unknowns`, and safe manual-review `recommendations`. Verified via new unit test (`test_failed_triage_on_open_case_transitions_to_untriaged`) and live isolated Docker/PostgreSQL runs. |
| **BUG-02** | **Medium** | **Sample metadata drift in Day 4 docs:** `day4/INSTALLATION.md` and `day4/DEMO_GUIDE.md` listed incorrect usernames/IPs/PIDs (`deploy`, `185.220.101.44`, `svc_admin`, `m.patel`, PIDs `3120/5440/6216`) and mismatched trace button / audit event labels. | Updated [`day4/INSTALLATION.md`](../day4/INSTALLATION.md#L177-L180) and [`day4/DEMO_GUIDE.md`](../day4/DEMO_GUIDE.md#L32-L34) to match actual generator ground truth (`ops_admin`, `192.168.100.44`, `9` events; `svc_deploy`; `alice.morgan`, PIDs `2048 -> 4112 -> 7844`, `3` events) and actual UI labels. |
| **BUG-03** | **Low / Medium** | **Stale frontend labels (`SQLite` & `Upcoming` & triage button mismatch):** 10+ UI components still displayed `"SQLite"` despite PostgreSQL 16 production Compose; `SystemHealthPage` showed `"Upcoming Modules Tracked"`; `AgentTriagePanel` labeled buttons `"Investigate Alert"` / `"Re-run Triage"` instead of `"Investigate with AI"` / `"Re-run AI Triage"`. | Updated copy across 11 frontend components/pages (`AnalystDecisionPanel`, `CaseCommentsPanel`, `CaseEvidencePanel`, `CaseTimelinePanel`, `EvidenceViewerModal`, `Topbar`, `AgentTriagePanel`, `AlertDetailPage`, `CaseDetailPage`, `DashboardPage`, `ReportsPage`, `SystemHealthPage`) and re-verified `oxlint`, `node --test`, and `vite build`. |

---

## 3. Live AI Triage Results — All Three Sample Incidents (`qwen2.5:1.5b`)

Executed against an isolated Docker Compose + PostgreSQL 16 stack connected to native Windows Ollama (`http://host.docker.internal:11434`, `qwen2.5:1.5b`):

| Rule / Incident | Target Host & Identity | Wall Time (`trace_duration_ms`) | Status / Verdict / Severity / Confidence | Verified DB Citations | Execution Trace (`tool_calls_used`) | Assessment Quality Summary |
| --- | --- | --- | --- | --- | --- | --- |
| **`SD-RULE-001`** (`INC-001`) | `bastion-01`, `ops_admin`, `192.168.100.44` | `62.90s` (`62,807.77 ms`) | `TRIAGED` / `suspicious` / `high` / `0.85` | `1` UUID (`072bada1-...`) verified in `/cases/{id}/evidence` on `bastion-01` | `completed` (`1` call: `check_ip_reputation` on `192.168.100.44`, `109.88 ms`) | No timeout; flagged unauthorized access risk, separated unknown IP/user association, recommended IP/host verification. |
| **`SD-RULE-002`** (`INC-002`) | `WIN-DC-01`, `temp_maint01` (actor `svc_deploy`) | `43.91s` (`43,864.52 ms`) | `TRIAGED` / `suspicious` / `high` / `0.85` | `2` UUIDs (`68320dff-...`, `df3d9ba7-...`) verified on `WIN-DC-01` | `completed` (`1` call: `search_logs`, `199.90 ms`) | Cited `4720` -> `4732` local Administrators escalation, noted unknown authorization/origin, recommended account & log review. |
| **`SD-RULE-003`** (`INC-003`) | `WS-FIN-014`, `alice.morgan` (`explorer.exe -> WINWORD.EXE -> powershell.exe`) | `44.80s` (`44,734.08 ms`) | `TRIAGED` / `suspicious` / `high` / `0.85` | `3` UUIDs (`4fbd2217-...`, `894131ef-...`, `07e89eeb-...`) verified on `WS-FIN-014` | `completed` (`1` call: `search_logs`, `259.46 ms`) | Highlighted encoded/hidden/bypass PowerShell chain, flagged missing decoded command under `unknowns`, recommended decoding & escalation. |

---

## 4. Failure Handling Improvements & Verification

Verified both **pre-existing `OPEN` cases** (post-`BUG-01` fix) and **alerts with no pre-existing case** on an isolated Docker + PostgreSQL 16 stack:
- **Timeout (`model_timeout_seconds=0.2`):** Application stayed healthy (`HTTP 200`), case transitioned cleanly from `OPEN` -> `UNTRIAGED`, `ai_verdict=null`, `confirmed_evidence=[]`, `failure_reason` displayed `"Ollama model 'qwen2.5:1.5b' timed out after 0.2s."`, and `AgentRun` trace recorded `status="timeout"`.
- **Model Unavailable (`model="nonexistent-day5-model:latest"` -> HTTP 404):** Case transitioned cleanly from `OPEN` -> `UNTRIAGED`, `ai_verdict=null`, `confirmed_evidence=[]`, `failure_reason` recorded HTTP 404, and trace recorded `status="model_unavailable"`.
- **Recovery After Failure:** Re-running live `qwen2.5:1.5b` promoted the `UNTRIAGED` case to `TRIAGED` (`ai_verdict="suspicious"`).
- **Preservation of Prior Valid Triage:** Covered by `test_repeated_and_concurrent_investigations_upsert_single_case_and_preserve_triaged` (`TRIAGED` case remains `TRIAGED` if a subsequent re-run fails, while still recording the failed `AgentRun`).

---

## 5. New Event Ingestion End-to-End Verification

Tested in an isolated PostgreSQL + Docker stack by ingesting 7 new Linux SSH lines (`2026-12-11T10:01:01Z`–`10:02:10Z` on `app-gw-09` for `ci_runner` from `198.51.100.77`):
1. `python -m app.ingestion.cli --file /tmp/day5_new_events.log --source-type linux` accepted `7/7` events (`0` rejected); total DB events rose `20,000 -> 20,007`.
2. `python -m app.detection.cli` evaluated `20,007` events and persisted `1` new `SD-RULE-001` alert (`7701eb6e-b3c9-5d98-9a43-61509a12e922`, skipping `3` existing duplicates); total alerts rose `3 -> 4`.
3. Running `0.2s` timeout created an `UNTRIAGED` case (`0` fabricated evidence); running live `qwen2.5:1.5b` promoted it to `TRIAGED` (`suspicious`, `0.85`, `5` verified `event_id`s from `app-gw-09`, `1` tool call).
4. Analyst override (`true_positive`) bound `decision_actor="soc_analyst"` (ignoring spoofed `"spoofed_actor"`) and recorded `10` chronological timeline entries.

**Observed Ingestion Limitations (Documented, Not Altered):**
- No HTTP/UI log upload endpoint exists; new telemetry ingestion uses `python -m app.ingestion.cli` + `python -m app.detection.cli`.
- `linux_parser.py` strictly requires `<ISO8601-UTC> <hostname> <process>[<pid>]: <message>`; BSD-style `Dec 11 10:01:01` lines were cleanly rejected (`7/7` `IngestionParseError`, no partial DB corruption).
- `app.detection.cli` persists alerts without auto-creating `OPEN` cases; cases are created on demand via UI/API or `Investigate with AI`.

---

## 6. Analyst Review, Audit & Security Verification

- **Accept / Override Separation:** `accept_ai` sets `decision_status="accepted"` while preserving `ai_verdict`; `override` sets `decision_status="overridden"` and `analyst_verdict="true_positive"` without mutating `ai_verdict`.
- **Spoofed Actor Prevention:** HTTP requests sending `"actor": "spoofed_attacker"` / `"author": "spoofed_attacker"` were overridden server-side with `"soc_analyst"` across overrides, comments, case closure, and reopen.
- **Closure & Reopen History:** Closing and reopening a case preserved `closure_history` (`reopened_by="soc_analyst"`) and appended `case_closed` / `case_reopened` `AuditLog` entries visible in `CaseTimelinePanel`.
- **Secret Hygiene:** `.env` remains gitignored and excluded from both Git and `day5/release/sentineldesk-v1.1.0-day5.zip`.

---

## 7. Final Post-Edit Validation Results (Windows 11)

| Check | Result | Scope & Notes |
| --- | --- | --- |
| **Backend `pytest`** | **`125 passed`**, `0 failed` (`55.71s`) | Offline suite (mocked Ollama transport) including new Day 5 `OPEN` -> `UNTRIAGED` test. |
| **Frontend Lint (`oxlint`)** | **`0` warnings, `0` errors** (`176ms`) | `29` files, `116` rules. |
| **Frontend Unit Tests (`node --test`)** | **`3` passed, `0` failed** (`322.70ms`) | `day3_frontend.test.ts`. |
| **Frontend Build (`tsc -b && vite build`)** | **Passed** (`440ms`, `41` modules) | Produced `dist/` SPA assets. |
| **Isolated Live `BUG-01` Verification** | **Passed** | Docker + PostgreSQL 16 + native Windows Ollama (`qwen2.5:1.5b`): `OPEN` -> `UNTRIAGED` (timeout & 404) -> `TRIAGED`. |
| **Docker Compose & Script Checks** | **Passed** | `docker compose config --quiet` (exit `0`), PowerShell AST (`setup.ps1`), Git Bash `bash -n setup.sh` (exit `0`). |
| **Day 5 Release ZIP Audit & Extract** | **Passed** | `day5/release/sentineldesk-v1.1.0-day5.zip` audited clean (no `.env`, secrets, `.git`, `.venv`, `node_modules`, caches, or `.db` files) and extraction verified. |

---

## 8. Known Limitations

1. **Windows-Only Runtime Verification:** All live Docker Compose, PostgreSQL, and Ollama runs were completed on **Windows 11**. Physical Linux and macOS host executions of `setup.sh` have **not** been run (`setup.sh` was syntax-checked via `bash -n`).
2. **Prototype Security Scope (Not Production-Certified SIEM):** Default localhost HTTP serves `AUTH_COOKIE_SECURE=false`; raw telemetry passed to `qwen2.5:1.5b` is untrusted text (though `evidence_validator.py` blocks fabricated event IDs and unsupported `false_positive` overrides); only deterministic rules `SD-RULE-001`–`003` are implemented.
3. **Small-Sample Synthetic Benchmark (`N=3`):** `evaluate_accuracy.py` (`1.0000` on `N=3` planted incidents + `3` benign controls, `seed=42`) does not establish broad real-world detection generalization.
4. **Small Local 1.5B Model Quirks:** `qwen2.5:1.5b` occasionally includes unnecessary optional filter fields in tool arguments (e.g., an extra `source_ip` in `SD-RULE-002`'s `search_logs` call) without affecting verified citation accuracy.
