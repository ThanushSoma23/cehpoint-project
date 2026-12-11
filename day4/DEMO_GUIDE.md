# SentinelDesk — Evaluator Demo & Walkthrough Guide

Use this 13-step walkthrough after installation to inspect all detection, investigation, AI triage, evidence validation, and analyst audit features end to end.

---

## Step 1 — Log In

1. Open `http://127.0.0.1:8000` (or the custom `APP_PORT` printed by setup).
2. Confirm the status pill on the login screen reads **API: Connected**.
3. Enter your email or username (`soc_analyst` by default, or click **Create Account** to register a new team member) and password, then click **Sign In to SOC Console**.
4. **Expected result:** Backend issues a signed `HttpOnly` JWT session cookie (`sentineldesk_session`), records an `AuditLog` event, and routes you to the **Dashboard**.

---

## Step 2 — Review the Operations Dashboard

1. Inspect the KPI cards on **Dashboard**:
   - **Total Events:** `20,000` (10,000 Linux + 10,000 Windows telemetry events)
   - **Open Alerts:** `3` (`high` severity)
   - **Open Cases:** `3` (`OPEN` initial cases linked to the three alerts)
2. Inspect the rule summary breakdown (`SD-RULE-001`, `SD-RULE-002`, `SD-RULE-003`).

![SentinelDesk Dashboard](screenshots/dashboard-desktop.png)

---

## Step 3 — Inspect the Three Sample Alerts

Click **Alerts** in the left navigation rail (`#/alerts`). Expect these three high-severity alerts:

1. **`SD-RULE-001`** (`bastion-01`): *SSH Brute Force Followed by Successful Login* (`username=ops_admin`, `source_ip=192.168.100.44`, `9` evidence events: 8 failed + 1 accepted).
2. **`SD-RULE-002`** (`WIN-DC-01`): *New Account Added to Local Administrators* (`username=temp_maint01`, actor `svc_deploy`, `2` evidence events: Security Event ID `4720` -> `4732`).
3. **`SD-RULE-003`** (`WS-FIN-014`): *Suspicious PowerShell Execution* (`username=alice.morgan`, Windows Security `4688` chain `explorer.exe` PID `2048` -> `WINWORD.EXE` PID `4112` -> `powershell.exe` PID `7844`, `3` evidence events).

![Alerts Queue](screenshots/alerts-queue.png)

---

## Step 4 — Open Alert Details

Click any alert row to open **Alert Detail** (`#/alerts/<alert_id>`):
- Left **Alert Context** rail lets you switch quickly between the three sample alerts.
- Top summary displays `rule_id`, severity, hostname, username, source IP, duration (`first_seen`–`last_seen`), and evidence count.

---

## Step 5 — Open Linked Case

On the Alert Detail page, click **Open Linked Case** (or click **Cases** in the sidebar and select any `OPEN` case) to enter **Case Detail** (`#/cases/<case_id>`).
Verify that the case displays its `Linked Alert ID`, current status (`OPEN`), effective verdict, and evidence count.

---

## Step 6 — Inspect Raw Evidence

Inside either **Alert Detail** or **Case Detail -> Confirmed & Alert Evidence**:
1. Click **Expand** on any event row (or click an `event_id` pill) to open the **Evidence Viewer Modal**.
2. Verify that verbatim raw telemetry (`raw_log` JSON or syslog string), `source_file`, and `line_number` are preserved faithfully.

![Alert Detail & Evidence](screenshots/alert-detail-evidence.png)

---

## Step 7 — Review Process Execution Ancestry (`SD-RULE-003`)

Open the **`SD-RULE-003`** (`WS-FIN-014`) alert or linked case and inspect the **Process Execution Chain**:
- Verify the parent-child PID hierarchy reconstructed solely from persisted Windows `4688` events:
  `explorer.exe` -> `WINWORD.EXE` -> `powershell.exe` (`-EncodedCommand`, `-WindowStyle Hidden`, `-ExecutionPolicy Bypass`).

---

## Step 8 — Run AI Triage

1. On the Alert Detail or Case Detail page, click **Investigate with AI** (or **Re-run AI Triage** if already triaged).
2. Wait for the local LangGraph + Ollama (`qwen2.5:1.5b`) run to finish (typically a few seconds once `qwen2.5:1.5b` is warm in memory).
3. **Expected result:**
   - Case transitions to `TRIAGED` with structured `ai_verdict` (e.g., `suspicious` or `true_positive`), `ai_severity` (`high`), `ai_confidence`, summary, key findings, recommended actions, and verified `confirmed_evidence` UUIDs.
   - *(Resilience check: If Ollama is stopped, case safely transitions to `UNTRIAGED` with a clear `failure_reason` banner instead of crashing or returning fake AI output.)*

---

## Step 9 — Inspect Evidence References

In **AI Assessment -> Confirmed Evidence**, click any cited UUID badge:
- Every cited `event_id` must open the corresponding real database record in the Evidence Viewer Modal.
- `evidence_validator.py` guarantees the agent cannot persist fabricated or unretrieved `event_id` references.

---

## Step 10 — Open the Execution Trace

Click **Inspect Execution Trace** (or **Inspect Investigation Execution Trace** in Case Detail) in the AI Assessment / Agent Triage panel:
- Inspect the step-by-step trace (`agent_runs` and `agent_tool_calls`), tool names (`search_logs`, `check_ip_reputation`, `get_process_tree`, `search_past_cases`), validated inputs, result counts, execution duration (`ms`), status, and token metadata.
- Notice `tool_calls_count <= 6` (enforced agent budget).

---

## Step 11 — Review Analyst Recommendations

Review the AI's **Recommended Next Actions** and findings alongside the raw evidence and process tree before making a human decision. AI output is advisory and never mutates the original alert rule classification.

---

## Step 12 — Perform Analyst Review, Override & Case Lifecycle Actions

In **Analyst Review & Decision**:
1. Click **Accept AI Assessment** (or select a different verdict such as `true_positive`, provide a rationale, and click **Submit Override**).
   - Confirm that the original `ai_verdict` remains preserved while the effective case `verdict` and `decision_actor` update.
2. Add an investigation note in **Case Comments** and confirm your authenticated username is recorded automatically as the author.
3. Click **Close Case**, choose a closure reason and final verdict, and submit (`status=CLOSED`).
4. Optionally click **Reopen Case** and confirm previous closure metadata is preserved cleanly in case history.

---

## Step 13 — Inspect Audit Records & Daily Reports

1. Scroll to **Case Timeline & Audit History** on **Case Detail** to inspect the chronological sequence of `AuditLog` entries (`investigation_completed`, `verdict_accepted` / `analyst_override`, `comment_added`, `case_closed`, `case_reopened`), each bound to your authenticated session username.
2. Open **Reports** in the sidebar to view or download daily JSON, HTML, or PDF security summaries.
3. Click **Logout** in the top bar and confirm returning to an authenticated page redirects cleanly back to Sign In (`401`).
