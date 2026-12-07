# SentinelDesk Deterministic Detection Engine

SentinelDesk evaluates persisted `Event` records in SQLite using modular, deterministic rules under `backend/app/detection/` and persists findings into the `alerts` table (`backend/app/models/alert.py`). Detection code operates exclusively on persisted `Event` rows and never accesses `ground_truth.json`.

## Architecture

- `backend/app/models/alert.py` — `Alert` SQLAlchemy ORM model (`alerts` table).
- `backend/app/detection/exceptions.py` — `DetectionError` and `InvalidRuleResultError`.
- `backend/app/detection/rules.py` — `DetectionRule` protocol, `AlertCandidate`, `SshBruteForceSuccessRule` (`SD-RULE-001`), `NewAdminAccountRule` (`SD-RULE-002`), `SuspiciousPowerShellRule` (`SD-RULE-003`), and `get_default_rules()`.
- `backend/app/detection/engine.py` — `DetectionEngine`, `DetectionRunSummary`, `RuleRunSummary`, `AlertSummary`, and `compute_deterministic_alert_id()`.
- `backend/app/detection/cli.py` — CLI entrypoint (`python -m app.detection.cli`).
- `scripts/evaluate_detection.py` — Separate evaluation script comparing persisted alerts against `data/generated/ground_truth.json`.

## Implemented Rules

### `SD-RULE-001` — SSH Brute Force Followed by Successful Login

- **Severity:** `high`
- **Default Threshold:** `5` failures (`--failure-threshold`)
- **Default Time Window:** `10` minutes rolling (`--window-minutes`)
- **Qualifying events:** `source_type == "linux"`, `event_category == "authentication"`, `process_name == "sshd"`, non-empty `hostname`, `username`, and `source_ip`, and `action` in `{"login_failure", "invalid_user_login_failure", "login_success"}`.
- **Correlation logic:** Events are grouped by `(hostname, username, source_ip)` and sorted chronologically. On `login_success`, failures older than `window_minutes` before the success are evicted; if at least `failure_threshold` failures remain, an alert is emitted with all qualifying failure IDs plus the concluding success ID. Any `login_success` clears the active failure queue.

### `SD-RULE-002` — New Account Added to Local Administrators

- **Severity:** `high`
- **Default Time Window:** `10` minutes (`--admin-window-minutes`)
- **Qualifying events:** `source_type == "windows"`, `event_category == "account_management"`, `source_event_id` in `{4720, 4732}`, non-empty `hostname`.
- **Actor vs. target distinction:**
  - `4720` (`user_created`): Target account comes from `additional_fields["sam_account_name"]` or `event.username`; actor comes from `additional_fields["subject_user_name"]`.
  - `4732` (`group_member_added`): Target account comes from `event.username` or `additional_fields["member_name"]` (extracting `CN=<name>` if LDAP DN); target group comes from `additional_fields["group_name"]` (matched case-insensitively against `"administrators"` only); actor comes from `additional_fields["subject_user_name"]`.
- **Correlation logic:** Events are grouped by `(hostname, target_account.lower())` and sorted chronologically. A `4732` Administrators addition matches an earlier `4720` account creation within `admin_window_minutes` (`creation.timestamp <= addition.timestamp`). Non-admin groups (such as `Remote Desktop Users`) and out-of-order additions (`4732` before `4720`) are ignored.
- **Known limitations:** Matches local group name `"Administrators"` in English Windows locales and correlates `4720` -> `4732` on the same `hostname`; cross-host domain-controller replication or localized group names would require SID-based matching (`S-1-5-32-544`) across domain controllers.

### `SD-RULE-003` — Suspicious PowerShell Execution

- **Severity:** `high`
- **Qualifying events:** `source_type == "windows"`, `event_category == "process"`, `source_event_id == 4688`, `action == "process_created"`, non-empty `hostname` and `process_name`, valid numeric `process_id`.
- **Ancestry & criteria:**
  1. Events are grouped per `hostname` and sorted chronologically.
  2. Each PowerShell process (`powershell.exe` or `pwsh.exe`) must have valid numeric `process_id` and `parent_process_id`.
  3. `command_line` must match at least one suspicious indicator (`-EncodedCommand`/`-enc`/`-ec`, `-WindowStyle Hidden`/`-w hidden`, `-ExecutionPolicy Bypass`/`-ep bypass`, or download/evaluation cradles such as `DownloadString`, `DownloadFile`, `FromBase64String`, `Invoke-Expression`, `iex`).
  4. Parent ancestry is walked strictly across persisted `4688` events on the same `hostname` (`parent.process_id == child.parent_process_id` with `parent.timestamp <= child.timestamp` and cycle protection).
  5. Requires at least one persisted ancestor (`len(chain) >= 2`) and at least one suspicious parent executable (Office applications `winword.exe`, `excel.exe`, `powerpnt.exe`, `outlook.exe`, `onenote.exe`, `msaccess.exe`, or script hosts `wscript.exe`, `cscript.exe`, `mshta.exe`, `rundll32.exe`, `regsvr32.exe`).
  6. Preserves the full chronological chain (`[root_ancestor, ..., parent, powershell_event]`) in `evidence_event_ids`.
- **Known limitations:** Because ancestry is validated strictly against persisted `4688` events, suspicious PowerShell launched by a parent process that exited or started before log collection began will not trigger. Legitimate administrative macros launching encoded PowerShell from Office would trigger by design unless explicitly allowlisted.

## Alert Schema (`alerts`) & Evidence Model

`Alert` stores:
- `alert_id` (`String(64)`, primary key): deterministic UUIDv5 computed from `(rule_id, hostname, username, source_ip, evidence_event_ids)` so repeated detection runs never create duplicate alerts or overwrite existing alert `status` values.
- `rule_id`, `title`, `description`, `severity`, `status` (default `"open"`)
- Correlation attributes: `hostname`, `username`, `source_ip`
- Time bounds & count: `first_seen`, `last_seen`, `event_count`
- Evidence & audit metadata: `evidence_event_ids` (`JSON` list of `Event.event_id` strings), `created_at` (`UTCDateTime`)

Before persisting any alert, `DetectionEngine` verifies that every referenced `evidence_event_id` resolves to an existing `Event` row in SQLite (`InvalidRuleResultError` otherwise).

## CLI Usage

Run from `sentineldesk/backend/`:

```powershell
# Run all three default detection rules against the configured SQLite database
.\.venv\Scripts\python.exe -m app.detection.cli

# Optional parameter overrides
.\.venv\Scripts\python.exe -m app.detection.cli --failure-threshold 5 --window-minutes 10 --admin-window-minutes 10
```

Run separate ground-truth evaluation from `sentineldesk/`:

```powershell
.\backend\.venv\Scripts\python.exe scripts/evaluate_detection.py
```

## Engine Limitations

- `DetectionEngine.run()` currently loads persisted `Event` rows in chronological order in memory; for significantly larger datasets (>100k events), rule-level SQL pre-filtering or windowed streaming queries should be added.
