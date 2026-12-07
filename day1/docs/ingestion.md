# SentinelDesk Ingestion & Persistence Architecture

The SentinelDesk ingestion pipeline reads Linux authentication logs and Windows Security JSONL telemetry incrementally, validates each event into the canonical `CanonicalEvent` schema, and persists normalized records idempotently into SQLite (`events` table) without depending on the `generator` package or reading `ground_truth.json`.

## Architecture Overview

```text
raw log file (line-by-line stream)
   ├── linux_parser.parse_linux_line()    ──▶ CanonicalEvent
   └── windows_parser.parse_windows_line() ─▶ CanonicalEvent
                                                   │
                                                   ▼
                                     IngestionService._flush_batch()
                                       1. In-batch deduplication (event_id)
                                       2. DB pre-check (SELECT existing event_id)
                                       3. Bulk INSERT new Event ORM rows
                                       4. Savepoint fallback on IntegrityError
                                                   │
                                                   ▼
                                          SQLite `events` table
```

Key modules:
- `backend/app/models/event.py` — `Event` ORM model and `UTCDateTime` type decorator.
- `backend/app/database.py` — `init_db()` table initialization alongside `create_db_engine()` and `get_db()`.
- `backend/app/ingestion/exceptions.py` — `IngestionParseError`, UTC timestamp validation, and deterministic UUIDv5 `event_id` derivation.
- `backend/app/ingestion/linux_parser.py` — Linux syslog/auth parser.
- `backend/app/ingestion/windows_parser.py` — Windows Security JSONL parser.
- `backend/app/ingestion/service.py` — Streaming `IngestionService` and `ingest_sample_dataset()`.
- `backend/app/ingestion/cli.py` — CLI entrypoint returning structured JSON `IngestionSummary` output.

## Supported File Formats

1. **Linux authentication/syslog (`linux_auth.log`):**
   - Expected line prefix: `<ISO8601-UTC-Timestamp> <hostname> <process>[<pid>]: <message>`
   - Supported event types:
     - `sshd`: `Accepted <method> ...`, `Failed password for [invalid user ]...`
     - PAM sessions (`sshd`, `cron`): `pam_unix(<service>:session): session opened/closed ...`
     - `sudo`: `<user> : TTY=... ; PWD=... ; USER=... ; COMMAND=...`
     - `useradd`: `new user: name=..., UID=..., GID=..., home=..., shell=...`
     - `usermod`: `add '<user>' to group '<group>'`
     - `systemd` / `systemd-logind`: service status messages
2. **Windows Security JSONL (`windows_security.jsonl`):**
   - One JSON object per line with `Timestamp`, `Computer`, `EventID`, `EventRecordID`, `Channel`, `Provider`, `Task`, and `EventData`.
   - Supported Event IDs: `4624`, `4625`, `4688`, `4720`, `4732`.

## Parser Mappings

| Source | Raw Event / Event ID | `event_category` | `action` | Key Extracted Fields |
| --- | --- | --- | --- | --- |
| Linux | `sshd` `Accepted ...` | `authentication` | `login_success` | `username`, `source_ip`, `process_id`, `auth_method`, `source_port` |
| Linux | `sshd` `Failed password` | `authentication` | `login_failure` / `invalid_user_login_failure` | `username`, `source_ip`, `process_id`, `invalid_user`, `source_port` (`low` severity) |
| Linux | `pam_unix(sshd:session)` | `authentication` | `session_opened` / `session_closed` | `username`, `pam_service`, `uid`, `by_uid` |
| Linux | `pam_unix(cron:session)` | `system` | `session_opened` / `session_closed` | `username`, `pam_service` |
| Linux | `sudo` | `privilege_escalation` | `sudo_command` | `username`, `command_line`, `tty`, `pwd`, `target_user` |
| Linux | `useradd` / `usermod` | `account_management` | `user_created` / `group_member_added` | `username`, `uid`/`gid`/`home`/`shell` or `group_name` |
| Linux | `systemd` / `systemd-logind` | `system` | `system_message` | `hostname`, `process_name`, `process_id` |
| Windows | `4624` | `authentication` | `logon_success` | `username` (`TargetUserName`), `source_ip`, `logon_type`, `event_record_id` |
| Windows | `4625` | `authentication` | `logon_failure` | `username`, `source_ip`, `status`, `sub_status`, `failure_reason` (`low` severity) |
| Windows | `4720` | `account_management` | `user_created` | `username` (`TargetUserName`), `subject_user_name`, `target_sid` |
| Windows | `4732` | `account_management` | `group_member_added` | `username` (`AccountName`/`MemberName`), `group_name` (`TargetUserName`), `subject_user_name` |
| Windows | `4688` | `process` | `process_created` | `process_name`, `process_id` (`NewProcessId`), `parent_process_id` (`ProcessId`), `command_line`, `raw_process_id`, `raw_parent_process_id` |

### Windows Process ID Handling

Windows tools may emit `NewProcessId` / `ProcessId` as integers (`7844`), decimal strings (`"7844"`), or hexadecimal strings (`"0x1ea4"`). `parse_windows_process_id()` normalizes all three into consistent decimal values for `CanonicalEvent` and `Event.process_id`/`parent_process_id` (`String(64)` columns in SQLite) while preserving the unmodified raw values in `additional_fields["raw_process_id"]`, `additional_fields["raw_parent_process_id"]`, and `raw_event`.

## Database Model (`events`)

Defined in `backend/app/models/event.py` (`Event`):
- Primary key: `event_id` (`String(64)`)
- UTC timestamp: `timestamp` (`UTCDateTime`, indexed; enforces timezone-aware UTC on write and restores `timezone.utc` on read from SQLite)
- Indexed columns for detection queries: `source_type`, `source_event_id`, `hostname`, `event_category`, `action`, `username`, `source_ip`, `destination_ip`, `process_name`, `process_id`, `parent_process_id`, `event_severity`
- Composite indexes: `(source_type, timestamp)`, `(hostname, timestamp)`, `(username, source_ip, timestamp)`, `(source_file, source_line_number)`
- Preserved raw evidence & metadata: `raw_event` (`Text`), `source_file`, `source_line_number`, `command_line`, `additional_fields` (`JSON`)

## Idempotency Strategy

1. Every parsed record derives a deterministic UUIDv5 `event_id` from `(source_file, source_line_number, raw_event)`.
2. `_flush_batch()` deduplicates within the batch and filters out any `event_id`s already present in `events` before issuing inserts, preserving existing rows untouched.
3. If an `IntegrityError` still occurs during bulk `commit()` (for example under concurrent writes), `_flush_batch()` rolls back and replays that batch using per-row savepoints (`db.begin_nested()`), committing new events and counting duplicates cleanly.

## Error-Handling Behaviour

- Malformed lines, naive/invalid timestamps, malformed JSON, unsupported Windows Event IDs, invalid process IDs, or ground-truth leakage raise `IngestionParseError`.
- `IngestionService.ingest_file()` logs a warning and appends an `IngestionErrorDetail` (`line_number`, `error_type`, `message`, `raw_snippet`) to `IngestionSummary.errors` while incrementing `rejected_count`.
- Non-duplicate `SQLAlchemyError` failures trigger `db.rollback()` and propagate immediately.
- `IngestionService` explicitly rejects `ground_truth.json` as an input file.

## CLI Usage

Run from `sentineldesk/backend/`:

```powershell
# Ingest the generated 20,000-event sample dataset
.\.venv\Scripts\python.exe -m app.ingestion.cli --sample-dataset

# Ingest a single file
.\.venv\Scripts\python.exe -m app.ingestion.cli --file ..\data\generated\linux_auth.log --source-type linux
```

## Test Commands

```powershell
# From sentineldesk/backend/
.\.venv\Scripts\python.exe -m pytest -v

# From sentineldesk/
.\backend\.venv\Scripts\python.exe -m pytest -v backend/tests
```
