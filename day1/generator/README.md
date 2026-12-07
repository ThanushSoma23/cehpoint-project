# SentinelDesk Synthetic Security Event Generator

Modular, deterministic generator and validator for the **20,000-event** synthetic SOC triage dataset (`10,000` Linux + `10,000` Windows) stored under `data/generated/`.

## Output Dataset Formats

Running the generator writes three files into `data/generated/` (all gitignored):

| File | Format | Count | Description |
| --- | --- | --- | --- |
| `linux_auth.log` | ISO-8601 UTC syslog lines | 10,000 | Linux SSH (`Accepted`, `Failed password`, `invalid user`), PAM session open/close, `sudo`, `useradd`/`usermod`, `CRON`, and `systemd` events. |
| `windows_security.jsonl` | JSON Lines (1 event/line) | 10,000 | Windows Security Auditing JSON records for Event IDs `4624`, `4625`, `4688`, `4720`, and `4732` with sequential `EventRecordID`s (`100001`–`110000`). |
| `ground_truth.json` | JSON | 6 scenarios | Evaluation-only ground truth containing `INC-001`..`INC-003` (malicious) and `BENIGN-001`..`BENIGN-003` (benign lookalikes). |

Every event's `source_file` and 1-based `source_line_number` (plus `source_event_id` and `EventRecordID` for Windows) are recoverable from the generated files. Deterministic UUIDv5 `event_id`s are computed from `(source_file, source_line_number, raw_event)` so future ingestion can derive the exact same `event_id` without reading generator state or `ground_truth.json`.

## Canonical Event Schema

Defined in `backend/app/schemas/event.py` (`CanonicalEvent`):

- **Required core fields:** `event_id`, `timestamp` (normalized to timezone-aware UTC; naive timestamps rejected), `source_type` (`linux` | `windows`), `source_file`, `hostname`, `event_category` (`authentication`, `account_management`, `process`, `privilege_escalation`, `system`, `network`), `action`, `event_severity` (`informational`, `low`, `medium`, `high`, `critical`), `raw_event`.
- **Optional fields (never invented when absent):** `source_line_number`, `source_event_id`, `username`, `source_ip`, `destination_ip`, `process_name`, `process_id`, `parent_process_id`, `command_line`, `additional_fields`.
- **Leakage prevention:** `ConfigDict(extra="forbid")` plus `additional_fields` validation reject ground-truth keys (`incident_id`, `is_malicious`, `expected_classification`, `expected_rule_id`, `ground_truth`, `scenario_type`, `classification`, `label`).

## Seed Configuration

- Default seed: `42` (`generator.constants.DEFAULT_SEED`).
- Override via `--seed <int>`.
- Running with the same seed and counts produces byte-for-byte identical outputs across runs.
- All hosts, usernames, and RFC 1918 IP addresses (`10.10.x.x`, `172.16.50.x`, `192.168.100.x`) are strictly synthetic.

## Commands

Run from the `sentineldesk/` repository root using the Python 3.11 virtual environment:

### Generate Dataset (20,000 events)

```powershell
.\backend\.venv\Scripts\python.exe -m generator.generate --seed 42 --output-dir data/generated
```

Optional flags: `--linux-count` (default `10000`), `--windows-count` (default `10000`).

### Validate Dataset

```powershell
.\backend\.venv\Scripts\python.exe -m generator.validate --data-dir data/generated
```

The validator checks:
- Exact event counts (`20,000` total; `10,000` Linux + `10,000` Windows).
- Unique `event_id`s across all 20,000 events.
- Valid UTC timestamps and chronological ordering per log file.
- Correct `source_type`, recoverable `source_line_number` / `source_event_id`, and non-empty `raw_event`.
- All `ground_truth.json` references (`relevant_event_ids` and `event_references`) resolve accurately.
- All three planted malicious incidents and benign lookalikes satisfy sequence and correlation invariants.
- Zero ground-truth labels leaked into `linux_auth.log`, `windows_security.jsonl`, or `CanonicalEvent` fields.
- Deterministic regeneration with the recorded seed matches byte-for-byte.

## Planted Incidents & Benign Lookalikes

| ID | Classification | Expected Rule | Platform | Summary |
| --- | --- | --- | --- | --- |
| `INC-001` | `malicious` | `SD-RULE-001` | Linux | 8 failed SSH logins (`ops_admin` from `192.168.100.44` on `bastion-01`) within `< 10` minutes followed by 1 successful SSH login. |
| `INC-002` | `malicious` | `SD-RULE-002` | Windows | `temp_maint01` created (`4720`) by `svc_deploy` on `WIN-DC-01` and added to `Administrators` (`4732`). |
| `INC-003` | `malicious` | `SD-RULE-003` | Windows | Coherent `explorer.exe` (`2048`) -> `WINWORD.EXE` (`4112`) -> `powershell.exe` (`7844`) chain (`4688`) running a synthetic `-EncodedCommand` with `-WindowStyle Hidden` and `-ExecutionPolicy Bypass`. |
| `BENIGN-001` | `benign` | `null` | Linux | 4 failed SSH attempts for `bob.patel` from `10.10.25.55` with no subsequent success. |
| `BENIGN-002` | `benign` | `null` | Windows | `intern_jdoe` created (`4720`) by `it_helpdesk` and added to `Remote Desktop Users` (`4732`) without admin escalation. |
| `BENIGN-003` | `benign` | `null` | Windows | Ordinary `explorer.exe` -> `WindowsTerminal.exe` -> `powershell.exe` running `Get-Service`. |

## Ground-Truth Separation

`ground_truth.json` is stored solely for post-detection evaluation. Neither `linux_auth.log`, `windows_security.jsonl`, nor `CanonicalEvent` carries any classification, rule ID, or incident tag.
