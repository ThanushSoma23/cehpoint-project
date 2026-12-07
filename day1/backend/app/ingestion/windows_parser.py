"""Production Windows Security JSONL parser."""

import json
from pathlib import PureWindowsPath
from typing import Any

from pydantic import ValidationError

from app.ingestion.exceptions import (
    IngestionParseError,
    compute_deterministic_event_id,
    parse_utc_timestamp,
)
from app.schemas.event import (
    FORBIDDEN_GROUND_TRUTH_KEYS,
    CanonicalEvent,
    EventCategory,
    EventSeverity,
    SourceType,
)


def parse_windows_process_id(
    raw_value: Any,
    field_name: str,
    source_file: str,
    line_number: int,
) -> tuple[int | None, str | int | None]:
    """Normalize decimal or hexadecimal Windows PID values while preserving the raw form."""
    if raw_value is None:
        return None, None
    if isinstance(raw_value, bool):
        raise IngestionParseError(
            source_file, line_number, f"Invalid boolean process ID in {field_name}"
        )
    if isinstance(raw_value, int):
        if raw_value < 0:
            raise IngestionParseError(
                source_file, line_number, f"Negative process ID in {field_name}: {raw_value}"
            )
        return raw_value, raw_value
    if isinstance(raw_value, str):
        stripped = raw_value.strip()
        if not stripped:
            return None, None
        try:
            base = 16 if stripped.lower().startswith("0x") else 10
            parsed = int(stripped, base)
        except ValueError as exc:
            raise IngestionParseError(
                source_file,
                line_number,
                f"Invalid process ID '{raw_value}' in {field_name}",
            ) from exc
        if parsed < 0:
            raise IngestionParseError(
                source_file, line_number, f"Negative process ID in {field_name}: {raw_value}"
            )
        return parsed, stripped
    raise IngestionParseError(
        source_file,
        line_number,
        f"Unsupported process ID type {type(raw_value).__name__} in {field_name}",
    )


def _require_str_field(
    data: dict[str, Any],
    key: str,
    source_file: str,
    line_number: int,
) -> str:
    val = data.get(key)
    if not isinstance(val, str) or not val.strip():
        raise IngestionParseError(
            source_file, line_number, f"Missing or invalid string field '{key}'"
        )
    return val.strip()


def parse_windows_line(
    raw_line: str,
    line_number: int,
    source_file: str = "windows_security.jsonl",
) -> CanonicalEvent:
    """Parse one Windows Security JSONL line into a validated CanonicalEvent."""
    line = raw_line.rstrip("\r\n")
    if not line.strip():
        raise IngestionParseError(source_file, line_number, "Empty or whitespace-only JSON line")

    try:
        payload = json.loads(line)
    except json.JSONDecodeError as exc:
        raise IngestionParseError(
            source_file, line_number, f"Malformed JSON record: {exc.msg}"
        ) from exc

    if not isinstance(payload, dict):
        raise IngestionParseError(source_file, line_number, "Windows record must be a JSON object")

    raw_ts = payload.get("Timestamp")
    timestamp = parse_utc_timestamp(raw_ts, source_file, line_number)
    hostname = _require_str_field(payload, "Computer", source_file, line_number)

    raw_event_id = payload.get("EventID")
    if isinstance(raw_event_id, bool) or not isinstance(raw_event_id, int):
        raise IngestionParseError(
            source_file, line_number, f"Invalid or missing integer EventID: {raw_event_id!r}"
        )

    event_data = payload.get("EventData")
    if not isinstance(event_data, dict):
        raise IngestionParseError(
            source_file, line_number, "Missing or non-object 'EventData' field"
        )

    username: str | None = None
    source_ip: str | None = None
    process_name: str | None = None
    process_id: int | None = None
    parent_process_id: int | None = None
    command_line: str | None = None
    severity = EventSeverity.INFORMATIONAL

    additional_fields: dict[str, Any] = {
        "channel": payload.get("Channel"),
        "provider": payload.get("Provider"),
        "task": payload.get("Task"),
        "event_record_id": payload.get("EventRecordID"),
    }

    if raw_event_id == 4624:
        category = EventCategory.AUTHENTICATION
        action = "logon_success"
        username = _require_str_field(event_data, "TargetUserName", source_file, line_number)
        source_ip = event_data.get("IpAddress")
        raw_proc = event_data.get("ProcessName")
        process_name = PureWindowsPath(raw_proc).name if isinstance(raw_proc, str) and raw_proc.strip() else None
        process_id, raw_pid = parse_windows_process_id(
            event_data.get("ProcessId"), "EventData.ProcessId", source_file, line_number
        )
        additional_fields.update(
            {
                "target_domain_name": event_data.get("TargetDomainName"),
                "logon_type": event_data.get("LogonType"),
                "logon_process_name": event_data.get("LogonProcessName"),
                "ip_port": event_data.get("IpPort"),
                "process_path": raw_proc,
            }
        )
        if raw_pid is not None:
            additional_fields["raw_process_id"] = raw_pid
    elif raw_event_id == 4625:
        category = EventCategory.AUTHENTICATION
        action = "logon_failure"
        severity = EventSeverity.LOW
        username = _require_str_field(event_data, "TargetUserName", source_file, line_number)
        source_ip = event_data.get("IpAddress")
        raw_proc = event_data.get("ProcessName")
        process_name = PureWindowsPath(raw_proc).name if isinstance(raw_proc, str) and raw_proc.strip() else None
        process_id, raw_pid = parse_windows_process_id(
            event_data.get("ProcessId"), "EventData.ProcessId", source_file, line_number
        )
        additional_fields.update(
            {
                "target_domain_name": event_data.get("TargetDomainName"),
                "logon_type": event_data.get("LogonType"),
                "failure_reason": event_data.get("FailureReason"),
                "status": event_data.get("Status"),
                "sub_status": event_data.get("SubStatus"),
                "ip_port": event_data.get("IpPort"),
                "process_path": raw_proc,
            }
        )
        if raw_pid is not None:
            additional_fields["raw_process_id"] = raw_pid
    elif raw_event_id == 4720:
        category = EventCategory.ACCOUNT_MANAGEMENT
        action = "user_created"
        username = _require_str_field(event_data, "TargetUserName", source_file, line_number)
        additional_fields.update(
            {
                "subject_user_name": event_data.get("SubjectUserName"),
                "subject_domain_name": event_data.get("SubjectDomainName"),
                "target_domain_name": event_data.get("TargetDomainName"),
                "target_sid": event_data.get("TargetSid"),
                "sam_account_name": event_data.get("SamAccountName"),
            }
        )
    elif raw_event_id == 4732:
        category = EventCategory.ACCOUNT_MANAGEMENT
        action = "group_member_added"
        group_name = _require_str_field(event_data, "TargetUserName", source_file, line_number)
        acct_name = event_data.get("AccountName") or event_data.get("MemberName")
        if not isinstance(acct_name, str) or not acct_name.strip():
            raise IngestionParseError(
                source_file, line_number, "Missing AccountName or MemberName in EventID 4732"
            )
        username = acct_name.strip()
        additional_fields.update(
            {
                "group_name": group_name,
                "target_domain_name": event_data.get("TargetDomainName"),
                "target_sid": event_data.get("TargetSid"),
                "member_name": event_data.get("MemberName"),
                "member_sid": event_data.get("MemberSid"),
                "subject_user_name": event_data.get("SubjectUserName"),
            }
        )
    elif raw_event_id == 4688:
        category = EventCategory.PROCESS
        action = "process_created"
        raw_proc = _require_str_field(event_data, "NewProcessName", source_file, line_number)
        process_name = PureWindowsPath(raw_proc).name
        process_id, raw_pid = parse_windows_process_id(
            event_data.get("NewProcessId"), "EventData.NewProcessId", source_file, line_number
        )
        if process_id is None:
            raise IngestionParseError(
                source_file, line_number, "Missing EventData.NewProcessId for EventID 4688"
            )
        parent_process_id, raw_ppid = parse_windows_process_id(
            event_data.get("ProcessId"), "EventData.ProcessId", source_file, line_number
        )
        username = event_data.get("SubjectUserName")
        command_line = event_data.get("CommandLine")
        additional_fields.update(
            {
                "new_process_path": raw_proc,
                "parent_process_name": event_data.get("ParentProcessName"),
                "subject_domain_name": event_data.get("SubjectDomainName"),
                "token_elevation_type": event_data.get("TokenElevationType"),
                "raw_process_id": raw_pid,
            }
        )
        if raw_ppid is not None:
            additional_fields["raw_parent_process_id"] = raw_ppid
    else:
        raise IngestionParseError(
            source_file, line_number, f"Unsupported Windows EventID: {raw_event_id}"
        )

    # Forward any forbidden top-level ground-truth keys so CanonicalEvent rejects them.
    for key in FORBIDDEN_GROUND_TRUTH_KEYS.intersection(payload.keys()):
        additional_fields[key] = payload[key]

    try:
        return CanonicalEvent(
            event_id=compute_deterministic_event_id(source_file, line_number, line),
            timestamp=timestamp,
            source_type=SourceType.WINDOWS,
            source_file=source_file,
            source_line_number=line_number,
            source_event_id=raw_event_id,
            hostname=hostname,
            event_category=category,
            action=action,
            username=username,
            source_ip=source_ip,
            destination_ip=None,
            process_name=process_name,
            process_id=process_id,
            parent_process_id=parent_process_id,
            command_line=command_line,
            event_severity=severity,
            raw_event=line,
            additional_fields=additional_fields,
        )
    except ValidationError as exc:
        raise IngestionParseError(
            source_file,
            line_number,
            f"CanonicalEvent validation failed: {exc}",
        ) from exc
