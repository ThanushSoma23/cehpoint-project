"""Synthetic Windows Security JSONL event generator and record parser."""

from dataclasses import dataclass
from datetime import datetime, timedelta
import json
from pathlib import PureWindowsPath
import random
from typing import Any

from app.schemas.event import CanonicalEvent, EventCategory, EventSeverity, SourceType
from generator.constants import (
    NORMAL_USERS,
    SAFE_LOCAL_GROUPS,
    SAFE_WINDOWS_PROCESSES,
    STAGING_IPS,
    VPN_JUMP_IPS,
    WINDOW_SECONDS,
    WINDOW_START,
    WINDOWS_DOMAIN,
    WINDOWS_FILENAME,
    WINDOWS_HOSTS,
    WORKSTATION_IPS,
    compute_event_id,
)


@dataclass(frozen=True)
class GeneratedWindowsRecord:
    """Internal pre-serialization Windows Security event."""

    timestamp: datetime
    seq_order: int
    payload: dict[str, Any]
    scenario_id: str | None = None


def _fmt_ts(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%dT%H:%M:%SZ")


def _base_event(
    ts: datetime,
    hostname: str,
    event_id: int,
    task: str,
    event_data: dict[str, Any],
) -> dict[str, Any]:
    return {
        "Timestamp": _fmt_ts(ts),
        "Computer": hostname,
        "Channel": "Security",
        "Provider": "Microsoft-Windows-Security-Auditing",
        "EventID": event_id,
        "EventRecordID": 0,
        "Level": "Information",
        "Task": task,
        "EventData": event_data,
    }


def _planted_inc002_new_admin_account() -> list[GeneratedWindowsRecord]:
    """Plant INC-002: New account created (4720) followed by Administrators add (4732)."""
    t_create = WINDOW_START + timedelta(hours=11, minutes=34, seconds=10)
    t_escalate = WINDOW_START + timedelta(hours=11, minutes=35, seconds=2)
    hostname = "WIN-DC-01"
    actor = "svc_deploy"
    new_user = "temp_maint01"
    member_sid = "S-1-5-21-3948102-119283-448102-2109"

    create_payload = _base_event(
        t_create,
        hostname,
        4720,
        "User Account Management",
        {
            "TargetUserName": new_user,
            "TargetDomainName": WINDOWS_DOMAIN,
            "TargetSid": member_sid,
            "SubjectUserName": actor,
            "SubjectDomainName": WINDOWS_DOMAIN,
            "SamAccountName": new_user,
            "PrivilegeList": "-",
        },
    )
    escalate_payload = _base_event(
        t_escalate,
        hostname,
        4732,
        "Security Group Management",
        {
            "MemberName": f"CN={new_user},CN=Users,DC=corp,DC=local",
            "MemberSid": member_sid,
            "TargetUserName": "Administrators",
            "TargetDomainName": "Builtin",
            "TargetSid": "S-1-5-32-544",
            "SubjectUserName": actor,
            "SubjectDomainName": WINDOWS_DOMAIN,
            "AccountName": new_user,
        },
    )
    return [
        GeneratedWindowsRecord(t_create, 0, create_payload, scenario_id="INC-002"),
        GeneratedWindowsRecord(t_escalate, 1, escalate_payload, scenario_id="INC-002"),
    ]


def _planted_inc003_suspicious_powershell() -> list[GeneratedWindowsRecord]:
    """Plant INC-003: Coherent explorer -> WINWORD -> encoded hidden PowerShell chain."""
    t0 = WINDOW_START + timedelta(hours=15, minutes=20, seconds=0)
    t1 = WINDOW_START + timedelta(hours=15, minutes=20, seconds=15)
    t2 = WINDOW_START + timedelta(hours=15, minutes=20, seconds=22)
    hostname = "WS-FIN-014"
    username = "alice.morgan"

    # Synthetic benign base64 string decoding to: Write-Output "Synthetic SoC Test"
    encoded_cmd = (
        "VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAiAFMAeQBuAHQAaABlAHQAaQBjACAAUwBvAEMAIABUAGUAcwB0ACIA"
    )

    p_explorer = _base_event(
        t0,
        hostname,
        4688,
        "Process Creation",
        {
            "SubjectUserName": username,
            "SubjectDomainName": WINDOWS_DOMAIN,
            "NewProcessId": 2048,
            "NewProcessName": r"C:\Windows\explorer.exe",
            "ProcessId": 1100,
            "ParentProcessName": r"C:\Windows\System32\userinit.exe",
            "CommandLine": r"C:\Windows\explorer.exe",
            "TokenElevationType": "%%1936",
        },
    )
    p_winword = _base_event(
        t1,
        hostname,
        4688,
        "Process Creation",
        {
            "SubjectUserName": username,
            "SubjectDomainName": WINDOWS_DOMAIN,
            "NewProcessId": 4112,
            "NewProcessName": r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
            "ProcessId": 2048,
            "ParentProcessName": r"C:\Windows\explorer.exe",
            "CommandLine": r'"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE" /n "Q4_Invoice.docx"',
            "TokenElevationType": "%%1936",
        },
    )
    p_powershell = _base_event(
        t2,
        hostname,
        4688,
        "Process Creation",
        {
            "SubjectUserName": username,
            "SubjectDomainName": WINDOWS_DOMAIN,
            "NewProcessId": 7844,
            "NewProcessName": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "ProcessId": 4112,
            "ParentProcessName": r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
            "CommandLine": (
                "powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden "
                f"-ExecutionPolicy Bypass -EncodedCommand {encoded_cmd}"
            ),
            "TokenElevationType": "%%1936",
        },
    )
    return [
        GeneratedWindowsRecord(t0, 0, p_explorer, scenario_id="INC-003"),
        GeneratedWindowsRecord(t1, 1, p_winword, scenario_id="INC-003"),
        GeneratedWindowsRecord(t2, 2, p_powershell, scenario_id="INC-003"),
    ]


def _planted_benign002_standard_account() -> list[GeneratedWindowsRecord]:
    """Plant BENIGN-002: Legitimate account creation without admin group escalation."""
    t_create = WINDOW_START + timedelta(hours=14, minutes=5, seconds=10)
    t_group = WINDOW_START + timedelta(hours=14, minutes=6, seconds=0)
    hostname = "WIN-DC-01"
    actor = "it_helpdesk"
    new_user = "intern_jdoe"
    member_sid = "S-1-5-21-3948102-119283-448102-2204"

    create_payload = _base_event(
        t_create,
        hostname,
        4720,
        "User Account Management",
        {
            "TargetUserName": new_user,
            "TargetDomainName": WINDOWS_DOMAIN,
            "TargetSid": member_sid,
            "SubjectUserName": actor,
            "SubjectDomainName": WINDOWS_DOMAIN,
            "SamAccountName": new_user,
            "PrivilegeList": "-",
        },
    )
    group_payload = _base_event(
        t_group,
        hostname,
        4732,
        "Security Group Management",
        {
            "MemberName": f"CN={new_user},CN=Users,DC=corp,DC=local",
            "MemberSid": member_sid,
            "TargetUserName": "Remote Desktop Users",
            "TargetDomainName": "Builtin",
            "TargetSid": "S-1-5-32-555",
            "SubjectUserName": actor,
            "SubjectDomainName": WINDOWS_DOMAIN,
            "AccountName": new_user,
        },
    )
    return [
        GeneratedWindowsRecord(t_create, 0, create_payload, scenario_id="BENIGN-002"),
        GeneratedWindowsRecord(t_group, 1, group_payload, scenario_id="BENIGN-002"),
    ]


def _planted_benign003_ordinary_powershell() -> list[GeneratedWindowsRecord]:
    """Plant BENIGN-003: Ordinary interactive PowerShell execution from Windows Terminal."""
    t0 = WINDOW_START + timedelta(hours=16, minutes=10, seconds=0)
    t1 = WINDOW_START + timedelta(hours=16, minutes=10, seconds=12)
    t2 = WINDOW_START + timedelta(hours=16, minutes=10, seconds=20)
    hostname = "WS-ENG-027"
    username = "david.kim"

    p_explorer = _base_event(
        t0,
        hostname,
        4688,
        "Process Creation",
        {
            "SubjectUserName": username,
            "SubjectDomainName": WINDOWS_DOMAIN,
            "NewProcessId": 3100,
            "NewProcessName": r"C:\Windows\explorer.exe",
            "ProcessId": 1204,
            "ParentProcessName": r"C:\Windows\System32\userinit.exe",
            "CommandLine": r"C:\Windows\explorer.exe",
            "TokenElevationType": "%%1936",
        },
    )
    p_terminal = _base_event(
        t1,
        hostname,
        4688,
        "Process Creation",
        {
            "SubjectUserName": username,
            "SubjectDomainName": WINDOWS_DOMAIN,
            "NewProcessId": 5200,
            "NewProcessName": r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal\WindowsTerminal.exe",
            "ProcessId": 3100,
            "ParentProcessName": r"C:\Windows\explorer.exe",
            "CommandLine": "WindowsTerminal.exe",
            "TokenElevationType": "%%1936",
        },
    )
    p_powershell = _base_event(
        t2,
        hostname,
        4688,
        "Process Creation",
        {
            "SubjectUserName": username,
            "SubjectDomainName": WINDOWS_DOMAIN,
            "NewProcessId": 6420,
            "NewProcessName": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "ProcessId": 5200,
            "ParentProcessName": r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal\WindowsTerminal.exe",
            "CommandLine": 'powershell.exe -NoLogo -Command "Get-Service -Name wuauserv | Select-Object Name, Status"',
            "TokenElevationType": "%%1936",
        },
    )
    return [
        GeneratedWindowsRecord(t0, 0, p_explorer, scenario_id="BENIGN-003"),
        GeneratedWindowsRecord(t1, 1, p_terminal, scenario_id="BENIGN-003"),
        GeneratedWindowsRecord(t2, 2, p_powershell, scenario_id="BENIGN-003"),
    ]


def _build_background_windows_event(
    rng: random.Random,
    seq_order: int,
) -> GeneratedWindowsRecord:
    """Generate one realistic background Windows Security JSON event."""
    ts = WINDOW_START + timedelta(seconds=rng.randint(0, WINDOW_SECONDS - 1))
    hostname = rng.choice(WINDOWS_HOSTS)
    roll = rng.random()

    if roll < 0.38:
        user = rng.choice(NORMAL_USERS)
        ip = rng.choice(WORKSTATION_IPS + VPN_JUMP_IPS)
        logon_type = rng.choice((2, 3, 10))
        payload = _base_event(
            ts,
            hostname,
            4624,
            "Logon",
            {
                "TargetUserName": user,
                "TargetDomainName": WINDOWS_DOMAIN,
                "LogonType": logon_type,
                "IpAddress": ip,
                "IpPort": rng.randint(49152, 65535),
                "LogonProcessName": "NtLmSsp" if logon_type == 3 else "User32",
                "ProcessId": rng.randint(400, 1200),
                "ProcessName": r"C:\Windows\System32\svchost.exe",
            },
        )
    elif roll < 0.54:
        user = rng.choice(NORMAL_USERS)
        ip = rng.choice(WORKSTATION_IPS + STAGING_IPS)
        payload = _base_event(
            ts,
            hostname,
            4625,
            "Logon",
            {
                "TargetUserName": user,
                "TargetDomainName": WINDOWS_DOMAIN,
                "LogonType": 3,
                "IpAddress": ip,
                "IpPort": rng.randint(49152, 65535),
                "FailureReason": "%%2313",
                "Status": "0xC000006D",
                "SubStatus": "0xC000006A",
                "ProcessId": rng.randint(400, 1200),
                "ProcessName": r"C:\Windows\System32\svchost.exe",
            },
        )
    elif roll < 0.94:
        user = rng.choice(NORMAL_USERS)
        proc_path, parent_path, cmd = rng.choice(SAFE_WINDOWS_PROCESSES)
        ppid = rng.randint(1000, 9000)
        pid = rng.randint(9001, 29999)
        payload = _base_event(
            ts,
            hostname,
            4688,
            "Process Creation",
            {
                "SubjectUserName": user,
                "SubjectDomainName": WINDOWS_DOMAIN,
                "NewProcessId": pid,
                "NewProcessName": proc_path,
                "ProcessId": ppid,
                "ParentProcessName": parent_path,
                "CommandLine": cmd,
                "TokenElevationType": "%%1936",
            },
        )
    elif roll < 0.97:
        acct = f"svc_app_{rng.randint(1, 25):02d}"
        actor = "it_helpdesk"
        payload = _base_event(
            ts,
            "WIN-DC-01",
            4720,
            "User Account Management",
            {
                "TargetUserName": acct,
                "TargetDomainName": WINDOWS_DOMAIN,
                "TargetSid": f"S-1-5-21-3948102-119283-448102-{3000 + rng.randint(1, 500)}",
                "SubjectUserName": actor,
                "SubjectDomainName": WINDOWS_DOMAIN,
                "SamAccountName": acct,
                "PrivilegeList": "-",
            },
        )
    else:
        acct = f"svc_app_{rng.randint(1, 25):02d}"
        group_name = rng.choice(SAFE_LOCAL_GROUPS)
        payload = _base_event(
            ts,
            "WIN-DC-01",
            4732,
            "Security Group Management",
            {
                "MemberName": f"CN={acct},CN=Users,DC=corp,DC=local",
                "MemberSid": f"S-1-5-21-3948102-119283-448102-{3000 + rng.randint(1, 500)}",
                "TargetUserName": group_name,
                "TargetDomainName": WINDOWS_DOMAIN,
                "TargetSid": "S-1-5-32-555",
                "SubjectUserName": "it_helpdesk",
                "SubjectDomainName": WINDOWS_DOMAIN,
                "AccountName": acct,
            },
        )

    return GeneratedWindowsRecord(timestamp=ts, seq_order=seq_order, payload=payload)


def generate_windows_records(
    rng: random.Random,
    total_count: int,
) -> list[GeneratedWindowsRecord]:
    """Generate exact count of chronologically sorted Windows Security JSON records."""
    planted = (
        _planted_inc002_new_admin_account()
        + _planted_inc003_suspicious_powershell()
        + _planted_benign002_standard_account()
        + _planted_benign003_ordinary_powershell()
    )
    if total_count < len(planted):
        raise ValueError(
            f"total_count ({total_count}) is smaller than planted Windows count ({len(planted)})"
        )

    background_count = total_count - len(planted)
    records = planted + [
        _build_background_windows_event(rng, seq_order=100 + idx)
        for idx in range(background_count)
    ]
    records.sort(key=lambda item: (item.timestamp, item.seq_order))

    for record_idx, rec in enumerate(records, start=1):
        rec.payload["EventRecordID"] = 100_000 + record_idx

    return records


def parse_windows_jsonl_line(
    raw_line: str,
    line_number: int,
    source_file: str = WINDOWS_FILENAME,
) -> CanonicalEvent:
    """Parse one generated Windows Security JSONL line into a CanonicalEvent."""
    line = raw_line.rstrip("\r\n")
    payload = json.loads(line)
    if not isinstance(payload, dict):
        raise ValueError(f"{source_file}:{line_number} must be a JSON object")

    event_id = int(payload["EventID"])
    hostname = str(payload["Computer"])
    timestamp = datetime.fromisoformat(str(payload["Timestamp"]).replace("Z", "+00:00"))
    event_data: dict[str, Any] = payload.get("EventData", {})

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

    if event_id == 4624:
        category = EventCategory.AUTHENTICATION
        action = "logon_success"
        username = event_data.get("TargetUserName")
        source_ip = event_data.get("IpAddress")
        raw_proc = event_data.get("ProcessName")
        process_name = PureWindowsPath(raw_proc).name if raw_proc else None
        process_id = event_data.get("ProcessId")
        additional_fields.update(
            {
                "target_domain_name": event_data.get("TargetDomainName"),
                "logon_type": event_data.get("LogonType"),
                "logon_process_name": event_data.get("LogonProcessName"),
                "ip_port": event_data.get("IpPort"),
                "process_path": raw_proc,
            }
        )
    elif event_id == 4625:
        category = EventCategory.AUTHENTICATION
        action = "logon_failure"
        severity = EventSeverity.LOW
        username = event_data.get("TargetUserName")
        source_ip = event_data.get("IpAddress")
        raw_proc = event_data.get("ProcessName")
        process_name = PureWindowsPath(raw_proc).name if raw_proc else None
        process_id = event_data.get("ProcessId")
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
    elif event_id == 4720:
        category = EventCategory.ACCOUNT_MANAGEMENT
        action = "user_created"
        username = event_data.get("TargetUserName")
        additional_fields.update(
            {
                "subject_user_name": event_data.get("SubjectUserName"),
                "subject_domain_name": event_data.get("SubjectDomainName"),
                "target_domain_name": event_data.get("TargetDomainName"),
                "target_sid": event_data.get("TargetSid"),
                "sam_account_name": event_data.get("SamAccountName"),
            }
        )
    elif event_id == 4732:
        category = EventCategory.ACCOUNT_MANAGEMENT
        action = "group_member_added"
        username = event_data.get("AccountName") or event_data.get("MemberName")
        additional_fields.update(
            {
                "group_name": event_data.get("TargetUserName"),
                "target_domain_name": event_data.get("TargetDomainName"),
                "target_sid": event_data.get("TargetSid"),
                "member_name": event_data.get("MemberName"),
                "member_sid": event_data.get("MemberSid"),
                "subject_user_name": event_data.get("SubjectUserName"),
            }
        )
    elif event_id == 4688:
        category = EventCategory.PROCESS
        action = "process_created"
        username = event_data.get("SubjectUserName")
        raw_proc = event_data.get("NewProcessName")
        process_name = PureWindowsPath(raw_proc).name if raw_proc else None
        process_id = event_data.get("NewProcessId")
        parent_process_id = event_data.get("ProcessId")
        command_line = event_data.get("CommandLine")
        additional_fields.update(
            {
                "new_process_path": raw_proc,
                "parent_process_name": event_data.get("ParentProcessName"),
                "subject_domain_name": event_data.get("SubjectDomainName"),
                "token_elevation_type": event_data.get("TokenElevationType"),
            }
        )
    else:
        raise ValueError(f"Unsupported Windows EventID in {source_file}:{line_number}: {event_id}")

    return CanonicalEvent(
        event_id=compute_event_id(source_file, line_number, line),
        timestamp=timestamp,
        source_type=SourceType.WINDOWS,
        source_file=source_file,
        source_line_number=line_number,
        source_event_id=event_id,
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
