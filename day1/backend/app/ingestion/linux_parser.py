"""Production Linux authentication and syslog parser."""

import re
from typing import Any

from pydantic import ValidationError

from app.ingestion.exceptions import (
    IngestionParseError,
    compute_deterministic_event_id,
    parse_utc_timestamp,
)
from app.schemas.event import CanonicalEvent, EventCategory, EventSeverity, SourceType

_SYSLOG_PREFIX_RE = re.compile(
    r"^(?P<timestamp>\S+)\s+"
    r"(?P<hostname>\S+)\s+"
    r"(?P<process>[A-Za-z0-9_.-]+)\[(?P<pid>\d+)\]:\s+"
    r"(?P<message>.+)$"
)
_SSH_ACCEPTED_RE = re.compile(
    r"^Accepted (?P<method>\S+) for (?P<username>\S+) from (?P<source_ip>\S+) port (?P<port>\d+) ssh2$"
)
_SSH_FAILED_RE = re.compile(
    r"^Failed password for (?P<invalid>invalid user )?(?P<username>\S+) from (?P<source_ip>\S+) port (?P<port>\d+) ssh2$"
)
_PAM_OPEN_RE = re.compile(
    r"^pam_unix\((?P<service>[^:]+):session\): session opened for user (?P<username>[^(]+)\(uid=(?P<uid>\d+)\) by \(uid=(?P<by_uid>\d+)\)$"
)
_PAM_CLOSE_RE = re.compile(
    r"^pam_unix\((?P<service>[^:]+):session\): session closed for user (?P<username>\S+)$"
)
_SUDO_RE = re.compile(
    r"^(?P<username>\S+) : TTY=(?P<tty>\S+) ; PWD=(?P<pwd>\S+) ; USER=(?P<target_user>\S+) ; COMMAND=(?P<command>.+)$"
)
_USERADD_RE = re.compile(
    r"^new user: name=(?P<username>[^,]+), UID=(?P<uid>\d+), GID=(?P<gid>\d+), home=(?P<home>[^,]+), shell=(?P<shell>\S+)$"
)
_USERMOD_RE = re.compile(
    r"^add '(?P<username>[^']+)' to group '(?P<group>[^']+)'$"
)


def parse_linux_line(
    raw_line: str,
    line_number: int,
    source_file: str = "linux_auth.log",
) -> CanonicalEvent:
    """Parse one Linux auth/syslog line into a validated CanonicalEvent."""
    line = raw_line.rstrip("\r\n")
    if not line.strip():
        raise IngestionParseError(source_file, line_number, "Empty or whitespace-only log line")

    prefix_match = _SYSLOG_PREFIX_RE.match(line)
    if not prefix_match:
        raise IngestionParseError(
            source_file,
            line_number,
            "Line does not match expected '<ISO8601-UTC> <hostname> <process>[<pid>]: <message>' format",
        )

    timestamp = parse_utc_timestamp(prefix_match.group("timestamp"), source_file, line_number)
    hostname = prefix_match.group("hostname")
    process_name = prefix_match.group("process")
    pid = int(prefix_match.group("pid"))
    message = prefix_match.group("message")

    username: str | None = None
    source_ip: str | None = None
    command_line: str | None = None
    additional_fields: dict[str, Any] = {}
    severity = EventSeverity.INFORMATIONAL

    if m := _SSH_ACCEPTED_RE.match(message):
        category = EventCategory.AUTHENTICATION
        action = "login_success"
        username = m.group("username")
        source_ip = m.group("source_ip")
        additional_fields = {
            "auth_method": m.group("method"),
            "source_port": int(m.group("port")),
        }
    elif m := _SSH_FAILED_RE.match(message):
        category = EventCategory.AUTHENTICATION
        is_invalid = bool(m.group("invalid"))
        action = "invalid_user_login_failure" if is_invalid else "login_failure"
        username = m.group("username")
        source_ip = m.group("source_ip")
        severity = EventSeverity.LOW
        additional_fields = {
            "invalid_user": is_invalid,
            "source_port": int(m.group("port")),
        }
    elif m := _PAM_OPEN_RE.match(message):
        service = m.group("service")
        category = EventCategory.SYSTEM if service == "cron" else EventCategory.AUTHENTICATION
        action = "session_opened"
        username = m.group("username")
        additional_fields = {
            "pam_service": service,
            "uid": int(m.group("uid")),
            "by_uid": int(m.group("by_uid")),
        }
    elif m := _PAM_CLOSE_RE.match(message):
        service = m.group("service")
        category = EventCategory.SYSTEM if service == "cron" else EventCategory.AUTHENTICATION
        action = "session_closed"
        username = m.group("username")
        additional_fields = {"pam_service": service}
    elif m := _SUDO_RE.match(message):
        category = EventCategory.PRIVILEGE_ESCALATION
        action = "sudo_command"
        username = m.group("username")
        command_line = m.group("command")
        additional_fields = {
            "tty": m.group("tty"),
            "pwd": m.group("pwd"),
            "target_user": m.group("target_user"),
        }
    elif m := _USERADD_RE.match(message):
        category = EventCategory.ACCOUNT_MANAGEMENT
        action = "user_created"
        username = m.group("username")
        additional_fields = {
            "uid": int(m.group("uid")),
            "gid": int(m.group("gid")),
            "home": m.group("home"),
            "shell": m.group("shell"),
        }
    elif m := _USERMOD_RE.match(message):
        category = EventCategory.ACCOUNT_MANAGEMENT
        action = "group_member_added"
        username = m.group("username")
        additional_fields = {"group_name": m.group("group")}
    elif process_name in {"systemd", "systemd-logind"} and message.strip():
        category = EventCategory.SYSTEM
        action = "system_message"
    else:
        raise IngestionParseError(
            source_file,
            line_number,
            f"Unrecognized Linux log message for process '{process_name}': {message}",
        )

    try:
        return CanonicalEvent(
            event_id=compute_deterministic_event_id(source_file, line_number, line),
            timestamp=timestamp,
            source_type=SourceType.LINUX,
            source_file=source_file,
            source_line_number=line_number,
            source_event_id=None,
            hostname=hostname,
            event_category=category,
            action=action,
            username=username,
            source_ip=source_ip,
            destination_ip=None,
            process_name=process_name,
            process_id=pid,
            parent_process_id=None,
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
