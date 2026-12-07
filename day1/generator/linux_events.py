"""Synthetic Linux authentication/syslog generator and record parser."""

from dataclasses import dataclass
from datetime import datetime, timedelta
import random
import re
from typing import Any

from app.schemas.event import CanonicalEvent, EventCategory, EventSeverity, SourceType
from generator.constants import (
    BENIGN001_USER_IP,
    INC001_ATTACKER_IP,
    INVALID_USERNAMES,
    LINUX_FILENAME,
    LINUX_HOSTS,
    NORMAL_USERS,
    SAFE_SUDO_COMMANDS,
    SAFE_SYSTEMD_MESSAGES,
    STAGING_IPS,
    VPN_JUMP_IPS,
    WINDOW_SECONDS,
    WINDOW_START,
    WORKSTATION_IPS,
    compute_event_id,
)


@dataclass(frozen=True)
class GeneratedLinuxRecord:
    """Internal pre-serialization Linux log event."""

    timestamp: datetime
    seq_order: int
    raw_event: str
    scenario_id: str | None = None


_SYSLOG_PREFIX_RE = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)\s+"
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


def _fmt_ts(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%dT%H:%M:%SZ")


def _planted_inc001_brute_force(rng: random.Random) -> list[GeneratedLinuxRecord]:
    """Plant INC-001: 8 failed SSH logins followed by 1 successful login within 6 minutes."""
    base_ts = WINDOW_START + timedelta(hours=8, minutes=12, seconds=5)
    records: list[GeneratedLinuxRecord] = []
    hostname = "bastion-01"
    username = "ops_admin"
    source_ip = INC001_ATTACKER_IP

    offset_seconds = 0
    for idx in range(8):
        offset_seconds += rng.randint(18, 45)
        ts = base_ts + timedelta(seconds=offset_seconds)
        pid = 22100 + idx
        port = 44100 + idx
        raw = (
            f"{_fmt_ts(ts)} {hostname} sshd[{pid}]: "
            f"Failed password for {username} from {source_ip} port {port} ssh2"
        )
        records.append(
            GeneratedLinuxRecord(
                timestamp=ts,
                seq_order=idx,
                raw_event=raw,
                scenario_id="INC-001",
            )
        )

    success_ts = base_ts + timedelta(seconds=offset_seconds + rng.randint(12, 30))
    success_raw = (
        f"{_fmt_ts(success_ts)} {hostname} sshd[22199]: "
        f"Accepted password for {username} from {source_ip} port 44199 ssh2"
    )
    records.append(
        GeneratedLinuxRecord(
            timestamp=success_ts,
            seq_order=8,
            raw_event=success_raw,
            scenario_id="INC-001",
        )
    )
    return records


def _planted_benign001_failed_logins(rng: random.Random) -> list[GeneratedLinuxRecord]:
    """Plant BENIGN-001: 4 failed SSH logins without any subsequent successful login."""
    base_ts = WINDOW_START + timedelta(hours=9, minutes=40, seconds=0)
    records: list[GeneratedLinuxRecord] = []
    hostname = "web-prod-01"
    username = "bob.patel"
    source_ip = BENIGN001_USER_IP

    offset_seconds = 0
    for idx in range(4):
        offset_seconds += rng.randint(10, 25)
        ts = base_ts + timedelta(seconds=offset_seconds)
        pid = 25100 + idx
        port = 55100 + idx
        raw = (
            f"{_fmt_ts(ts)} {hostname} sshd[{pid}]: "
            f"Failed password for {username} from {source_ip} port {port} ssh2"
        )
        records.append(
            GeneratedLinuxRecord(
                timestamp=ts,
                seq_order=idx,
                raw_event=raw,
                scenario_id="BENIGN-001",
            )
        )
    return records


def _build_background_linux_event(
    rng: random.Random,
    seq_order: int,
) -> GeneratedLinuxRecord:
    """Generate one realistic background Linux auth/syslog record."""
    ts = WINDOW_START + timedelta(seconds=rng.randint(0, WINDOW_SECONDS - 1))
    hostname = rng.choice(LINUX_HOSTS)
    pid = rng.randint(1000, 59999)
    roll = rng.random()

    if roll < 0.24:
        user = rng.choice(NORMAL_USERS)
        ip = rng.choice(WORKSTATION_IPS + VPN_JUMP_IPS)
        port = rng.randint(32768, 60999)
        method = rng.choice(("publickey", "publickey", "password"))
        raw = f"{_fmt_ts(ts)} {hostname} sshd[{pid}]: Accepted {method} for {user} from {ip} port {port} ssh2"
    elif roll < 0.42:
        user = rng.choice(NORMAL_USERS)
        ip = rng.choice(WORKSTATION_IPS + STAGING_IPS)
        port = rng.randint(32768, 60999)
        raw = f"{_fmt_ts(ts)} {hostname} sshd[{pid}]: Failed password for {user} from {ip} port {port} ssh2"
    elif roll < 0.56:
        user = rng.choice(INVALID_USERNAMES)
        ip = rng.choice(STAGING_IPS + VPN_JUMP_IPS)
        port = rng.randint(32768, 60999)
        raw = (
            f"{_fmt_ts(ts)} {hostname} sshd[{pid}]: "
            f"Failed password for invalid user {user} from {ip} port {port} ssh2"
        )
    elif roll < 0.72:
        user = rng.choice(NORMAL_USERS)
        if rng.random() < 0.5:
            uid = 1000 + NORMAL_USERS.index(user)
            raw = (
                f"{_fmt_ts(ts)} {hostname} sshd[{pid}]: "
                f"pam_unix(sshd:session): session opened for user {user}(uid={uid}) by (uid=0)"
            )
        else:
            raw = (
                f"{_fmt_ts(ts)} {hostname} sshd[{pid}]: "
                f"pam_unix(sshd:session): session closed for user {user}"
            )
    elif roll < 0.84:
        user = rng.choice(NORMAL_USERS)
        cmd = rng.choice(SAFE_SUDO_COMMANDS)
        tty_num = rng.randint(0, 3)
        raw = (
            f"{_fmt_ts(ts)} {hostname} sudo[{pid}]: "
            f"{user} : TTY=pts/{tty_num} ; PWD=/home/{user} ; USER=root ; COMMAND={cmd}"
        )
    elif roll < 0.88:
        svc_idx = rng.randint(1, 30)
        acct = f"ci_worker_{svc_idx:02d}"
        if rng.random() < 0.5:
            uid = 2000 + svc_idx
            raw = (
                f"{_fmt_ts(ts)} {hostname} useradd[{pid}]: "
                f"new user: name={acct}, UID={uid}, GID={uid}, home=/home/{acct}, shell=/bin/bash"
            )
        else:
            raw = f"{_fmt_ts(ts)} {hostname} usermod[{pid}]: add '{acct}' to group 'docker'"
    elif roll < 0.96:
        if rng.random() < 0.5:
            raw = (
                f"{_fmt_ts(ts)} {hostname} CRON[{pid}]: "
                "pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)"
            )
        else:
            raw = (
                f"{_fmt_ts(ts)} {hostname} CRON[{pid}]: "
                "pam_unix(cron:session): session closed for user root"
            )
    else:
        msg = rng.choice(SAFE_SYSTEMD_MESSAGES)
        raw = f"{_fmt_ts(ts)} {hostname} systemd[1]: {msg}"

    return GeneratedLinuxRecord(timestamp=ts, seq_order=seq_order, raw_event=raw)


def generate_linux_records(
    rng: random.Random,
    total_count: int,
) -> list[GeneratedLinuxRecord]:
    """Generate exact count of chronologically sorted Linux auth/syslog records."""
    planted = _planted_inc001_brute_force(rng) + _planted_benign001_failed_logins(rng)
    if total_count < len(planted):
        raise ValueError(
            f"total_count ({total_count}) is smaller than planted Linux count ({len(planted)})"
        )

    background_count = total_count - len(planted)
    records = planted + [
        _build_background_linux_event(rng, seq_order=100 + idx)
        for idx in range(background_count)
    ]
    records.sort(key=lambda item: (item.timestamp, item.seq_order))
    return records


def parse_linux_log_line(
    raw_line: str,
    line_number: int,
    source_file: str = LINUX_FILENAME,
) -> CanonicalEvent:
    """Parse one generated Linux auth.log line into a validated CanonicalEvent."""
    line = raw_line.rstrip("\r\n")
    prefix_match = _SYSLOG_PREFIX_RE.match(line)
    if not prefix_match:
        raise ValueError(f"{source_file}:{line_number} does not match expected syslog format: {line}")

    ts_raw = prefix_match.group("timestamp")
    hostname = prefix_match.group("hostname")
    process_name = prefix_match.group("process")
    pid = int(prefix_match.group("pid"))
    message = prefix_match.group("message")
    timestamp = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))

    username: str | None = None
    source_ip: str | None = None
    command_line: str | None = None
    additional_fields: dict[str, Any] = {}
    event_category = EventCategory.SYSTEM
    action = "system_message"
    severity = EventSeverity.INFORMATIONAL

    if m := _SSH_ACCEPTED_RE.match(message):
        event_category = EventCategory.AUTHENTICATION
        action = "login_success"
        username = m.group("username")
        source_ip = m.group("source_ip")
        additional_fields = {
            "auth_method": m.group("method"),
            "source_port": int(m.group("port")),
        }
    elif m := _SSH_FAILED_RE.match(message):
        event_category = EventCategory.AUTHENTICATION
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
        event_category = (
            EventCategory.SYSTEM if service == "cron" else EventCategory.AUTHENTICATION
        )
        action = "session_opened"
        username = m.group("username")
        additional_fields = {
            "pam_service": service,
            "uid": int(m.group("uid")),
            "by_uid": int(m.group("by_uid")),
        }
    elif m := _PAM_CLOSE_RE.match(message):
        service = m.group("service")
        event_category = (
            EventCategory.SYSTEM if service == "cron" else EventCategory.AUTHENTICATION
        )
        action = "session_closed"
        username = m.group("username")
        additional_fields = {"pam_service": service}
    elif m := _SUDO_RE.match(message):
        event_category = EventCategory.PRIVILEGE_ESCALATION
        action = "sudo_command"
        username = m.group("username")
        command_line = m.group("command")
        additional_fields = {
            "tty": m.group("tty"),
            "pwd": m.group("pwd"),
            "target_user": m.group("target_user"),
        }
    elif m := _USERADD_RE.match(message):
        event_category = EventCategory.ACCOUNT_MANAGEMENT
        action = "user_created"
        username = m.group("username")
        additional_fields = {
            "uid": int(m.group("uid")),
            "gid": int(m.group("gid")),
            "home": m.group("home"),
            "shell": m.group("shell"),
        }
    elif m := _USERMOD_RE.match(message):
        event_category = EventCategory.ACCOUNT_MANAGEMENT
        action = "group_member_added"
        username = m.group("username")
        additional_fields = {"group_name": m.group("group")}

    return CanonicalEvent(
        event_id=compute_event_id(source_file, line_number, line),
        timestamp=timestamp,
        source_type=SourceType.LINUX,
        source_file=source_file,
        source_line_number=line_number,
        source_event_id=None,
        hostname=hostname,
        event_category=event_category,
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
