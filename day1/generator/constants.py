"""Shared constants, synthetic infrastructure pools, and deterministic IDs."""

from datetime import datetime, timezone
import uuid

DEFAULT_SEED = 42
DEFAULT_LINUX_COUNT = 10_000
DEFAULT_WINDOWS_COUNT = 10_000

LINUX_FILENAME = "linux_auth.log"
WINDOWS_FILENAME = "windows_security.jsonl"
GROUND_TRUTH_FILENAME = "ground_truth.json"

WINDOW_START = datetime(2026, 12, 1, 0, 0, 0, tzinfo=timezone.utc)
WINDOW_SECONDS = 86_400

EVENT_UUID_NAMESPACE = uuid.UUID("6d12e87e-2d1a-4b4e-9b4a-948c7e13b0a1")

LINUX_HOSTS = (
    "web-prod-01",
    "web-prod-02",
    "app-srv-01",
    "db-internal-01",
    "bastion-01",
    "ci-runner-01",
)

WINDOWS_HOSTS = (
    "WIN-DC-01",
    "WIN-APP-01",
    "WIN-FS-01",
    "WS-FIN-014",
    "WS-ENG-027",
    "WS-HR-008",
)

WINDOWS_DOMAIN = "CORP"

# Synthetic RFC 1918 private addresses only.
WORKSTATION_IPS = tuple(f"10.10.1.{i}" for i in range(10, 45))
VPN_JUMP_IPS = tuple(f"10.10.20.{i}" for i in range(10, 35))
STAGING_IPS = tuple(f"172.16.50.{i}" for i in range(10, 30))

# Dedicated IPs reserved for planted scenarios & lookalikes to prevent overlap.
INC001_ATTACKER_IP = "192.168.100.44"
BENIGN001_USER_IP = "10.10.25.55"

HOST_IP_MAP = {
    "web-prod-01": "10.10.2.11",
    "web-prod-02": "10.10.2.12",
    "app-srv-01": "10.10.2.21",
    "db-internal-01": "10.10.2.31",
    "bastion-01": "10.10.2.5",
    "ci-runner-01": "10.10.2.41",
    "WIN-DC-01": "10.10.3.10",
    "WIN-APP-01": "10.10.3.20",
    "WIN-FS-01": "10.10.3.30",
    "WS-FIN-014": "10.10.1.14",
    "WS-ENG-027": "10.10.1.27",
    "WS-HR-008": "10.10.1.8",
}

NORMAL_USERS = (
    "alice.morgan",
    "bob.patel",
    "carol.chen",
    "david.kim",
    "elena.rossi",
    "frank.miller",
    "svc_deploy",
    "svc_backup",
    "it_helpdesk",
)

INVALID_USERNAMES = (
    "oracle",
    "testuser",
    "admin_old",
    "guest123",
    "postgres_bak",
    "ftpuser",
)

SAFE_SUDO_COMMANDS = (
    "/usr/bin/systemctl status nginx",
    "/usr/bin/journalctl -u app.service -n 50",
    "/usr/bin/tail -n 100 /var/log/syslog",
    "/usr/bin/df -h",
    "/usr/bin/apt-get update",
)

SAFE_SYSTEMD_MESSAGES = (
    "Started Daily apt download activities.",
    "Finished Rotate log files.",
    "Started Session cleanup service.",
    "Reached target Multi-User System.",
)

SAFE_WINDOWS_PROCESSES = (
    (
        r"C:\Windows\System32\svchost.exe",
        r"C:\Windows\System32\services.exe",
        r"C:\Windows\System32\svchost.exe -k netsvcs -p",
    ),
    (
        r"C:\Windows\System32\taskhostw.exe",
        r"C:\Windows\System32\svchost.exe",
        "taskhostw.exe",
    ),
    (
        r"C:\Windows\System32\whoami.exe",
        r"C:\Windows\System32\cmd.exe",
        "whoami.exe /groups",
    ),
    (
        r"C:\Windows\System32\notepad.exe",
        r"C:\Windows\explorer.exe",
        r"notepad.exe C:\Users\Public\notes.txt",
    ),
    (
        r"C:\Program Files\Git\cmd\git.exe",
        r"C:\Windows\System32\cmd.exe",
        "git.exe status",
    ),
)

SAFE_LOCAL_GROUPS = (
    "Remote Desktop Users",
    "Developers",
    "Print Operators",
    "Backup Operators",
)


def compute_event_id(source_file: str, source_line_number: int, raw_event: str) -> str:
    """Compute a deterministic UUID5 event identifier from source coordinates and evidence."""
    key = f"{source_file}:{source_line_number}:{raw_event}"
    return str(uuid.uuid5(EVENT_UUID_NAMESPACE, key))
