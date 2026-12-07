"""Deterministic detection rules for SentinelDesk."""

from collections import defaultdict, deque
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
import re
from typing import Protocol

from app.models.event import Event

SSH_FAILURE_ACTIONS = frozenset({"login_failure", "invalid_user_login_failure"})
SSH_SUCCESS_ACTION = "login_success"

POWERSHELL_EXECUTABLES = frozenset({"powershell.exe", "pwsh.exe"})
SUSPICIOUS_PARENT_EXECUTABLES = frozenset(
    {
        "winword.exe",
        "excel.exe",
        "powerpnt.exe",
        "outlook.exe",
        "onenote.exe",
        "msaccess.exe",
        "wscript.exe",
        "cscript.exe",
        "mshta.exe",
        "rundll32.exe",
        "regsvr32.exe",
    }
)

_POWERSHELL_INDICATOR_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("encoded_command", re.compile(r"(?:^|\s)[-/](?:encodedcommand|enc|ec)(?:\s|$)", re.IGNORECASE)),
    (
        "hidden_window",
        re.compile(r"(?:^|\s)[-/](?:windowstyle|win|w)\s+hidden(?:\s|$)", re.IGNORECASE),
    ),
    (
        "execution_policy_bypass",
        re.compile(r"(?:^|\s)[-/](?:executionpolicy|ep)\s+bypass(?:\s|$)", re.IGNORECASE),
    ),
    (
        "download_or_eval_cradle",
        re.compile(
            r"(?:downloadstring|downloadfile|frombase64string|invoke-expression|\biex\b)",
            re.IGNORECASE,
        ),
    ),
)

_CN_PREFIX_RE = re.compile(r"^CN=([^,]+)", re.IGNORECASE)


@dataclass(frozen=True)
class AlertCandidate:
    """Unsaved alert emitted by a detection rule prior to persistence."""

    rule_id: str
    title: str
    description: str
    severity: str
    hostname: str
    username: str | None
    source_ip: str | None
    first_seen: datetime
    last_seen: datetime
    evidence_event_ids: list[str]


class DetectionRule(Protocol):
    """Protocol implemented by deterministic SentinelDesk detection rules."""

    rule_id: str

    def evaluate(self, events: Sequence[Event]) -> list[AlertCandidate]:
        """Evaluate persisted events and return qualifying alert candidates."""


class SshBruteForceSuccessRule:
    """SD-RULE-001: Detect SSH brute force attempts followed by a successful SSH login."""

    rule_id: str = "SD-RULE-001"
    title: str = "SSH Brute Force Followed by Successful Login"
    severity: str = "high"

    def __init__(
        self,
        failure_threshold: int = 5,
        window_minutes: int = 10,
    ) -> None:
        if failure_threshold < 1:
            raise ValueError("failure_threshold must be at least 1")
        if window_minutes < 1:
            raise ValueError("window_minutes must be at least 1")
        self.failure_threshold = failure_threshold
        self.window = timedelta(minutes=window_minutes)
        self.window_minutes = window_minutes

    def evaluate(self, events: Sequence[Event]) -> list[AlertCandidate]:
        """Evaluate persisted SSH authentication events for brute-force-then-success sequences."""
        grouped: dict[tuple[str, str, str], list[Event]] = defaultdict(list)

        for event in events:
            if not self._is_qualifying_ssh_auth_event(event):
                continue
            assert event.username is not None
            assert event.source_ip is not None
            grouped[(event.hostname, event.username, event.source_ip)].append(event)

        candidates: list[AlertCandidate] = []
        for (hostname, username, source_ip), group_events in sorted(grouped.items()):
            ordered = sorted(
                group_events,
                key=lambda evt: (evt.timestamp, evt.source_line_number or 0, evt.event_id),
            )
            candidates.extend(self._scan_group(hostname, username, source_ip, ordered))

        candidates.sort(key=lambda item: (item.first_seen, item.last_seen, item.hostname))
        return candidates

    def _is_qualifying_ssh_auth_event(self, event: Event) -> bool:
        if event.source_type != "linux":
            return False
        if event.event_category != "authentication":
            return False
        if event.process_name != "sshd":
            return False
        if event.action not in SSH_FAILURE_ACTIONS and event.action != SSH_SUCCESS_ACTION:
            return False
        return bool(event.hostname and event.username and event.source_ip)

    def _scan_group(
        self,
        hostname: str,
        username: str,
        source_ip: str,
        ordered_events: list[Event],
    ) -> list[AlertCandidate]:
        recent_failures: deque[Event] = deque()
        candidates: list[AlertCandidate] = []

        for event in ordered_events:
            if event.action in SSH_FAILURE_ACTIONS:
                recent_failures.append(event)
                continue

            if event.action == SSH_SUCCESS_ACTION:
                cutoff = event.timestamp - self.window
                while recent_failures and recent_failures[0].timestamp < cutoff:
                    recent_failures.popleft()

                if len(recent_failures) >= self.failure_threshold:
                    evidence_events = list(recent_failures) + [event]
                    first_seen = evidence_events[0].timestamp
                    last_seen = evidence_events[-1].timestamp
                    failure_count = len(recent_failures)

                    candidates.append(
                        AlertCandidate(
                            rule_id=self.rule_id,
                            title=self.title,
                            description=(
                                f"Detected {failure_count} failed SSH login attempts for user "
                                f"'{username}' on host '{hostname}' from {source_ip} within "
                                f"{self.window_minutes} minutes, followed by a successful SSH login."
                            ),
                            severity=self.severity,
                            hostname=hostname,
                            username=username,
                            source_ip=source_ip,
                            first_seen=first_seen,
                            last_seen=last_seen,
                            evidence_event_ids=[evt.event_id for evt in evidence_events],
                        )
                    )

                # A successful login terminates the preceding failure streak.
                recent_failures.clear()

        return candidates


class NewAdminAccountRule:
    """SD-RULE-002: Detect new Windows account creation followed by local Administrators escalation."""

    rule_id: str = "SD-RULE-002"
    title: str = "New Account Added to Local Administrators"
    severity: str = "high"

    def __init__(self, window_minutes: int = 10) -> None:
        if window_minutes < 1:
            raise ValueError("window_minutes must be at least 1")
        self.window_minutes = window_minutes
        self.window = timedelta(minutes=window_minutes)

    def evaluate(self, events: Sequence[Event]) -> list[AlertCandidate]:
        """Correlate Event ID 4720 (user created) with 4732 (added to Administrators)."""
        grouped: dict[tuple[str, str], list[tuple[Event, str]]] = defaultdict(list)

        for event in events:
            if not self._is_qualifying_account_event(event):
                continue
            target_account = self._extract_target_account(event)
            if not target_account:
                continue
            if event.source_event_id == 4732 and not self._is_administrators_group(event):
                continue
            grouped[(event.hostname, target_account.lower())].append((event, target_account))

        candidates: list[AlertCandidate] = []
        for (hostname, _), items in sorted(grouped.items()):
            ordered = sorted(
                items,
                key=lambda pair: (
                    pair[0].timestamp,
                    pair[0].source_line_number or 0,
                    pair[0].event_id,
                ),
            )
            candidates.extend(self._scan_account_group(hostname, ordered))

        candidates.sort(key=lambda item: (item.first_seen, item.last_seen, item.hostname))
        return candidates

    def _is_qualifying_account_event(self, event: Event) -> bool:
        if event.source_type != "windows":
            return False
        if event.event_category != "account_management":
            return False
        if event.source_event_id not in {4720, 4732}:
            return False
        return bool(event.hostname)

    def _extract_target_account(self, event: Event) -> str | None:
        fields = event.additional_fields or {}
        if event.source_event_id == 4720:
            candidate = fields.get("sam_account_name") or event.username
        else:
            candidate = event.username or fields.get("member_name")

        if not isinstance(candidate, str):
            return None
        stripped = candidate.strip()
        if not stripped:
            return None
        if match := _CN_PREFIX_RE.match(stripped):
            return match.group(1).strip()
        return stripped

    def _is_administrators_group(self, event: Event) -> bool:
        fields = event.additional_fields or {}
        group_name = fields.get("group_name")
        return isinstance(group_name, str) and group_name.strip().lower() == "administrators"

    def _extract_actor(self, event: Event) -> str:
        fields = event.additional_fields or {}
        actor = fields.get("subject_user_name")
        if isinstance(actor, str) and actor.strip():
            return actor.strip()
        return "unknown"

    def _scan_account_group(
        self,
        hostname: str,
        ordered_items: list[tuple[Event, str]],
    ) -> list[AlertCandidate]:
        recent_creations: deque[tuple[Event, str]] = deque()
        candidates: list[AlertCandidate] = []

        for event, target_account in ordered_items:
            if event.source_event_id == 4720:
                recent_creations.append((event, target_account))
                continue

            if event.source_event_id == 4732:
                cutoff = event.timestamp - self.window
                while recent_creations and recent_creations[0][0].timestamp < cutoff:
                    recent_creations.popleft()

                if recent_creations:
                    creation_event, created_name = recent_creations.popleft()
                    recent_creations.clear()
                    create_actor = self._extract_actor(creation_event)
                    group_actor = self._extract_actor(event)

                    candidates.append(
                        AlertCandidate(
                            rule_id=self.rule_id,
                            title=self.title,
                            description=(
                                f"New account '{created_name}' created on '{hostname}' "
                                f"(actor '{create_actor}') and added to local Administrators "
                                f"(actor '{group_actor}') within {self.window_minutes} minutes."
                            ),
                            severity=self.severity,
                            hostname=hostname,
                            username=created_name,
                            source_ip=None,
                            first_seen=creation_event.timestamp,
                            last_seen=event.timestamp,
                            evidence_event_ids=[creation_event.event_id, event.event_id],
                        )
                    )

        return candidates


class SuspiciousPowerShellRule:
    """SD-RULE-003: Detect suspicious PowerShell execution with validated parent ancestry."""

    rule_id: str = "SD-RULE-003"
    title: str = "Suspicious PowerShell Execution"
    severity: str = "high"

    def evaluate(self, events: Sequence[Event]) -> list[AlertCandidate]:
        """Evaluate persisted Windows 4688 events and correlate process ancestry chains."""
        by_host: dict[str, list[Event]] = defaultdict(list)

        for event in events:
            if not self._is_qualifying_process_event(event):
                continue
            by_host[event.hostname].append(event)

        candidates: list[AlertCandidate] = []
        for hostname, host_events in sorted(by_host.items()):
            ordered = sorted(
                host_events,
                key=lambda evt: (evt.timestamp, evt.source_line_number or 0, evt.event_id),
            )
            candidates.extend(self._scan_host_processes(hostname, ordered))

        candidates.sort(key=lambda item: (item.first_seen, item.last_seen, item.hostname))
        return candidates

    def _is_qualifying_process_event(self, event: Event) -> bool:
        if event.source_type != "windows":
            return False
        if event.event_category != "process":
            return False
        if event.source_event_id != 4688 or event.action != "process_created":
            return False
        if not event.hostname or not event.process_name:
            return False
        return self._is_valid_pid(event.process_id)

    def _is_valid_pid(self, pid: str | None) -> bool:
        if pid is None:
            return False
        stripped = pid.strip()
        if not stripped.isdigit():
            return False
        return int(stripped) >= 0

    def _matching_indicators(self, command_line: str | None) -> list[str]:
        if not command_line:
            return []
        return [
            label
            for label, pattern in _POWERSHELL_INDICATOR_PATTERNS
            if pattern.search(command_line)
        ]

    def _build_ancestry_chain(
        self,
        child: Event,
        latest_by_pid: dict[str, Event],
    ) -> list[Event]:
        """Walk parent_process_id links upward through chronologically consistent events."""
        chain_reversed: list[Event] = [child]
        visited_event_ids: set[str] = {child.event_id}
        current = child

        while self._is_valid_pid(current.parent_process_id):
            assert current.parent_process_id is not None
            parent_pid = current.parent_process_id.strip()
            parent = latest_by_pid.get(parent_pid)
            if parent is None:
                break
            if parent.event_id in visited_event_ids:
                break
            if parent.timestamp > current.timestamp:
                break
            chain_reversed.append(parent)
            visited_event_ids.add(parent.event_id)
            current = parent

        chain_reversed.reverse()
        return chain_reversed

    def _scan_host_processes(
        self,
        hostname: str,
        ordered_events: list[Event],
    ) -> list[AlertCandidate]:
        latest_by_pid: dict[str, Event] = {}
        candidates: list[AlertCandidate] = []

        for event in ordered_events:
            assert event.process_name is not None
            assert event.process_id is not None
            proc_lower = event.process_name.strip().lower()

            if proc_lower in POWERSHELL_EXECUTABLES and self._is_valid_pid(event.parent_process_id):
                indicators = self._matching_indicators(event.command_line)
                if indicators:
                    chain = self._build_ancestry_chain(event, latest_by_pid)
                    ancestors = chain[:-1]
                    suspicious_parents = [
                        anc.process_name
                        for anc in ancestors
                        if anc.process_name
                        and anc.process_name.strip().lower() in SUSPICIOUS_PARENT_EXECUTABLES
                    ]
                    if ancestors and suspicious_parents:
                        chain_names = " -> ".join(
                            anc.process_name or "unknown" for anc in chain
                        )
                        candidates.append(
                            AlertCandidate(
                                rule_id=self.rule_id,
                                title=self.title,
                                description=(
                                    f"Suspicious PowerShell execution ({chain_names}) on host "
                                    f"'{hostname}' for user '{event.username or 'unknown'}' "
                                    f"with indicators: {', '.join(indicators)}."
                                ),
                                severity=self.severity,
                                hostname=hostname,
                                username=event.username,
                                source_ip=None,
                                first_seen=chain[0].timestamp,
                                last_seen=chain[-1].timestamp,
                                evidence_event_ids=[evt.event_id for evt in chain],
                            )
                        )

            # Register this process after evaluating it as a child so self-parenting cannot match.
            latest_by_pid[event.process_id.strip()] = event

        return candidates


def get_default_rules(
    failure_threshold: int = 5,
    window_minutes: int = 10,
    admin_window_minutes: int = 10,
) -> list[DetectionRule]:
    """Return the default registered deterministic detection rules."""
    return [
        SshBruteForceSuccessRule(
            failure_threshold=failure_threshold,
            window_minutes=window_minutes,
        ),
        NewAdminAccountRule(window_minutes=admin_window_minutes),
        SuspiciousPowerShellRule(),
    ]
