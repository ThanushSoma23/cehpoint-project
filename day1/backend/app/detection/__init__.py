"""Deterministic detection engine and rules package for SentinelDesk."""

from app.detection.engine import (
    AlertSummary,
    DetectionEngine,
    DetectionRunSummary,
    RuleRunSummary,
    compute_deterministic_alert_id,
)
from app.detection.exceptions import DetectionError, InvalidRuleResultError
from app.detection.rules import (
    AlertCandidate,
    DetectionRule,
    NewAdminAccountRule,
    SshBruteForceSuccessRule,
    SuspiciousPowerShellRule,
    get_default_rules,
)

__all__ = [
    "AlertCandidate",
    "AlertSummary",
    "DetectionEngine",
    "DetectionError",
    "DetectionRule",
    "DetectionRunSummary",
    "InvalidRuleResultError",
    "NewAdminAccountRule",
    "RuleRunSummary",
    "SshBruteForceSuccessRule",
    "SuspiciousPowerShellRule",
    "compute_deterministic_alert_id",
    "get_default_rules",
]
