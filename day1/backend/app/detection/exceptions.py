"""Exceptions raised by the SentinelDesk detection engine."""


class DetectionError(RuntimeError):
    """Base exception for detection engine errors."""


class InvalidRuleResultError(DetectionError):
    """Raised when a rule emits invalid alert metadata or unresolvable evidence IDs."""
