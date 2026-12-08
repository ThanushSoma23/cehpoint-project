"""LangGraph-based SOC investigation agent package."""

from app.agent.evidence_validator import (
    EvidenceValidationError,
    ValidatedEvidenceResult,
    validate_investigation_evidence,
)
from app.agent.graph import AlertNotFoundError, InvestigationOutcome, SocTriageAgent
from app.agent.ollama_client import (
    OllamaChatResult,
    OllamaClient,
    OllamaError,
    OllamaInvalidResponseError,
    OllamaTimeoutError,
    OllamaUnavailableError,
)
from app.agent.schemas import (
    EvidenceReference,
    FinalResultAction,
    FindingItem,
    StructuredInvestigationResult,
    ToolCallAction,
)

__all__ = [
    "AlertNotFoundError",
    "EvidenceReference",
    "EvidenceValidationError",
    "FinalResultAction",
    "FindingItem",
    "InvestigationOutcome",
    "OllamaChatResult",
    "OllamaClient",
    "OllamaError",
    "OllamaInvalidResponseError",
    "OllamaTimeoutError",
    "OllamaUnavailableError",
    "SocTriageAgent",
    "StructuredInvestigationResult",
    "ToolCallAction",
    "ValidatedEvidenceResult",
    "validate_investigation_evidence",
]
