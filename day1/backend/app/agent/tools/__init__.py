"""Read-only investigation tools for the SOC triage agent."""

from app.agent.tools.executor import (
    ToolDefinition,
    ToolExecutionRecord,
    ToolExecutor,
    ToolLimitExceededError,
    build_default_tool_registry,
    tool_prompt_catalog,
)
from app.agent.tools.past_cases import run_search_past_cases
from app.agent.tools.process_tree import run_get_process_tree
from app.agent.tools.reputation import run_check_ip_reputation
from app.agent.tools.schemas import (
    CheckIpReputationInput,
    CheckIpReputationOutput,
    GetProcessTreeInput,
    GetProcessTreeOutput,
    SearchLogsInput,
    SearchLogsOutput,
    SearchPastCasesInput,
    SearchPastCasesOutput,
)
from app.agent.tools.search_logs import run_search_logs

__all__ = [
    "CheckIpReputationInput",
    "CheckIpReputationOutput",
    "GetProcessTreeInput",
    "GetProcessTreeOutput",
    "SearchLogsInput",
    "SearchLogsOutput",
    "SearchPastCasesInput",
    "SearchPastCasesOutput",
    "ToolDefinition",
    "ToolExecutionRecord",
    "ToolExecutor",
    "ToolLimitExceededError",
    "build_default_tool_registry",
    "run_check_ip_reputation",
    "run_get_process_tree",
    "run_search_logs",
    "run_search_past_cases",
    "tool_prompt_catalog",
]
