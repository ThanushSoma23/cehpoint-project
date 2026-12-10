"""Controlled read-only tool executor with input validation, call limits, and timeouts."""

from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
from pathlib import Path
import time
from typing import Any
import uuid

from pydantic import BaseModel, ValidationError
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import NullPool

from app.agent.tools.past_cases import run_search_past_cases
from app.agent.tools.process_tree import run_get_process_tree
from app.agent.tools.reputation import run_check_ip_reputation
from app.agent.tools.schemas import (
    CheckIpReputationInput,
    GetProcessTreeInput,
    SearchLogsInput,
    SearchPastCasesInput,
)
from app.agent.tools.search_logs import run_search_logs
from app.config import is_in_memory_sqlite_url, settings

ToolCallable = Callable[[Session, BaseModel], BaseModel]


@dataclass(frozen=True)
class ToolDefinition:
    """Metadata and handler for a single read-only investigation tool."""

    name: str
    description: str
    input_model: type[BaseModel]
    requires_db: bool
    handler: ToolCallable


@dataclass
class ToolExecutionRecord:
    """Captured execution metadata for a tool invocation."""

    tool_call_id: str
    sequence_number: int
    tool_name: str
    arguments: dict[str, Any]
    output: dict[str, Any] | None
    status: str  # success | error | timeout | rejected
    error_message: str | None
    duration_ms: float
    started_at: datetime
    completed_at: datetime
    discovered_event_ids: list[str] = field(default_factory=list)


def _extract_event_ids_from_output(tool_name: str, output_dict: dict[str, Any] | None) -> list[str]:
    if not output_dict:
        return []
    found: list[str] = []
    if tool_name == "search_logs":
        for evt in output_dict.get("events", []):
            eid = evt.get("event_id")
            if isinstance(eid, str) and eid:
                found.append(eid)
    elif tool_name == "get_process_tree":
        for node in output_dict.get("nodes", []):
            eid = node.get("event_id")
            if isinstance(eid, str) and eid:
                found.append(eid)
    return found


def build_default_tool_registry(reputation_dir: Path | None = None) -> dict[str, ToolDefinition]:
    """Return the fixed registry of four read-only investigation tools."""
    return {
        "search_logs": ToolDefinition(
            name="search_logs",
            description=(
                "Search persisted raw security events by alert_id, UTC time range "
                "(start_time/end_time or timestamp), source_ip, username, hostname, or search_terms."
            ),
            input_model=SearchLogsInput,
            requires_db=True,
            handler=lambda db, params: run_search_logs(db, params),  # type: ignore[arg-type]
        ),
        "check_ip_reputation": ToolDefinition(
            name="check_ip_reputation",
            description=(
                "Check an IP address against local threat reputation datasets. Returns "
                "known_bad, known_good, or unknown without fabricating intelligence."
            ),
            input_model=CheckIpReputationInput,
            requires_db=False,
            handler=lambda _db, params: run_check_ip_reputation(
                params, reputation_dir=reputation_dir  # type: ignore[arg-type]
            ),
        ),
        "get_process_tree": ToolDefinition(
            name="get_process_tree",
            description=(
                "Reconstruct parent-child process trees and command lines from persisted "
                "process events using event_ids, process_id, hostname, or alert_id."
            ),
            input_model=GetProcessTreeInput,
            requires_db=True,
            handler=lambda db, params: run_get_process_tree(db, params),  # type: ignore[arg-type]
        ),
        "search_past_cases": ToolDefinition(
            name="search_past_cases",
            description=(
                "Search historical SOC cases by ip_address, username, detection_rule, or "
                "incident_pattern for contextual comparison."
            ),
            input_model=SearchPastCasesInput,
            requires_db=True,
            handler=lambda db, params: run_search_past_cases(db, params),  # type: ignore[arg-type]
        ),
    }


def tool_prompt_catalog(registry: dict[str, ToolDefinition]) -> list[dict[str, Any]]:
    """Build JSON-serializable tool descriptions and schemas for the LLM prompt."""
    catalog: list[dict[str, Any]] = []
    for name, tool in registry.items():
        catalog.append(
            {
                "name": name,
                "description": tool.description,
                "parameters_schema": tool.input_model.model_json_schema(),
            }
        )
    return catalog


class ToolLimitExceededError(RuntimeError):
    """Raised when an investigation exceeds the configured maximum tool calls."""


def _canonical_tool_call_key(tool_name: str, validated_args: dict[str, Any]) -> tuple[str, str]:
    """Compute a normalized key for detecting equivalent repeated tool calls."""
    normalized: dict[str, Any] = {}
    for key, val in sorted(validated_args.items()):
        if val is None:
            continue
        if isinstance(val, str):
            normalized[key] = val.strip().lower()
        elif isinstance(val, list):
            normalized[key] = sorted(
                item.strip().lower() if isinstance(item, str) else str(item)
                for item in val
            )
        else:
            normalized[key] = val
    return (tool_name, json.dumps(normalized, sort_keys=True))


class ToolExecutor:
    """Executes validated read-only tools with call limits, deduplication, timeouts, and tracing."""

    def __init__(
        self,
        db: Session,
        *,
        max_calls: int | None = None,
        timeout_seconds: float | None = None,
        reputation_dir: Path | None = None,
        registry: dict[str, ToolDefinition] | None = None,
    ) -> None:
        self.db = db
        self.max_calls = max_calls if max_calls is not None else settings.agent_max_tool_calls
        self.timeout_seconds = (
            timeout_seconds
            if timeout_seconds is not None
            else settings.agent_tool_timeout_seconds
        )
        self.registry = (
            registry if registry is not None else build_default_tool_registry(reputation_dir)
        )
        self.records: list[ToolExecutionRecord] = []
        self.calls_attempted = 0
        self._executed_call_keys: dict[tuple[str, str], ToolExecutionRecord] = {}

    @property
    def remaining_calls(self) -> int:
        return max(0, self.max_calls - self.calls_attempted)

    def execute(self, tool_name: str, raw_arguments: Any) -> ToolExecutionRecord:
        """Validate and execute a single read-only tool call, capturing trace metadata."""
        seq = len(self.records) + 1
        started_at = datetime.now(timezone.utc)
        t0 = time.perf_counter()
        normalized_args = raw_arguments if isinstance(raw_arguments, dict) else {"raw": raw_arguments}

        if self.calls_attempted >= self.max_calls:
            record = ToolExecutionRecord(
                tool_call_id=str(uuid.uuid4()),
                sequence_number=seq,
                tool_name=str(tool_name),
                arguments=normalized_args,
                output=None,
                status="rejected",
                error_message=(
                    f"Tool call limit reached ({self.max_calls} maximum calls per investigation)."
                ),
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )
            self.records.append(record)
            return record

        self.calls_attempted += 1

        tool = self.registry.get(tool_name)
        if tool is None:
            record = ToolExecutionRecord(
                tool_call_id=str(uuid.uuid4()),
                sequence_number=seq,
                tool_name=str(tool_name),
                arguments=normalized_args,
                output=None,
                status="error",
                error_message=(
                    f"Unknown or disallowed tool '{tool_name}'. Allowed tools: "
                    f"{sorted(self.registry.keys())}"
                ),
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )
            self.records.append(record)
            return record

        if not isinstance(raw_arguments, dict):
            record = ToolExecutionRecord(
                tool_call_id=str(uuid.uuid4()),
                sequence_number=seq,
                tool_name=tool_name,
                arguments=normalized_args,
                output=None,
                status="error",
                error_message="Tool arguments must be a JSON object.",
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )
            self.records.append(record)
            return record

        try:
            validated_input = tool.input_model.model_validate(raw_arguments)
        except ValidationError as exc:
            record = ToolExecutionRecord(
                tool_call_id=str(uuid.uuid4()),
                sequence_number=seq,
                tool_name=tool_name,
                arguments=raw_arguments,
                output=None,
                status="error",
                error_message=f"Invalid tool input: {exc.errors()}",
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )
            self.records.append(record)
            return record

        validated_args_dict = validated_input.model_dump(mode="json")
        call_key = _canonical_tool_call_key(tool_name, validated_args_dict)
        prior_record = self._executed_call_keys.get(call_key)
        if prior_record is not None:
            record = ToolExecutionRecord(
                tool_call_id=str(uuid.uuid4()),
                sequence_number=seq,
                tool_name=tool_name,
                arguments=validated_args_dict,
                output=None,
                status="rejected",
                error_message=(
                    f"Duplicate tool call prevented: '{tool_name}' was already executed with "
                    f"equivalent arguments in call #{prior_record.sequence_number}. "
                    "Reuse the earlier result or return Option B (action='final')."
                ),
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )
            self.records.append(record)
            return record

        bind = self.db.get_bind()
        dialect_name = bind.dialect.name if isinstance(bind, Engine) else ""
        is_sqlite = dialect_name == "sqlite"
        is_postgres = dialect_name == "postgresql"
        use_dedicated_sqlite = (
            tool.requires_db
            and is_sqlite
            and not is_in_memory_sqlite_url(str(bind.url))
        )
        use_dedicated_postgres = tool.requires_db and is_postgres

        def _invoke_read_only() -> dict[str, Any]:
            if use_dedicated_sqlite:
                assert isinstance(bind, Engine)
                # Use an isolated NullPool engine so PRAGMA query_only=ON can NEVER
                # leak back into the application's QueuePool connections.
                ro_engine = create_engine(
                    bind.url,
                    connect_args={"check_same_thread": False},
                    poolclass=NullPool,
                )
                try:
                    ROSessionFactory = sessionmaker(
                        autocommit=False, autoflush=False, bind=ro_engine
                    )
                    with ROSessionFactory() as ro_db:
                        ro_db.execute(text("PRAGMA busy_timeout = 5000"))
                        ro_db.execute(text("PRAGMA query_only = ON"))
                        try:
                            result_model = tool.handler(ro_db, validated_input)
                            return result_model.model_dump(mode="json")
                        finally:
                            ro_db.execute(text("PRAGMA query_only = OFF"))
                            ro_db.rollback()
                finally:
                    ro_engine.dispose()

            if use_dedicated_postgres:
                assert isinstance(bind, Engine)
                ro_engine = create_engine(bind.url, poolclass=NullPool)
                try:
                    ROSessionFactory = sessionmaker(
                        autocommit=False, autoflush=False, bind=ro_engine
                    )
                    with ROSessionFactory() as ro_db:
                        ro_db.execute(text("SET TRANSACTION READ ONLY"))
                        try:
                            result_model = tool.handler(ro_db, validated_input)
                            return result_model.model_dump(mode="json")
                        finally:
                            ro_db.rollback()
                finally:
                    ro_engine.dispose()

            # For in-memory SQLite or non-DB tools, enforce PRAGMA query_only when sqlite.
            if tool.requires_db and is_sqlite:
                self.db.execute(text("PRAGMA query_only = ON"))
            try:
                result_model = tool.handler(self.db, validated_input)
                return result_model.model_dump(mode="json")
            finally:
                if tool.requires_db and is_sqlite:
                    try:
                        self.db.execute(text("PRAGMA query_only = OFF"))
                    except Exception:
                        pass

        pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="sentineldesk-tool")
        try:
            future = pool.submit(_invoke_read_only)
            output_dict = future.result(timeout=self.timeout_seconds)
            record = ToolExecutionRecord(
                tool_call_id=str(uuid.uuid4()),
                sequence_number=seq,
                tool_name=tool_name,
                arguments=validated_input.model_dump(mode="json"),
                output=output_dict,
                status="success",
                error_message=None,
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
                discovered_event_ids=_extract_event_ids_from_output(tool_name, output_dict),
            )
        except FuturesTimeoutError:
            if tool.requires_db and is_sqlite and not use_dedicated_sqlite:
                try:
                    self.db.execute(text("PRAGMA query_only = OFF"))
                except Exception:
                    pass
            record = ToolExecutionRecord(
                tool_call_id=str(uuid.uuid4()),
                sequence_number=seq,
                tool_name=tool_name,
                arguments=validated_input.model_dump(mode="json"),
                output=None,
                status="timeout",
                error_message=(
                    f"Tool '{tool_name}' exceeded execution timeout of "
                    f"{self.timeout_seconds:.2f}s."
                ),
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )
        except Exception as exc:
            record = ToolExecutionRecord(
                tool_call_id=str(uuid.uuid4()),
                sequence_number=seq,
                tool_name=tool_name,
                arguments=validated_input.model_dump(mode="json"),
                output=None,
                status="error",
                error_message=f"Tool execution failed: {type(exc).__name__}: {exc}",
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

            self.records.append(record)
            if record.status == "success":
                self._executed_call_keys[call_key] = record
            return record
