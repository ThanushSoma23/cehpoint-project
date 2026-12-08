"""Local Ollama REST client with strict timeout and error classification."""

from dataclasses import dataclass, field
import json
import re
from typing import Any

import httpx

from app.config import settings

_CODE_FENCE_RE = re.compile(r"^```(?:json)?\s*\n?(.*?)\n?```$", re.DOTALL | re.IGNORECASE)


class OllamaError(RuntimeError):
    """Base error for local Ollama inference failures."""

    status_code: str = "failed"


class OllamaUnavailableError(OllamaError):
    """Raised when Ollama is not installed, not running, or unreachable."""

    status_code = "model_unavailable"


class OllamaTimeoutError(OllamaError):
    """Raised when Ollama fails to respond within the configured model timeout."""

    status_code = "timeout"


class OllamaInvalidResponseError(OllamaError):
    """Raised when Ollama returns an empty, malformed, or non-JSON response."""

    status_code = "invalid_output"


@dataclass(frozen=True)
class OllamaChatResult:
    """Captured raw response and token usage metadata from an Ollama chat turn."""

    raw_text: str
    parsed_json: dict[str, Any]
    token_usage: dict[str, int] = field(default_factory=dict)
    model_name: str = ""


def strip_markdown_json_fence(raw_text: str) -> str:
    """Remove optional surrounding ```json ... ``` markdown fences."""
    stripped = raw_text.strip()
    match = _CODE_FENCE_RE.match(stripped)
    if match:
        return match.group(1).strip()
    return stripped


class OllamaClient:
    """Async HTTP client communicating exclusively with a local Ollama server."""

    def __init__(
        self,
        *,
        base_url: str | None = None,
        model: str | None = None,
        timeout_seconds: float | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.base_url = (base_url or settings.ollama_base_url).rstrip("/")
        self.model = model or settings.ollama_model
        self.timeout_seconds = (
            timeout_seconds
            if timeout_seconds is not None
            else settings.agent_model_timeout_seconds
        )
        self.transport = transport

    async def chat_json(
        self,
        messages: list[dict[str, str]],
        *,
        temperature: float = 0.0,
        response_schema: dict[str, Any] | str = "json",
    ) -> OllamaChatResult:
        """Send a chat completion request to local Ollama and parse JSON output."""
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "stream": False,
            "format": response_schema,
            "options": {
                "temperature": temperature,
                "num_predict": 768,
            },
        }

        timeout = httpx.Timeout(self.timeout_seconds)
        try:
            async with httpx.AsyncClient(
                base_url=self.base_url,
                timeout=timeout,
                transport=self.transport,
            ) as client:
                response = await client.post("/api/chat", json=payload)
        except httpx.TimeoutException as exc:
            raise OllamaTimeoutError(
                f"Ollama model '{self.model}' timed out after {self.timeout_seconds:.1f}s."
            ) from exc
        except httpx.ConnectError as exc:
            raise OllamaUnavailableError(
                f"Local Ollama service is unavailable at {self.base_url}: {exc}"
            ) from exc
        except httpx.HTTPError as exc:
            raise OllamaUnavailableError(
                f"Local Ollama transport error at {self.base_url}: {exc}"
            ) from exc

        if response.status_code == 404:
            raise OllamaUnavailableError(
                f"Ollama endpoint or model '{self.model}' was not found (HTTP 404)."
            )
        if response.status_code >= 500:
            raise OllamaUnavailableError(
                f"Ollama server error (HTTP {response.status_code})."
            )
        if response.status_code >= 400:
            raise OllamaInvalidResponseError(
                f"Ollama rejected request with HTTP {response.status_code}: {response.text[:300]}"
            )

        try:
            body = response.json()
        except ValueError as exc:
            raise OllamaInvalidResponseError("Ollama returned non-JSON HTTP body.") from exc

        if not isinstance(body, dict):
            raise OllamaInvalidResponseError("Ollama HTTP response must be a JSON object.")

        if body.get("error"):
            err_text = str(body["error"])
            if "not found" in err_text.lower() or "pull" in err_text.lower():
                raise OllamaUnavailableError(f"Ollama model error: {err_text}")
            raise OllamaInvalidResponseError(f"Ollama returned error: {err_text}")

        message = body.get("message")
        if not isinstance(message, dict):
            raise OllamaInvalidResponseError("Ollama response missing 'message' object.")

        raw_content = message.get("content")
        if not isinstance(raw_content, str) or not raw_content.strip():
            # Fallback if native tool_calls were emitted instead of text content.
            tool_calls = message.get("tool_calls")
            if isinstance(tool_calls, list) and tool_calls:
                first_tc = tool_calls[0]
                fn = first_tc.get("function") if isinstance(first_tc, dict) else None
                if isinstance(fn, dict) and fn.get("name"):
                    raw_args = fn.get("arguments")
                    if isinstance(raw_args, str):
                        try:
                            raw_args = json.loads(raw_args)
                        except ValueError:
                            raw_args = {}
                    synthetic_json = {
                        "action": "call_tool",
                        "tool_name": str(fn["name"]),
                        "arguments": raw_args if isinstance(raw_args, dict) else {},
                    }
                    return OllamaChatResult(
                        raw_text=json.dumps(synthetic_json),
                        parsed_json=synthetic_json,
                        token_usage=_extract_token_usage(body),
                        model_name=str(body.get("model") or self.model),
                    )
            raise OllamaInvalidResponseError("Ollama returned empty message content.")

        cleaned = strip_markdown_json_fence(raw_content)
        try:
            parsed = json.loads(cleaned)
        except ValueError as exc:
            raise OllamaInvalidResponseError(
                f"Model output is not valid JSON: {raw_content[:200]}"
            ) from exc

        if not isinstance(parsed, dict):
            raise OllamaInvalidResponseError("Model JSON output must be an object.")

        return OllamaChatResult(
            raw_text=raw_content,
            parsed_json=parsed,
            token_usage=_extract_token_usage(body),
            model_name=str(body.get("model") or self.model),
        )


def _extract_token_usage(body: dict[str, Any]) -> dict[str, int]:
    usage: dict[str, int] = {}
    prompt_tokens = body.get("prompt_eval_count")
    completion_tokens = body.get("eval_count")
    if isinstance(prompt_tokens, int):
        usage["prompt_tokens"] = prompt_tokens
    if isinstance(completion_tokens, int):
        usage["completion_tokens"] = completion_tokens
    if "prompt_tokens" in usage or "completion_tokens" in usage:
        usage["total_tokens"] = usage.get("prompt_tokens", 0) + usage.get("completion_tokens", 0)
    return usage
