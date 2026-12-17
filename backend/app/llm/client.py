"""Direct httpx OpenAI-compatible async LLM client with token/latency telemetry."""

from __future__ import annotations

import asyncio
import json
import re
import time
from typing import Any, Protocol, TypeVar, runtime_checkable

import httpx
from pydantic import BaseModel, Field, ValidationError

T = TypeVar("T", bound=BaseModel)

_RETRYABLE_STATUS_CODES = {408, 429, 500, 502, 503, 504}
_CODE_FENCE_RE = re.compile(r"^```(?:json)?\s*|\s*```$", re.IGNORECASE)


class LLMClientError(RuntimeError):
    """Raised when an LLM request fails after bounded retries."""


class LLMCallTelemetry(BaseModel):
    """Token and latency telemetry emitted for each agent LLM stage."""

    stage: str
    model: str
    base_url: str
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    latency_ms: float = 0.0
    finish_reason: str | None = None
    attempts: int = 1


class LLMResponse(BaseModel):
    """Raw and parsed response from an OpenAI-compatible chat completion call."""

    content: str
    parsed_json: dict[str, Any] | None = None
    telemetry: LLMCallTelemetry


@runtime_checkable
class LLMClientProtocol(Protocol):
    """Structural interface satisfied by OpenAICompatClient and test doubles."""

    model: str

    async def complete_structured(
        self,
        messages: list[dict[str, Any]],
        response_model: type[T],
        *,
        stage: str,
        temperature: float = 0.0,
        max_tokens: int = 1200,
    ) -> tuple[T, LLMCallTelemetry]: ...

    async def aclose(self) -> None: ...


def _extract_json_text(raw: str) -> str:
    """Strip markdown code fences and isolate the outermost JSON object if needed."""
    stripped = raw.strip()
    if stripped.startswith("```"):
        stripped = _CODE_FENCE_RE.sub("", stripped).strip()
    if stripped.startswith("{") and stripped.endswith("}"):
        return stripped
    start = stripped.find("{")
    end = stripped.rfind("}")
    if start != -1 and end > start:
        return stripped[start : end + 1]
    return stripped


def _extract_text_content(message_content: Any) -> str:
    """Normalize string or OpenAI multi-part message content blocks."""
    if isinstance(message_content, str):
        return message_content
    if isinstance(message_content, list):
        parts: list[str] = []
        for item in message_content:
            if isinstance(item, dict) and item.get("type") == "text":
                parts.append(str(item.get("text", "")))
            elif isinstance(item, str):
                parts.append(item)
        return "".join(parts)
    return str(message_content or "")


class OpenAICompatClient:
    """Provider-agnostic OpenAI-compatible async chat completions client."""

    def __init__(
        self,
        *,
        api_key: str,
        base_url: str = "https://openrouter.ai/api/v1",
        model: str = "google/gemini-2.5-flash",
        timeout_seconds: float = 30.0,
        max_retries: int = 2,
        retry_backoff_seconds: float = 0.5,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        if not api_key.strip():
            raise ValueError("LLM_API_KEY is required to construct OpenAICompatClient.")
        self._api_key = api_key.strip()
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout_seconds = timeout_seconds
        self.max_retries = max_retries
        self.retry_backoff_seconds = retry_backoff_seconds
        self._client = httpx.AsyncClient(
            timeout=httpx.Timeout(timeout_seconds),
            transport=transport,
            trust_env=False,
        )

    def _redact(self, text: str) -> str:
        if self._api_key and self._api_key in text:
            return text.replace(self._api_key, "[REDACTED_LLM_API_KEY]")
        return text

    async def aclose(self) -> None:
        """Close the underlying httpx AsyncClient."""
        await self._client.aclose()

    async def _post_completion(
        self,
        messages: list[dict[str, Any]],
        *,
        stage: str,
        temperature: float,
        max_tokens: int,
        use_response_format: bool = True,
    ) -> LLMResponse:
        endpoint = f"{self.base_url}/chat/completions"
        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
        }
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        if use_response_format:
            payload["response_format"] = {"type": "json_object"}

        started = time.perf_counter()
        last_error = "unknown error"
        total_attempts = 0
        response_format_fallback_used = False

        for attempt in range(self.max_retries + 1):
            total_attempts = attempt + 1
            try:
                resp = await self._client.post(endpoint, headers=headers, json=payload)
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                last_error = self._redact(f"{type(exc).__name__}: {exc}")
                if attempt < self.max_retries:
                    await asyncio.sleep(self.retry_backoff_seconds * (attempt + 1))
                    continue
                raise LLMClientError(f"LLM transport failed at stage={stage}: {last_error}") from exc

            if resp.status_code == 400 and use_response_format and not response_format_fallback_used:
                if "response_format" in resp.text.lower():
                    payload.pop("response_format", None)
                    response_format_fallback_used = True
                    continue

            if resp.status_code in _RETRYABLE_STATUS_CODES and attempt < self.max_retries:
                last_error = self._redact(f"HTTP {resp.status_code}: {resp.text[:300]}")
                await asyncio.sleep(self.retry_backoff_seconds * (attempt + 1))
                continue

            if resp.status_code >= 400:
                safe_body = self._redact(resp.text[:300])
                raise LLMClientError(
                    f"LLM HTTP {resp.status_code} at stage={stage}: {safe_body}"
                )

            try:
                data = resp.json()
                choice = (data.get("choices") or [])[0]
                raw_content = _extract_text_content(choice.get("message", {}).get("content", ""))
                finish_reason = choice.get("finish_reason")
            except Exception as exc:
                raise LLMClientError(
                    f"Malformed LLM response envelope at stage={stage}: {self._redact(str(exc))}"
                ) from exc

            usage = data.get("usage") or {}
            prompt_tokens = int(usage.get("prompt_tokens") or 0)
            completion_tokens = int(usage.get("completion_tokens") or 0)
            total_tokens = int(usage.get("total_tokens") or (prompt_tokens + completion_tokens))
            latency_ms = round((time.perf_counter() - started) * 1000.0, 2)

            parsed_json: dict[str, Any] | None = None
            try:
                candidate = json.loads(_extract_json_text(raw_content))
                if isinstance(candidate, dict):
                    parsed_json = candidate
            except Exception:
                parsed_json = None

            return LLMResponse(
                content=raw_content,
                parsed_json=parsed_json,
                telemetry=LLMCallTelemetry(
                    stage=stage,
                    model=str(data.get("model") or self.model),
                    base_url=self.base_url,
                    prompt_tokens=prompt_tokens,
                    completion_tokens=completion_tokens,
                    total_tokens=total_tokens,
                    latency_ms=latency_ms,
                    finish_reason=finish_reason,
                    attempts=total_attempts,
                ),
            )

        raise LLMClientError(f"LLM failed after {total_attempts} attempts at stage={stage}: {last_error}")

    async def chat_json(
        self,
        messages: list[dict[str, Any]],
        *,
        stage: str,
        temperature: float = 0.0,
        max_tokens: int = 1200,
    ) -> LLMResponse:
        """Send an OpenAI-compatible JSON completion request with retry telemetry."""
        return await self._post_completion(
            messages,
            stage=stage,
            temperature=temperature,
            max_tokens=max_tokens,
        )

    async def complete_structured(
        self,
        messages: list[dict[str, Any]],
        response_model: type[T],
        *,
        stage: str,
        temperature: float = 0.0,
        max_tokens: int = 1200,
    ) -> tuple[T, LLMCallTelemetry]:
        """Request JSON matching response_model, retrying once on schema mismatch."""
        working_messages = list(messages)
        agg_prompt = 0
        agg_completion = 0
        agg_total = 0
        agg_latency = 0.0
        agg_attempts = 0
        last_err: Exception | None = None

        for repair_round in range(2):
            resp = await self._post_completion(
                working_messages,
                stage=stage,
                temperature=temperature,
                max_tokens=max_tokens,
            )
            agg_prompt += resp.telemetry.prompt_tokens
            agg_completion += resp.telemetry.completion_tokens
            agg_total += resp.telemetry.total_tokens
            agg_latency = round(agg_latency + resp.telemetry.latency_ms, 2)
            agg_attempts += resp.telemetry.attempts

            try:
                if resp.parsed_json is None:
                    raise ValueError("Response did not contain a valid JSON object.")
                validated = response_model.model_validate(resp.parsed_json)
                return validated, LLMCallTelemetry(
                    stage=stage,
                    model=resp.telemetry.model,
                    base_url=resp.telemetry.base_url,
                    prompt_tokens=agg_prompt,
                    completion_tokens=agg_completion,
                    total_tokens=agg_total,
                    latency_ms=agg_latency,
                    finish_reason=resp.telemetry.finish_reason,
                    attempts=agg_attempts,
                )
            except (ValidationError, ValueError) as exc:
                last_err = exc
                if repair_round == 0:
                    schema_json = json.dumps(response_model.model_json_schema(), separators=(",", ":"))
                    working_messages = [
                        *messages,
                        {"role": "assistant", "content": resp.content},
                        {
                            "role": "user",
                            "content": (
                                f"Your previous JSON failed validation: {exc}. "
                                f"Return ONLY a single valid JSON object matching schema: {schema_json}"
                            ),
                        },
                    ]
                    continue

        raise LLMClientError(
            f"Structured output validation failed at stage={stage}: {self._redact(str(last_err))}"
        )
