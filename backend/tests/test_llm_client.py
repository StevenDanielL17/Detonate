from __future__ import annotations

import json

import httpx
import pytest
from pydantic import BaseModel

from app.llm.client import LLMClientError, OpenAICompatClient


class _SampleOut(BaseModel):
    verdict: str
    score: int


async def test_openai_compat_client_sends_request_and_extracts_telemetry() -> None:
    captured: list[dict[str, object]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(
            {
                "url": str(request.url),
                "auth": request.headers.get("authorization"),
                "body": json.loads(request.content.decode("utf-8")),
            }
        )
        return httpx.Response(
            200,
            json={
                "model": "google/gemini-2.5-flash",
                "choices": [
                    {
                        "message": {"content": '```json\n{"verdict":"MALICIOUS","score":95}\n```'},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 120, "completion_tokens": 25, "total_tokens": 145},
            },
        )

    client = OpenAICompatClient(
        api_key="sk-secret-test-key",
        base_url="https://openrouter.ai/api/v1",
        model="google/gemini-2.5-flash",
        transport=httpx.MockTransport(handler),
    )
    try:
        parsed, telemetry = await client.complete_structured(
            [{"role": "user", "content": "Analyze"}],
            _SampleOut,
            stage="forensic",
        )
        assert parsed == _SampleOut(verdict="MALICIOUS", score=95)
        assert telemetry.stage == "forensic"
        assert telemetry.prompt_tokens == 120
        assert telemetry.completion_tokens == 25
        assert telemetry.total_tokens == 145
        assert telemetry.attempts == 1
        assert captured[0]["url"] == "https://openrouter.ai/api/v1/chat/completions"
        assert captured[0]["auth"] == "Bearer sk-secret-test-key"
        assert captured[0]["body"]["response_format"] == {"type": "json_object"}  # type: ignore[index]
    finally:
        await client.aclose()


async def test_openai_compat_client_retries_on_transient_error_and_schema_repair() -> None:
    call_count = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            return httpx.Response(429, json={"error": "rate limited"})
        if call_count == 2:
            return httpx.Response(
                200,
                json={
                    "choices": [{"message": {"content": '{"verdict": "CLEAN"}'}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
                },
            )
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": '{"verdict": "CLEAN", "score": 0}'}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 20, "completion_tokens": 8, "total_tokens": 28},
            },
        )

    client = OpenAICompatClient(
        api_key="sk-retry-test",
        base_url="https://api.example.test/v1",
        model="test-model",
        max_retries=2,
        retry_backoff_seconds=0.0,
        transport=httpx.MockTransport(handler),
    )
    try:
        parsed, telemetry = await client.complete_structured(
            [{"role": "user", "content": "Check"}],
            _SampleOut,
            stage="prober",
        )
        assert parsed == _SampleOut(verdict="CLEAN", score=0)
        assert call_count == 3
        assert telemetry.prompt_tokens == 30
        assert telemetry.completion_tokens == 13
        assert telemetry.total_tokens == 43
    finally:
        await client.aclose()


async def test_openai_compat_client_never_leaks_api_key_in_errors() -> None:
    secret = "sk-super-secret-value-999"

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, text=f"Unauthorized for key {secret}")

    client = OpenAICompatClient(
        api_key=secret,
        base_url="https://api.example.test/v1",
        model="test-model",
        max_retries=0,
        transport=httpx.MockTransport(handler),
    )
    try:
        with pytest.raises(LLMClientError) as exc_info:
            await client.complete_structured(
                [{"role": "user", "content": "Hello"}],
                _SampleOut,
                stage="victim",
            )
        assert secret not in str(exc_info.value)
    finally:
        await client.aclose()
