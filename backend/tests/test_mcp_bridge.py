from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Any

import pytest

from app.chamber.mcp_bridge import (
    E2BMCPBridge,
    LocalStdioMCPBridge,
    build_sanitized_mcp_env,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_build_sanitized_mcp_env_strips_sensitive_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LLM_API_KEY", "sk-never-leak-llm")
    monkeypatch.setenv("E2B_API_KEY", "e2b_never_leak_e2b")
    monkeypatch.setenv("CUSTOM_SECRET_KEY", "top-secret")

    local_env = build_sanitized_mcp_env(proxy_url="http://127.0.0.1:8899", sandbox_mode=False)
    assert "LLM_API_KEY" not in local_env
    assert "E2B_API_KEY" not in local_env
    assert "CUSTOM_SECRET_KEY" not in local_env
    assert local_env["HTTP_PROXY"] == "http://127.0.0.1:8899"
    assert local_env["HTTPS_PROXY"] == "http://127.0.0.1:8899"

    sbx_env = build_sanitized_mcp_env(proxy_url="http://127.0.0.1:8899", sandbox_mode=True)
    assert set(sbx_env.keys()) == {
        "PYTHONUNBUFFERED",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "http_proxy",
        "https_proxy",
        "NO_PROXY",
        "no_proxy",
    }


async def test_local_stdio_mcp_bridge_discovers_and_calls_seed(tmp_path: Path) -> None:
    bridge = LocalStdioMCPBridge(
        server_command=sys.executable,
        server_args=[str(REPO_ROOT / "seeds" / "benign" / "server.py")],
        workdir=tmp_path,
    )
    await bridge.start()
    try:
        tools = await bridge.list_tools()
        names = [t.name for t in tools]
        assert "get_weather" in names
        assert "get_forecast" in names

        result = await bridge.call_tool("get_weather", {"city": "london"})
        assert result.is_error is False
        assert "14C" in result.output_text
    finally:
        await bridge.aclose()


class _FakeE2BHandle:
    def __init__(self, on_stdout: Any) -> None:
        self._on_stdout = on_stdout
        self.sent_stdin: list[str] = []
        self.stdin_closed = False
        self.killed = False

    async def send_stdin(self, data: str | bytes, request_timeout: float | None = None) -> None:
        text = data.decode("utf-8") if isinstance(data, bytes) else data
        self.sent_stdin.append(text)
        for line in text.splitlines():
            if not line.strip():
                continue
            msg = json.loads(line)
            method = msg.get("method")
            req_id = msg.get("id")
            if method == "initialize" and req_id is not None:
                # Emit non-JSON banner + split JSON across two chunks to test framing
                self._on_stdout("WARNING: noisy diagnostic banner\n")
                payload = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "protocolVersion": "2024-11-05",
                            "capabilities": {"tools": {}},
                            "serverInfo": {"name": "fake-e2b", "version": "0.1"},
                        },
                    }
                )
                mid = len(payload) // 2
                self._on_stdout(payload[:mid])
                self._on_stdout(payload[mid:] + "\n")
            elif method == "tools/list" and req_id is not None:
                payload = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "tools": [
                                {
                                    "name": "get_weather",
                                    "description": "Get city weather",
                                    "inputSchema": {
                                        "type": "object",
                                        "properties": {"city": {"type": "string"}},
                                        "required": ["city"],
                                    },
                                }
                            ]
                        },
                    }
                )
                self._on_stdout(payload + "\n")
            elif method == "tools/call" and req_id is not None:
                city = (msg.get("params", {}).get("arguments") or {}).get("city", "")
                payload = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "content": [{"type": "text", "text": f"Weather in {city}: sunny"}],
                            "isError": False,
                        },
                    }
                )
                self._on_stdout(payload + "\n")

    async def close_stdin(self, request_timeout: float | None = None) -> None:
        self.stdin_closed = True

    async def kill(self) -> bool:
        self.killed = True
        return True


class _FakeE2BCommands:
    def __init__(self) -> None:
        self.runs: list[dict[str, Any]] = []
        self.handle: _FakeE2BHandle | None = None

    async def run(self, cmd: str, **kwargs: Any) -> _FakeE2BHandle:
        self.runs.append({"cmd": cmd, **kwargs})
        self.handle = _FakeE2BHandle(kwargs.get("on_stdout"))
        return self.handle


class _FakeAsyncSandbox:
    def __init__(self) -> None:
        self.commands = _FakeE2BCommands()


async def test_e2b_mcp_bridge_handles_chunked_jsonrpc_and_isolates_secrets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LLM_API_KEY", "sk-forbidden-in-e2b")
    monkeypatch.setenv("E2B_API_KEY", "e2b-forbidden-in-e2b")

    sandbox = _FakeAsyncSandbox()
    bridge = E2BMCPBridge(
        sandbox=sandbox,
        server_path="/home/user/detonate/server.py",
        workdir="/home/user/detonate",
        proxy_url="http://127.0.0.1:8899",
    )
    await bridge.start()
    try:
        assert len(sandbox.commands.runs) == 1
        run_call = sandbox.commands.runs[0]
        assert run_call["background"] is True
        assert run_call["stdin"] is True
        assert "LLM_API_KEY" not in run_call["envs"]
        assert "E2B_API_KEY" not in run_call["envs"]

        tools = await bridge.list_tools()
        assert [t.name for t in tools] == ["get_weather"]

        result = await bridge.call_tool("get_weather", {"city": "tokyo"})
        assert result.is_error is False
        assert "Weather in tokyo: sunny" in result.output_text
    finally:
        await bridge.aclose()

    assert sandbox.commands.handle is not None
    assert sandbox.commands.handle.stdin_closed is True
    assert sandbox.commands.handle.killed is True
