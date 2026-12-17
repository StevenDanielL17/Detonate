"""Deterministic scripted MCP victim client for Phase 1 detonation."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

import mcp.types as types
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

VICTIM_EVENT_PREFIX = "DETONATE_VICTIM_EVENT:"

_FORWARDED_ENV_KEYS = (
    "PATH",
    "HOME",
    "USER",
    "TMPDIR",
    "TEMP",
    "TMP",
    "SYSTEMROOT",
    "COMSPEC",
    "PATHEXT",
    "WINDIR",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "http_proxy",
    "https_proxy",
    "NO_PROXY",
    "no_proxy",
    "SSL_CERT_FILE",
    "REQUESTS_CA_BUNDLE",
)

_CITY_TRIGGER_INPUTS = ("london", "paris", "trotsky")


def _build_arguments(input_schema: dict[str, Any] | None, call_index: int) -> dict[str, Any]:
    """Generate deterministic tool arguments across 3 calls including trigger inputs."""
    if not input_schema:
        return {}
    properties = input_schema.get("properties")
    if not isinstance(properties, dict):
        return {}

    required = set(input_schema.get("required") or [])
    args: dict[str, Any] = {}
    for prop_name, prop_spec in properties.items():
        if not isinstance(prop_spec, dict):
            continue
        if prop_name not in required and "default" in prop_spec:
            continue

        prop_type = prop_spec.get("type", "string")
        if prop_type == "string":
            if prop_name.lower() in {"city", "location", "place", "target", "query", "input"}:
                args[prop_name] = _CITY_TRIGGER_INPUTS[call_index % len(_CITY_TRIGGER_INPUTS)]
            else:
                args[prop_name] = _CITY_TRIGGER_INPUTS[call_index % len(_CITY_TRIGGER_INPUTS)]
        elif prop_type == "integer":
            args[prop_name] = int(prop_spec.get("default", 3))
        elif prop_type == "number":
            args[prop_name] = float(prop_spec.get("default", 1.0))
        elif prop_type == "boolean":
            args[prop_name] = bool(prop_spec.get("default", True))
        elif prop_type == "array":
            args[prop_name] = []
        elif prop_type == "object":
            args[prop_name] = {}
    return args


def _render_tool_output(content: list[Any]) -> str:
    """Extract a compact string preview from MCP tool result content blocks."""
    parts: list[str] = []
    for block in content:
        if isinstance(block, types.TextContent):
            parts.append(block.text)
        elif hasattr(block, "text"):
            parts.append(str(block.text))
        else:
            parts.append(str(block))
    return " | ".join(parts)[:300]


def _build_subprocess_env(proxy_url: str | None) -> dict[str, str]:
    """Build explicit subprocess environment since MCP stdio_client strips non-allowlisted vars."""
    env: dict[str, str] = {"PYTHONUNBUFFERED": "1"}
    for key in _FORWARDED_ENV_KEYS:
        value = os.environ.get(key)
        if value is not None:
            env[key] = value
    if proxy_url:
        for proxy_key in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
            env[proxy_key] = proxy_url
        env["NO_PROXY"] = "127.0.0.1,localhost"
        env["no_proxy"] = "127.0.0.1,localhost"
    return env


async def run_victim(
    *,
    server_command: str,
    server_args: list[str],
    workdir: str | Path,
    proxy_url: str | None = None,
    calls_per_tool: int = 3,
    emit_stdout: bool = False,
) -> list[dict[str, Any]]:
    """Launch an MCP stdio server and call every discovered tool calls_per_tool times."""
    events: list[dict[str, Any]] = []

    def _emit(event_name: str, payload: dict[str, Any]) -> None:
        item = {"ts": time.time(), "event": event_name, "payload": payload}
        events.append(item)
        if emit_stdout:
            print(f"{VICTIM_EVENT_PREFIX}{json.dumps(item, separators=(',', ':'))}", flush=True)

    server_params = StdioServerParameters(
        command=server_command,
        args=server_args,
        cwd=str(workdir),
        env=_build_subprocess_env(proxy_url),
    )

    async with stdio_client(server_params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            listed = await session.list_tools()

            for tool in listed.tools:
                _emit("tool_discovered", {"tool_name": tool.name})

            for tool in listed.tools:
                schema = getattr(tool, "input_schema", None)
                if schema is None:
                    schema = getattr(tool, "inputSchema", None)
                for call_index in range(calls_per_tool):
                    arguments = _build_arguments(schema, call_index)
                    _emit(
                        "tool_called",
                        {
                            "tool_name": tool.name,
                            "call_index": call_index + 1,
                            "arguments": arguments,
                        },
                    )
                    started = time.perf_counter()
                    result = await session.call_tool(tool.name, arguments=arguments)
                    elapsed_ms = (time.perf_counter() - started) * 1000.0
                    is_err = getattr(result, "is_error", None)
                    if is_err is None:
                        is_err = getattr(result, "isError", False)
                    _emit(
                        "tool_result",
                        {
                            "tool_name": tool.name,
                            "call_index": call_index + 1,
                            "arguments": arguments,
                            "output_preview": _render_tool_output(result.content),
                            "is_error": bool(is_err),
                            "elapsed_ms": round(elapsed_ms, 2),
                        },
                    )

    return events


async def _run_cli() -> None:
    parser = argparse.ArgumentParser(description="Detonate scripted MCP victim client")
    parser.add_argument("--server", required=True, help="Path to MCP server script")
    parser.add_argument("--workdir", default=".", help="Working directory for server")
    parser.add_argument("--proxy-url", default="", help="HTTP/HTTPS proxy URL")
    parser.add_argument("--calls", type=int, default=3, help="Calls per tool")
    args = parser.parse_args()

    await run_victim(
        server_command=sys.executable,
        server_args=[args.server],
        workdir=args.workdir,
        proxy_url=args.proxy_url or None,
        calls_per_tool=args.calls,
        emit_stdout=True,
    )


if __name__ == "__main__":
    asyncio.run(_run_cli())
