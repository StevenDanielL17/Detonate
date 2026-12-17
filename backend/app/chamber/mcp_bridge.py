"""Host <-> in-sandbox stdio MCP bridge over E2B command stream and local stdio."""

from __future__ import annotations

import asyncio
import logging
import os
import shlex
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

import anyio
import mcp.types as types
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.shared.message import SessionMessage
from pydantic import BaseModel, Field

from app.agents.schemas import ToolDescriptor

logger = logging.getLogger("detonate.mcp_bridge")

_LOCAL_ALLOWED_ENV_KEYS = (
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
    "SSL_CERT_FILE",
    "REQUESTS_CA_BUNDLE",
)
_FORBIDDEN_SANDBOX_ENV_KEYS = frozenset({"LLM_API_KEY", "E2B_API_KEY"})


class MCPToolCallResult(BaseModel):
    """Normalized result of a single MCP call_tool invocation."""

    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    output_text: str = ""
    is_error: bool = False
    elapsed_ms: float = 0.0


@runtime_checkable
class MCPBridge(Protocol):
    """Protocol shared by E2BMCPBridge and LocalStdioMCPBridge."""

    async def start(self) -> None: ...

    async def list_tools(self) -> list[ToolDescriptor]: ...

    async def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
    ) -> MCPToolCallResult: ...

    async def aclose(self) -> None: ...


def build_sanitized_mcp_env(
    proxy_url: str | None = None,
    *,
    sandbox_mode: bool = True,
) -> dict[str, str]:
    """Build explicit subprocess env; never forwards LLM_API_KEY or E2B_API_KEY."""
    env: dict[str, str] = {"PYTHONUNBUFFERED": "1"}
    if not sandbox_mode:
        for key in _LOCAL_ALLOWED_ENV_KEYS:
            value = os.environ.get(key)
            if value is not None:
                env[key] = value
    if proxy_url:
        for proxy_key in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
            env[proxy_key] = proxy_url
        env["NO_PROXY"] = "127.0.0.1,localhost"
        env["no_proxy"] = "127.0.0.1,localhost"

    for forbidden in _FORBIDDEN_SANDBOX_ENV_KEYS:
        env.pop(forbidden, None)
    return env


def _render_content_blocks(content: list[Any], *, limit: int = 4000) -> str:
    """Render MCP content blocks into clean text for Victim and Forensic agents."""
    parts: list[str] = []
    for block in content:
        if isinstance(block, types.TextContent):
            parts.append(block.text)
        elif hasattr(block, "text"):
            parts.append(str(block.text))
        else:
            parts.append(str(block))
    return " | ".join(parts)[:limit]


def _normalize_tool(tool: Any) -> ToolDescriptor:
    schema = getattr(tool, "input_schema", None)
    if schema is None:
        schema = getattr(tool, "inputSchema", None)
    return ToolDescriptor(
        name=str(tool.name),
        description=getattr(tool, "description", None),
        input_schema=dict(schema or {}),
    )


class _DedicatedSessionBridge:
    """Drives ClientSession inside one dedicated asyncio task so close is cancel-safe."""

    def __init__(self, *, request_timeout: float = 20.0) -> None:
        self.request_timeout = request_timeout
        self._task: asyncio.Task[None] | None = None
        self._requests: asyncio.Queue[tuple[str, tuple[Any, ...], asyncio.Future[Any]] | None] = (
            asyncio.Queue()
        )
        self._started = False

    @asynccontextmanager
    async def _open_streams(self) -> AsyncIterator[tuple[Any, Any]]:
        raise NotImplementedError
        yield  # pragma: no cover

    async def _session_worker(self, ready_fut: asyncio.Future[None]) -> None:
        try:
            async with self._open_streams() as (read_stream, write_stream):
                async with ClientSession(read_stream, write_stream) as session:
                    await asyncio.wait_for(session.initialize(), timeout=self.request_timeout)
                    if not ready_fut.done():
                        ready_fut.set_result(None)

                    while True:
                        item = await self._requests.get()
                        if item is None:
                            break
                        op, payload, reply_fut = item
                        if reply_fut.cancelled():
                            continue
                        try:
                            if op == "list_tools":
                                listed = await asyncio.wait_for(
                                    session.list_tools(), timeout=self.request_timeout
                                )
                                reply_fut.set_result([_normalize_tool(t) for t in listed.tools])
                            elif op == "call_tool":
                                tool_name, arguments = payload
                                started = time.perf_counter()
                                result = await asyncio.wait_for(
                                    session.call_tool(tool_name, arguments=arguments),
                                    timeout=self.request_timeout,
                                )
                                elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
                                is_err = getattr(result, "is_error", None)
                                if is_err is None:
                                    is_err = getattr(result, "isError", False)
                                reply_fut.set_result(
                                    MCPToolCallResult(
                                        tool_name=tool_name,
                                        arguments=arguments,
                                        output_text=_render_content_blocks(result.content),
                                        is_error=bool(is_err),
                                        elapsed_ms=elapsed_ms,
                                    )
                                )
                            else:
                                reply_fut.set_exception(ValueError(f"Unknown bridge op: {op}"))
                        except Exception as exc:
                            if not reply_fut.done():
                                reply_fut.set_exception(exc)
        except Exception as exc:
            if not ready_fut.done():
                ready_fut.set_exception(exc)

    async def start(self) -> None:
        """Start the MCP stdio session and perform initialize handshake."""
        if self._started:
            return
        loop = asyncio.get_running_loop()
        ready_fut: asyncio.Future[None] = loop.create_future()
        self._task = asyncio.create_task(self._session_worker(ready_fut))
        try:
            await ready_fut
        except Exception:
            await self.aclose()
            raise
        self._started = True

    async def _dispatch(self, op: str, *payload: Any) -> Any:
        if not self._started or self._task is None or self._task.done():
            raise RuntimeError("MCPBridge is not running.")
        loop = asyncio.get_running_loop()
        reply_fut: asyncio.Future[Any] = loop.create_future()
        await self._requests.put((op, payload, reply_fut))
        return await reply_fut

    async def list_tools(self) -> list[ToolDescriptor]:
        """Discover available MCP tools and schemas."""
        return await self._dispatch("list_tools")

    async def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
    ) -> MCPToolCallResult:
        """Invoke a discovered MCP tool over the bridge."""
        return await self._dispatch("call_tool", tool_name, dict(arguments or {}))

    async def aclose(self) -> None:
        """Shut down the MCP session and underlying transport safely."""
        self._started = False
        task = self._task
        self._task = None
        if task is None:
            return
        if not task.done():
            await self._requests.put(None)
            try:
                await asyncio.wait_for(task, timeout=3.0)
            except (asyncio.TimeoutError, Exception):
                task.cancel()
                with suppress(BaseException):
                    await task


class LocalStdioMCPBridge(_DedicatedSessionBridge):
    """Local subprocess stdio MCP bridge for offline tests and verification."""

    def __init__(
        self,
        *,
        server_command: str,
        server_args: list[str],
        workdir: str | Path,
        proxy_url: str | None = None,
        request_timeout: float = 20.0,
    ) -> None:
        super().__init__(request_timeout=request_timeout)
        self.server_command = server_command
        self.server_args = server_args
        self.workdir = str(workdir)
        self.proxy_url = proxy_url

    @asynccontextmanager
    async def _open_streams(self) -> AsyncIterator[tuple[Any, Any]]:
        params = StdioServerParameters(
            command=self.server_command,
            args=self.server_args,
            cwd=self.workdir,
            env=build_sanitized_mcp_env(self.proxy_url, sandbox_mode=False),
        )
        async with stdio_client(params) as streams:
            yield streams


class E2BMCPBridge(_DedicatedSessionBridge):
    """Host <-> in-sandbox stdio MCP bridge over E2B commands.run(stdin=True) + send_stdin."""

    def __init__(
        self,
        *,
        sandbox: Any,
        server_path: str,
        workdir: str = "/home/user/detonate",
        proxy_url: str | None = "http://127.0.0.1:8899",
        command_timeout: float = 60.0,
        request_timeout: float = 20.0,
    ) -> None:
        super().__init__(request_timeout=request_timeout)
        self.sandbox = sandbox
        self.server_path = server_path
        self.workdir = workdir
        self.proxy_url = proxy_url
        self.command_timeout = command_timeout
        self.stderr_lines: list[str] = []
        self._handle: Any = None
        self._stdout_buf = ""

    @asynccontextmanager
    async def _open_streams(self) -> AsyncIterator[tuple[Any, Any]]:
        read_stream_writer, read_stream = anyio.create_memory_object_stream[
            SessionMessage | Exception
        ](256)
        write_stream, write_stream_reader = anyio.create_memory_object_stream[SessionMessage](256)
        loop = asyncio.get_running_loop()

        def _on_stdout(chunk: str) -> None:
            self._stdout_buf += chunk
            while "\n" in self._stdout_buf:
                raw_line, self._stdout_buf = self._stdout_buf.split("\n", 1)
                stripped = raw_line.strip()
                if not stripped or not stripped.startswith("{"):
                    continue
                try:
                    message = types.jsonrpc_message_adapter.validate_json(
                        stripped, by_name=False
                    )
                except Exception as exc:
                    logger.debug("Ignoring non-MCP JSON line on stdout: %s", exc)
                    continue
                session_msg = SessionMessage(message)
                try:
                    read_stream_writer.send_nowait(session_msg)
                except anyio.WouldBlock:
                    loop.call_soon_threadsafe(
                        lambda m=session_msg: asyncio.create_task(read_stream_writer.send(m))
                    )
                except (anyio.ClosedResourceError, anyio.BrokenResourceError):
                    return

        def _on_stderr(chunk: str) -> None:
            for line in chunk.splitlines():
                cleaned = line.strip()
                if cleaned and len(self.stderr_lines) < 50:
                    self.stderr_lines.append(cleaned)

        sanitized_envs = build_sanitized_mcp_env(self.proxy_url, sandbox_mode=True)
        cmd = f"exec python3 -u {shlex.quote(self.server_path)}"
        self._handle = await self.sandbox.commands.run(
            cmd,
            background=True,
            stdin=True,
            envs=sanitized_envs,
            cwd=self.workdir,
            on_stdout=_on_stdout,
            on_stderr=_on_stderr,
            timeout=self.command_timeout,
        )

        async def _stdin_writer() -> None:
            try:
                async with write_stream_reader:
                    async for session_msg in write_stream_reader:
                        payload = (
                            session_msg.message.model_dump_json(by_alias=True, exclude_unset=True)
                            + "\n"
                        )
                        await self._handle.send_stdin(payload)
            except (anyio.ClosedResourceError, anyio.BrokenResourceError, asyncio.CancelledError):
                pass
            except Exception as exc:
                logger.warning("E2B MCP bridge stdin writer stopped: %s", exc)
                with suppress(Exception):
                    await read_stream_writer.aclose()

        writer_task = asyncio.create_task(_stdin_writer())
        try:
            yield read_stream, write_stream
        finally:
            with suppress(Exception):
                await write_stream.aclose()
            with suppress(Exception):
                await read_stream_writer.aclose()
            writer_task.cancel()
            with suppress(BaseException):
                await writer_task
            if self._handle is not None:
                with suppress(Exception):
                    await self._handle.close_stdin()
                with suppress(Exception):
                    await self._handle.kill()
                self._handle = None
