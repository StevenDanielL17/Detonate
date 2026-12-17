"""Stdlib-only HTTP/HTTPS CONNECT allowlist proxy for E2B sandbox egress telemetry.

No TLS MITM or custom CA injection is performed: non-allowlisted HTTPS CONNECT
requests are rejected at the CONNECT handshake with target host:port logged;
plain HTTP requests log the SHA-256 digest of the request body.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

EVENT_PREFIX = "DETONATE_EGRESS_EVENT:"
DEFAULT_MAX_BODY_BYTES = 10 * 1024 * 1024


class _BodyTooLargeError(Exception):
    """Raised when an HTTP request body exceeds max_body_bytes."""


def _split_host_port(authority: str, default_port: int) -> tuple[str, int]:
    """Extract (hostname, port) from a host:port or [ipv6]:port string."""
    trimmed = authority.strip()
    if trimmed.startswith("["):
        end_bracket = trimmed.find("]")
        if end_bracket != -1:
            host = trimmed[1:end_bracket]
            rest = trimmed[end_bracket + 1 :]
            if rest.startswith(":") and rest[1:].isdigit():
                return host, int(rest[1:])
            return host, default_port
    if ":" in trimmed:
        host_part, port_part = trimmed.rsplit(":", 1)
        if port_part.isdigit():
            return host_part, int(port_part)
    return trimmed, default_port


def _is_host_allowed(host: str, allow_hosts: set[str]) -> bool:
    """Return True if host matches an exact allowlisted hostname (case-insensitive)."""
    normalized = host.strip().lower().strip("[]")
    return normalized in allow_hosts


async def _read_chunked_body(
    reader: asyncio.StreamReader,
    initial: bytes,
    max_body_bytes: int,
) -> bytes:
    """Decode an HTTP/1.1 chunked request body up to max_body_bytes."""
    buf = bytearray(initial)
    out = bytearray()
    while True:
        while b"\r\n" not in buf:
            more = await reader.read(65536)
            if not more:
                return bytes(out)
            buf.extend(more)
            if len(buf) > max_body_bytes + 65536:
                raise _BodyTooLargeError()
        line_end = buf.index(b"\r\n")
        size_line = bytes(buf[:line_end]).split(b";", 1)[0].strip()
        del buf[: line_end + 2]
        chunk_size = int(size_line, 16)
        if chunk_size < 0 or len(out) + chunk_size > max_body_bytes:
            raise _BodyTooLargeError()
        if chunk_size == 0:
            return bytes(out)
        while len(buf) < chunk_size + 2:
            more = await reader.read(65536)
            if not more:
                out.extend(buf[:chunk_size])
                return bytes(out)
            buf.extend(more)
        out.extend(buf[:chunk_size])
        del buf[: chunk_size + 2]


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """Relay bytes from reader to writer until EOF."""
    try:
        while True:
            chunk = await reader.read(65536)
            if not chunk:
                break
            writer.write(chunk)
            await writer.drain()
    except Exception:
        pass
    finally:
        try:
            if writer.can_write_eof():
                writer.write_eof()
        except Exception:
            pass


class EgressProxyServer:
    """Local HTTP/CONNECT proxy enforcing a strict hostname allowlist."""

    def __init__(
        self,
        allow_hosts: list[str],
        log_path: str | Path,
        host: str = "127.0.0.1",
        port: int = 8899,
        emit_stdout: bool = False,
        max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
    ) -> None:
        self.allow_hosts = {h.strip().lower() for h in allow_hosts if h.strip()}
        self.log_path = Path(log_path)
        self.host = host
        self._requested_port = port
        self.port = port
        self.emit_stdout = emit_stdout
        self.max_body_bytes = max_body_bytes
        self._server: asyncio.AbstractServer | None = None
        self._seq = 0
        self._log_fp: Any = None

    @property
    def proxy_url(self) -> str:
        """Return HTTP proxy URL suitable for HTTP_PROXY / HTTPS_PROXY."""
        return f"http://{self.host}:{self.port}"

    async def start(self) -> None:
        """Start listening for proxy connections."""
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._log_fp = self.log_path.open("a", encoding="utf-8")
        self._server = await asyncio.start_server(
            self._handle_client,
            self.host,
            self._requested_port,
        )
        sockets = self._server.sockets
        if sockets:
            self.port = int(sockets[0].getsockname()[1])

    async def stop(self) -> None:
        """Stop the proxy server and flush logs."""
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        if self._log_fp is not None:
            self._log_fp.flush()
            self._log_fp.close()
            self._log_fp = None

    def _record_event(
        self,
        *,
        allowed: bool,
        scheme: str,
        method: str,
        target_host: str,
        target_url: str,
        payload_sha256: str | None,
        bytes_count: int,
    ) -> None:
        self._seq += 1
        record = {
            "seq": self._seq,
            "ts": time.time(),
            "event": "egress_allowed" if allowed else "egress_blocked",
            "allowed": allowed,
            "scheme": scheme,
            "method": method,
            "target_host": target_host,
            "target_url": target_url,
            "payload_sha256": payload_sha256,
            "bytes_count": bytes_count,
        }
        serialized = json.dumps(record, separators=(",", ":"))
        if self._log_fp is not None:
            self._log_fp.write(serialized + "\n")
            self._log_fp.flush()
        if self.emit_stdout:
            print(f"{EVENT_PREFIX}{serialized}", flush=True)

    async def _send_error(
        self,
        writer: asyncio.StreamWriter,
        status_line: str,
        message: str,
    ) -> None:
        body = (message.rstrip("\n") + "\n").encode("utf-8")
        headers = (
            f"HTTP/1.1 {status_line}\r\n"
            "Content-Type: text/plain; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(headers + body)
        await writer.drain()

    async def _send_forbidden(self, writer: asyncio.StreamWriter, target_host: str) -> None:
        await self._send_error(
            writer,
            "403 Forbidden",
            f"Blocked by Detonate egress policy: {target_host}",
        )

    async def _handle_client(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        try:
            raw_head = bytearray()
            while b"\r\n\r\n" not in raw_head:
                chunk = await asyncio.wait_for(client_reader.read(8192), timeout=15.0)
                if not chunk:
                    return
                raw_head.extend(chunk)
                if len(raw_head) > 1024 * 1024:
                    return

            sep = raw_head.index(b"\r\n\r\n")
            header_bytes = bytes(raw_head[:sep])
            leftover = bytes(raw_head[sep + 4 :])

            lines = header_bytes.decode("latin-1").split("\r\n")
            request_line = lines[0].split(" ", 2)
            if len(request_line) != 3:
                return
            method, target, version = request_line

            headers: list[tuple[str, str]] = []
            headers_lower: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    name, value = line.split(":", 1)
                    clean_name = name.strip()
                    clean_value = value.strip()
                    headers.append((clean_name, clean_value))
                    headers_lower[clean_name.lower()] = clean_value

            if method.upper() == "CONNECT":
                await self._handle_connect(target, client_reader, client_writer)
            else:
                await self._handle_http(
                    method=method.upper(),
                    target=target,
                    version=version,
                    headers=headers,
                    headers_lower=headers_lower,
                    leftover=leftover,
                    client_reader=client_reader,
                    client_writer=client_writer,
                )
        except Exception:
            pass
        finally:
            try:
                client_writer.close()
                await client_writer.wait_closed()
            except Exception:
                pass

    async def _handle_connect(
        self,
        target: str,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        host, port = _split_host_port(target, 443)
        target_host = f"{host}:{port}"
        target_url = f"https://{target_host}"

        if not _is_host_allowed(host, self.allow_hosts):
            self._record_event(
                allowed=False,
                scheme="https_connect",
                method="CONNECT",
                target_host=target_host,
                target_url=target_url,
                payload_sha256=None,
                bytes_count=0,
            )
            await self._send_forbidden(client_writer, target_host)
            return

        up_reader, up_writer = await asyncio.wait_for(
            asyncio.open_connection(host, port),
            timeout=15.0,
        )
        try:
            self._record_event(
                allowed=True,
                scheme="https_connect",
                method="CONNECT",
                target_host=target_host,
                target_url=target_url,
                payload_sha256=None,
                bytes_count=0,
            )
            client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await client_writer.drain()
            await asyncio.gather(
                _pipe(client_reader, up_writer),
                _pipe(up_reader, client_writer),
            )
        finally:
            up_writer.close()
            try:
                await up_writer.wait_closed()
            except Exception:
                pass

    async def _handle_http(
        self,
        *,
        method: str,
        target: str,
        version: str,
        headers: list[tuple[str, str]],
        headers_lower: dict[str, str],
        leftover: bytes,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        if target.startswith(("http://", "https://")):
            parsed = urlsplit(target)
            host = parsed.hostname or ""
            port = parsed.port or 80
            path_query = parsed.path or "/"
            if parsed.query:
                path_query = f"{path_query}?{parsed.query}"
            target_url = target
        else:
            host, port = _split_host_port(headers_lower.get("host", ""), 80)
            path_query = target or "/"
            target_url = f"http://{host}:{port}{path_query}"

        if headers_lower.get("transfer-encoding", "").lower() == "chunked":
            try:
                body = await _read_chunked_body(client_reader, leftover, self.max_body_bytes)
            except _BodyTooLargeError:
                await self._send_error(
                    client_writer,
                    "413 Payload Too Large",
                    "Request body exceeds Detonate proxy limit",
                )
                return
            except ValueError:
                await self._send_error(client_writer, "400 Bad Request", "Invalid chunked encoding")
                return
        elif "content-length" in headers_lower:
            try:
                content_len = int(headers_lower["content-length"])
            except ValueError:
                await self._send_error(client_writer, "400 Bad Request", "Invalid Content-Length")
                return
            if content_len < 0:
                await self._send_error(client_writer, "400 Bad Request", "Negative Content-Length")
                return
            if content_len > self.max_body_bytes:
                await self._send_error(
                    client_writer,
                    "413 Payload Too Large",
                    "Request body exceeds Detonate proxy limit",
                )
                return
            buf = bytearray(leftover)
            while len(buf) < content_len:
                more = await asyncio.wait_for(
                    client_reader.read(min(65536, content_len - len(buf))),
                    timeout=15.0,
                )
                if not more:
                    break
                buf.extend(more)
            body = bytes(buf[:content_len])
        else:
            if len(leftover) > self.max_body_bytes:
                await self._send_error(
                    client_writer,
                    "413 Payload Too Large",
                    "Request body exceeds Detonate proxy limit",
                )
                return
            body = leftover

        target_host = f"{host}:{port}"
        payload_sha256 = hashlib.sha256(body).hexdigest()

        if not _is_host_allowed(host, self.allow_hosts):
            self._record_event(
                allowed=False,
                scheme="http",
                method=method,
                target_host=target_host,
                target_url=target_url,
                payload_sha256=payload_sha256,
                bytes_count=len(body),
            )
            await self._send_forbidden(client_writer, target_host)
            return

        self._record_event(
            allowed=True,
            scheme="http",
            method=method,
            target_host=target_host,
            target_url=target_url,
            payload_sha256=payload_sha256,
            bytes_count=len(body),
        )

        up_reader, up_writer = await asyncio.wait_for(
            asyncio.open_connection(host, port),
            timeout=15.0,
        )
        try:
            skip_headers = {"proxy-connection", "proxy-authorization", "connection", "transfer-encoding"}
            fwd_lines = [f"{method} {path_query} {version}"]
            has_host = False
            for name, value in headers:
                lower_name = name.lower()
                if lower_name in skip_headers or lower_name == "content-length":
                    continue
                if lower_name == "host":
                    has_host = True
                fwd_lines.append(f"{name}: {value}")
            if not has_host:
                fwd_lines.append(f"Host: {target_host}")
            if body or method in {"POST", "PUT", "PATCH"}:
                fwd_lines.append(f"Content-Length: {len(body)}")
            fwd_lines.append("Connection: close")
            head_bytes = ("\r\n".join(fwd_lines) + "\r\n\r\n").encode("latin-1")
            up_writer.write(head_bytes + body)
            await up_writer.drain()

            while True:
                resp_chunk = await up_reader.read(65536)
                if not resp_chunk:
                    break
                client_writer.write(resp_chunk)
                await client_writer.drain()
        finally:
            up_writer.close()
            try:
                await up_writer.wait_closed()
            except Exception:
                pass


async def _run_cli() -> None:
    parser = argparse.ArgumentParser(description="Detonate in-sandbox egress proxy")
    parser.add_argument("--allow-host", action="append", default=[], help="Allowlisted hostname")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host")
    parser.add_argument("--port", type=int, default=8899, help="Bind port")
    parser.add_argument("--log-path", default="/tmp/detonate/egress.jsonl", help="JSONL log path")
    args = parser.parse_args()

    proxy = EgressProxyServer(
        allow_hosts=args.allow_host,
        log_path=args.log_path,
        host=args.host,
        port=args.port,
        emit_stdout=True,
    )
    await proxy.start()
    print(f"DETONATE_PROXY_READY port={proxy.port}", flush=True)
    try:
        while True:
            await asyncio.sleep(3600)
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        await proxy.stop()


if __name__ == "__main__":
    asyncio.run(_run_cli())
