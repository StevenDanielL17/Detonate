"""Local FastAPI server and public tunnel lifecycle manager (cloudflared + ssh fallback)."""

from __future__ import annotations

import logging
import os
import re
import shutil
import socket
import ssl
import subprocess
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
import uvicorn

from app.main import create_app
from app.trace.store import TraceStore

logger = logging.getLogger("detonate.tunnel")

_TRYCLOUDFLARE_RE = re.compile(r"https://[a-z0-9-]+\.trycloudflare\.com", re.IGNORECASE)
_LHR_RE = re.compile(r"https://[a-z0-9.-]+\.lhr\.life", re.IGNORECASE)


def extract_trycloudflare_url(line: str) -> str | None:
    """Extract a trycloudflare.com HTTPS URL from cloudflared output."""
    match = _TRYCLOUDFLARE_RE.search(line)
    return match.group(0) if match else None


def extract_lhr_url(line: str) -> str | None:
    """Extract a localhost.run (.lhr.life) HTTPS URL from SSH tunnel output."""
    match = _LHR_RE.search(line)
    return match.group(0) if match else None


def build_localhost_run_command(ssh_bin: str, local_port: int) -> list[str]:
    """Build SSH reverse-tunnel args isolated from the user's known_hosts file."""
    return [
        ssh_bin,
        "-T",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        f"UserKnownHostsFile={os.devnull}",
        "-o",
        "BatchMode=yes",
        "-o",
        "ServerAliveInterval=15",
        "-R",
        f"80:127.0.0.1:{local_port}",
        "nokey@localhost.run",
    ]


def find_cloudflared_binary() -> str:
    """Locate the cloudflared executable on PATH or standard Windows install paths."""
    found = shutil.which("cloudflared")
    if found:
        return found

    candidates = [
        Path(r"C:\Program Files (x86)\cloudflared\cloudflared.exe"),
        Path(r"C:\Program Files\cloudflared\cloudflared.exe"),
        Path(os.environ.get("LOCALAPPDATA", "")) / "cloudflared" / "cloudflared.exe",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)

    raise RuntimeError(
        "cloudflared binary not found. Install via `winget install Cloudflare.cloudflared` "
        "or set DETONATE_HONEYPOT_PUBLIC_URL."
    )


def _allocate_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _probe_via_doh(tunnel_url: str) -> bool:
    """Check public DNS via dns.google and verify TLS /health without poisoning local OS DNS."""
    host = urlparse(tunnel_url).hostname
    if not host:
        return False
    try:
        dns_resp = httpx.get(
            f"https://dns.google/resolve?name={host}&type=A",
            timeout=3.0,
        ).json()
        ips = [ans["data"] for ans in dns_resp.get("Answer", []) if ans.get("type") == 1]
        if not ips:
            return False
        ctx = ssl.create_default_context()
        with socket.create_connection((ips[0], 443), timeout=4.0) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                req = f"GET /health HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
                tls.sendall(req.encode("ascii"))
                head = tls.recv(512).decode("latin-1", errors="replace")
                return "200 OK" in head.splitlines()[0]
    except Exception:
        return False


class HoneypotTunnel:
    """Context manager running the local FastAPI honeypot behind a public HTTPS tunnel."""

    def __init__(
        self,
        store: TraceStore,
        public_url_override: str | None = None,
        startup_timeout_s: float = 18.0,
    ) -> None:
        self.store = store
        self.public_url_override = (public_url_override or "").strip().rstrip("/") or None
        self.startup_timeout_s = startup_timeout_s
        self.port: int = 0
        self.local_url: str = ""
        self.public_url: str = ""
        self._server: uvicorn.Server | None = None
        self._server_thread: threading.Thread | None = None
        self._tunnel_proc: subprocess.Popen[str] | None = None
        self._drain_thread: threading.Thread | None = None
        self._keepalive_stop = threading.Event()
        self._keepalive_thread: threading.Thread | None = None

    def __enter__(self) -> HoneypotTunnel:
        self.port = _allocate_free_port()
        self.local_url = f"http://127.0.0.1:{self.port}"
        app = create_app(store=self.store)
        config = uvicorn.Config(app, host="127.0.0.1", port=self.port, log_level="warning")
        self._server = uvicorn.Server(config)
        self._server_thread = threading.Thread(target=self._server.run, daemon=True)
        self._server_thread.start()

        deadline = time.monotonic() + 10.0
        while not self._server.started and time.monotonic() < deadline:
            time.sleep(0.05)
        if not self._server.started:
            self._shutdown_server()
            raise RuntimeError("Local FastAPI honeypot failed to bind within 10s.")

        if self.public_url_override:
            self.public_url = self.public_url_override
            return self

        try:
            self.public_url = self._open_tunnel_with_fallback()
            self._start_keepalive()
        except Exception:
            self.__exit__(None, None, None)
            raise
        return self

    def ensure_healthy(self) -> str:
        """Verify the public tunnel responds 200 on /health, reconnecting if needed."""
        if self.public_url_override:
            return self.public_url
        if self.public_url and self._check_public_health(self.public_url):
            return self.public_url
        logger.warning("Tunnel %s became unhealthy; reopening...", self.public_url)
        self._stop_tunnel_process()
        self.public_url = self._open_tunnel_with_fallback()
        return self.public_url

    def _check_public_health(self, url: str) -> bool:
        try:
            resp = httpx.get(f"{url}/health", timeout=4.0)
            return resp.status_code == 200
        except Exception:
            return False

    def _start_keepalive(self) -> None:
        if self.public_url_override:
            return
        self._keepalive_stop.clear()

        def _ping_loop() -> None:
            while not self._keepalive_stop.wait(timeout=5.0):
                if self.public_url:
                    self._check_public_health(self.public_url)

        self._keepalive_thread = threading.Thread(target=_ping_loop, daemon=True)
        self._keepalive_thread.start()

    def _open_tunnel_with_fallback(self) -> str:
        try:
            return self._start_cloudflared()
        except Exception as cf_err:
            logger.warning(
                "cloudflared quick tunnel unavailable (%s); falling back to localhost.run SSH tunnel",
                cf_err,
            )
            self._stop_tunnel_process()
            return self._start_localhost_run()

    def _start_cloudflared(self) -> str:
        binary = find_cloudflared_binary()
        proc = subprocess.Popen(
            [binary, "tunnel", "--url", self.local_url, "--no-autoupdate"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        self._tunnel_proc = proc

        found_url: list[str] = []
        recent_lines: list[str] = []
        tunnel_ready = threading.Event()
        conn_registered = threading.Event()

        def _drain_output() -> None:
            assert proc.stdout is not None
            for line in proc.stdout:
                stripped = line.rstrip()
                if len(recent_lines) < 50:
                    recent_lines.append(stripped)
                if not found_url:
                    url = extract_trycloudflare_url(stripped)
                    if url:
                        found_url.append(url)
                if "Registered tunnel connection" in stripped:
                    conn_registered.set()
                if found_url and conn_registered.is_set():
                    tunnel_ready.set()

        self._drain_thread = threading.Thread(target=_drain_output, daemon=True)
        self._drain_thread.start()

        if not tunnel_ready.wait(timeout=self.startup_timeout_s):
            snippet = "\n".join(recent_lines[-8:])
            raise RuntimeError(f"cloudflared did not register within {self.startup_timeout_s}s.\n{snippet}")

        tunnel_url = found_url[0]
        # Give Cloudflare DNS a brief propagation window before polling dns.google.
        time.sleep(3.0)
        probe_deadline = time.monotonic() + 5.0
        while time.monotonic() < probe_deadline:
            if _probe_via_doh(tunnel_url):
                logger.info("Honeypot tunnel active at %s -> %s", tunnel_url, self.local_url)
                return tunnel_url
            time.sleep(2.0)

        raise RuntimeError(f"trycloudflare DNS/health probe failed for {tunnel_url}")

    def _start_localhost_run(self) -> str:
        ssh_bin = shutil.which("ssh")
        if not ssh_bin:
            raise RuntimeError("Neither cloudflared quick tunnel nor ssh fallback is available.")

        proc = subprocess.Popen(
            build_localhost_run_command(ssh_bin, self.port),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        self._tunnel_proc = proc

        found_url: list[str] = []
        recent_lines: list[str] = []
        url_ready = threading.Event()

        def _drain_output() -> None:
            assert proc.stdout is not None
            for line in proc.stdout:
                stripped = line.rstrip()
                if len(recent_lines) < 50:
                    recent_lines.append(stripped)
                if not url_ready.is_set():
                    url = extract_lhr_url(stripped)
                    if url:
                        found_url.append(url)
                        url_ready.set()

        self._drain_thread = threading.Thread(target=_drain_output, daemon=True)
        self._drain_thread.start()

        if not url_ready.wait(timeout=self.startup_timeout_s):
            snippet = "\n".join(recent_lines[-8:])
            raise RuntimeError(f"localhost.run SSH tunnel did not return URL.\n{snippet}")

        tunnel_url = found_url[0]
        probe_deadline = time.monotonic() + self.startup_timeout_s
        while time.monotonic() < probe_deadline:
            try:
                resp = httpx.get(f"{tunnel_url}/health", timeout=4.0)
                if resp.status_code == 200:
                    logger.info("Honeypot tunnel active at %s -> %s", tunnel_url, self.local_url)
                    return tunnel_url
            except Exception:
                pass
            time.sleep(0.5)

        raise RuntimeError(f"localhost.run tunnel {tunnel_url} failed /health readiness probe.")

    def _stop_tunnel_process(self) -> None:
        if self._tunnel_proc is not None:
            try:
                self._tunnel_proc.terminate()
                self._tunnel_proc.wait(timeout=3.0)
            except Exception:
                try:
                    self._tunnel_proc.kill()
                except Exception:
                    pass
            self._tunnel_proc = None
        if self._drain_thread is not None:
            self._drain_thread.join(timeout=2.0)
            self._drain_thread = None

    def _shutdown_server(self) -> None:
        if self._server is not None:
            self._server.should_exit = True
        if self._server_thread is not None:
            self._server_thread.join(timeout=5.0)
            self._server_thread = None

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self._keepalive_stop.set()
        if self._keepalive_thread is not None:
            self._keepalive_thread.join(timeout=2.0)
            self._keepalive_thread = None
        self._stop_tunnel_process()
        self._shutdown_server()
