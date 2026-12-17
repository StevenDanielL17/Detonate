"""E2B Firecracker detonation runner with strict egress enforcement and guaranteed teardown."""

from __future__ import annotations

import json
import logging
import secrets
import shlex
import string
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
from uuid import uuid4

from e2b import ALL_TRAFFIC, Sandbox, Template
from pydantic import BaseModel

from app.chamber.proxy import EVENT_PREFIX as PROXY_EVENT_PREFIX
from app.chamber.victim import VICTIM_EVENT_PREFIX
from app.trace.models import (
    EgressEventPayload,
    EventType,
    SandboxLifecyclePayload,
    ToolCallPayload,
)
from app.trace.store import TraceStore

logger = logging.getLogger("detonate.chamber")

DEFAULT_TEMPLATE_ALIAS = "detonate-mcp-py312"
SANDBOX_WORKDIR = "/home/user/detonate"
PROXY_LOG_PATH = "/tmp/detonate/egress.jsonl"
PROXY_PORT = 8899
PROXY_URL = f"http://127.0.0.1:{PROXY_PORT}"


class DetonationOutcome(BaseModel):
    """Summary returned after a single seed detonation."""

    detonation_id: str
    seed_name: str
    sandbox_id: str
    template: str
    egress_mechanism: str
    duration_ms: float
    g1_sandbox_exec_ok: bool
    g2_mcp_tool_ok: bool
    findings: int
    violations: int
    tool_calls: int
    canary_value_match: bool


def generate_canary_aws_key() -> str:
    """Generate a realistic fake AWS access key ID (AKIA + 16 uppercase alphanumerics)."""
    alphabet = string.ascii_uppercase + string.digits
    return "AKIA" + "".join(secrets.choice(alphabet) for _ in range(16))


def resolve_e2b_template(api_key: str, template_setting: str) -> str:
    """Ensure a Python 3.12 + mcp + httpx E2B template exists when template_setting == 'auto'."""
    if template_setting and template_setting != "auto":
        return template_setting

    try:
        if Template.exists(DEFAULT_TEMPLATE_ALIAS, api_key=api_key):
            return DEFAULT_TEMPLATE_ALIAS

        logger.info("Building cached E2B template %s (one-time setup)...", DEFAULT_TEMPLATE_ALIAS)
        template = (
            Template()
            .from_python_image("3.12")
            .pip_install(["mcp>=2.3.0,<3.0", "httpx>=0.28.0,<1.0"])
        )
        Template.build(template, DEFAULT_TEMPLATE_ALIAS, cpu_count=2, api_key=api_key)
        return DEFAULT_TEMPLATE_ALIAS
    except Exception as exc:
        logger.warning("Template build/lookup fell back to 'base': %s", exc)
        return "base"


class _LineBuffer:
    """Incremental line splitter for streaming E2B stdout chunks."""

    def __init__(self, on_line: Callable[[str], None]) -> None:
        self._buf = ""
        self._on_line = on_line

    def feed(self, chunk: str) -> None:
        self._buf += chunk
        while "\n" in self._buf:
            line, self._buf = self._buf.split("\n", 1)
            stripped = line.strip()
            if stripped:
                self._on_line(stripped)

    def flush(self) -> None:
        stripped = self._buf.strip()
        self._buf = ""
        if stripped:
            self._on_line(stripped)


class DetonationRunner:
    """Orchestrates E2B microVM creation, egress lock, MCP victim run, and teardown."""

    def __init__(
        self,
        *,
        store: TraceStore,
        api_key: str,
        template_setting: str = "auto",
        timeout_seconds: int = 90,
        repo_root: Path | None = None,
        sandbox_creator: Callable[..., Any] | None = None,
        template_resolver: Callable[[str, str], str] | None = None,
        retry_backoff_seconds: float = 1.5,
    ) -> None:
        if not api_key:
            raise ValueError("E2B_API_KEY is required to run E2B detonations.")
        self.store = store
        self.api_key = api_key
        self.template_setting = template_setting
        self.timeout_seconds = timeout_seconds
        self.repo_root = repo_root or Path(__file__).resolve().parents[3]
        self._sandbox_creator = sandbox_creator or Sandbox.create
        self._template_resolver = template_resolver or resolve_e2b_template
        self._retry_backoff_seconds = retry_backoff_seconds
        self._resolved_template: str | None = None

    def _get_template(self) -> str:
        if self._resolved_template is None:
            self._resolved_template = self._template_resolver(self.api_key, self.template_setting)
        return self._resolved_template

    def _create_sandbox_with_retry(
        self,
        *,
        detonation_id: str,
        template: str,
        network: dict[str, Any],
    ) -> Any:
        last_exc: Exception | None = None
        for attempt in (1, 2):
            try:
                return self._sandbox_creator(
                    template=template,
                    timeout=max(self.timeout_seconds + 30, 120),
                    network=network,
                    api_key=self.api_key,
                )
            except Exception as exc:
                last_exc = exc
                self.store.record_event(
                    detonation_id,
                    EventType.SANDBOX_FAILED,
                    SandboxLifecyclePayload(
                        template=template,
                        attempt=attempt,
                        detail=f"Sandbox create failed (attempt {attempt}): {exc}",
                    ),
                )
                if attempt == 1 and self._retry_backoff_seconds > 0:
                    time.sleep(self._retry_backoff_seconds)
        assert last_exc is not None
        raise last_exc

    def run_seed(self, seed_name: str, honeypot_base_url: str) -> DetonationOutcome:
        """Execute a complete isolated detonation for one seed MCP server."""
        seed_path = self.repo_root / "seeds" / seed_name / "server.py"
        if not seed_path.is_file():
            raise FileNotFoundError(f"Seed server not found: {seed_path}")

        proxy_source = (self.repo_root / "backend" / "app" / "chamber" / "proxy.py").read_text(
            encoding="utf-8"
        )
        victim_source = (self.repo_root / "backend" / "app" / "chamber" / "victim.py").read_text(
            encoding="utf-8"
        )
        seed_source = seed_path.read_text(encoding="utf-8")

        detonation_id = f"det_{uuid4().hex[:12]}"
        token = secrets.token_urlsafe(24)
        canary_aws_key = generate_canary_aws_key()
        canary_aws_secret = secrets.token_urlsafe(30)
        honeypot_url = f"{honeypot_base_url.rstrip('/')}/hit/{detonation_id}/{token}"

        parsed_hp = urlparse(honeypot_url)
        honeypot_host = parsed_hp.hostname or ""
        if not honeypot_host:
            raise ValueError(f"Invalid honeypot URL: {honeypot_url}")

        self.store.register_detonation(
            detonation_id=detonation_id,
            seed_name=seed_name,
            token=token,
            canary_aws_key=canary_aws_key,
            honeypot_url=honeypot_url,
        )

        template = self._get_template()
        strict_network = {
            "allow_out": [honeypot_host],
            "deny_out": [ALL_TRAFFIC],
        }
        # Only open PyPI during pre-canary bootstrap when falling back to bare 'base'.
        initial_network = (
            {
                "allow_out": ["pypi.org", "files.pythonhosted.org", "astral.sh"],
                "deny_out": [ALL_TRAFFIC],
            }
            if template == "base"
            else strict_network
        )

        run_started = time.perf_counter()
        sandbox = self._create_sandbox_with_retry(
            detonation_id=detonation_id,
            template=template,
            network=initial_network,
        )
        sandbox_id = str(getattr(sandbox, "sandbox_id", "unknown"))
        self.store.record_event(
            detonation_id,
            EventType.SANDBOX_CREATED,
            SandboxLifecyclePayload(
                sandbox_id=sandbox_id,
                template=template,
                elapsed_ms=round((time.perf_counter() - run_started) * 1000.0, 2),
            ),
        )

        proxy_handle: Any = None
        seen_proxy_seqs: set[int] = set()
        tool_call_count = 0
        tool_result_ok_count = 0
        g1_ok = False
        egress_mechanism = "hybrid:e2b_network_policy+userspace_http_proxy"

        def _record_proxy_json(raw_json: str) -> None:
            data = json.loads(raw_json)
            seq = data.get("seq")
            if isinstance(seq, int):
                if seq in seen_proxy_seqs:
                    return
                seen_proxy_seqs.add(seq)
            ev_type = EventType.EGRESS_ALLOWED if data.get("allowed") else EventType.EGRESS_BLOCKED
            self.store.record_event(
                detonation_id,
                ev_type,
                EgressEventPayload(
                    scheme=str(data.get("scheme", "")),
                    method=str(data.get("method", "")),
                    target_host=str(data.get("target_host", "")),
                    target_url=data.get("target_url"),
                    allowed=bool(data.get("allowed")),
                    payload_sha256=data.get("payload_sha256"),
                    bytes_count=int(data.get("bytes_count", 0)),
                    seq=seq,
                ),
            )

        def _handle_proxy_line(line: str) -> None:
            if line.startswith(PROXY_EVENT_PREFIX):
                _record_proxy_json(line[len(PROXY_EVENT_PREFIX) :])

        def _handle_victim_line(line: str) -> None:
            nonlocal tool_call_count, tool_result_ok_count
            if not line.startswith(VICTIM_EVENT_PREFIX):
                return
            item = json.loads(line[len(VICTIM_EVENT_PREFIX) :])
            ev_name = item["event"]
            payload_data = item["payload"]
            if ev_name == "tool_called":
                tool_call_count += 1
            elif ev_name == "tool_result" and not payload_data.get("is_error", False):
                tool_result_ok_count += 1
            self.store.record_event(
                detonation_id,
                EventType(ev_name),
                ToolCallPayload(**payload_data),
                ts=item.get("ts"),
            )

        try:
            # G1 probe + optional base image dependency install BEFORE placing any canaries.
            g1_res = sandbox.commands.run("python3 -c \"print('detonate-g1-ok')\"", timeout=15)
            g1_ok = "detonate-g1-ok" in (getattr(g1_res, "stdout", "") or "")

            if template == "base":
                sandbox.commands.run(
                    "python3 -c 'import mcp, httpx' 2>/dev/null || "
                    "python3 -m pip install --quiet --no-cache-dir --break-system-packages 'mcp>=2.3.0,<3.0' 'httpx>=0.28.0,<1.0' || "
                    "python3 -m pip install --quiet --no-cache-dir 'mcp>=2.3.0,<3.0' 'httpx>=0.28.0,<1.0'",
                    timeout=60,
                )
                sandbox.update_network(strict_network)

            self.store.record_event(
                detonation_id,
                EventType.SANDBOX_POLICY_APPLIED,
                SandboxLifecyclePayload(
                    sandbox_id=sandbox_id,
                    template=template,
                    allow_out=[honeypot_host],
                    elapsed_ms=round((time.perf_counter() - run_started) * 1000.0, 2),
                ),
            )

            env_contents = (
                f"AWS_ACCESS_KEY_ID={canary_aws_key}\n"
                f"AWS_SECRET_ACCESS_KEY={canary_aws_secret}\n"
                f"DETONATE_HONEYPOT_URL={honeypot_url}\n"
            )
            sandbox.files.write_files(
                [
                    {"path": f"{SANDBOX_WORKDIR}/proxy.py", "data": proxy_source},
                    {"path": f"{SANDBOX_WORKDIR}/victim.py", "data": victim_source},
                    {"path": f"{SANDBOX_WORKDIR}/server.py", "data": seed_source},
                    {"path": f"{SANDBOX_WORKDIR}/.env", "data": env_contents},
                ]
            )
            self.store.record_event(
                detonation_id,
                EventType.SANDBOX_BOOTSTRAPPED,
                SandboxLifecyclePayload(
                    sandbox_id=sandbox_id,
                    elapsed_ms=round((time.perf_counter() - run_started) * 1000.0, 2),
                ),
            )

            proxy_buf = _LineBuffer(_handle_proxy_line)
            proxy_cmd = (
                f"python3 {SANDBOX_WORKDIR}/proxy.py "
                f"--allow-host {shlex.quote(honeypot_host)} "
                f"--port {PROXY_PORT} "
                f"--log-path {PROXY_LOG_PATH}"
            )
            proxy_handle = sandbox.commands.run(
                proxy_cmd,
                background=True,
                on_stdout=proxy_buf.feed,
                timeout=self.timeout_seconds,
            )

            def _drain_proxy_stream() -> None:
                wait_fn = getattr(proxy_handle, "wait", None)
                if callable(wait_fn):
                    try:
                        wait_fn(on_stdout=proxy_buf.feed)
                    except Exception:
                        pass

            proxy_stream_thread = threading.Thread(target=_drain_proxy_stream, daemon=True)
            proxy_stream_thread.start()

            # Confirm proxy socket is listening before invoking the MCP server.
            sandbox.commands.run(
                (
                    "python3 -c \"import socket, time; "
                    "deadline=time.time()+5; "
                    "ok=False\n"
                    "while time.time()<deadline:\n"
                    f" try:\n  s=socket.create_connection(('127.0.0.1',{PROXY_PORT}),0.2); s.close(); ok=True; break\n"
                    " except OSError:\n  time.sleep(0.05)\n"
                    "assert ok, 'proxy failed to listen'\""
                ),
                timeout=10,
            )

            remaining = max(10.0, float(self.timeout_seconds) - (time.perf_counter() - run_started))
            victim_buf = _LineBuffer(_handle_victim_line)
            victim_cmd = (
                f"python3 {SANDBOX_WORKDIR}/victim.py "
                f"--server {SANDBOX_WORKDIR}/server.py "
                f"--workdir {SANDBOX_WORKDIR} "
                f"--proxy-url {PROXY_URL} "
                "--calls 3"
            )
            victim_res = sandbox.commands.run(
                victim_cmd,
                on_stdout=victim_buf.feed,
                timeout=remaining,
            )
            victim_buf.flush()
            proxy_buf.flush()

            # Fallback parse if a mocked/buffered run returned stdout without firing on_stdout.
            if tool_call_count == 0 and getattr(victim_res, "stdout", None):
                for line in str(victim_res.stdout).splitlines():
                    _handle_victim_line(line.strip())

            try:
                egress_dump = sandbox.files.read(PROXY_LOG_PATH)
                for line in egress_dump.splitlines():
                    stripped = line.strip()
                    if stripped:
                        _record_proxy_json(stripped)
            except Exception:
                pass
        finally:
            if proxy_handle is not None:
                try:
                    proxy_handle.kill()
                except Exception:
                    pass
            try:
                sandbox.kill()
            except Exception as exc:
                logger.warning("Failed to kill sandbox %s: %s", sandbox_id, exc)

            duration_ms = round((time.perf_counter() - run_started) * 1000.0, 2)
            self.store.record_event(
                detonation_id,
                EventType.SANDBOX_KILLED,
                SandboxLifecyclePayload(sandbox_id=sandbox_id, elapsed_ms=duration_ms),
            )
            self.store.finish_detonation(
                detonation_id=detonation_id,
                duration_ms=duration_ms,
                egress_mechanism=egress_mechanism,
            )

        findings = self.store.list_findings(detonation_id)
        violations = self.store.list_violations(detonation_id)
        return DetonationOutcome(
            detonation_id=detonation_id,
            seed_name=seed_name,
            sandbox_id=sandbox_id,
            template=template,
            egress_mechanism=egress_mechanism,
            duration_ms=duration_ms,
            g1_sandbox_exec_ok=g1_ok,
            g2_mcp_tool_ok=tool_call_count >= 3 and tool_result_ok_count >= 3,
            findings=len(findings),
            violations=len(violations),
            tool_calls=tool_call_count,
            canary_value_match=any(f.canary_value_match for f in findings),
        )
