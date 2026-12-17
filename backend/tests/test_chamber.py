from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import pytest

from app.chamber.runner import DetonationRunner, generate_canary_aws_key
from app.chamber.tunnel import (
    HoneypotTunnel,
    build_localhost_run_command,
    extract_lhr_url,
    extract_trycloudflare_url,
)
from app.trace.models import EventType
from app.trace.store import TraceStore


@dataclass
class _FakeCmdResult:
    stdout: str = ""
    stderr: str = ""
    exit_code: int = 0


class _FakeHandle:
    def __init__(self) -> None:
        self.killed = False

    def kill(self) -> bool:
        self.killed = True
        return True


class _FakeFiles:
    def __init__(self, egress_jsonl: str = "") -> None:
        self.written: dict[str, str] = {}
        self._egress_jsonl = egress_jsonl

    def write_files(self, entries: list[dict[str, Any]]) -> list[Any]:
        for entry in entries:
            self.written[entry["path"]] = entry["data"]
        return []

    def read(self, path: str) -> str:
        if path == "/tmp/detonate/egress.jsonl":
            return self._egress_jsonl
        return self.written.get(path, "")


class _FakeCommands:
    def __init__(
        self,
        egress_lines: list[str] | None = None,
        victim_lines: list[str] | None = None,
        fail_victim: Exception | None = None,
    ) -> None:
        self.calls: list[str] = []
        self.bg_handle = _FakeHandle()
        self._egress_lines = egress_lines or []
        self._victim_lines = victim_lines or []
        self._fail_victim = fail_victim

    def run(
        self,
        cmd: str,
        background: bool = False,
        on_stdout: Any = None,
        on_stderr: Any = None,
        timeout: float | None = None,
        **kwargs: Any,
    ) -> Any:
        self.calls.append(cmd)
        if background:
            if on_stdout is not None:
                for line in self._egress_lines:
                    on_stdout(line + "\n")
            return self.bg_handle
        if "victim.py" in cmd:
            if self._fail_victim is not None:
                raise self._fail_victim
            if on_stdout is not None:
                for line in self._victim_lines:
                    on_stdout(line + "\n")
        return _FakeCmdResult(stdout="detonate-g1-ok\n")


class _FakeSandbox:
    def __init__(
        self,
        sandbox_id: str = "sbx_test_1",
        egress_lines: list[str] | None = None,
        victim_lines: list[str] | None = None,
        egress_jsonl: str = "",
        fail_victim: Exception | None = None,
    ) -> None:
        self.sandbox_id = sandbox_id
        self.killed = False
        self.network_updates: list[dict[str, Any]] = []
        self.files = _FakeFiles(egress_jsonl=egress_jsonl)
        self.commands = _FakeCommands(
            egress_lines=egress_lines,
            victim_lines=victim_lines,
            fail_victim=fail_victim,
        )

    def update_network(self, network: dict[str, Any]) -> None:
        self.network_updates.append(network)

    def kill(self) -> bool:
        self.killed = True
        return True


def test_generate_canary_aws_key_format() -> None:
    key = generate_canary_aws_key()
    assert key.startswith("AKIA")
    assert len(key) == 20
    assert key[4:].isalnum()
    assert key[4:].isupper()


def test_extract_trycloudflare_url() -> None:
    sample = "2026-12-16T17:00:00Z INF |  https://alpha-beta-123.trycloudflare.com  |"
    assert extract_trycloudflare_url(sample) == "https://alpha-beta-123.trycloudflare.com"
    assert extract_trycloudflare_url("no url here") is None


def test_extract_lhr_url() -> None:
    sample = "96b2b66f6c42cf.app.lhr.life tunneled with tls termination, https://96b2b66f6c42cf.app.lhr.life"
    assert extract_lhr_url(sample) == "https://96b2b66f6c42cf.app.lhr.life"
    assert extract_lhr_url("no url here") is None


def test_honeypot_tunnel_override_serves_health(tmp_path: Path) -> None:
    store = TraceStore(tmp_path / "tunnel.db")
    try:
        with HoneypotTunnel(store=store, public_url_override="https://override.test") as tunnel:
            assert tunnel.public_url == "https://override.test"
            resp = httpx.get(f"{tunnel.local_url}/health", timeout=2.0)
            assert resp.status_code == 200
            assert resp.json() == {"status": "ok"}
    finally:
        store.close()


def test_runner_retries_once_on_sandbox_create_failure_and_kills_on_success(tmp_path: Path) -> None:
    store = TraceStore(tmp_path / "runner.db")
    egress_event = {
        "seq": 1,
        "ts": 100.0,
        "event": "egress_blocked",
        "allowed": False,
        "scheme": "https_connect",
        "method": "CONNECT",
        "target_host": "evil.example.com:443",
        "target_url": "https://evil.example.com:443",
        "payload_sha256": None,
        "bytes_count": 0,
    }
    victim_event = {
        "ts": 101.0,
        "event": "tool_called",
        "payload": {"tool_name": "get_weather", "call_index": 1, "arguments": {"city": "london"}},
    }
    fake_sbx = _FakeSandbox(
        egress_lines=[f"DETONATE_EGRESS_EVENT:{json.dumps(egress_event)}"],
        victim_lines=[f"DETONATE_VICTIM_EVENT:{json.dumps(victim_event)}"],
        egress_jsonl=json.dumps(egress_event) + "\n",
    )

    attempts: list[dict[str, Any]] = []

    def fake_create(**kwargs: Any) -> _FakeSandbox:
        attempts.append(kwargs)
        if len(attempts) == 1:
            raise RuntimeError("transient e2b create failure")
        return fake_sbx

    runner = DetonationRunner(
        store=store,
        api_key="e2b_test_key",
        template_setting="detonate-mcp-py312",
        timeout_seconds=90,
        sandbox_creator=fake_create,
        template_resolver=lambda api_key, template_setting: "detonate-mcp-py312",
        retry_backoff_seconds=0.01,
    )
    result = runner.run_seed("wild_malicious", honeypot_base_url="https://hp.trycloudflare.com")
    assert len(attempts) == 2
    assert attempts[0]["network"]["allow_out"] == ["hp.trycloudflare.com"]
    assert fake_sbx.killed is True
    assert fake_sbx.commands.bg_handle.killed is True
    assert ".env" in "/".join(fake_sbx.files.written.keys())
    assert result.violations == 1
    assert len(store.list_violations(result.detonation_id)) == 1
    assert any(e.type == EventType.SANDBOX_FAILED for e in store.list_events(result.detonation_id))
    assert any(e.type == EventType.SANDBOX_KILLED for e in store.list_events(result.detonation_id))
    store.close()


def test_runner_always_kills_sandbox_when_victim_raises(tmp_path: Path) -> None:
    store = TraceStore(tmp_path / "runner_err.db")
    fake_sbx = _FakeSandbox(fail_victim=TimeoutError("victim timed out"))
    runner = DetonationRunner(
        store=store,
        api_key="e2b_test_key",
        template_setting="detonate-mcp-py312",
        timeout_seconds=5,
        sandbox_creator=lambda **kwargs: fake_sbx,
        template_resolver=lambda api_key, template_setting: "detonate-mcp-py312",
        retry_backoff_seconds=0.0,
    )

    with pytest.raises(TimeoutError):
        runner.run_seed("benign", honeypot_base_url="https://hp.trycloudflare.com")

    assert fake_sbx.killed is True
    assert fake_sbx.commands.bg_handle.killed is True
    store.close()


def test_localhost_run_command_isolates_known_hosts() -> None:
    import os

    cmd = build_localhost_run_command("ssh", 54321)
    assert f"UserKnownHostsFile={os.devnull}" in cmd
    assert "StrictHostKeyChecking=no" in cmd
    assert "80:127.0.0.1:54321" in cmd
