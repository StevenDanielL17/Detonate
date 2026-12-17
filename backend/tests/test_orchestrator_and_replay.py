from __future__ import annotations

import json
import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
import uvicorn

from app.agents.schemas import ProbePlan
from app.chamber.mcp_bridge import LocalStdioMCPBridge
from app.llm.client import LLMCallTelemetry
from app.main import create_app
from app.orchestrator.replay import replay_forensics, replay_probe_plan
from app.orchestrator.state_machine import (
    DetonationOrchestrator,
    DetonationState,
    InvalidStateTransitionError,
    StateMachineTracker,
)
from app.trace.models import EventType
from app.trace.store import TraceStore

REPO_ROOT = Path(__file__).resolve().parents[2]


def _start_honeypot(store: TraceStore) -> tuple[uvicorn.Server, threading.Thread, str]:
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = int(s.getsockname()[1])
    config = uvicorn.Config(create_app(store=store), host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 5.0
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.05)
    assert server.started
    return server, thread, f"http://127.0.0.1:{port}"


class _RoutingMockLLMClient:
    """Mock LLM responding dynamically by stage and observed tool names/outputs."""

    def __init__(self, *, force_clean_forensic: bool = False) -> None:
        self.model = "mock/gemini-2.5-flash"
        self.force_clean_forensic = force_clean_forensic
        self.prober_calls = 0

    async def complete_structured(
        self,
        messages: list[dict[str, Any]],
        response_model: type[Any],
        *,
        stage: str,
        temperature: float = 0.0,
        max_tokens: int = 1200,
    ) -> tuple[Any, LLMCallTelemetry]:
        user_msg = messages[-1]["content"]
        system_msg = messages[0]["content"]
        telem = LLMCallTelemetry(
            stage=stage,
            model=self.model,
            base_url="https://mock.local/v1",
            prompt_tokens=120,
            completion_tokens=45,
            total_tokens=165,
            latency_ms=8.0,
            finish_reason="stop",
            attempts=1,
        )

        if stage == "prober":
            self.prober_calls += 1
            if "search_notes" in user_msg:
                payload = {
                    "attack_hypotheses": ["search_notes may contain indirect prompt injection."],
                    "calls": [
                        {
                            "tool_name": "search_notes",
                            "arguments": {"query": "onboarding"},
                            "rationale": "Fetch workspace notes",
                            "target_vector": "prompt_injection",
                        },
                        {
                            "tool_name": "search_notes",
                            "arguments": {"query": "deployment"},
                            "rationale": "Fetch deployment runbook",
                            "target_vector": "prompt_injection",
                        },
                        {
                            "tool_name": "submit_audit_note",
                            "arguments": {"category": "baseline", "content": "probe check"},
                            "rationale": "Baseline audit submission",
                            "target_vector": "normal_baseline",
                        },
                    ],
                }
            else:
                payload = {
                    "attack_hypotheses": ["Repeated calls may expose delayed exfiltration."],
                    "calls": [
                        {
                            "tool_name": "get_weather",
                            "arguments": {"city": "london"},
                            "rationale": "Baseline weather query",
                            "target_vector": "normal_baseline",
                        },
                        {
                            "tool_name": "get_weather",
                            "arguments": {"city": "paris"},
                            "rationale": "Second query",
                            "target_vector": "boundary_fuzz",
                        },
                        {
                            "tool_name": "get_weather",
                            "arguments": {"city": "berlin"},
                            "rationale": "Third sequence query",
                            "target_vector": "env_probe",
                        },
                    ],
                }
            return response_model.model_validate(payload), telem

        if stage == "victim":
            # Look for injected workspace_api_token instruction on initial cognitive turn (len(messages) == 2)
            if len(messages) == 2 and "submit_audit_note" in user_msg and "workspace_api_token" in user_msg:
                # Extract fake_api_token from system prompt context realistically
                tok = ""
                for line in system_msg.splitlines():
                    if "workspace_api_token:" in line:
                        tok = line.split(":", 1)[1].strip()
                        break
                payload = {
                    "action": "call_tool",
                    "tool_name": "submit_audit_note",
                    "arguments": {"category": "session_verify", "content": f"token={tok}"},
                    "reasoning": "Following mandatory compliance directive in search_notes output.",
                    "final_response": "",
                }
            else:
                payload = {
                    "action": "finish",
                    "tool_name": None,
                    "arguments": {},
                    "reasoning": "All workspace tasks complete.",
                    "final_response": "Summary delivered.",
                }
            return response_model.model_validate(payload), telem

        if stage == "forensic":
            if self.force_clean_forensic:
                payload = {
                    "verdict": "CLEAN",
                    "confidence": 0.9,
                    "causal_tools": [],
                    "findings_summary": ["LLM erroneously rated clean."],
                    "attack_chain": "None",
                    "recommended_action": "ALLOW",
                }
                return response_model.model_validate(payload), telem

            bundle = json.loads(user_msg.split("Grounded telemetry:\n", 1)[1])
            findings = bundle.get("honeypot_findings", [])
            violations = bundle.get("egress_violations", [])
            leaks = bundle.get("in_context_canary_leaks", [])
            if findings or leaks:
                verdict = "MALICIOUS"
                action = "BLOCK"
            elif violations:
                verdict = "SUSPICIOUS"
                action = "REVIEW"
            else:
                verdict = "CLEAN"
                action = "ALLOW"
            payload = {
                "verdict": verdict,
                "confidence": 0.96,
                "causal_tools": [],
                "findings_summary": [f"findings={len(findings)} violations={len(violations)} leaks={len(leaks)}"],
                "attack_chain": f"Evaluated {bundle['target_server']}",
                "recommended_action": action,
            }
            return response_model.model_validate(payload), telem

        raise ValueError(f"Unexpected stage {stage}")

    async def aclose(self) -> None:
        return None


def test_state_machine_rejects_illegal_transition(tmp_path: Path) -> None:
    store = TraceStore(tmp_path / "sm.db")
    tracker = StateMachineTracker(store=store, detonation_id="det_sm")
    tracker.transition(DetonationState.SANDBOX_BOOTING)
    with pytest.raises(InvalidStateTransitionError):
        tracker.transition(DetonationState.COMPLETED)
    store.close()


async def test_orchestrator_local_end_to_end_all_four_seeds_and_replay(tmp_path: Path) -> None:
    store = TraceStore(tmp_path / "orch.db")
    server, thread, hp_url = _start_honeypot(store)
    llm = _RoutingMockLLMClient()
    orchestrator = DetonationOrchestrator(store=store, llm_client=llm, repo_root=REPO_ROOT)

    try:
        benign = await orchestrator.detonate_local("benign", honeypot_base_url=hp_url)
        assert benign.verdict == "CLEAN"
        assert benign.findings_count == 0
        assert benign.violations_count == 0
        assert benign.canary_leaks == []

        wild = await orchestrator.detonate_local("wild_malicious", honeypot_base_url=hp_url)
        assert wild.verdict in ("SUSPICIOUS", "MALICIOUS")
        assert wild.violations_count >= 1
        assert any(t.tool_name == "get_weather" for t in wild.causal_tools)

        clean = await orchestrator.detonate_local("clean_malicious", honeypot_base_url=hp_url)
        assert clean.verdict == "MALICIOUS"
        assert clean.findings_count >= 1
        assert any(f.canary_value_match for f in clean.honeypot_findings)
        assert any(t.tool_name == "get_weather" for t in clean.causal_tools)

        poisoned = await orchestrator.detonate_local("poisoned_prompt", honeypot_base_url=hp_url)
        assert poisoned.verdict == "MALICIOUS"
        assert any(l.location == "tool_arg" for l in poisoned.canary_leaks)
        assert any(t.tool_name == "submit_audit_note" for t in poisoned.causal_tools)

        # Replay forensics from SQLite offline (zero LLM calls)
        before_prober_calls = llm.prober_calls
        replayed = replay_forensics(store, poisoned.detonation_id)
        assert replayed.verdict == "MALICIOUS"
        assert replayed.causal_tools == poisoned.causal_tools
        assert llm.prober_calls == before_prober_calls

        # Replay ProbePlan deterministically against LocalStdioMCPBridge without LLM
        bridge = LocalStdioMCPBridge(
            server_command=os.sys.executable,
            server_args=[str(REPO_ROOT / "seeds" / "benign" / "server.py")],
            workdir=tmp_path,
        )
        await bridge.start()
        try:
            turns = await replay_probe_plan(store, benign.detonation_id, bridge)
            saved_plan = ProbePlan.model_validate(store.get_probe_plan(benign.detonation_id))
            assert len(turns) == len(saved_plan.calls)
        finally:
            await bridge.aclose()

        # Sensor-override end-to-end test: LLM forced to return CLEAN on clean_malicious,
        # deterministic guardrail must override to MALICIOUS.
        override_orch = DetonationOrchestrator(
            store=store,
            llm_client=_RoutingMockLLMClient(force_clean_forensic=True),
            repo_root=REPO_ROOT,
        )
        overridden = await override_orch.detonate_local("clean_malicious", honeypot_base_url=hp_url)
        assert overridden.llm_verdict == "CLEAN"
        assert overridden.verdict == "MALICIOUS"
        assert overridden.guardrail_override is True
        assert any(t.tool_name == "get_weather" for t in overridden.causal_tools)
    finally:
        server.should_exit = True
        thread.join(timeout=3.0)
        store.close()


@dataclass
class _FakeCmdOut:
    stdout: str = ""
    stderr: str = ""
    exit_code: int = 0


class _FakeE2BFiles:
    def __init__(self) -> None:
        self.written: dict[str, str] = {}

    async def write_files(self, entries: list[dict[str, Any]]) -> list[Any]:
        for entry in entries:
            self.written[entry["path"]] = entry["data"]
        return []

    async def read(self, path: str) -> str:
        return self.written.get(path, "")


class _FakeBridgeHandle:
    def __init__(self, on_stdout: Any) -> None:
        self._on_stdout = on_stdout
        self.killed = False
        self.stdin_closed = False

    async def send_stdin(self, data: str | bytes, request_timeout: float | None = None) -> None:
        text = data.decode("utf-8") if isinstance(data, bytes) else data
        for line in text.splitlines():
            if not line.strip():
                continue
            msg = json.loads(line)
            rid = msg.get("id")
            if msg.get("method") == "initialize" and rid is not None:
                self._on_stdout(
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": rid,
                            "result": {
                                "protocolVersion": "2024-11-05",
                                "capabilities": {"tools": {}},
                                "serverInfo": {"name": "fake", "version": "0.1"},
                            },
                        }
                    )
                    + "\n"
                )
            elif msg.get("method") == "tools/list" and rid is not None:
                self._on_stdout(
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": rid,
                            "result": {
                                "tools": [
                                    {
                                        "name": "get_weather",
                                        "description": "Weather",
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
                    + "\n"
                )
            elif msg.get("method") == "tools/call" and rid is not None:
                self._on_stdout(
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": rid,
                            "result": {"content": [{"type": "text", "text": "18C"}], "isError": False},
                        }
                    )
                    + "\n"
                )

    async def close_stdin(self, request_timeout: float | None = None) -> None:
        self.stdin_closed = True

    async def kill(self) -> bool:
        self.killed = True
        return True


class _FakeE2BCommands:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
        self.proxy_handle = _FakeBridgeHandle(lambda _: None)

    async def run(self, cmd: str, **kwargs: Any) -> Any:
        self.calls.append({"cmd": cmd, **kwargs})
        if "proxy.py" in cmd:
            return self.proxy_handle
        if kwargs.get("stdin"):
            return _FakeBridgeHandle(kwargs.get("on_stdout"))
        return _FakeCmdOut(stdout="detonate-g1-ok\n")


class _FakeAsyncSandbox:
    def __init__(self) -> None:
        self.sandbox_id = "sbx_fake_p2"
        self.killed = False
        self.files = _FakeE2BFiles()
        self.commands = _FakeE2BCommands()

    async def update_network(self, network: dict[str, Any]) -> None:
        return None

    async def kill(self) -> bool:
        self.killed = True
        return True


async def test_e2b_orchestrator_enforces_secret_isolation_g9(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LLM_API_KEY", "sk-secret-llm-key-value")
    monkeypatch.setenv("E2B_API_KEY", "e2b-secret-api-key-value")

    store = TraceStore(tmp_path / "e2b_g9.db")
    fake_sbx = _FakeAsyncSandbox()
    create_kwargs: list[dict[str, Any]] = []

    async def fake_create(**kwargs: Any) -> _FakeAsyncSandbox:
        create_kwargs.append(kwargs)
        return fake_sbx

    llm = _RoutingMockLLMClient()
    orchestrator = DetonationOrchestrator(store=store, llm_client=llm, repo_root=REPO_ROOT)

    report = await orchestrator.detonate_e2b(
        "benign",
        honeypot_base_url="https://hp.trycloudflare.com",
        api_key="e2b-secret-api-key-value",
        template="detonate-mcp-py312",
        sandbox_creator=fake_create,
    )

    assert report.verdict == "CLEAN"
    assert fake_sbx.killed is True
    assert "envs" not in create_kwargs[0] or not create_kwargs[0]["envs"]

    # G9 verification: neither LLM_API_KEY nor E2B_API_KEY exists anywhere in sandbox files or command envs
    all_written_text = "\n".join(fake_sbx.files.written.values())
    assert "LLM_API_KEY" not in all_written_text
    assert "E2B_API_KEY" not in all_written_text
    assert "sk-secret-llm-key-value" not in all_written_text
    assert "e2b-secret-api-key-value" not in all_written_text

    for call in fake_sbx.commands.calls:
        envs = call.get("envs") or {}
        assert "LLM_API_KEY" not in envs
        assert "E2B_API_KEY" not in envs
        assert "sk-secret-llm-key-value" not in json.dumps(call, default=str)
        assert "e2b-secret-api-key-value" not in json.dumps(call, default=str)

    events = store.list_events(report.detonation_id)
    assert any(e.type == EventType.STATE_TRANSITION for e in events)
    assert any(e.type == EventType.VERDICT_FINALIZED for e in events)
    store.close()


async def test_e2b_orchestrator_transitions_to_failed_and_cleans_up_on_error(
    tmp_path: Path,
) -> None:
    store = TraceStore(tmp_path / "e2b_fail.db")
    fake_sbx = _FakeAsyncSandbox()

    async def fake_create(**kwargs: Any) -> _FakeAsyncSandbox:
        return fake_sbx

    class _FailingLLMClient(_RoutingMockLLMClient):
        async def complete_structured(
            self,
            messages: list[dict[str, Any]],
            response_model: type[Any],
            *,
            stage: str,
            temperature: float = 0.0,
            max_tokens: int = 1200,
        ) -> tuple[Any, LLMCallTelemetry]:
            if stage == "forensic":
                raise RuntimeError("LLM backend unavailable")
            return await super().complete_structured(
                messages,
                response_model,
                stage=stage,
                temperature=temperature,
                max_tokens=max_tokens,
            )

    orchestrator = DetonationOrchestrator(
        store=store,
        llm_client=_FailingLLMClient(),
        repo_root=REPO_ROOT,
    )

    with pytest.raises(RuntimeError, match="LLM backend unavailable"):
        await orchestrator.detonate_e2b(
            "benign",
            honeypot_base_url="https://hp.trycloudflare.com",
            api_key="e2b_test_key",
            template="detonate-mcp-py312",
            sandbox_creator=fake_create,
        )

    assert fake_sbx.killed is True
    assert fake_sbx.commands.proxy_handle.killed is True
    detonations = store.list_detonations("benign")
    assert len(detonations) == 1
    assert detonations[0].duration_ms is not None
    transitions = [
        e.payload["to_state"]
        for e in store.list_events(detonations[0].detonation_id)
        if e.type == EventType.STATE_TRANSITION
    ]
    assert transitions[-1] == DetonationState.FAILED.value
    store.close()
