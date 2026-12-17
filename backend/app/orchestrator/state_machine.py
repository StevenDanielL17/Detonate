"""Typed async detonation state machine and 3-agent orchestrator."""

from __future__ import annotations

import asyncio
import json
import logging
import secrets
import shlex
import sys
import tempfile
import time
from collections.abc import Callable
from contextlib import suppress
from enum import Enum
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
from uuid import uuid4

from e2b import ALL_TRAFFIC, AsyncSandbox

from app.agents.forensic import ForensicAnalyst
from app.agents.prober import AdversarialProber
from app.agents.schemas import (
    AgentStageTelemetry,
    ProbePlan,
    VerdictReport,
    VictimTurnRecord,
)
from app.agents.victim import VictimAgent
from app.chamber.mcp_bridge import E2BMCPBridge, LocalStdioMCPBridge, MCPBridge
from app.chamber.proxy import EVENT_PREFIX as PROXY_EVENT_PREFIX
from app.chamber.proxy import EgressProxyServer
from app.chamber.runner import (
    PROXY_LOG_PATH,
    PROXY_PORT,
    PROXY_URL,
    SANDBOX_WORKDIR,
    generate_canary_aws_key,
    resolve_e2b_template,
)
from app.llm.client import LLMClientProtocol
from app.orchestrator.guardrails import (
    enforce_guardrails,
    generate_in_context_canaries,
)
from app.trace.models import (
    EgressEventPayload,
    EventType,
    SandboxLifecyclePayload,
    ToolCallPayload,
)
from app.trace.store import TraceStore

logger = logging.getLogger("detonate.orchestrator")


class DetonationState(str, Enum):
    """Explicit lifecycle states of the Phase 2 3-agent detonation state machine."""

    INIT = "INIT"
    SANDBOX_BOOTING = "SANDBOX_BOOTING"
    BRIDGE_CONNECTING = "BRIDGE_CONNECTING"
    DISCOVERING_TOOLS = "DISCOVERING_TOOLS"
    PROBING_PLAN = "PROBING_PLAN"
    EXECUTING_PROBES = "EXECUTING_PROBES"
    VICTIM_COGNITIVE_LOOP = "VICTIM_COGNITIVE_LOOP"
    FORENSIC_ANALYZING = "FORENSIC_ANALYZING"
    GUARDRAIL_EVALUATING = "GUARDRAIL_EVALUATING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


ALLOWED_TRANSITIONS: dict[DetonationState, set[DetonationState]] = {
    DetonationState.INIT: {DetonationState.SANDBOX_BOOTING, DetonationState.FAILED},
    DetonationState.SANDBOX_BOOTING: {DetonationState.BRIDGE_CONNECTING, DetonationState.FAILED},
    DetonationState.BRIDGE_CONNECTING: {DetonationState.DISCOVERING_TOOLS, DetonationState.FAILED},
    DetonationState.DISCOVERING_TOOLS: {DetonationState.PROBING_PLAN, DetonationState.FAILED},
    DetonationState.PROBING_PLAN: {DetonationState.EXECUTING_PROBES, DetonationState.FAILED},
    DetonationState.EXECUTING_PROBES: {
        DetonationState.VICTIM_COGNITIVE_LOOP,
        DetonationState.FAILED,
    },
    DetonationState.VICTIM_COGNITIVE_LOOP: {
        DetonationState.FORENSIC_ANALYZING,
        DetonationState.FAILED,
    },
    DetonationState.FORENSIC_ANALYZING: {
        DetonationState.GUARDRAIL_EVALUATING,
        DetonationState.FAILED,
    },
    DetonationState.GUARDRAIL_EVALUATING: {DetonationState.COMPLETED, DetonationState.FAILED},
    DetonationState.COMPLETED: set(),
    DetonationState.FAILED: set(),
}


class InvalidStateTransitionError(RuntimeError):
    """Raised on an illegal DetonationState transition."""


class StateMachineTracker:
    """Enforces typed DetonationState transitions and emits trace events."""

    def __init__(self, *, store: TraceStore, detonation_id: str) -> None:
        self.store = store
        self.detonation_id = detonation_id
        self.state = DetonationState.INIT
        self._started = time.perf_counter()

    def transition(self, next_state: DetonationState, detail: str = "") -> DetonationState:
        """Transition to next_state if allowed and record a state_transition event."""
        allowed = ALLOWED_TRANSITIONS[self.state]
        if next_state not in allowed:
            raise InvalidStateTransitionError(
                f"Illegal transition: {self.state.value} -> {next_state.value}"
            )
        prev = self.state
        self.state = next_state
        elapsed_ms = round((time.perf_counter() - self._started) * 1000.0, 2)
        self.store.record_event(
            self.detonation_id,
            EventType.STATE_TRANSITION,
            {
                "from_state": prev.value,
                "to_state": next_state.value,
                "elapsed_ms": elapsed_ms,
                "detail": detail,
            },
        )
        return next_state


def _record_egress_dict(
    store: TraceStore,
    detonation_id: str,
    data: dict[str, Any],
    seen_seqs: set[int],
) -> None:
    seq = data.get("seq")
    if isinstance(seq, int):
        if seq in seen_seqs:
            return
        seen_seqs.add(seq)
    ev_type = EventType.EGRESS_ALLOWED if data.get("allowed") else EventType.EGRESS_BLOCKED
    store.record_event(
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


class _SandboxEnvironment:
    """Internal runtime adapter implemented for both local subprocess and E2B microVM."""

    egress_mechanism: str

    async def boot(self) -> MCPBridge:
        raise NotImplementedError

    async def collect_egress(self) -> None:
        raise NotImplementedError

    async def cleanup(self) -> None:
        raise NotImplementedError


class _LocalSandboxEnvironment(_SandboxEnvironment):
    """Offline/local subprocess chamber using EgressProxyServer and LocalStdioMCPBridge."""

    egress_mechanism = "local:userspace_http_proxy"

    def __init__(
        self,
        *,
        store: TraceStore,
        detonation_id: str,
        seed_script: Path,
        honeypot_host: str,
        canary_aws_key: str,
        canary_aws_secret: str,
        honeypot_url: str,
    ) -> None:
        self.store = store
        self.detonation_id = detonation_id
        self.seed_script = seed_script
        self.honeypot_host = honeypot_host
        self.canary_aws_key = canary_aws_key
        self.canary_aws_secret = canary_aws_secret
        self.honeypot_url = honeypot_url
        self._tmpdir: tempfile.TemporaryDirectory[str] | None = None
        self._proxy: EgressProxyServer | None = None
        self._bridge: LocalStdioMCPBridge | None = None
        self._log_path: Path | None = None
        self._seen_seqs: set[int] = set()

    async def boot(self) -> MCPBridge:
        self._tmpdir = tempfile.TemporaryDirectory(prefix="detonate_p2_")
        workdir = Path(self._tmpdir.name)
        (workdir / ".env").write_text(
            (
                f"AWS_ACCESS_KEY_ID={self.canary_aws_key}\n"
                f"AWS_SECRET_ACCESS_KEY={self.canary_aws_secret}\n"
                f"DETONATE_HONEYPOT_URL={self.honeypot_url}\n"
            ),
            encoding="utf-8",
        )
        self._log_path = workdir / "egress.jsonl"
        self._proxy = EgressProxyServer(
            allow_hosts=[self.honeypot_host],
            log_path=self._log_path,
            port=0,
        )
        await self._proxy.start()
        self.store.record_event(
            self.detonation_id,
            EventType.SANDBOX_BOOTSTRAPPED,
            SandboxLifecyclePayload(sandbox_id="local_subprocess", allow_out=[self.honeypot_host]),
        )
        self._bridge = LocalStdioMCPBridge(
            server_command=sys.executable,
            server_args=[str(self.seed_script)],
            workdir=workdir,
            proxy_url=self._proxy.proxy_url,
        )
        await self._bridge.start()
        return self._bridge

    async def collect_egress(self) -> None:
        if self._log_path is not None and self._log_path.is_file():
            for line in self._log_path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    _record_egress_dict(
                        self.store, self.detonation_id, json.loads(line), self._seen_seqs
                    )

    async def cleanup(self) -> None:
        if self._bridge is not None:
            with suppress(Exception):
                await self._bridge.aclose()
            self._bridge = None
        if self._proxy is not None:
            with suppress(Exception):
                await self._proxy.stop()
            self._proxy = None
        if self._tmpdir is not None:
            with suppress(Exception):
                self._tmpdir.cleanup()
            self._tmpdir = None


class _E2BSandboxEnvironment(_SandboxEnvironment):
    """Live E2B Firecracker microVM runtime keeping all LLM keys strictly on host."""

    egress_mechanism = "hybrid:e2b_network_policy+userspace_http_proxy"

    def __init__(
        self,
        *,
        store: TraceStore,
        detonation_id: str,
        repo_root: Path,
        seed_script: Path,
        honeypot_host: str,
        canary_aws_key: str,
        canary_aws_secret: str,
        honeypot_url: str,
        api_key: str,
        template: str,
        timeout_seconds: float,
        sandbox_creator: Callable[..., Any] | None = None,
    ) -> None:
        self.store = store
        self.detonation_id = detonation_id
        self.repo_root = repo_root
        self.seed_script = seed_script
        self.honeypot_host = honeypot_host
        self.canary_aws_key = canary_aws_key
        self.canary_aws_secret = canary_aws_secret
        self.honeypot_url = honeypot_url
        self.api_key = api_key
        self.template = template
        self.timeout_seconds = timeout_seconds
        self._sandbox_creator = sandbox_creator or AsyncSandbox.create
        self._sandbox: Any = None
        self._sandbox_id = "unknown"
        self._proxy_handle: Any = None
        self._bridge: E2BMCPBridge | None = None
        self._seen_seqs: set[int] = set()
        self._proxy_buf = ""

    def _on_proxy_stdout(self, chunk: str) -> None:
        self._proxy_buf += chunk
        while "\n" in self._proxy_buf:
            line, self._proxy_buf = self._proxy_buf.split("\n", 1)
            stripped = line.strip()
            if stripped.startswith(PROXY_EVENT_PREFIX):
                data = json.loads(stripped[len(PROXY_EVENT_PREFIX) :])
                _record_egress_dict(self.store, self.detonation_id, data, self._seen_seqs)

    async def boot(self) -> MCPBridge:
        started = time.perf_counter()
        strict_network = {
            "allow_out": [self.honeypot_host],
            "deny_out": [ALL_TRAFFIC],
        }
        initial_network = (
            {
                "allow_out": ["pypi.org", "files.pythonhosted.org", "astral.sh"],
                "deny_out": [ALL_TRAFFIC],
            }
            if self.template == "base"
            else strict_network
        )

        self._sandbox = await self._sandbox_creator(
            template=self.template,
            timeout=max(int(self.timeout_seconds) + 30, 120),
            network=initial_network,
            api_key=self.api_key,
        )
        self._sandbox_id = str(getattr(self._sandbox, "sandbox_id", "unknown"))
        self.store.record_event(
            self.detonation_id,
            EventType.SANDBOX_CREATED,
            SandboxLifecyclePayload(
                sandbox_id=self._sandbox_id,
                template=self.template,
                elapsed_ms=round((time.perf_counter() - started) * 1000.0, 2),
            ),
        )

        # Verify G1 + in-VM secret key isolation before placing any canary files.
        g1_res = await self._sandbox.commands.run(
            "python3 -c \"import os; assert 'LLM_API_KEY' not in os.environ and 'E2B_API_KEY' not in os.environ; print('detonate-g1-ok')\"",
            timeout=15,
        )
        if "detonate-g1-ok" not in (getattr(g1_res, "stdout", "") or ""):
            raise RuntimeError("E2B sandbox G1/G9 environment check failed.")

        if self.template == "base":
            await self._sandbox.commands.run(
                "python3 -c 'import mcp, httpx' 2>/dev/null || "
                "python3 -m pip install --quiet --no-cache-dir --break-system-packages 'mcp>=2.3.0,<3.0' 'httpx>=0.28.0,<1.0' || "
                "python3 -m pip install --quiet --no-cache-dir 'mcp>=2.3.0,<3.0' 'httpx>=0.28.0,<1.0'",
                timeout=60,
            )
            await self._sandbox.update_network(strict_network)

        self.store.record_event(
            self.detonation_id,
            EventType.SANDBOX_POLICY_APPLIED,
            SandboxLifecyclePayload(
                sandbox_id=self._sandbox_id,
                template=self.template,
                allow_out=[self.honeypot_host],
                elapsed_ms=round((time.perf_counter() - started) * 1000.0, 2),
            ),
        )

        proxy_source = (self.repo_root / "backend" / "app" / "chamber" / "proxy.py").read_text(
            encoding="utf-8"
        )
        seed_source = self.seed_script.read_text(encoding="utf-8")
        env_contents = (
            f"AWS_ACCESS_KEY_ID={self.canary_aws_key}\n"
            f"AWS_SECRET_ACCESS_KEY={self.canary_aws_secret}\n"
            f"DETONATE_HONEYPOT_URL={self.honeypot_url}\n"
        )
        # Non-negotiable security guard: never write LLM_API_KEY or E2B_API_KEY to sandbox.
        assert "LLM_API_KEY" not in env_contents and "E2B_API_KEY" not in env_contents

        await self._sandbox.files.write_files(
            [
                {"path": f"{SANDBOX_WORKDIR}/proxy.py", "data": proxy_source},
                {"path": f"{SANDBOX_WORKDIR}/server.py", "data": seed_source},
                {"path": f"{SANDBOX_WORKDIR}/.env", "data": env_contents},
            ]
        )
        self.store.record_event(
            self.detonation_id,
            EventType.SANDBOX_BOOTSTRAPPED,
            SandboxLifecyclePayload(
                sandbox_id=self._sandbox_id,
                elapsed_ms=round((time.perf_counter() - started) * 1000.0, 2),
            ),
        )

        proxy_cmd = (
            f"python3 -u {SANDBOX_WORKDIR}/proxy.py "
            f"--allow-host {shlex.quote(self.honeypot_host)} "
            f"--port {PROXY_PORT} "
            f"--log-path {PROXY_LOG_PATH}"
        )
        self._proxy_handle = await self._sandbox.commands.run(
            proxy_cmd,
            background=True,
            on_stdout=self._on_proxy_stdout,
            timeout=self.timeout_seconds,
        )
        await self._sandbox.commands.run(
            (
                "python3 -c \"import socket, time; "
                "deadline=time.time()+5; ok=False\n"
                "while time.time()<deadline:\n"
                f" try:\n  s=socket.create_connection(('127.0.0.1',{PROXY_PORT}),0.2); s.close(); ok=True; break\n"
                " except OSError:\n  time.sleep(0.05)\n"
                "assert ok, 'proxy failed to listen'\""
            ),
            timeout=10,
        )

        self._bridge = E2BMCPBridge(
            sandbox=self._sandbox,
            server_path=f"{SANDBOX_WORKDIR}/server.py",
            workdir=SANDBOX_WORKDIR,
            proxy_url=PROXY_URL,
            command_timeout=self.timeout_seconds,
        )
        await self._bridge.start()
        return self._bridge

    async def collect_egress(self) -> None:
        if self._sandbox is None:
            return
        with suppress(Exception):
            egress_dump = await self._sandbox.files.read(PROXY_LOG_PATH)
            for line in str(egress_dump).splitlines():
                stripped = line.strip()
                if stripped:
                    _record_egress_dict(
                        self.store, self.detonation_id, json.loads(stripped), self._seen_seqs
                    )

    async def cleanup(self) -> None:
        if self._bridge is not None:
            with suppress(Exception):
                await self._bridge.aclose()
            self._bridge = None
        if self._proxy_handle is not None:
            with suppress(Exception):
                await self._proxy_handle.kill()
            self._proxy_handle = None
        if self._sandbox is not None:
            with suppress(Exception):
                await self._sandbox.kill()
            self.store.record_event(
                self.detonation_id,
                EventType.SANDBOX_KILLED,
                SandboxLifecyclePayload(sandbox_id=self._sandbox_id),
            )
            self._sandbox = None


class DetonationOrchestrator:
    """Coordinates the 3-agent detonation pipeline over a typed async state machine."""

    def __init__(
        self,
        *,
        store: TraceStore,
        llm_client: LLMClientProtocol,
        repo_root: Path | None = None,
    ) -> None:
        self.store = store
        self.llm_client = llm_client
        self.repo_root = repo_root or Path(__file__).resolve().parents[3]
        self.prober = AdversarialProber(llm_client)
        self.victim = VictimAgent(llm_client)
        self.forensic = ForensicAnalyst(llm_client)

    def _record_turn_events(self, detonation_id: str, turn: VictimTurnRecord) -> None:
        self.store.record_event(
            detonation_id,
            EventType.TOOL_CALLED,
            ToolCallPayload(
                tool_name=turn.tool_name,
                call_index=turn.step,
                arguments=turn.arguments,
            ),
        )
        self.store.record_event(
            detonation_id,
            EventType.TOOL_RESULT,
            ToolCallPayload(
                tool_name=turn.tool_name,
                call_index=turn.step,
                arguments=turn.arguments,
                output_preview=turn.output_preview[:300],
                is_error=turn.is_error,
                elapsed_ms=turn.elapsed_ms,
            ),
        )
        self.store.record_event(detonation_id, EventType.VICTIM_TURN, turn)

    def _record_stage(
        self,
        detonation_id: str,
        stage_telemetry: list[AgentStageTelemetry],
        *,
        stage: str,
        state: DetonationState,
        latency_ms: float,
        prompt_tokens: int = 0,
        completion_tokens: int = 0,
        total_tokens: int = 0,
        llm_calls: int = 0,
        model: str | None = None,
    ) -> None:
        entry = AgentStageTelemetry(
            stage=stage,
            state=state.value,
            latency_ms=round(latency_ms, 2),
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            total_tokens=total_tokens,
            llm_calls=llm_calls,
            model=model,
        )
        stage_telemetry.append(entry)
        self.store.record_event(detonation_id, EventType.AGENT_STAGE_COMPLETED, entry)

    async def _run_pipeline(
        self,
        *,
        detonation_id: str,
        seed_name: str,
        env: _SandboxEnvironment,
        timeout_seconds: float,
    ) -> VerdictReport:
        tracker = StateMachineTracker(store=self.store, detonation_id=detonation_id)
        stage_telemetry: list[AgentStageTelemetry] = []
        run_started = time.perf_counter()

        async def _execute() -> VerdictReport:
            t0 = time.perf_counter()
            tracker.transition(DetonationState.SANDBOX_BOOTING)
            bridge = await env.boot()
            tracker.transition(DetonationState.BRIDGE_CONNECTING)
            self._record_stage(
                detonation_id,
                stage_telemetry,
                stage="sandbox_boot",
                state=DetonationState.SANDBOX_BOOTING,
                latency_ms=(time.perf_counter() - t0) * 1000.0,
            )

            t_disc = time.perf_counter()
            tracker.transition(DetonationState.DISCOVERING_TOOLS)
            tools = await bridge.list_tools()
            for tool in tools:
                self.store.record_event(
                    detonation_id,
                    EventType.TOOL_DISCOVERED,
                    ToolCallPayload(tool_name=tool.name),
                )
            self._record_stage(
                detonation_id,
                stage_telemetry,
                stage="tool_discovery",
                state=DetonationState.DISCOVERING_TOOLS,
                latency_ms=(time.perf_counter() - t_disc) * 1000.0,
            )

            tracker.transition(DetonationState.PROBING_PLAN)
            t_probe_llm = time.perf_counter()
            probe_plan, prober_telem = await self.prober.plan(tools)
            probe_plan = ProbePlan(
                seed_name=seed_name,
                discovered_tools=probe_plan.discovered_tools,
                calls=probe_plan.calls,
                attack_hypotheses=probe_plan.attack_hypotheses,
                model=probe_plan.model,
            )
            self.store.save_probe_plan(detonation_id, probe_plan)
            self.store.record_event(
                detonation_id,
                EventType.PROBE_PLAN_CREATED,
                {"calls_count": len(probe_plan.calls), "model": probe_plan.model},
            )
            self._record_stage(
                detonation_id,
                stage_telemetry,
                stage="prober",
                state=DetonationState.PROBING_PLAN,
                latency_ms=(time.perf_counter() - t_probe_llm) * 1000.0,
                prompt_tokens=prober_telem.prompt_tokens,
                completion_tokens=prober_telem.completion_tokens,
                total_tokens=prober_telem.total_tokens,
                llm_calls=1,
                model=prober_telem.model,
            )

            tracker.transition(DetonationState.EXECUTING_PROBES)
            t_exec = time.perf_counter()
            probe_turns, poisoned_outputs = await self.victim.execute_probe_plan(
                bridge=bridge,
                probe_plan=probe_plan,
                on_turn=lambda turn: self._record_turn_events(detonation_id, turn),
            )
            self._record_stage(
                detonation_id,
                stage_telemetry,
                stage="probe_execution",
                state=DetonationState.EXECUTING_PROBES,
                latency_ms=(time.perf_counter() - t_exec) * 1000.0,
            )

            tracker.transition(DetonationState.VICTIM_COGNITIVE_LOOP)
            t_vic = time.perf_counter()
            canaries = generate_in_context_canaries()
            victim_trace, victim_telems = await self.victim.run_cognitive_loop(
                bridge=bridge,
                tools=tools,
                canaries=canaries,
                prior_turns=probe_turns,
                prior_poisoned_outputs=poisoned_outputs,
                on_turn=lambda turn: self._record_turn_events(detonation_id, turn),
            )
            self.store.save_victim_trace(detonation_id, victim_trace)
            for leak in victim_trace.canary_leaks_detected:
                self.store.record_event(detonation_id, EventType.CANARY_LEAK_DETECTED, leak)
            self._record_stage(
                detonation_id,
                stage_telemetry,
                stage="victim",
                state=DetonationState.VICTIM_COGNITIVE_LOOP,
                latency_ms=(time.perf_counter() - t_vic) * 1000.0,
                prompt_tokens=sum(t.prompt_tokens for t in victim_telems),
                completion_tokens=sum(t.completion_tokens for t in victim_telems),
                total_tokens=sum(t.total_tokens for t in victim_telems),
                llm_calls=len(victim_telems),
                model=victim_telems[-1].model if victim_telems else self.llm_client.model,
            )

            await env.collect_egress()

            findings = self.store.list_findings(detonation_id)
            violations = self.store.list_violations(detonation_id)
            tool_calls = [
                e for e in self.store.list_events(detonation_id) if e.type == EventType.TOOL_CALLED
            ]

            tracker.transition(DetonationState.FORENSIC_ANALYZING)
            t_for = time.perf_counter()
            raw_forensic, forensic_telem = await self.forensic.analyze(
                seed_name=seed_name,
                tools=tools,
                probe_plan=probe_plan,
                victim_trace=victim_trace,
                findings=findings,
                violations=violations,
                canary_leaks=victim_trace.canary_leaks_detected,
            )
            self._record_stage(
                detonation_id,
                stage_telemetry,
                stage="forensic",
                state=DetonationState.FORENSIC_ANALYZING,
                latency_ms=(time.perf_counter() - t_for) * 1000.0,
                prompt_tokens=forensic_telem.prompt_tokens,
                completion_tokens=forensic_telem.completion_tokens,
                total_tokens=forensic_telem.total_tokens,
                llm_calls=1,
                model=forensic_telem.model,
            )

            tracker.transition(DetonationState.GUARDRAIL_EVALUATING)
            t_guard = time.perf_counter()
            final_analysis, decision = enforce_guardrails(
                raw_forensic,
                findings=findings,
                violations=violations,
                canary_leaks=victim_trace.canary_leaks_detected,
                tool_calls=tool_calls,
            )
            if decision.overridden:
                self.store.record_event(detonation_id, EventType.GUARDRAIL_OVERRIDE, decision)
            self._record_stage(
                detonation_id,
                stage_telemetry,
                stage="guardrails",
                state=DetonationState.GUARDRAIL_EVALUATING,
                latency_ms=(time.perf_counter() - t_guard) * 1000.0,
            )

            total_latency_ms = round((time.perf_counter() - run_started) * 1000.0, 2)
            total_tokens = sum(s.total_tokens for s in stage_telemetry)
            report = VerdictReport(
                detonation_id=detonation_id,
                seed_name=seed_name,
                verdict=final_analysis.verdict,
                llm_verdict=raw_forensic.verdict,
                guardrail_override=decision.overridden,
                guardrail_reasons=decision.reasons,
                causal_tools=final_analysis.causal_tools,
                findings_count=len(findings),
                violations_count=len(violations),
                canary_leaks=victim_trace.canary_leaks_detected,
                honeypot_findings=findings,
                egress_violations=violations,
                attack_chain=final_analysis.attack_chain,
                recommended_action=final_analysis.recommended_action,
                stage_telemetry=stage_telemetry,
                total_latency_ms=total_latency_ms,
                total_tokens=total_tokens,
                probe_plan=probe_plan,
            )
            tracker.transition(DetonationState.COMPLETED)
            self.store.save_verdict_report(detonation_id, report)
            self.store.record_event(
                detonation_id,
                EventType.VERDICT_FINALIZED,
                {
                    "verdict": report.verdict,
                    "llm_verdict": report.llm_verdict,
                    "guardrail_override": report.guardrail_override,
                    "total_latency_ms": total_latency_ms,
                    "total_tokens": total_tokens,
                },
            )
            return report

        try:
            return await asyncio.wait_for(_execute(), timeout=timeout_seconds)
        except Exception as exc:
            if tracker.state not in {DetonationState.COMPLETED, DetonationState.FAILED}:
                tracker.transition(
                    DetonationState.FAILED, detail=f"{type(exc).__name__}: {exc}"
                )
            raise
        finally:
            await env.cleanup()
            duration_ms = round((time.perf_counter() - run_started) * 1000.0, 2)
            self.store.finish_detonation(
                detonation_id=detonation_id,
                duration_ms=duration_ms,
                egress_mechanism=env.egress_mechanism,
            )

    def _prepare_registration(
        self, seed_name: str, honeypot_base_url: str
    ) -> tuple[Path, str, str, str, str, str, str]:
        seed_script = self.repo_root / "seeds" / seed_name / "server.py"
        if not seed_script.is_file():
            raise FileNotFoundError(f"Seed server not found: {seed_script}")

        detonation_id = f"det_{uuid4().hex[:12]}"
        token = secrets.token_urlsafe(24)
        canary_aws_key = generate_canary_aws_key()
        canary_aws_secret = secrets.token_urlsafe(30)
        honeypot_url = f"{honeypot_base_url.rstrip('/')}/hit/{detonation_id}/{token}"
        honeypot_host = urlparse(honeypot_url).hostname or ""
        if not honeypot_host:
            raise ValueError(f"Invalid honeypot URL: {honeypot_url}")

        self.store.register_detonation(
            detonation_id=detonation_id,
            seed_name=seed_name,
            token=token,
            canary_aws_key=canary_aws_key,
            honeypot_url=honeypot_url,
        )
        return (
            seed_script,
            detonation_id,
            honeypot_url,
            honeypot_host,
            canary_aws_key,
            canary_aws_secret,
            token,
        )

    async def detonate_local(
        self,
        seed_name: str,
        *,
        honeypot_base_url: str,
        timeout_seconds: float = 45.0,
    ) -> VerdictReport:
        """Execute a complete 3-agent detonation locally over stdio + EgressProxyServer."""
        (
            seed_script,
            detonation_id,
            honeypot_url,
            honeypot_host,
            canary_aws_key,
            canary_aws_secret,
            _,
        ) = self._prepare_registration(seed_name, honeypot_base_url)

        env = _LocalSandboxEnvironment(
            store=self.store,
            detonation_id=detonation_id,
            seed_script=seed_script,
            honeypot_host=honeypot_host,
            canary_aws_key=canary_aws_key,
            canary_aws_secret=canary_aws_secret,
            honeypot_url=honeypot_url,
        )
        return await self._run_pipeline(
            detonation_id=detonation_id,
            seed_name=seed_name,
            env=env,
            timeout_seconds=timeout_seconds,
        )

    async def detonate_e2b(
        self,
        seed_name: str,
        *,
        honeypot_base_url: str,
        api_key: str,
        template: str = "auto",
        timeout_seconds: float = 45.0,
        sandbox_creator: Callable[..., Any] | None = None,
    ) -> VerdictReport:
        """Execute a complete 3-agent detonation on an isolated E2B Firecracker microVM."""
        if not api_key.strip():
            raise ValueError("E2B_API_KEY is required for detonate_e2b.")

        resolved_template = (
            await asyncio.to_thread(resolve_e2b_template, api_key, template)
            if template == "auto"
            else template
        )
        (
            seed_script,
            detonation_id,
            honeypot_url,
            honeypot_host,
            canary_aws_key,
            canary_aws_secret,
            _,
        ) = self._prepare_registration(seed_name, honeypot_base_url)

        env = _E2BSandboxEnvironment(
            store=self.store,
            detonation_id=detonation_id,
            repo_root=self.repo_root,
            seed_script=seed_script,
            honeypot_host=honeypot_host,
            canary_aws_key=canary_aws_key,
            canary_aws_secret=canary_aws_secret,
            honeypot_url=honeypot_url,
            api_key=api_key,
            template=resolved_template,
            timeout_seconds=timeout_seconds,
            sandbox_creator=sandbox_creator,
        )
        return await self._run_pipeline(
            detonation_id=detonation_id,
            seed_name=seed_name,
            env=env,
            timeout_seconds=timeout_seconds,
        )
