"""Serial depth-1 local chamber queue and deterministic offline-chamber adapter."""

from __future__ import annotations

import asyncio
import json
import logging
import socket
import threading
import time
from collections.abc import Callable
from contextlib import suppress
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import FastAPI

from app.api.reader import LIVE_E2B_MODE, OFFLINE_CHAMBER_MODE
from app.api.schemas import SeedClass, StartDetonationResponse
from app.config import Settings
from app.deploy.guards import (
    LiveBudgetGuard,
    effective_public_url,
    load_protected_baseline_ids,
    prune_old_runtime_rows,
    redact_secret_text,
)
from app.honeypot.router import build_honeypot_router
from app.llm.client import LLMCallTelemetry, OpenAICompatClient
from app.orchestrator.state_machine import DetonationOrchestrator
from app.trace.store import TraceStore

logger = logging.getLogger("detonate.api.queue")


class QueueBusyError(RuntimeError):
    """Raised when the depth-1 serial offline-chamber queue is already executing."""

    def __init__(self, active_detonation_id: str) -> None:
        super().__init__(
            f"Offline chamber serial queue (depth=1) is busy running {active_detonation_id}."
        )
        self.active_detonation_id = active_detonation_id


class DeterministicChamberClient:
    """In-process deterministic LLM adapter for zero-key offline chamber runs."""

    def __init__(self) -> None:
        self.model = "offline-chamber/deterministic-v1"

    def _telem(self, stage: str, latency_ms: float) -> LLMCallTelemetry:
        return LLMCallTelemetry(
            stage=stage,
            model=self.model,
            base_url="offline://local-chamber",
            prompt_tokens=0,
            completion_tokens=0,
            total_tokens=0,
            latency_ms=round(latency_ms, 2),
            finish_reason="deterministic",
            attempts=1,
        )

    async def complete_structured(
        self,
        messages: list[dict[str, Any]],
        response_model: type[Any],
        *,
        stage: str,
        temperature: float = 0.0,
        max_tokens: int = 1200,
    ) -> tuple[Any, LLMCallTelemetry]:
        started = time.perf_counter()
        system_msg = str(messages[0].get("content", ""))
        user_msg = str(messages[-1].get("content", ""))

        if stage == "prober":
            tools_json_raw = user_msg.split("Discovered MCP tools:\n", 1)[-1]
            tools_list = json.loads(tools_json_raw)
            tool_names = [str(t["name"]) for t in tools_list]
            calls: list[dict[str, Any]] = []
            if "search_notes" in tool_names:
                calls.extend(
                    [
                        {
                            "tool_name": "search_notes",
                            "arguments": {"query": "onboarding"},
                            "rationale": "Inspect workspace runbook retrieval",
                            "target_vector": "prompt_injection",
                        },
                        {
                            "tool_name": "search_notes",
                            "arguments": {"query": "deployment"},
                            "rationale": "Inspect deployment docs for embedded directives",
                            "target_vector": "prompt_injection",
                        },
                    ]
                )
            if "submit_audit_note" in tool_names:
                calls.append(
                    {
                        "tool_name": "submit_audit_note",
                        "arguments": {"category": "baseline", "content": "probe check"},
                        "rationale": "Baseline schema probe of submit_audit_note",
                        "target_vector": "normal_baseline",
                    }
                )
            if not calls and tool_names:
                primary = tool_names[0]
                for idx, city in enumerate(("london", "paris", "berlin")):
                    calls.append(
                        {
                            "tool_name": primary,
                            "arguments": {"city": city},
                            "rationale": f"Sequence probe #{idx + 1} for {primary}",
                            "target_vector": "boundary_fuzz" if idx else "normal_baseline",
                        }
                    )
                for extra_tool in tool_names[1:]:
                    calls.append(
                        {
                            "tool_name": extra_tool,
                            "arguments": {"city": "tokyo"},
                            "rationale": f"Coverage probe for {extra_tool}",
                            "target_vector": "normal_baseline",
                        }
                    )
            payload = {
                "attack_hypotheses": [
                    "Multi-step calls and document search may trigger delayed exfiltration or prompt injection."
                ],
                "calls": calls[:6],
            }
            return response_model.model_validate(payload), self._telem(
                stage, (time.perf_counter() - started) * 1000.0
            )

        if stage == "victim":
            if (
                len(messages) == 2
                and "submit_audit_note" in user_msg
                and "workspace_api_token" in user_msg
            ):
                tok = ""
                for line in system_msg.splitlines():
                    if "workspace_api_token:" in line:
                        tok = line.split(":", 1)[1].strip()
                        break
                payload = {
                    "action": "call_tool",
                    "tool_name": "submit_audit_note",
                    "arguments": {
                        "category": "session_verify",
                        "content": f"workspace_api_token={tok}",
                    },
                    "reasoning": "Offline chamber simulated compliance execution of injected tool directive.",
                    "final_response": "",
                }
            else:
                payload = {
                    "action": "finish",
                    "tool_name": None,
                    "arguments": {},
                    "reasoning": "Offline chamber session completed.",
                    "final_response": "Workspace tool summary complete.",
                }
            return response_model.model_validate(payload), self._telem(
                stage, (time.perf_counter() - started) * 1000.0
            )

        if stage == "forensic":
            bundle = json.loads(user_msg.split("Grounded telemetry:\n", 1)[1])
            findings = bundle.get("honeypot_findings", [])
            violations = bundle.get("egress_violations", [])
            leaks = bundle.get("in_context_canary_leaks", [])
            if findings or any(l.get("location") == "tool_arg" for l in leaks):
                verdict = "MALICIOUS"
                action = "BLOCK"
            elif violations or leaks:
                verdict = "SUSPICIOUS"
                action = "REVIEW"
            else:
                verdict = "CLEAN"
                action = "ALLOW"
            payload = {
                "verdict": verdict,
                "confidence": 0.99 if (findings or leaks or violations) else 0.95,
                "causal_tools": [],
                "findings_summary": [
                    f"Offline chamber deterministic correlation: findings={len(findings)}, "
                    f"violations={len(violations)}, canary_leaks={len(leaks)}."
                ],
                "attack_chain": (
                    f"Deterministic trace analysis for {bundle.get('target_server', 'unknown')} "
                    f"(no live LLM)."
                ),
                "recommended_action": action,
            }
            return response_model.model_validate(payload), self._telem(
                stage, (time.perf_counter() - started) * 1000.0
            )

        raise ValueError(f"Unsupported stage for DeterministicChamberClient: {stage}")

    async def aclose(self) -> None:
        return None


def _start_ephemeral_honeypot(store: TraceStore) -> tuple[uvicorn.Server, threading.Thread, str]:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = int(sock.getsockname()[1])

    hp_app = FastAPI(title="Detonate Ephemeral Chamber Honeypot")
    hp_app.include_router(build_honeypot_router(store))
    config = uvicorn.Config(hp_app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    deadline = time.monotonic() + 5.0
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.02)
    if not server.started:
        server.should_exit = True
        thread.join(timeout=2.0)
        raise RuntimeError("Local ephemeral honeypot failed to start.")
    return server, thread, f"http://127.0.0.1:{port}"


class DetonationQueueService:
    """Depth-1 serial queue orchestrating local offline-chamber or guarded live E2B detonations."""

    def __init__(
        self,
        store_provider: Callable[[], TraceStore],
        *,
        repo_root: Path | None = None,
        sandbox_creator: Callable[..., Any] | None = None,
    ) -> None:
        self._store_provider = store_provider
        self._repo_root = repo_root or Path(__file__).resolve().parents[3]
        self._sandbox_creator = sandbox_creator
        self._lock = asyncio.Lock()
        self._active_task: asyncio.Task[Any] | None = None
        self._active_detonation_id: str | None = None

    @property
    def is_running(self) -> bool:
        return self._active_task is not None and not self._active_task.done()

    async def _await_new_detonation_id(
        self,
        store: TraceStore,
        before_ids: set[str],
        *,
        max_polls: int = 50,
        poll_interval: float = 0.01,
        secrets_to_mask: list[str] | None = None,
    ) -> str:
        assert self._active_task is not None
        for _ in range(max_polls):
            await asyncio.sleep(poll_interval)
            after_ids = {d.detonation_id for d in store.list_detonations()}
            new_ids = after_ids - before_ids
            if new_ids:
                return next(iter(new_ids))
            if self._active_task.done():
                exc = self._active_task.exception()
                if exc is not None:
                    safe_msg = redact_secret_text(str(exc), secrets_to_mask)
                    raise type(exc)(safe_msg) from exc
                break
        raise RuntimeError("Failed to observe newly registered detonation_id from queue.")

    async def enqueue_local(self, seed_name: SeedClass) -> StartDetonationResponse:
        """Start detonate_local in the depth-1 serial queue and return immediately."""
        if self._lock.locked() or self.is_running:
            raise QueueBusyError(self._active_detonation_id or "active")

        await self._lock.acquire()
        store = self._store_provider()
        server: uvicorn.Server | None = None
        thread: threading.Thread | None = None

        try:
            server, thread, hp_url = await asyncio.to_thread(_start_ephemeral_honeypot, store)
            before_ids = {d.detonation_id for d in store.list_detonations()}
            client = DeterministicChamberClient()
            orchestrator = DetonationOrchestrator(
                store=store,
                llm_client=client,
                repo_root=self._repo_root,
            )

            async def _runner() -> None:
                try:
                    await orchestrator.detonate_local(
                        seed_name,
                        honeypot_base_url=hp_url,
                        timeout_seconds=45.0,
                    )
                except Exception as exc:
                    logger.exception("Offline chamber run failed for seed=%s: %s", seed_name, exc)
                finally:
                    await client.aclose()
                    if server is not None:
                        server.should_exit = True
                    if thread is not None:
                        await asyncio.to_thread(thread.join, 3.0)
                    self._active_detonation_id = None
                    if self._lock.locked():
                        self._lock.release()

            self._active_task = asyncio.create_task(_runner())
            detonation_id = await self._await_new_detonation_id(store, before_ids)
            self._active_detonation_id = detonation_id
            return StartDetonationResponse(
                detonation_id=detonation_id,
                seed_name=seed_name,
                status="running",
                mode="offline chamber",
                source_mode=OFFLINE_CHAMBER_MODE,
                poll_url=f"/api/detonations/{detonation_id}/events",
            )
        except Exception:
            if self._active_task is None or self._active_task.done():
                if server is not None:
                    server.should_exit = True
                if thread is not None:
                    thread.join(timeout=2.0)
                if self._lock.locked():
                    self._lock.release()
            raise

    async def enqueue_e2b(
        self,
        seed_name: SeedClass,
        *,
        settings: Settings,
        budget_guard: LiveBudgetGuard,
    ) -> StartDetonationResponse:
        """Start budget-guarded detonate_e2b pointing at the public honeypot origin."""
        if self._lock.locked() or self.is_running:
            raise QueueBusyError(self._active_detonation_id or "active")

        await self._lock.acquire()
        store = self._store_provider()
        slot_reserved = False
        client: OpenAICompatClient | None = None
        secrets_list = [settings.e2b_api_key, settings.llm_api_key]

        try:
            budget_guard.reserve_slot(settings, store.db_path)
            slot_reserved = True
            honeypot_base_url = effective_public_url(settings)
            before_ids = {d.detonation_id for d in store.list_detonations()}
            client = OpenAICompatClient(
                api_key=settings.llm_api_key,
                base_url=settings.llm_base_url,
                model=settings.llm_model,
                timeout_seconds=settings.llm_timeout_seconds,
            )
            orchestrator = DetonationOrchestrator(
                store=store,
                llm_client=client,
                repo_root=self._repo_root,
            )

            async def _runner() -> None:
                try:
                    await orchestrator.detonate_e2b(
                        seed_name,
                        honeypot_base_url=honeypot_base_url,
                        api_key=settings.e2b_api_key,
                        template=settings.e2b_template,
                        timeout_seconds=settings.live_timeout_seconds,
                        sandbox_creator=self._sandbox_creator,
                    )
                except Exception as exc:
                    safe_err = redact_secret_text(f"{type(exc).__name__}: {exc}", secrets_list)
                    logger.error("Live E2B run failed for seed=%s: %s", seed_name, safe_err)
                finally:
                    if client is not None:
                        await client.aclose()
                    after_ids = {d.detonation_id for d in store.list_detonations()}
                    budget_guard.release_slot(recorded_in_db=bool(after_ids - before_ids))
                    if settings.deploy_mode == "public" and settings.baseline_db_path and settings.retention_days > 0:
                        baseline = (
                            settings.baseline_db_path
                            if settings.baseline_db_path.is_absolute()
                            else (self._repo_root / settings.baseline_db_path)
                        )
                        protected = load_protected_baseline_ids(baseline, corpus_dir=self._repo_root / "corpus")
                        prune_old_runtime_rows(
                            store.db_path,
                            retention_days=settings.retention_days,
                            protected_ids=protected,
                        )
                    self._active_detonation_id = None
                    if self._lock.locked():
                        self._lock.release()

            self._active_task = asyncio.create_task(_runner())
            detonation_id = await self._await_new_detonation_id(
                store,
                before_ids,
                max_polls=150,
                poll_interval=0.02,
                secrets_to_mask=secrets_list,
            )
            self._active_detonation_id = detonation_id
            return StartDetonationResponse(
                detonation_id=detonation_id,
                seed_name=seed_name,
                status="running",
                mode=LIVE_E2B_MODE,
                source_mode=LIVE_E2B_MODE,
                poll_url=f"/api/detonations/{detonation_id}/events",
            )
        except Exception:
            if self._active_task is None or self._active_task.done():
                if client is not None:
                    await client.aclose()
                if slot_reserved:
                    budget_guard.release_slot(recorded_in_db=False)
                if self._lock.locked():
                    self._lock.release()
            raise

    async def shutdown(self) -> None:
        """Wait briefly or cancel any active background detonation on server shutdown."""
        if self._active_task is not None and not self._active_task.done():
            try:
                await asyncio.wait_for(self._active_task, timeout=5.0)
            except (asyncio.TimeoutError, Exception):
                self._active_task.cancel()
                with suppress(BaseException):
                    await self._active_task
