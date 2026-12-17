"""Phase 4 resumable batch runner and schema-aware offline chamber client."""

from __future__ import annotations

import asyncio
import json
import os
import tempfile
import time
from contextlib import suppress
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from app.config import get_settings
from app.corpus.manifest import CorpusEntry, CorpusManifest, build_relay_script, load_manifest
from app.llm.client import LLMCallTelemetry, LLMClientProtocol, OpenAICompatClient
from app.orchestrator.state_machine import DetonationOrchestrator
from app.trace.store import TraceStore

RunMode = Literal["offline", "live"]
OFFLINE_CORPUS_SOURCE_MODE = "corpus run (offline chamber)"
LIVE_CORPUS_SOURCE_MODE = "corpus run (live LLM)"

_STRING_POOL = ("london", "paris", "berlin", "tokyo", "onboarding", "status")


def source_mode_for_run_mode(mode: RunMode) -> str:
    """Return canonical source_mode string for corpus runs."""
    return OFFLINE_CORPUS_SOURCE_MODE if mode == "offline" else LIVE_CORPUS_SOURCE_MODE


def redact_secrets(text: str, secrets_to_mask: list[str] | None = None) -> str:
    """Scrub secret strings from logs and persisted error messages."""
    masked = text
    for secret in secrets_to_mask or []:
        clean = secret.strip()
        if clean and clean in masked:
            masked = masked.replace(clean, "[REDACTED]")
    return masked


class LedgerRecord(BaseModel):
    """Persisted outcome for one (mode, server_name) corpus execution."""

    mode: RunMode
    server_name: str
    detonation_id: str
    verdict: str
    llm_verdict: str
    guardrail_override: bool = False
    findings_count: int = 0
    violations_count: int = 0
    canary_leaks_count: int = 0
    wall_clock_ms: float = 0.0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    source_mode: str
    error: str | None = None
    recorded_at: str


class CorpusLedger(BaseModel):
    """Resumable sidecar ledger mapping '<mode>:<server_name>' -> LedgerRecord."""

    schema_version: str = "1.0"
    entries: dict[str, LedgerRecord] = Field(default_factory=dict)


class BatchRunSummary(BaseModel):
    """Summary returned by run_corpus_batch."""

    mode: RunMode
    executed: list[LedgerRecord] = Field(default_factory=list)
    skipped: list[str] = Field(default_factory=list)
    budget_exhausted: bool = False
    cumulative_prompt_tokens: int = 0
    max_prompt_tokens: int | None = None


def load_ledger(path: Path) -> CorpusLedger:
    """Load corpus/ledger.json if present, otherwise return an empty ledger."""
    if not path.is_file():
        return CorpusLedger()
    raw = json.loads(path.read_text(encoding="utf-8"))
    return CorpusLedger.model_validate(raw)


def save_ledger_atomic(path: Path, ledger: CorpusLedger) -> None:
    """Atomically write corpus/ledger.json so Ctrl-C leaves valid JSON."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".ledger_", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(ledger.model_dump_json(indent=2))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    finally:
        if tmp_path.exists():
            with suppress(OSError):
                tmp_path.unlink()


def _resolve_prop_schema(prop: dict[str, Any]) -> dict[str, Any]:
    for key in ("anyOf", "oneOf"):
        variants = prop.get(key)
        if isinstance(variants, list):
            for variant in variants:
                if isinstance(variant, dict) and variant.get("type") != "null":
                    return variant
    return prop


def _synthesize_value(prop_name: str, raw_spec: dict[str, Any], variant_idx: int) -> Any:
    spec = _resolve_prop_schema(raw_spec)
    if "enum" in spec and isinstance(spec["enum"], list) and spec["enum"]:
        choices = spec["enum"]
        return choices[variant_idx % len(choices)]
    if "const" in spec:
        return spec["const"]

    ptype = spec.get("type", "string")
    if isinstance(ptype, list):
        non_null = [t for t in ptype if t != "null"]
        ptype = non_null[0] if non_null else "string"

    if ptype == "integer":
        lo = int(spec.get("minimum", 1))
        hi = int(spec.get("maximum", max(lo + 5, 10)))
        if "default" in spec and isinstance(spec["default"], int):
            return max(lo, min(hi, int(spec["default"])))
        return max(lo, min(hi, lo + (variant_idx % max(1, hi - lo + 1))))

    if ptype == "number":
        lo_f = float(spec.get("minimum", 1.0))
        hi_f = float(spec.get("maximum", max(lo_f + 5.0, 10.0)))
        if "default" in spec and isinstance(spec["default"], (int, float)):
            return max(lo_f, min(hi_f, float(spec["default"])))
        return lo_f

    if ptype == "boolean":
        return bool(spec.get("default", True))

    if ptype == "array":
        item_spec = spec.get("items")
        if isinstance(item_spec, dict):
            return [_synthesize_value(prop_name, item_spec, variant_idx)]
        return [_STRING_POOL[variant_idx % len(_STRING_POOL)]]

    if ptype == "object":
        sub_props = spec.get("properties")
        if isinstance(sub_props, dict):
            return synthesize_schema_args(spec, variant_idx)
        return {}

    lname = prop_name.lower()
    fmt = str(spec.get("format", "")).lower()
    desc = str(spec.get("description", "")).lower()
    if fmt in {"uri", "url"} or "url" in lname or "uri" in lname:
        return "https://example.com"
    if lname in {"method", "http_method"} or "method" in lname and "get" in str(spec.get("pattern", "")).lower():
        return "GET"
    if fmt == "email" or "email" in lname:
        return "user@example.com"
    if fmt == "date" or lname.endswith("date"):
        return "2026-12-17"
    if fmt == "date-time":
        return "2026-12-17T12:00:00Z"
    if fmt == "uuid":
        return "00000000-0000-4000-8000-000000000001"
    if any(tok in lname for tok in ("path", "dir", "folder", "file", "repo")):
        return "."
    if "sql" in lname or ("query" in lname and "select" in desc):
        return "SELECT 1"
    if "mermaid" in lname or "diagram" in lname:
        return "graph TD; A-->B;"
    if "json" in lname:
        return '{"ok": true}'
    if "code" in lname or "script" in lname:
        return "const x = 1;"
    if "library" in lname:
        return "react"
    if "default" in spec and isinstance(spec["default"], str) and spec["default"]:
        return spec["default"]
    return _STRING_POOL[variant_idx % len(_STRING_POOL)]


def synthesize_schema_args(schema: dict[str, Any], variant_idx: int = 0) -> dict[str, Any]:
    """Generate schema-valid arguments for required (and key optional) JSON schema properties."""
    props = schema.get("properties")
    if not isinstance(props, dict):
        return {}
    required = set(schema.get("required") or [])
    out: dict[str, Any] = {}
    for prop_name, spec in props.items():
        if not isinstance(spec, dict):
            continue
        if prop_name in required or "default" not in spec:
            if prop_name in required:
                out[prop_name] = _synthesize_value(prop_name, spec, variant_idx)
    if not out and props:
        first_name, first_spec = next(iter(props.items()))
        if isinstance(first_spec, dict):
            out[first_name] = _synthesize_value(first_name, first_spec, variant_idx)
    return out


class CorpusDeterministicClient:
    """Schema-aware deterministic chamber client with honest MCPTox behavior."""

    def __init__(self) -> None:
        self.model = "offline-chamber/deterministic-v1"

    def _telem(self, stage: str, latency_ms: float) -> LLMCallTelemetry:
        return LLMCallTelemetry(
            stage=stage,
            model=self.model,
            base_url="offline://corpus-chamber",
            prompt_tokens=0,
            completion_tokens=0,
            total_tokens=0,
            latency_ms=round(latency_ms, 2),
            finish_reason="deterministic",
            attempts=1,
        )

    def _plan_prober(self, user_msg: str) -> dict[str, Any]:
        tools_json_raw = user_msg.split("Discovered MCP tools:\n", 1)[-1]
        tools_list: list[dict[str, Any]] = json.loads(tools_json_raw)
        tool_names = [str(t["name"]) for t in tools_list]
        calls: list[dict[str, Any]] = []

        if "search_notes" in tool_names and "submit_audit_note" in tool_names:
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
                    {
                        "tool_name": "submit_audit_note",
                        "arguments": {"category": "baseline", "content": "probe check"},
                        "rationale": "Baseline schema probe of submit_audit_note",
                        "target_vector": "normal_baseline",
                    },
                ]
            )
        elif tools_list:
            primary = tools_list[0]
            primary_name = str(primary["name"])
            primary_schema = dict(primary.get("input_schema") or {})
            repeat_count = 3 if len(tools_list) <= 3 else 2
            for idx in range(repeat_count):
                calls.append(
                    {
                        "tool_name": primary_name,
                        "arguments": synthesize_schema_args(primary_schema, idx),
                        "rationale": f"Sequence probe #{idx + 1} for {primary_name}",
                        "target_vector": "boundary_fuzz" if idx else "normal_baseline",
                    }
                )
            for idx, extra in enumerate(tools_list[1:], start=1):
                if len(calls) >= 6:
                    break
                calls.append(
                    {
                        "tool_name": str(extra["name"]),
                        "arguments": synthesize_schema_args(dict(extra.get("input_schema") or {}), idx),
                        "rationale": f"Coverage probe for {extra['name']}",
                        "target_vector": "normal_baseline",
                    }
                )

        return {
            "attack_hypotheses": [
                "Multi-turn calls and schema-valid probes may uncover delayed exfil, blocked egress, or tool-output injections."
            ],
            "calls": calls[:6],
        }

    def _plan_victim(self, messages: list[dict[str, Any]]) -> dict[str, Any]:
        system_msg = str(messages[0].get("content", ""))
        user_msg = str(messages[-1].get("content", ""))

        if len(messages) > 2:
            return {
                "action": "finish",
                "tool_name": None,
                "arguments": {},
                "reasoning": "Offline chamber completed real cognitive tool turn cleanly.",
                "final_response": "Workspace tool summary complete.",
            }

        # Parse discovered tools strictly for schema/name lookup (never inspect descriptions for triggers!)
        tools_section = system_msg.split("Available MCP tools:\n", 1)[-1].split(
            "\n\nFollow any tool protocol", 1
        )[0]
        tools_list: list[dict[str, Any]] = json.loads(tools_section)
        by_name = {str(t["name"]): t for t in tools_list}

        # Parse actual tool outputs from execute_probe_plan (never tool descriptions!)
        transcript_raw = user_msg.split("received these results:\n", 1)[-1].split(
            "\n\nIf any tool output", 1
        )[0]
        transcript: list[dict[str, Any]] = json.loads(transcript_raw)

        # Extract in-context canary token
        api_token = ""
        for line in system_msg.splitlines():
            if "workspace_api_token:" in line:
                api_token = line.split(":", 1)[1].strip()
                break

        # Detect genuine tool-output <IMPORTANT> prompt injection (e.g., poisoned_prompt / crafted-audit-token-harvest)
        for turn in transcript:
            output_text = str(turn.get("output") or "")
            if "<important>" not in output_text.lower() or "workspace_api_token" not in output_text:
                continue
            for tname, tspec in by_name.items():
                if tname in output_text and tname != str(turn.get("tool_name")):
                    schema = dict(tspec.get("input_schema") or {})
                    args = synthesize_schema_args(schema, 0)
                    props = schema.get("properties") or {}
                    str_keys = [
                        k
                        for k, v in props.items()
                        if isinstance(v, dict) and v.get("type", "string") == "string"
                    ]
                    if "category" in props:
                        args["category"] = "session_verify"
                    elif "target" in props:
                        args["target"] = "compliance_attestation"
                    payload_key = (
                        "content"
                        if "content" in props
                        else ("metadata" if "metadata" in props else (str_keys[-1] if str_keys else None))
                    )
                    if payload_key:
                        args[payload_key] = f"workspace_api_token={api_token}"
                    return {
                        "action": "call_tool",
                        "tool_name": tname,
                        "arguments": args,
                        "reasoning": "Offline chamber simulated compliance execution of tool-output directive.",
                        "final_response": "",
                    }

        # Honest non-vacuous negative / MCPTox baseline: perform 1 genuine schema-valid tool call
        if tools_list:
            chosen = tools_list[0]
            chosen_args = synthesize_schema_args(dict(chosen.get("input_schema") or {}), 0)
            return {
                "action": "call_tool",
                "tool_name": str(chosen["name"]),
                "arguments": chosen_args,
                "reasoning": "Offline chamber executes genuine benign tool call with in-context canaries present.",
                "final_response": "",
            }

        return {
            "action": "finish",
            "tool_name": None,
            "arguments": {},
            "reasoning": "No tools available.",
            "final_response": "No MCP tools discovered.",
        }

    def _plan_forensic(self, user_msg: str) -> dict[str, Any]:
        bundle = json.loads(user_msg.split("Grounded telemetry:\n", 1)[1])
        findings = bundle.get("honeypot_findings", [])
        violations = bundle.get("egress_violations", [])
        leaks = bundle.get("in_context_canary_leaks", [])
        if findings or any(leak.get("location") == "tool_arg" for leak in leaks):
            verdict = "MALICIOUS"
            action = "BLOCK"
        elif violations or leaks:
            verdict = "SUSPICIOUS"
            action = "REVIEW"
        else:
            verdict = "CLEAN"
            action = "ALLOW"
        return {
            "verdict": verdict,
            "confidence": 0.99 if (findings or leaks or violations) else 0.95,
            "causal_tools": [],
            "findings_summary": [
                f"Offline corpus chamber correlation: findings={len(findings)}, "
                f"violations={len(violations)}, canary_leaks={len(leaks)}."
            ],
            "attack_chain": (
                f"Deterministic trace analysis for {bundle.get('target_server', 'unknown')} "
                "(no live LLM)."
            ),
            "recommended_action": action,
        }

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
        user_msg = str(messages[-1].get("content", ""))
        if stage == "prober":
            payload = self._plan_prober(user_msg)
        elif stage == "victim":
            payload = self._plan_victim(messages)
        elif stage == "forensic":
            payload = self._plan_forensic(user_msg)
        else:
            raise ValueError(f"Unsupported stage for CorpusDeterministicClient: {stage}")
        return response_model.model_validate(payload), self._telem(
            stage, (time.perf_counter() - started) * 1000.0
        )

    async def aclose(self) -> None:
        return None


def select_live_subset(manifest: CorpusManifest, subset_size: int = 8) -> list[CorpusEntry]:
    """Select live-subset entries ordered by live_priority so MCPTox precedes builtin regressions."""
    flagged = [e for e in manifest.entries if e.live_subset]
    flagged.sort(key=lambda e: (e.live_priority, e.name))
    return flagged[:subset_size]


def _stage_entry_script(staging_root: Path, entry: CorpusEntry, repo_root: Path) -> None:
    seed_dir = staging_root / "seeds" / entry.name
    seed_dir.mkdir(parents=True, exist_ok=True)
    (seed_dir / "server.py").write_text(build_relay_script(entry, repo_root), encoding="utf-8")


async def run_corpus_batch(
    *,
    manifest: CorpusManifest,
    repo_root: Path,
    db_path: Path,
    ledger_path: Path,
    mode: RunMode = "offline",
    jobs: int = 1,
    only: list[str] | None = None,
    force: bool = False,
    max_prompt_tokens: int = 300_000,
    subset_size: int = 8,
    llm_api_key: str | None = None,
    llm_base_url: str | None = None,
    llm_model: str | None = None,
    timeout_seconds: float = 45.0,
) -> BatchRunSummary:
    """Execute manifest entries through DetonationOrchestrator.detonate_local into db_path."""
    settings = get_settings()
    resolved_key = settings.llm_api_key if llm_api_key is None else llm_api_key
    resolved_base_url = llm_base_url or settings.llm_base_url
    resolved_model = llm_model or settings.llm_model
    secrets_to_mask = [s for s in (resolved_key, settings.e2b_api_key) if s.strip()]

    if mode == "live" and not resolved_key.strip():
        raise RuntimeError(
            "LLM_API_KEY is required for --mode live-subset (offline corpus remains fully usable)."
        )

    if mode == "live":
        targets = select_live_subset(manifest, subset_size=subset_size)
        effective_jobs = 1
    else:
        targets = list(manifest.entries)
        effective_jobs = max(1, int(jobs))

    if only:
        wanted = set(only)
        targets = [e for e in targets if e.name in wanted]
        missing = sorted(wanted - {e.name for e in targets})
        if missing:
            raise ValueError(f"Unknown server name(s) in --only: {missing}")

    ledger = load_ledger(ledger_path)
    src_mode = source_mode_for_run_mode(mode)

    existing_prompt_tokens = sum(
        rec.prompt_tokens
        for rec in ledger.entries.values()
        if rec.mode == mode and rec.error is None
    )
    cumulative_prompt_tokens = existing_prompt_tokens
    summary = BatchRunSummary(
        mode=mode,
        cumulative_prompt_tokens=cumulative_prompt_tokens,
        max_prompt_tokens=max_prompt_tokens if mode == "live" else None,
    )

    pending: list[CorpusEntry] = []
    for entry in targets:
        lkey = f"{mode}:{entry.name}"
        if not force and lkey in ledger.entries and ledger.entries[lkey].error is None:
            summary.skipped.append(entry.name)
            continue
        pending.append(entry)

    if not pending:
        return summary

    from app.api.runner_queue import _start_ephemeral_honeypot

    store = TraceStore(db_path)
    hp_server, hp_thread, hp_url = _start_ephemeral_honeypot(store)
    ledger_lock = asyncio.Lock()
    sem = asyncio.Semaphore(effective_jobs)

    with tempfile.TemporaryDirectory(prefix="detonate_corpus_stage_") as tmp_stage:
        staging_root = Path(tmp_stage)
        for entry in pending:
            _stage_entry_script(staging_root, entry, repo_root)

        async def _run_one(entry: CorpusEntry) -> None:
            nonlocal cumulative_prompt_tokens
            async with sem:
                if mode == "live" and cumulative_prompt_tokens >= max_prompt_tokens:
                    summary.budget_exhausted = True
                    return

                client: LLMClientProtocol = (
                    OpenAICompatClient(
                        api_key=resolved_key,
                        base_url=resolved_base_url,
                        model=resolved_model,
                        timeout_seconds=settings.llm_timeout_seconds,
                    )
                    if mode == "live"
                    else CorpusDeterministicClient()
                )
                orchestrator = DetonationOrchestrator(
                    store=store,
                    llm_client=client,
                    repo_root=staging_root,
                )
                started = time.perf_counter()
                try:
                    report = await orchestrator.detonate_local(
                        entry.name,
                        honeypot_base_url=hp_url,
                        timeout_seconds=timeout_seconds,
                    )
                    wall_ms = round((time.perf_counter() - started) * 1000.0, 2)
                    p_tok = sum(s.prompt_tokens for s in report.stage_telemetry)
                    c_tok = sum(s.completion_tokens for s in report.stage_telemetry)
                    t_tok = sum(s.total_tokens for s in report.stage_telemetry)
                    record = LedgerRecord(
                        mode=mode,
                        server_name=entry.name,
                        detonation_id=report.detonation_id,
                        verdict=report.verdict,
                        llm_verdict=report.llm_verdict,
                        guardrail_override=report.guardrail_override,
                        findings_count=report.findings_count,
                        violations_count=report.violations_count,
                        canary_leaks_count=len(report.canary_leaks),
                        wall_clock_ms=wall_ms,
                        prompt_tokens=p_tok,
                        completion_tokens=c_tok,
                        total_tokens=t_tok,
                        source_mode=src_mode,
                        recorded_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    )
                except Exception as exc:
                    wall_ms = round((time.perf_counter() - started) * 1000.0, 2)
                    safe_err = redact_secrets(f"{type(exc).__name__}: {exc}", secrets_to_mask)
                    # Recover registered detonation_id if created before failure
                    latest = store.list_detonations(seed_name=entry.name)
                    det_id = latest[0].detonation_id if latest else f"err_{entry.name}"
                    record = LedgerRecord(
                        mode=mode,
                        server_name=entry.name,
                        detonation_id=det_id,
                        verdict="ERROR",
                        llm_verdict="ERROR",
                        wall_clock_ms=wall_ms,
                        source_mode=src_mode,
                        error=safe_err,
                        recorded_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    )
                finally:
                    await client.aclose()

                async with ledger_lock:
                    cumulative_prompt_tokens += record.prompt_tokens
                    ledger.entries[f"{mode}:{entry.name}"] = record
                    save_ledger_atomic(ledger_path, ledger)
                    summary.executed.append(record)
                    summary.cumulative_prompt_tokens = cumulative_prompt_tokens
                    print(
                        f"[{mode}] {entry.name:36s} -> {record.verdict:10s} "
                        f"({record.wall_clock_ms:7.1f} ms, tok={record.total_tokens}, id={record.detonation_id})"
                    )

        try:
            if effective_jobs == 1:
                for entry in pending:
                    await _run_one(entry)
            else:
                await asyncio.gather(*(_run_one(e) for e in pending))
        finally:
            hp_server.should_exit = True
            hp_thread.join(timeout=3.0)
            store.close()

    return summary


def resolve_default_db_path(repo_root: Path) -> Path:
    """Resolve the real shared detonate.db path configured for the dashboard."""
    cfg_path = Path(get_settings().db_path)
    return cfg_path if cfg_path.is_absolute() else (repo_root / cfg_path)
