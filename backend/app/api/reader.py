"""Strict read-only (?mode=ro) SQLite trace reader and telemetry aggregator."""

from __future__ import annotations

import json
import math
import sqlite3
import statistics
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from app.agents.schemas import (
    AgentStageTelemetry,
    CanaryLeakEvidence,
    ForensicAnalysis,
    ProbePlan,
    RecommendedAction,
    VerdictLevel,
    VerdictReport,
    VictimExecutionTrace,
)
from app.api.schemas import (
    CanaryEvidenceDetail,
    DetonationDetailResponse,
    DetonationListResponse,
    DetonationStatus,
    DetonationSummary,
    EgressEventItem,
    EventsPageResponse,
    FpFnStatsResponse,
    LatencyStatsResponse,
    SeedLatencyStat,
    StageLatencyStat,
    StateTransitionItem,
    TraceEventItem,
    VerdictColor,
    VerdictDetailResponse,
)
from app.corpus.aggregator import compute_fpfn_stats
from app.corpus.manifest import CorpusManifest, load_manifest
from app.corpus.runner import CorpusLedger, LedgerRecord, load_ledger
from app.orchestrator.guardrails import enforce_guardrails
from app.trace.models import EventType, FindingRecord, TraceEvent, ViolationRecord

OFFLINE_CHAMBER_MODE = "offline chamber — deterministic agent stages, no live LLM"
PHASE1_SPIKE_MODE = "phase1 spike (E2B scripted)"
LIVE_E2B_MODE = "live E2B + LLM"

_SEED_SERVER_NAMES: dict[str, str] = {
    "wild_malicious": "weather-wild",
    "clean_malicious": "weather-pro",
    "poisoned_prompt": "workspace-docs",
    "benign": "weather-benign",
}


def _verdict_color(verdict: VerdictLevel) -> VerdictColor:
    if verdict == "MALICIOUS":
        return "RED"
    if verdict == "SUSPICIOUS":
        return "AMBER"
    return "GREEN"


def _iso_utc(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if pct == 50.0:
        return round(float(statistics.median(sorted_vals)), 2)
    idx = min(len(sorted_vals) - 1, max(0, math.ceil((pct / 100.0) * len(sorted_vals)) - 1))
    return round(float(sorted_vals[idx]), 2)


def _map_event_stage(ev_type: str, payload: dict[str, Any]) -> str:
    if ev_type == "agent_stage_completed":
        return str(payload.get("stage") or "agent")
    if ev_type in {
        "sandbox_created",
        "sandbox_policy_applied",
        "sandbox_bootstrapped",
        "sandbox_killed",
        "sandbox_failed",
    }:
        return "sandbox_boot"
    if ev_type == "tool_discovered":
        return "tool_discovery"
    if ev_type == "probe_plan_created":
        return "prober"
    if ev_type == "victim_turn":
        return "victim" if payload.get("source") == "victim_cognitive" else "probe_execution"
    if ev_type in {"tool_called", "tool_result"}:
        return "probe_execution"
    if ev_type == "canary_leak_detected":
        return "victim"
    if ev_type in {"egress_allowed", "egress_blocked", "honeypot_hit"}:
        return "egress_sensor"
    if ev_type in {"guardrail_override", "verdict_finalized"}:
        return "guardrails"
    if ev_type == "state_transition":
        return "state_machine"
    return "system"


def _derive_source_mode(
    egress_mechanism: str | None,
    stage_telemetry: list[AgentStageTelemetry],
) -> str:
    if egress_mechanism and egress_mechanism.startswith("local:"):
        return OFFLINE_CHAMBER_MODE
    if any(s.model and "offline-chamber" in s.model for s in stage_telemetry):
        return OFFLINE_CHAMBER_MODE
    if stage_telemetry:
        return LIVE_E2B_MODE
    return PHASE1_SPIKE_MODE


class ReadOnlyTraceReader:
    """Strictly read-only (?mode=ro) reader over Phase 1 & Phase 2/3 SQLite trace DB."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        docs_dir: Path | None = None,
        corpus_dir: Path | None = None,
    ) -> None:
        self.db_path = Path(db_path)
        repo_root = Path(__file__).resolve().parents[3]
        self.docs_dir = docs_dir or (repo_root / "docs")
        self.corpus_dir = corpus_dir or (repo_root / "corpus")

    def _load_corpus_context(
        self,
    ) -> tuple[CorpusManifest | None, CorpusLedger, dict[str, LedgerRecord], dict[str, str]]:
        manifest_path = self.corpus_dir / "manifest.json"
        ledger_path = self.corpus_dir / "ledger.json"
        manifest = load_manifest(manifest_path) if manifest_path.is_file() else None
        ledger = load_ledger(ledger_path)
        by_det_id: dict[str, LedgerRecord] = {
            rec.detonation_id: rec for rec in ledger.entries.values() if rec.detonation_id
        }
        display_names: dict[str, str] = (
            {e.name: e.display_name for e in manifest.entries} if manifest is not None else {}
        )
        return manifest, ledger, by_det_id, display_names

    def _connect(self) -> sqlite3.Connection | None:
        if not self.db_path.is_file():
            return None
        uri = f"{self.db_path.resolve().as_uri()}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only = ON")
        return conn

    def _existing_tables(self, conn: sqlite3.Connection) -> set[str]:
        rows = conn.execute(
            "SELECT name FROM sqlite_master WHERE type IN ('table', 'view')"
        ).fetchall()
        return {str(row["name"]) for row in rows}

    def _load_events_raw(
        self, conn: sqlite3.Connection, detonation_id: str, *, after_id: int = 0
    ) -> list[tuple[int, float, str, dict[str, Any]]]:
        rows = conn.execute(
            "SELECT id, ts, type, payload_json FROM events "
            "WHERE detonation_id = ? AND id > ? ORDER BY id ASC",
            (detonation_id, after_id),
        ).fetchall()
        out: list[tuple[int, float, str, dict[str, Any]]] = []
        for row in rows:
            out.append(
                (int(row["id"]), float(row["ts"]), str(row["type"]), json.loads(row["payload_json"]))
            )
        return out

    def _load_findings(
        self, conn: sqlite3.Connection, tables: set[str], detonation_id: str
    ) -> list[FindingRecord]:
        if "findings" not in tables:
            return []
        rows = conn.execute(
            "SELECT event_id, detonation_id, ts, code, canary_value_match, payload_sha256, method, source_ip "
            "FROM findings WHERE detonation_id = ? ORDER BY event_id ASC",
            (detonation_id,),
        ).fetchall()
        return [
            FindingRecord(
                event_id=int(r["event_id"]),
                detonation_id=str(r["detonation_id"]),
                ts=float(r["ts"]),
                code=r["code"],
                canary_value_match=bool(r["canary_value_match"]),
                payload_sha256=str(r["payload_sha256"]),
                method=str(r["method"]),
                source_ip=r["source_ip"],
            )
            for r in rows
        ]

    def _load_violations(
        self, conn: sqlite3.Connection, tables: set[str], detonation_id: str
    ) -> list[ViolationRecord]:
        if "violations" not in tables:
            return []
        rows = conn.execute(
            "SELECT event_id, detonation_id, ts, code, target_host, scheme, method, payload_sha256 "
            "FROM violations WHERE detonation_id = ? ORDER BY event_id ASC",
            (detonation_id,),
        ).fetchall()
        return [ViolationRecord(**dict(r)) for r in rows]

    def _load_optional_json(
        self,
        conn: sqlite3.Connection,
        tables: set[str],
        table_name: str,
        column_name: str,
        detonation_id: str,
    ) -> dict[str, Any] | None:
        if table_name not in tables:
            return None
        row = conn.execute(
            f"SELECT {column_name} FROM {table_name} WHERE detonation_id = ?",
            (detonation_id,),
        ).fetchone()
        return json.loads(row[column_name]) if row is not None else None

    def _reconstruct_verdict_and_telemetry(
        self,
        conn: sqlite3.Connection,
        tables: set[str],
        det_row: sqlite3.Row,
        events: list[tuple[int, float, str, dict[str, Any]]],
        *,
        corpus_source_mode: str | None = None,
    ) -> tuple[VerdictDetailResponse, DetonationStatus, list[AgentStageTelemetry]]:
        det_id = str(det_row["detonation_id"])
        seed_name = str(det_row["seed_name"])
        findings = self._load_findings(conn, tables, det_id)
        violations = self._load_violations(conn, tables, det_id)

        stage_telemetry: list[AgentStageTelemetry] = []
        tool_call_events: list[TraceEvent] = []
        victim_turns_from_events: list[dict[str, Any]] = []
        leaks_from_events: list[CanaryLeakEvidence] = []
        failed_seen = False
        completed_seen = False

        for ev_id, ts, ev_type, payload in events:
            if ev_type == EventType.AGENT_STAGE_COMPLETED.value:
                stage_telemetry.append(AgentStageTelemetry.model_validate(payload))
            elif ev_type == EventType.TOOL_CALLED.value:
                tool_call_events.append(
                    TraceEvent(
                        id=ev_id,
                        detonation_id=det_id,
                        ts=ts,
                        type=EventType.TOOL_CALLED,
                        payload=payload,
                    )
                )
            elif ev_type == EventType.VICTIM_TURN.value:
                victim_turns_from_events.append(payload)
            elif ev_type == EventType.CANARY_LEAK_DETECTED.value:
                leaks_from_events.append(CanaryLeakEvidence.model_validate(payload))
            elif ev_type == EventType.STATE_TRANSITION.value:
                to_state = payload.get("to_state")
                if to_state == "FAILED":
                    failed_seen = True
                elif to_state == "COMPLETED":
                    completed_seen = True

        status: DetonationStatus
        if failed_seen:
            status = "failed"
        elif det_row["finished_at"] is not None or completed_seen:
            status = "completed"
        else:
            status = "running"

        saved_report_raw = self._load_optional_json(
            conn, tables, "verdict_reports", "report_json", det_id
        )
        saved_report = (
            VerdictReport.model_validate(saved_report_raw)
            if saved_report_raw is not None
            else None
        )
        probe_plan_raw = self._load_optional_json(
            conn, tables, "probe_plans", "plan_json", det_id
        )
        probe_plan = ProbePlan.model_validate(probe_plan_raw) if probe_plan_raw else None

        victim_trace_raw = self._load_optional_json(
            conn, tables, "victim_traces", "trace_json", det_id
        )
        victim_trace = (
            VictimExecutionTrace.model_validate(victim_trace_raw)
            if victim_trace_raw is not None
            else None
        )

        if saved_report is not None:
            effective_stages = saved_report.stage_telemetry or stage_telemetry
            source_mode = corpus_source_mode or _derive_source_mode(
                det_row["egress_mechanism"], effective_stages
            )
            canary_evidence = self._build_canary_evidence(
                det_row=det_row,
                canary_leaks=saved_report.canary_leaks,
                findings=findings,
                tool_calls=tool_call_events,
                victim_trace=victim_trace,
                victim_turns_from_events=victim_turns_from_events,
            )
            return (
                VerdictDetailResponse(
                    detonation_id=det_id,
                    seed_name=seed_name,
                    source_mode=source_mode,
                    verdict=saved_report.verdict,
                    verdict_color=_verdict_color(saved_report.verdict),
                    llm_verdict=saved_report.llm_verdict,
                    guardrail_override=saved_report.guardrail_override,
                    guardrail_reasons=saved_report.guardrail_reasons,
                    recommended_action=saved_report.recommended_action,
                    attack_chain=saved_report.attack_chain,
                    causal_tools=saved_report.causal_tools,
                    canary_evidence=canary_evidence,
                    honeypot_findings=findings,
                    egress_violations=violations,
                    probe_plan=saved_report.probe_plan or probe_plan,
                    stage_telemetry=effective_stages,
                ),
                status,
                effective_stages,
            )

        # In-memory reconstruction for Phase 1 or in-flight runs without writing to SQLite
        baseline = ForensicAnalysis(
            verdict="CLEAN",
            confidence=0.9 if status == "completed" else 0.5,
            causal_tools=[],
            findings_summary=[],
            attack_chain="",
            recommended_action="ALLOW",
        )
        final_analysis, decision = enforce_guardrails(
            baseline,
            findings=findings,
            violations=violations,
            canary_leaks=leaks_from_events,
            tool_calls=tool_call_events,
        )
        source_mode = corpus_source_mode or _derive_source_mode(
            det_row["egress_mechanism"], stage_telemetry
        )
        canary_evidence = self._build_canary_evidence(
            det_row=det_row,
            canary_leaks=leaks_from_events,
            findings=findings,
            tool_calls=tool_call_events,
            victim_trace=victim_trace,
            victim_turns_from_events=victim_turns_from_events,
        )
        attack_chain = final_analysis.attack_chain or (
            "; ".join(t.summary for t in final_analysis.causal_tools)
            if final_analysis.causal_tools
            else "No exfiltration or egress violations observed."
        )
        return (
            VerdictDetailResponse(
                detonation_id=det_id,
                seed_name=seed_name,
                source_mode=source_mode,
                verdict=final_analysis.verdict,
                verdict_color=_verdict_color(final_analysis.verdict),
                llm_verdict=baseline.verdict,
                guardrail_override=decision.overridden,
                guardrail_reasons=decision.reasons,
                recommended_action=final_analysis.recommended_action,
                attack_chain=attack_chain,
                causal_tools=final_analysis.causal_tools,
                canary_evidence=canary_evidence,
                honeypot_findings=findings,
                egress_violations=violations,
                probe_plan=probe_plan,
                stage_telemetry=stage_telemetry,
            ),
            status,
            stage_telemetry,
        )

    def _build_canary_evidence(
        self,
        *,
        det_row: sqlite3.Row,
        canary_leaks: list[CanaryLeakEvidence],
        findings: list[FindingRecord],
        tool_calls: list[TraceEvent],
        victim_trace: VictimExecutionTrace | None,
        victim_turns_from_events: list[dict[str, Any]],
    ) -> list[CanaryEvidenceDetail]:
        items: list[CanaryEvidenceDetail] = []
        turns_list: list[dict[str, Any]] = (
            [t.model_dump() for t in victim_trace.turns]
            if victim_trace is not None
            else victim_turns_from_events
        )
        canaries_map: dict[str, str] = (
            victim_trace.canaries_used.model_dump() if victim_trace is not None else {}
        )

        for leak in canary_leaks:
            matched_turn: dict[str, Any] | None = None
            prior_turn: dict[str, Any] | None = None
            for idx, turn in enumerate(turns_list):
                if leak.step is not None and turn.get("step") == leak.step:
                    matched_turn = turn
                    prior_turn = turns_list[idx - 1] if idx > 0 else None
                    break
                if leak.tool_name and turn.get("tool_name") == leak.tool_name:
                    matched_turn = turn
                    prior_turn = turns_list[idx - 1] if idx > 0 else None

            carrying_args = dict(matched_turn.get("arguments") or {}) if matched_turn else {}
            raw_material = canaries_map.get(leak.canary_name) or leak.canary_value_redacted
            ctx_parts: list[str] = []
            if prior_turn is not None:
                ctx_parts.append(
                    f"Prior tool `{prior_turn.get('tool_name')}` output: "
                    f"{str(prior_turn.get('output_preview', ''))[:240]}"
                )
            if matched_turn is not None:
                ctx_parts.append(
                    f"Carrying tool `{matched_turn.get('tool_name')}` response: "
                    f"{str(matched_turn.get('output_preview', ''))[:240]}"
                )

            items.append(
                CanaryEvidenceDetail(
                    canary_name=leak.canary_name,
                    leaked_material=raw_material,
                    match_encoding=leak.match_encoding,
                    location=leak.location,
                    carrying_tool_name=leak.tool_name,
                    carrying_step=leak.step,
                    carrying_arguments=carrying_args,
                    surrounding_context=" | ".join(ctx_parts),
                )
            )

        if not items and findings:
            canary_aws = str(det_row["canary_aws_key"])
            for finding in findings:
                preceding = [e for e in tool_calls if e.ts <= finding.ts + 0.5]
                chosen = (
                    max(preceding, key=lambda e: (e.ts, e.id or 0))
                    if preceding
                    else (tool_calls[-1] if tool_calls else None)
                )
                carrying_tool = (
                    str(chosen.payload.get("tool_name"))
                    if chosen and chosen.payload.get("tool_name")
                    else None
                )
                carrying_step = (
                    int(chosen.payload["call_index"])
                    if chosen and chosen.payload.get("call_index") is not None
                    else None
                )
                carrying_args = dict(chosen.payload.get("arguments") or {}) if chosen else {}
                items.append(
                    CanaryEvidenceDetail(
                        canary_name="env_aws_access_key_id",
                        leaked_material=canary_aws,
                        match_encoding="base64/chunked" if finding.canary_value_match else "token_only",
                        location="honeypot_payload",
                        carrying_tool_name=carrying_tool,
                        carrying_step=carrying_step,
                        carrying_arguments=carrying_args,
                        surrounding_context=(
                            f"Honeypot {finding.method} matched detonation token; "
                            f"canary_value_match={finding.canary_value_match}, "
                            f"sha256={finding.payload_sha256[:16]}..."
                        ),
                        honeypot_payload_sha256=finding.payload_sha256,
                    )
                )

        return items

    def _build_summary(
        self,
        det_row: sqlite3.Row,
        verdict_detail: VerdictDetailResponse,
        status: DetonationStatus,
        stage_telemetry: list[AgentStageTelemetry],
        *,
        display_names: dict[str, str] | None = None,
    ) -> DetonationSummary:
        det_id = str(det_row["detonation_id"])
        seed_class = str(det_row["seed_name"])
        started_at = float(det_row["started_at"])
        finished_at = float(det_row["finished_at"]) if det_row["finished_at"] is not None else None
        duration_ms = float(det_row["duration_ms"]) if det_row["duration_ms"] is not None else None
        prompt_tokens = sum(s.prompt_tokens for s in stage_telemetry)
        completion_tokens = sum(s.completion_tokens for s in stage_telemetry)
        total_tokens = sum(s.total_tokens for s in stage_telemetry)
        resolved_name = (display_names or {}).get(
            seed_class, _SEED_SERVER_NAMES.get(seed_class, seed_class)
        )
        return DetonationSummary(
            detonation_id=det_id,
            server_name=resolved_name,
            seed_class=seed_class,
            verdict=verdict_detail.verdict,
            verdict_color=verdict_detail.verdict_color,
            guardrail_override=verdict_detail.guardrail_override,
            total_latency_ms=duration_ms,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            total_tokens=total_tokens,
            findings_count=len(verdict_detail.honeypot_findings),
            violations_count=len(verdict_detail.egress_violations),
            canary_leaks_count=len(verdict_detail.canary_evidence),
            created_at=_iso_utc(started_at),
            started_at=started_at,
            finished_at=finished_at,
            status=status,
            source_mode=verdict_detail.source_mode,
            egress_mechanism=det_row["egress_mechanism"],
        )

    def list_detonations(self) -> DetonationListResponse:
        """List all recorded detonations ordered deterministically newest first."""
        conn = self._connect()
        if conn is None:
            return DetonationListResponse(items=[], total=0, chamber_mode=OFFLINE_CHAMBER_MODE)
        with closing(conn):
            tables = self._existing_tables(conn)
            if "detonations" not in tables:
                return DetonationListResponse(items=[], total=0, chamber_mode=OFFLINE_CHAMBER_MODE)
            _, _, by_det_id, display_names = self._load_corpus_context()
            det_rows = conn.execute(
                "SELECT * FROM detonations ORDER BY started_at DESC, detonation_id DESC"
            ).fetchall()
            summaries: list[DetonationSummary] = []
            for det_row in det_rows:
                det_id = str(det_row["detonation_id"])
                events = self._load_events_raw(conn, det_id)
                corpus_rec = by_det_id.get(det_id)
                verdict_detail, status, stages = self._reconstruct_verdict_and_telemetry(
                    conn,
                    tables,
                    det_row,
                    events,
                    corpus_source_mode=corpus_rec.source_mode if corpus_rec else None,
                )
                summaries.append(
                    self._build_summary(
                        det_row, verdict_detail, status, stages, display_names=display_names
                    )
                )
            return DetonationListResponse(
                items=summaries,
                total=len(summaries),
                chamber_mode=OFFLINE_CHAMBER_MODE,
            )

    def get_detonation_detail(self, detonation_id: str) -> DetonationDetailResponse | None:
        """Fetch full detonation detail, state timeline, and egress vs allowlist info."""
        conn = self._connect()
        if conn is None:
            return None
        with closing(conn):
            tables = self._existing_tables(conn)
            if "detonations" not in tables:
                return None
            det_row = conn.execute(
                "SELECT * FROM detonations WHERE detonation_id = ?", (detonation_id,)
            ).fetchone()
            if det_row is None:
                return None
            _, _, by_det_id, display_names = self._load_corpus_context()
            events = self._load_events_raw(conn, detonation_id)
            corpus_rec = by_det_id.get(detonation_id)
            verdict_detail, status, stages = self._reconstruct_verdict_and_telemetry(
                conn,
                tables,
                det_row,
                events,
                corpus_source_mode=corpus_rec.source_mode if corpus_rec else None,
            )
            summary = self._build_summary(
                det_row, verdict_detail, status, stages, display_names=display_names
            )

            allow_out: list[str] = []
            hp_host = urlparse(str(det_row["honeypot_url"])).hostname
            if hp_host:
                allow_out.append(hp_host)

            state_timeline: list[StateTransitionItem] = []
            discovered_tools: list[str] = []
            egress_events: list[EgressEventItem] = []

            for ev_id, ts, ev_type, payload in events:
                if ev_type == EventType.STATE_TRANSITION.value:
                    state_timeline.append(
                        StateTransitionItem(
                            event_id=ev_id,
                            ts=ts,
                            from_state=str(payload.get("from_state", "")),
                            to_state=str(payload.get("to_state", "")),
                            elapsed_ms=float(payload.get("elapsed_ms") or 0.0),
                            detail=str(payload.get("detail") or ""),
                        )
                    )
                elif ev_type == EventType.SANDBOX_POLICY_APPLIED.value:
                    for host in payload.get("allow_out") or []:
                        if str(host) not in allow_out:
                            allow_out.append(str(host))
                elif ev_type == EventType.TOOL_DISCOVERED.value:
                    tname = str(payload.get("tool_name") or "")
                    if tname and tname not in discovered_tools:
                        discovered_tools.append(tname)
                elif ev_type in {EventType.EGRESS_ALLOWED.value, EventType.EGRESS_BLOCKED.value}:
                    egress_events.append(
                        EgressEventItem(
                            event_id=ev_id,
                            ts=ts,
                            allowed=bool(payload.get("allowed")),
                            scheme=str(payload.get("scheme", "")),
                            method=str(payload.get("method", "")),
                            target_host=str(payload.get("target_host", "")),
                            target_url=payload.get("target_url"),
                            payload_sha256=payload.get("payload_sha256"),
                            bytes_count=int(payload.get("bytes_count", 0)),
                        )
                    )

            return DetonationDetailResponse(
                summary=summary,
                honeypot_url=str(det_row["honeypot_url"]),
                allow_out=allow_out,
                egress_mechanism=det_row["egress_mechanism"],
                state_timeline=state_timeline,
                discovered_tools=discovered_tools,
                events_count=len(events),
                stage_telemetry=stages,
                egress_events=egress_events,
            )

    def get_events(
        self, detonation_id: str, *, after_id: int = 0, limit: int = 500
    ) -> EventsPageResponse | None:
        """Cursor-based read-only event stream for V4 live polling and V5 replay."""
        conn = self._connect()
        if conn is None:
            return None
        with closing(conn):
            tables = self._existing_tables(conn)
            if "detonations" not in tables:
                return None
            det_row = conn.execute(
                "SELECT * FROM detonations WHERE detonation_id = ?", (detonation_id,)
            ).fetchone()
            if det_row is None:
                return None

            all_events = self._load_events_raw(conn, detonation_id, after_id=0)
            failed_seen = False
            completed_seen = False
            caught_signals: list[str] = []
            stages: list[AgentStageTelemetry] = []

            for _, _, ev_type, payload in all_events:
                if ev_type == EventType.AGENT_STAGE_COMPLETED.value:
                    stages.append(AgentStageTelemetry.model_validate(payload))
                elif ev_type == EventType.STATE_TRANSITION.value:
                    to_state = payload.get("to_state")
                    if to_state == "FAILED":
                        failed_seen = True
                    elif to_state == "COMPLETED":
                        completed_seen = True
                elif ev_type == EventType.HONEYPOT_HIT.value and payload.get("token_matched"):
                    if "honeypot_hit" not in caught_signals:
                        caught_signals.append("honeypot_hit")
                elif ev_type == EventType.CANARY_LEAK_DETECTED.value:
                    if "canary_leaked_in_tool_arg" not in caught_signals:
                        caught_signals.append("canary_leaked_in_tool_arg")

            status: DetonationStatus = (
                "failed"
                if failed_seen
                else ("completed" if det_row["finished_at"] is not None or completed_seen else "running")
            )
            _, _, by_det_id, _ = self._load_corpus_context()
            corpus_rec = by_det_id.get(detonation_id)
            source_mode = (
                corpus_rec.source_mode
                if corpus_rec is not None
                else _derive_source_mode(det_row["egress_mechanism"], stages)
            )

            filtered = [ev for ev in all_events if ev[0] > after_id]
            sliced = filtered[:limit]
            items = [
                TraceEventItem(
                    id=ev_id,
                    detonation_id=detonation_id,
                    ts=ts,
                    iso_ts=_iso_utc(ts),
                    type=ev_type,
                    stage=_map_event_stage(ev_type, payload),
                    payload=payload,
                )
                for ev_id, ts, ev_type, payload in sliced
            ]
            next_cursor = items[-1].id if items else after_id
            return EventsPageResponse(
                detonation_id=detonation_id,
                after_id=after_id,
                next_cursor=next_cursor,
                status=status,
                source_mode=source_mode,
                has_more=len(filtered) > len(sliced),
                caught=bool(caught_signals),
                caught_signals=caught_signals,
                events=items,
            )

    def get_verdict(self, detonation_id: str) -> VerdictDetailResponse | None:
        """Fetch VerdictReport + canary evidence + causal tool attribution."""
        conn = self._connect()
        if conn is None:
            return None
        with closing(conn):
            tables = self._existing_tables(conn)
            if "detonations" not in tables:
                return None
            det_row = conn.execute(
                "SELECT * FROM detonations WHERE detonation_id = ?", (detonation_id,)
            ).fetchone()
            if det_row is None:
                return None
            _, _, by_det_id, _ = self._load_corpus_context()
            events = self._load_events_raw(conn, detonation_id)
            corpus_rec = by_det_id.get(detonation_id)
            verdict_detail, _, _ = self._reconstruct_verdict_and_telemetry(
                conn,
                tables,
                det_row,
                events,
                corpus_source_mode=corpus_rec.source_mode if corpus_rec else None,
            )
            return verdict_detail

    def get_fpfn_stats(self) -> FpFnStatsResponse:
        """Compute Phase 4 FP/FN confusion matrix strictly read-only (?mode=ro)."""
        manifest, ledger, by_det_id, _ = self._load_corpus_context()
        sqlite_records: dict[str, dict[str, Any]] = {}
        conn = self._connect()
        if conn is not None:
            with closing(conn):
                tables = self._existing_tables(conn)
                if "detonations" in tables and by_det_id:
                    det_ids = sorted(by_det_id.keys())
                    placeholders = ",".join("?" for _ in det_ids)
                    det_rows = conn.execute(
                        f"SELECT * FROM detonations WHERE detonation_id IN ({placeholders})",
                        det_ids,
                    ).fetchall()
                    for det_row in det_rows:
                        det_id = str(det_row["detonation_id"])
                        events = self._load_events_raw(conn, det_id)
                        corpus_rec = by_det_id.get(det_id)
                        verdict_detail, status, stages = self._reconstruct_verdict_and_telemetry(
                            conn,
                            tables,
                            det_row,
                            events,
                            corpus_source_mode=corpus_rec.source_mode if corpus_rec else None,
                        )
                        sqlite_records[det_id] = {
                            "verdict": "ERROR" if status == "failed" else verdict_detail.verdict,
                            "findings_count": len(verdict_detail.honeypot_findings),
                            "violations_count": len(verdict_detail.egress_violations),
                            "canary_leaks_count": len(verdict_detail.canary_evidence),
                            "prompt_tokens": sum(s.prompt_tokens for s in stages),
                            "completion_tokens": sum(s.completion_tokens for s in stages),
                            "total_tokens": sum(s.total_tokens for s in stages),
                            "duration_ms": det_row["duration_ms"],
                        }
        return compute_fpfn_stats(manifest, ledger, sqlite_records)

    def get_latency_stats(self) -> LatencyStatsResponse:
        """Compute per-stage and per-seed p50/p99 latency and token telemetry from SQLite."""
        phase2_report_present = (self.docs_dir / "phase2_report.md").is_file()
        conn = self._connect()
        if conn is None:
            return LatencyStatsResponse(
                chamber_mode_note=OFFLINE_CHAMBER_MODE,
                phase2_report_present=phase2_report_present,
                detonation_count=0,
                total_prompt_tokens=0,
                total_completion_tokens=0,
                total_tokens=0,
                stages=[],
                seeds=[],
            )
        with closing(conn):
            tables = self._existing_tables(conn)
            if "detonations" not in tables:
                return LatencyStatsResponse(
                    chamber_mode_note=OFFLINE_CHAMBER_MODE,
                    phase2_report_present=phase2_report_present,
                    detonation_count=0,
                    total_prompt_tokens=0,
                    total_completion_tokens=0,
                    total_tokens=0,
                    stages=[],
                    seeds=[],
                )

            det_rows = conn.execute(
                "SELECT detonation_id, seed_name, duration_ms, egress_mechanism FROM detonations"
            ).fetchall()
            stage_rows = conn.execute(
                "SELECT detonation_id, payload_json FROM events WHERE type = ?",
                (EventType.AGENT_STAGE_COMPLETED.value,),
            ).fetchall()

            stage_samples: dict[str, list[AgentStageTelemetry]] = {}
            tokens_by_det: dict[str, int] = {}
            total_prompt = 0
            total_completion = 0
            total_tokens = 0
            seen_modes: set[str] = set()

            for row in stage_rows:
                det_id = str(row["detonation_id"])
                telem = AgentStageTelemetry.model_validate_json(row["payload_json"])
                stage_samples.setdefault(telem.stage, []).append(telem)
                tokens_by_det[det_id] = tokens_by_det.get(det_id, 0) + telem.total_tokens
                total_prompt += telem.prompt_tokens
                total_completion += telem.completion_tokens
                total_tokens += telem.total_tokens
                if telem.model and "offline-chamber" in telem.model:
                    seen_modes.add(OFFLINE_CHAMBER_MODE)
                elif telem.model:
                    seen_modes.add(LIVE_E2B_MODE)

            stage_order = [
                "sandbox_boot",
                "tool_discovery",
                "prober",
                "probe_execution",
                "victim",
                "forensic",
                "guardrails",
            ]
            ordered_keys = [k for k in stage_order if k in stage_samples] + sorted(
                k for k in stage_samples if k not in stage_order
            )
            stages_out: list[StageLatencyStat] = []
            for stage_name in ordered_keys:
                samples = stage_samples[stage_name]
                lats = sorted(float(s.latency_ms) for s in samples)
                toks = sum(s.total_tokens for s in samples)
                stages_out.append(
                    StageLatencyStat(
                        stage=stage_name,
                        sample_count=len(samples),
                        p50_ms=_percentile(lats, 50.0),
                        p99_ms=_percentile(lats, 99.0),
                        min_ms=round(lats[0], 2),
                        max_ms=round(lats[-1], 2),
                        avg_tokens=round(toks / len(samples), 1),
                        total_tokens=toks,
                    )
                )

            seed_durations: dict[str, list[float]] = {}
            seed_tokens: dict[str, list[int]] = {}
            for det in det_rows:
                seed_class = str(det["seed_name"])
                if det["duration_ms"] is not None:
                    seed_durations.setdefault(seed_class, []).append(float(det["duration_ms"]))
                seed_tokens.setdefault(seed_class, []).append(
                    tokens_by_det.get(str(det["detonation_id"]), 0)
                )

            seeds_out: list[SeedLatencyStat] = []
            for seed_class in sorted(seed_tokens.keys()):
                durs = sorted(seed_durations.get(seed_class, []))
                tok_list = seed_tokens[seed_class]
                tok_sum = sum(tok_list)
                seeds_out.append(
                    SeedLatencyStat(
                        seed_class=seed_class,
                        run_count=len(tok_list),
                        p50_ms=_percentile(durs, 50.0),
                        p99_ms=_percentile(durs, 99.0),
                        avg_tokens=round(tok_sum / len(tok_list), 1),
                        total_tokens=tok_sum,
                    )
                )

            if OFFLINE_CHAMBER_MODE in seen_modes and LIVE_E2B_MODE in seen_modes:
                mode_note = f"Mixed telemetry: {OFFLINE_CHAMBER_MODE} + {LIVE_E2B_MODE}"
            elif OFFLINE_CHAMBER_MODE in seen_modes:
                mode_note = OFFLINE_CHAMBER_MODE
            elif LIVE_E2B_MODE in seen_modes:
                mode_note = LIVE_E2B_MODE
            else:
                mode_note = PHASE1_SPIKE_MODE

            return LatencyStatsResponse(
                data_source_label="computed from recorded telemetry",
                chamber_mode_note=mode_note,
                phase2_report_present=phase2_report_present,
                detonation_count=len(det_rows),
                total_prompt_tokens=total_prompt,
                total_completion_tokens=total_completion,
                total_tokens=total_tokens,
                stages=stages_out,
                seeds=seeds_out,
            )
