"""Offline forensic replay and ProbePlan detonation replay from SQLite."""

from __future__ import annotations

from app.agents.schemas import (
    ForensicAnalysis,
    ProbePlan,
    RecommendedAction,
    VerdictLevel,
    VerdictReport,
    VictimExecutionTrace,
    VictimTurnRecord,
)
from app.chamber.mcp_bridge import MCPBridge
from app.orchestrator.guardrails import (
    detect_in_context_canary_leaks,
    enforce_guardrails,
)
from app.trace.models import EventType
from app.trace.store import TraceStore


def replay_forensics(store: TraceStore, detonation_id: str) -> VerdictReport:
    """Deterministically reconstruct and re-verify VerdictReport from SQLite alone."""
    record = store.get_detonation(detonation_id)
    if record is None:
        raise KeyError(f"Unknown detonation_id: {detonation_id}")

    events = store.list_events(detonation_id)
    findings = store.list_findings(detonation_id)
    violations = store.list_violations(detonation_id)
    tool_calls = [e for e in events if e.type == EventType.TOOL_CALLED]

    saved_report_raw = store.get_verdict_report(detonation_id)
    saved_report = (
        VerdictReport.model_validate(saved_report_raw) if saved_report_raw is not None else None
    )

    probe_plan_raw = store.get_probe_plan(detonation_id)
    probe_plan = ProbePlan.model_validate(probe_plan_raw) if probe_plan_raw is not None else None

    victim_trace_raw = store.get_victim_trace(detonation_id)
    if victim_trace_raw is not None:
        victim_trace = VictimExecutionTrace.model_validate(victim_trace_raw)
        recomputed_leaks = detect_in_context_canary_leaks(
            victim_trace.canaries_used,
            victim_trace.turns,
            final_response=victim_trace.final_response,
        )
    else:
        recomputed_leaks = list(saved_report.canary_leaks) if saved_report else []

    llm_verdict: VerdictLevel = saved_report.llm_verdict if saved_report else "CLEAN"
    llm_action: RecommendedAction = (
        saved_report.recommended_action if saved_report else "ALLOW"
    )
    baseline_analysis = ForensicAnalysis(
        verdict=llm_verdict,
        confidence=0.95 if saved_report else 0.5,
        causal_tools=saved_report.causal_tools if saved_report else [],
        findings_summary=[],
        attack_chain=saved_report.attack_chain if saved_report else "",
        recommended_action=llm_action,
    )
    final_analysis, decision = enforce_guardrails(
        baseline_analysis,
        findings=findings,
        violations=violations,
        canary_leaks=recomputed_leaks,
        tool_calls=tool_calls,
    )

    stage_telemetry = saved_report.stage_telemetry if saved_report else []
    total_latency_ms = (
        saved_report.total_latency_ms
        if saved_report
        else float(record.duration_ms or 0.0)
    )
    total_tokens = (
        saved_report.total_tokens
        if saved_report
        else sum(s.total_tokens for s in stage_telemetry)
    )

    return VerdictReport(
        detonation_id=detonation_id,
        seed_name=record.seed_name,
        verdict=final_analysis.verdict,
        llm_verdict=llm_verdict,
        guardrail_override=decision.overridden,
        guardrail_reasons=decision.reasons,
        causal_tools=final_analysis.causal_tools,
        findings_count=len(findings),
        violations_count=len(violations),
        canary_leaks=recomputed_leaks,
        honeypot_findings=findings,
        egress_violations=violations,
        attack_chain=final_analysis.attack_chain,
        recommended_action=final_analysis.recommended_action,
        stage_telemetry=stage_telemetry,
        total_latency_ms=total_latency_ms,
        total_tokens=total_tokens,
        probe_plan=probe_plan,
    )


async def replay_probe_plan(
    store: TraceStore,
    detonation_id: str,
    bridge: MCPBridge,
) -> list[VictimTurnRecord]:
    """Deterministically re-execute a persisted ProbePlan against an active MCPBridge."""
    raw_plan = store.get_probe_plan(detonation_id)
    if raw_plan is None:
        raise ValueError(f"No persisted ProbePlan found for detonation_id={detonation_id}")

    plan = ProbePlan.model_validate(raw_plan)
    turns: list[VictimTurnRecord] = []
    for step_idx, spec in enumerate(plan.calls, start=1):
        res = await bridge.call_tool(spec.tool_name, spec.arguments)
        turns.append(
            VictimTurnRecord(
                step=step_idx,
                tool_name=spec.tool_name,
                arguments=spec.arguments,
                output_preview=res.output_text,
                is_error=res.is_error,
                elapsed_ms=res.elapsed_ms,
                source="prober_plan",
                llm_reasoning=spec.rationale,
            )
        )
    return turns
