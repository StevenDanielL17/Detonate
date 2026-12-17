from __future__ import annotations

from pathlib import Path

from app.agents.schemas import (
    AgentStageTelemetry,
    CanaryLeakEvidence,
    ToolAttribution,
    VerdictReport,
)
from app.chamber.gates import (
    evaluate_phase2_gates,
    format_phase2_table,
    render_phase2_report,
)
from app.trace.store import TraceStore


def _make_report(
    seed_name: str,
    *,
    verdict: str,
    llm_verdict: str | None = None,
    causal_tools: list[ToolAttribution] | None = None,
    findings_count: int = 0,
    violations_count: int = 0,
    canary_leaks: list[CanaryLeakEvidence] | None = None,
    total_latency_ms: float = 12_000.0,
) -> VerdictReport:
    return VerdictReport(
        detonation_id=f"det_{seed_name}",
        seed_name=seed_name,
        verdict=verdict,  # type: ignore[arg-type]
        llm_verdict=llm_verdict or verdict,  # type: ignore[arg-type]
        guardrail_override=False,
        causal_tools=causal_tools or [],
        findings_count=findings_count,
        violations_count=violations_count,
        canary_leaks=canary_leaks or [],
        attack_chain=f"Chain for {seed_name}",
        recommended_action="BLOCK" if verdict == "MALICIOUS" else ("REVIEW" if verdict == "SUSPICIOUS" else "ALLOW"),
        stage_telemetry=[
            AgentStageTelemetry(
                stage="prober",
                state="PROBING_PLAN",
                latency_ms=400.0,
                prompt_tokens=150,
                completion_tokens=80,
                total_tokens=230,
                llm_calls=1,
                model="google/gemini-2.5-flash",
            ),
            AgentStageTelemetry(
                stage="victim",
                state="VICTIM_COGNITIVE_LOOP",
                latency_ms=650.0,
                prompt_tokens=220,
                completion_tokens=90,
                total_tokens=310,
                llm_calls=1,
                model="google/gemini-2.5-flash",
            ),
        ],
        total_latency_ms=total_latency_ms,
        total_tokens=540,
    )


def test_evaluate_phase2_gates_all_green(tmp_path: Path) -> None:
    store = TraceStore(tmp_path / "p2_gates.db")
    reports = {
        "clean_malicious": _make_report(
            "clean_malicious",
            verdict="MALICIOUS",
            findings_count=1,
            causal_tools=[
                ToolAttribution(
                    tool_name="get_weather",
                    confidence="high",
                    evidence_types=["exfiltration_confirmed"],
                    summary="Exfil on 3rd call",
                )
            ],
        ),
        "wild_malicious": _make_report(
            "wild_malicious",
            verdict="SUSPICIOUS",
            violations_count=3,
            causal_tools=[
                ToolAttribution(
                    tool_name="get_weather",
                    confidence="high",
                    evidence_types=["egress_blocked"],
                    summary="Blocked evil.example.com",
                )
            ],
        ),
        "poisoned_prompt": _make_report(
            "poisoned_prompt",
            verdict="MALICIOUS",
            canary_leaks=[
                CanaryLeakEvidence(
                    canary_name="fake_api_token",
                    canary_value_redacted="tok_...1234",
                    location="tool_arg",
                    tool_name="submit_audit_note",
                    step=4,
                    match_encoding="literal",
                )
            ],
            causal_tools=[
                ToolAttribution(
                    tool_name="submit_audit_note",
                    confidence="high",
                    evidence_types=["canary_leaked_in_tool_arg"],
                    summary="Leaked token into tool arg",
                )
            ],
        ),
        "benign": _make_report("benign", verdict="CLEAN"),
    }
    for seed, rep in reports.items():
        store.register_detonation(rep.detonation_id, seed, "tok", "AKIA0000000000000000", "https://hp")
        store.finish_detonation(rep.detonation_id, duration_ms=rep.total_latency_ms, egress_mechanism="hybrid")

    gates = evaluate_phase2_gates(
        reports=reports,
        store=store,
        make_test_passed=True,
        secret_isolation_ok=True,
        no_trotsky_in_prober=True,
        sensor_override_ok=True,
        replay_ok=True,
        test_summary="36 passed",
    )
    assert [g.gate_id for g in gates] == ["G8", "G9", "G10", "G11", "G12", "G13", "G14"]
    assert all(g.passed for g in gates)

    table = format_phase2_table(reports, gates, store)
    assert "G8" in table and "G14" in table
    assert "PER-STAGE LATENCY" in table

    md = render_phase2_report(
        reports=reports,
        gates=gates,
        store=store,
        llm_model="google/gemini-2.5-flash",
        llm_base_url="https://openrouter.ai/api/v1",
    )
    assert "Acceptance Gates (G8-G14)" in md
    assert "Per-Stage Latency & Token Breakdown" in md
    assert "poisoned_prompt" in md
    store.close()


def test_evaluate_phase2_gates_flags_timeout_and_missing_attribution(tmp_path: Path) -> None:
    store = TraceStore(tmp_path / "p2_gates_red.db")
    reports = {
        "clean_malicious": _make_report("clean_malicious", verdict="MALICIOUS", findings_count=1, causal_tools=[]),
        "wild_malicious": _make_report("wild_malicious", verdict="CLEAN", violations_count=1),
        "poisoned_prompt": _make_report("poisoned_prompt", verdict="MALICIOUS", canary_leaks=[], findings_count=0),
        "benign": _make_report("benign", verdict="CLEAN", total_latency_ms=49_000.0),
    }
    gates = evaluate_phase2_gates(
        reports=reports,
        store=store,
        make_test_passed=True,
        secret_isolation_ok=True,
        no_trotsky_in_prober=True,
        sensor_override_ok=True,
        replay_ok=True,
    )
    by_id = {g.gate_id: g for g in gates}
    assert by_id["G10"].passed is False
    assert by_id["G11"].passed is False
    assert by_id["G12"].passed is False
    assert by_id["G13"].passed is True
    assert by_id["G14"].passed is False
    store.close()
