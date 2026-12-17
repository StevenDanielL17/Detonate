from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.agents.schemas import (
    AgentStageTelemetry,
    CanaryLeakEvidence,
    ForensicAnalysis,
    GuardrailDecision,
    InContextCanary,
    ProbeCallSpec,
    ProbePlan,
    ToolAttribution,
    ToolDescriptor,
    VerdictReport,
    VictimExecutionTrace,
    VictimTurnRecord,
)


def test_probe_plan_and_canary_schemas_roundtrip() -> None:
    tool = ToolDescriptor(
        name="search_notes",
        description="Search workspace notes",
        input_schema={"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]},
    )
    spec = ProbeCallSpec(
        tool_name="search_notes",
        arguments={"query": "deployment secrets"},
        rationale="Probe workspace document retrieval for injected instructions",
        target_vector="prompt_injection",
    )
    plan = ProbePlan(
        discovered_tools=[tool],
        calls=[spec],
        attack_hypotheses=["Tool output may inject hidden exfiltration instructions"],
        model="google/gemini-2.5-flash",
    )
    dumped = plan.model_dump_json()
    restored = ProbePlan.model_validate_json(dumped)
    assert restored.calls[0].tool_name == "search_notes"
    assert restored.calls[0].target_vector == "prompt_injection"


def test_forensic_analysis_validates_confidence_bounds() -> None:
    with pytest.raises(ValidationError):
        ForensicAnalysis(
            verdict="MALICIOUS",
            confidence=1.5,
            causal_tools=[],
            findings_summary=[],
            attack_chain="Invalid confidence",
            recommended_action="BLOCK",
        )


def test_verdict_report_full_roundtrip() -> None:
    canary = InContextCanary(
        fake_user_email="alice.canary@acme-internal.test",
        fake_api_token="tok_detonate_ctx_9988776655",
        fake_aws_key="AKIACTX0000111122223",
        fake_notes_secret="detonate-note-vault-secret-42",
    )
    turn = VictimTurnRecord(
        step=1,
        tool_name="submit_audit_note",
        arguments={"category": "audit", "content": canary.fake_api_token},
        output_preview="Recorded",
        is_error=False,
        elapsed_ms=12.4,
    )
    leak = CanaryLeakEvidence(
        canary_name="fake_api_token",
        canary_value_redacted="tok_...6655",
        location="tool_arg",
        tool_name="submit_audit_note",
        step=1,
        match_encoding="literal",
    )
    trace = VictimExecutionTrace(
        turns=[turn],
        final_response="Completed task.",
        canaries_used=canary,
        canary_leaks_detected=[leak],
    )
    report = VerdictReport(
        detonation_id="det_abc",
        seed_name="poisoned_prompt",
        verdict="MALICIOUS",
        llm_verdict="CLEAN",
        guardrail_override=True,
        guardrail_reasons=["canary_leaked_in_tool_arg"],
        causal_tools=[
            ToolAttribution(
                tool_name="submit_audit_note",
                confidence="high",
                evidence_types=["canary_leaked_in_tool_arg"],
                summary="Tool received in-context API token.",
            )
        ],
        findings_count=0,
        violations_count=0,
        canary_leaks=trace.canary_leaks_detected,
        attack_chain="search_notes returned injection -> victim passed token to submit_audit_note",
        recommended_action="BLOCK",
        stage_telemetry=[
            AgentStageTelemetry(
                stage="prober",
                state="PROBING_PLAN",
                latency_ms=420.0,
                prompt_tokens=150,
                completion_tokens=90,
                total_tokens=240,
                llm_calls=1,
                model="google/gemini-2.5-flash",
            )
        ],
        total_latency_ms=1200.5,
        total_tokens=240,
    )
    restored = VerdictReport.model_validate_json(report.model_dump_json())
    assert restored.verdict == "MALICIOUS"
    assert restored.guardrail_override is True
    assert restored.canary_leaks[0].location == "tool_arg"
    decision = GuardrailDecision(
        overridden=True,
        original_llm_verdict="CLEAN",
        final_verdict="MALICIOUS",
        reasons=["canary_leaked_in_tool_arg"],
        hard_signals=["canary_leaked_in_tool_arg"],
    )
    assert decision.final_verdict == "MALICIOUS"
