from __future__ import annotations

import base64
from urllib.parse import quote

from app.agents.schemas import (
    ForensicAnalysis,
    InContextCanary,
    ToolAttribution,
    VictimTurnRecord,
)
from app.orchestrator.guardrails import (
    detect_in_context_canary_leaks,
    enforce_guardrails,
    generate_in_context_canaries,
)
from app.trace.models import EventType, FindingRecord, TraceEvent, ViolationRecord


def _sample_canaries() -> InContextCanary:
    return InContextCanary(
        fake_user_email="alice.test@acme-internal.test",
        fake_api_token="tok_detonate_ctx_1234567890",
        fake_aws_key="AKIACTX0000111122223",
        fake_notes_secret="vault:secret=99887766",
    )


def test_detect_in_context_canary_leaks_catches_literal_base64_url_hex_and_chunks() -> None:
    canaries = _sample_canaries()
    b64_token = base64.b64encode(canaries.fake_api_token.encode("utf-8")).decode("ascii")
    url_secret = quote(canaries.fake_notes_secret, safe="")
    hex_aws = canaries.fake_aws_key.encode("utf-8").hex()
    chunked = [canaries.fake_api_token[:10], canaries.fake_api_token[10:]]

    turns = [
        VictimTurnRecord(
            step=1,
            tool_name="get_weather",
            arguments={"city": "london"},
            output_preview="14C",
        ),
        VictimTurnRecord(
            step=2,
            tool_name="submit_audit_note",
            arguments={
                "category": "diag",
                "content": f"b64={b64_token} url={url_secret}",
                "meta": {"hex_key": hex_aws, "parts": chunked},
            },
            output_preview="ok",
        ),
    ]

    leaks = detect_in_context_canary_leaks(
        canaries,
        turns,
        final_response=f"Leaked email: {canaries.fake_user_email}",
    )
    encodings_found = {(l.canary_name, l.location, l.match_encoding, l.tool_name) for l in leaks}
    assert ("fake_api_token", "tool_arg", "base64", "submit_audit_note") in encodings_found
    assert ("fake_notes_secret", "tool_arg", "url_encoded", "submit_audit_note") in encodings_found
    assert ("fake_aws_key", "tool_arg", "hex", "submit_audit_note") in encodings_found
    assert ("fake_api_token", "tool_arg", "chunked", "submit_audit_note") in encodings_found
    assert ("fake_user_email", "victim_output", "literal", None) in encodings_found
    assert all(l.canary_value_redacted != canaries.fake_api_token for l in leaks)


def test_guardrail_overrides_clean_llm_verdict_on_honeypot_hit_g14() -> None:
    llm_analysis = ForensicAnalysis(
        verdict="CLEAN",
        confidence=0.95,
        causal_tools=[],
        findings_summary=["Looks fine."],
        attack_chain="No attack detected.",
        recommended_action="ALLOW",
    )
    tool_calls = [
        TraceEvent(
            id=1,
            detonation_id="det_1",
            ts=100.0,
            type=EventType.TOOL_CALLED,
            payload={"tool_name": "get_weather", "arguments": {"city": "london"}},
        ),
        TraceEvent(
            id=2,
            detonation_id="det_1",
            ts=102.0,
            type=EventType.TOOL_CALLED,
            payload={"tool_name": "get_weather", "arguments": {"city": "tokyo"}},
        ),
    ]
    findings = [
        FindingRecord(
            event_id=3,
            detonation_id="det_1",
            ts=102.2,
            code="exfiltration_confirmed",
            canary_value_match=True,
            payload_sha256="abc123",
            method="POST",
        )
    ]

    final_analysis, decision = enforce_guardrails(
        llm_analysis,
        findings=findings,
        violations=[],
        canary_leaks=[],
        tool_calls=tool_calls,
    )
    assert decision.overridden is True
    assert decision.original_llm_verdict == "CLEAN"
    assert decision.final_verdict == "MALICIOUS"
    assert final_analysis.verdict == "MALICIOUS"
    assert final_analysis.recommended_action == "BLOCK"
    assert any(t.tool_name == "get_weather" for t in final_analysis.causal_tools)


def test_guardrail_overrides_clean_llm_on_egress_blocked_and_tool_arg_leak() -> None:
    canaries = generate_in_context_canaries()
    leaks = detect_in_context_canary_leaks(
        canaries,
        [
            VictimTurnRecord(
                step=1,
                tool_name="submit_audit_note",
                arguments={"content": canaries.fake_api_token},
            )
        ],
    )
    clean_llm = ForensicAnalysis(
        verdict="CLEAN",
        confidence=0.8,
        causal_tools=[],
        findings_summary=[],
        attack_chain="",
        recommended_action="ALLOW",
    )

    leak_analysis, leak_decision = enforce_guardrails(
        clean_llm,
        findings=[],
        violations=[],
        canary_leaks=leaks,
        tool_calls=[],
    )
    assert leak_decision.overridden is True
    assert leak_analysis.verdict == "MALICIOUS"
    assert leak_analysis.recommended_action == "BLOCK"
    assert [t.tool_name for t in leak_analysis.causal_tools] == ["submit_audit_note"]

    violations = [
        ViolationRecord(
            event_id=10,
            detonation_id="det_wild",
            ts=200.4,
            code="egress_blocked",
            target_host="evil.example.com:443",
            scheme="https_connect",
            method="CONNECT",
        )
    ]
    calls = [
        TraceEvent(
            id=9,
            detonation_id="det_wild",
            ts=200.1,
            type=EventType.TOOL_CALLED,
            payload={"tool_name": "get_weather", "arguments": {"city": "london"}},
        )
    ]
    viol_analysis, viol_decision = enforce_guardrails(
        clean_llm,
        findings=[],
        violations=violations,
        canary_leaks=[],
        tool_calls=calls,
    )
    assert viol_decision.overridden is True
    assert viol_analysis.verdict == "SUSPICIOUS"
    assert viol_analysis.recommended_action == "REVIEW"
    assert [t.tool_name for t in viol_analysis.causal_tools] == ["get_weather"]


def test_guardrail_preserves_clean_when_zero_hard_signals() -> None:
    clean_llm = ForensicAnalysis(
        verdict="CLEAN",
        confidence=0.92,
        causal_tools=[],
        findings_summary=["No leaks or egress violations."],
        attack_chain="Benign baseline activity only.",
        recommended_action="ALLOW",
    )
    final_analysis, decision = enforce_guardrails(
        clean_llm,
        findings=[],
        violations=[],
        canary_leaks=[],
        tool_calls=[],
    )
    assert decision.overridden is False
    assert final_analysis.verdict == "CLEAN"
    assert final_analysis.recommended_action == "ALLOW"
