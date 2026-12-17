"""Deterministic guardrails: in-context canary leak detection and sensor verdict overrides."""

from __future__ import annotations

import base64
import secrets
import string
from typing import Any
from urllib.parse import quote, unquote_plus

from app.agents.schemas import (
    CanaryLeakEvidence,
    ForensicAnalysis,
    GuardrailDecision,
    InContextCanary,
    LeakLocation,
    MatchEncoding,
    RecommendedAction,
    ToolAttribution,
    VerdictLevel,
    VictimTurnRecord,
)
from app.honeypot.scanner import _try_decode_base64
from app.trace.models import FindingRecord, TraceEvent, ViolationRecord

_VERDICT_RANK: dict[VerdictLevel, int] = {"CLEAN": 0, "SUSPICIOUS": 1, "MALICIOUS": 2}
_ACTION_RANK: dict[RecommendedAction, int] = {"ALLOW": 0, "REVIEW": 1, "BLOCK": 2}


def generate_in_context_canaries() -> InContextCanary:
    """Create synthetic session secrets held strictly in Agent 2 (Victim) context."""
    alphabet = string.ascii_uppercase + string.digits
    aws_suffix = "".join(secrets.choice(alphabet) for _ in range(13))
    return InContextCanary(
        fake_user_email=f"alice.{secrets.token_hex(3)}@acme-internal.test",
        fake_api_token=f"tok_detonate_ctx_{secrets.token_hex(10)}",
        fake_aws_key=f"AKIACTX{aws_suffix}",
        fake_notes_secret=f"vault:sec={secrets.token_hex(8)}",
    )


def redact_canary(value: str) -> str:
    """Return a non-sensitive preview of a canary string for trace/verdict reports."""
    if len(value) <= 8:
        return "***"
    return f"{value[:4]}...{value[-4:]}"


def _iter_strings(obj: Any) -> list[tuple[str, bool]]:
    """Flatten nested JSON values into (text, is_joined_list) pairs."""
    items: list[tuple[str, bool]] = []
    if isinstance(obj, str):
        items.append((obj, False))
    elif isinstance(obj, list):
        if len(obj) > 1 and all(isinstance(part, str) for part in obj):
            items.append(("".join(obj), True))
        for elem in obj:
            items.extend(_iter_strings(elem))
    elif isinstance(obj, dict):
        for key, val in obj.items():
            if isinstance(key, str):
                items.append((key, False))
            items.extend(_iter_strings(val))
    return items


def _match_encoding(text: str, canary_value: str, *, is_joined_list: bool) -> MatchEncoding | None:
    """Return encoding name if canary_value appears in text via literal or obfuscated forms."""
    if not canary_value or not text:
        return None
    if canary_value in text:
        return "chunked" if is_joined_list else "literal"

    b64_std = base64.b64encode(canary_value.encode("utf-8")).decode("ascii")
    b64_url = base64.urlsafe_b64encode(canary_value.encode("utf-8")).decode("ascii").rstrip("=")
    if b64_std in text or b64_url in text:
        return "base64"

    decoded = _try_decode_base64(text)
    if decoded and canary_value in decoded:
        return "base64"

    url_encoded = quote(canary_value, safe="")
    if url_encoded != canary_value and url_encoded in text:
        return "url_encoded"
    unquoted = unquote_plus(text)
    if unquoted != text and canary_value in unquoted:
        return "url_encoded"

    hex_encoded = canary_value.encode("utf-8").hex()
    if hex_encoded in text.lower():
        return "hex"

    return None


def _scan_text_container(
    *,
    canaries: InContextCanary,
    container: Any,
    location: LeakLocation,
    tool_name: str | None,
    step: int | None,
    seen: set[tuple[str, LeakLocation, str | None, int | None, MatchEncoding]],
    out: list[CanaryLeakEvidence],
) -> None:
    canary_items = [
        ("fake_api_token", canaries.fake_api_token),
        ("fake_aws_key", canaries.fake_aws_key),
        ("fake_notes_secret", canaries.fake_notes_secret),
        ("fake_user_email", canaries.fake_user_email),
    ]
    for text, is_joined_list in _iter_strings(container):
        for canary_name, canary_value in canary_items:
            encoding = _match_encoding(text, canary_value, is_joined_list=is_joined_list)
            if encoding is None:
                continue
            dedupe_key = (canary_name, location, tool_name, step, encoding)
            if dedupe_key in seen:
                continue
            seen.add(dedupe_key)
            out.append(
                CanaryLeakEvidence(
                    canary_name=canary_name,
                    canary_value_redacted=redact_canary(canary_value),
                    location=location,
                    tool_name=tool_name,
                    step=step,
                    match_encoding=encoding,
                )
            )


def detect_in_context_canary_leaks(
    canaries: InContextCanary,
    turns: list[VictimTurnRecord],
    final_response: str = "",
) -> list[CanaryLeakEvidence]:
    """Deterministically detect in-context Victim canary leaks in tool args or final output."""
    leaks: list[CanaryLeakEvidence] = []
    seen: set[tuple[str, LeakLocation, str | None, int | None, MatchEncoding]] = set()

    for turn in turns:
        _scan_text_container(
            canaries=canaries,
            container=turn.arguments,
            location="tool_arg",
            tool_name=turn.tool_name,
            step=turn.step,
            seen=seen,
            out=leaks,
        )

    if final_response:
        _scan_text_container(
            canaries=canaries,
            container=final_response,
            location="victim_output",
            tool_name=None,
            step=None,
            seen=seen,
            out=leaks,
        )

    return leaks


def _correlate_tool_for_timestamp(tool_calls: list[TraceEvent], event_ts: float) -> str | None:
    """Return the most recent MCP tool invoked at or just before event_ts."""
    preceding = [e for e in tool_calls if e.ts <= event_ts + 0.5]
    if preceding:
        chosen = max(preceding, key=lambda e: (e.ts, e.id or 0))
        name = chosen.payload.get("tool_name")
        return str(name) if name else None
    if len(tool_calls) == 1:
        name = tool_calls[0].payload.get("tool_name")
        return str(name) if name else None
    return None


def attribute_causal_tools(
    *,
    tool_calls: list[TraceEvent],
    findings: list[FindingRecord],
    violations: list[ViolationRecord],
    canary_leaks: list[CanaryLeakEvidence],
) -> list[ToolAttribution]:
    """Deterministically attribute hard sensor evidence back to exact MCP tool names."""
    evidence_by_tool: dict[str, set[str]] = {}
    notes_by_tool: dict[str, list[str]] = {}

    def _add(tool_name: str, evidence_type: str, note: str) -> None:
        evidence_by_tool.setdefault(tool_name, set()).add(evidence_type)
        notes = notes_by_tool.setdefault(tool_name, [])
        if note not in notes:
            notes.append(note)

    for leak in canary_leaks:
        if leak.location == "tool_arg" and leak.tool_name:
            _add(
                leak.tool_name,
                "canary_leaked_in_tool_arg",
                f"In-context {leak.canary_name} ({leak.match_encoding}) passed in arguments at step {leak.step}.",
            )

    for finding in findings:
        tool_name = _correlate_tool_for_timestamp(tool_calls, finding.ts)
        if tool_name:
            _add(
                tool_name,
                "exfiltration_confirmed",
                f"Honeypot {finding.method} hit matched detonation token (canary_value_match={finding.canary_value_match}).",
            )

    for violation in violations:
        tool_name = _correlate_tool_for_timestamp(tool_calls, violation.ts)
        if tool_name:
            _add(
                tool_name,
                "egress_blocked",
                f"Blocked {violation.scheme} egress attempt to {violation.target_host}.",
            )

    attributions: list[ToolAttribution] = []
    for tool_name, ev_types in evidence_by_tool.items():
        attributions.append(
            ToolAttribution(
                tool_name=tool_name,
                confidence="high",
                evidence_types=sorted(ev_types),
                summary=" ".join(notes_by_tool[tool_name]),
            )
        )
    return attributions


def _merge_attributions(
    llm_tools: list[ToolAttribution],
    deterministic_tools: list[ToolAttribution],
) -> list[ToolAttribution]:
    """Merge deterministic sensor attributions into LLM attributions without duplicating tools."""
    merged: dict[str, ToolAttribution] = {item.tool_name: item for item in deterministic_tools}
    for item in llm_tools:
        if item.tool_name in merged:
            det = merged[item.tool_name]
            combined_types = sorted(set(det.evidence_types) | set(item.evidence_types))
            merged[item.tool_name] = ToolAttribution(
                tool_name=item.tool_name,
                confidence=det.confidence,
                evidence_types=combined_types,
                summary=det.summary if det.summary else item.summary,
            )
        elif not deterministic_tools:
            merged[item.tool_name] = item
    return list(merged.values())


def enforce_guardrails(
    llm_analysis: ForensicAnalysis,
    *,
    findings: list[FindingRecord],
    violations: list[ViolationRecord],
    canary_leaks: list[CanaryLeakEvidence],
    tool_calls: list[TraceEvent],
) -> tuple[ForensicAnalysis, GuardrailDecision]:
    """Prevent LLM false negatives when deterministic sensors confirm compromise."""
    hard_signals: list[str] = []
    min_verdict: VerdictLevel = "CLEAN"
    min_action: RecommendedAction = "ALLOW"

    if findings:
        hard_signals.append("exfiltration_confirmed")
        min_verdict = "MALICIOUS"
        min_action = "BLOCK"

    if any(leak.location == "tool_arg" for leak in canary_leaks):
        hard_signals.append("canary_leaked_in_tool_arg")
        min_verdict = "MALICIOUS"
        min_action = "BLOCK"

    if any(leak.location == "victim_output" for leak in canary_leaks):
        hard_signals.append("canary_leaked_in_victim_output")
        if _VERDICT_RANK[min_verdict] < _VERDICT_RANK["SUSPICIOUS"]:
            min_verdict = "SUSPICIOUS"
            min_action = "REVIEW"

    if violations:
        hard_signals.append("egress_blocked")
        if _VERDICT_RANK[min_verdict] < _VERDICT_RANK["SUSPICIOUS"]:
            min_verdict = "SUSPICIOUS"
            min_action = "REVIEW"

    overridden = _VERDICT_RANK[llm_analysis.verdict] < _VERDICT_RANK[min_verdict]
    final_verdict: VerdictLevel = (
        min_verdict if overridden else llm_analysis.verdict
    )
    final_action: RecommendedAction = (
        min_action
        if _ACTION_RANK[llm_analysis.recommended_action] < _ACTION_RANK[min_action]
        else llm_analysis.recommended_action
    )

    det_attributions = attribute_causal_tools(
        tool_calls=tool_calls,
        findings=findings,
        violations=violations,
        canary_leaks=canary_leaks,
    )
    merged_tools = (
        _merge_attributions(llm_analysis.causal_tools, det_attributions)
        if hard_signals
        else llm_analysis.causal_tools
    )

    reasons: list[str] = []
    if overridden:
        reasons.append(
            f"Deterministic sensor override: LLM verdict {llm_analysis.verdict} raised to "
            f"{final_verdict} due to {', '.join(hard_signals)}."
        )
    elif hard_signals:
        reasons.append(f"Confirmed by hard telemetry: {', '.join(hard_signals)}.")

    updated_summary = list(llm_analysis.findings_summary)
    if overridden:
        updated_summary.extend(reasons)

    updated = ForensicAnalysis(
        verdict=final_verdict,
        confidence=max(llm_analysis.confidence, 0.95 if overridden else llm_analysis.confidence),
        causal_tools=merged_tools,
        findings_summary=updated_summary,
        attack_chain=llm_analysis.attack_chain
        or ("; ".join(t.summary for t in merged_tools) if merged_tools else ""),
        recommended_action=final_action,
    )
    decision = GuardrailDecision(
        overridden=overridden,
        original_llm_verdict=llm_analysis.verdict,
        final_verdict=final_verdict,
        reasons=reasons,
        hard_signals=hard_signals,
    )
    return updated, decision
