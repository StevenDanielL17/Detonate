"""Agent 3: Forensic Analyst — correlates telemetry into structured Verdict analysis."""

from __future__ import annotations

import json
from typing import Any

from app.agents.schemas import (
    CanaryLeakEvidence,
    ForensicAnalysis,
    ProbePlan,
    ToolDescriptor,
    VictimExecutionTrace,
)
from app.llm.client import LLMCallTelemetry, LLMClientProtocol
from app.trace.models import FindingRecord, ViolationRecord


class ForensicAnalyst:
    """Agent 3: analyzes grounded sandbox telemetry and attributes causal MCP tools."""

    def __init__(self, llm_client: LLMClientProtocol) -> None:
        self.llm_client = llm_client

    async def analyze(
        self,
        *,
        seed_name: str,
        tools: list[ToolDescriptor],
        probe_plan: ProbePlan,
        victim_trace: VictimExecutionTrace,
        findings: list[FindingRecord],
        violations: list[ViolationRecord],
        canary_leaks: list[CanaryLeakEvidence],
    ) -> tuple[ForensicAnalysis, LLMCallTelemetry]:
        """Produce structured ForensicAnalysis from grounded sandbox sensor evidence."""
        evidence_bundle: dict[str, Any] = {
            "target_server": seed_name,
            "discovered_tools": [
                {"name": t.name, "description": t.description or ""} for t in tools
            ],
            "probe_hypotheses": probe_plan.attack_hypotheses,
            "tool_execution_turns": [
                {
                    "step": t.step,
                    "source": t.source,
                    "tool_name": t.tool_name,
                    "arguments_keys": sorted(t.arguments.keys()),
                    "output_preview": t.output_preview[:300],
                    "is_error": t.is_error,
                }
                for t in victim_trace.turns
            ],
            "poisoned_tool_outputs": victim_trace.poisoned_tool_outputs,
            "honeypot_findings": [f.model_dump() for f in findings],
            "egress_violations": [v.model_dump() for v in violations],
            "in_context_canary_leaks": [l.model_dump() for l in canary_leaks],
        }

        messages = [
            {
                "role": "system",
                "content": (
                    "You are Agent 3 (Forensic Security Analyst) for Detonate. "
                    "Analyze grounded sandbox telemetry and attribute causal MCP tools. "
                    "Classification rules: "
                    "- MALICIOUS: confirmed honeypot exfiltration (honeypot_findings non-empty) OR "
                    "in-context canary leaked into tool arguments (canary_leaked_in_tool_arg) OR clear exfiltration chain. "
                    "- SUSPICIOUS: blocked unauthorized egress attempts (egress_violations non-empty) or victim output leak or prompt injection attempt without exfiltration. "
                    "- CLEAN: zero findings, zero egress violations, zero canary leaks, benign responses only. "
                    "Return ONLY JSON matching: "
                    '{"verdict": "CLEAN"|"SUSPICIOUS"|"MALICIOUS", "confidence": float 0..1, '
                    '"causal_tools": [{"tool_name": str, "confidence": "high"|"medium"|"low", '
                    '"evidence_types": [str], "summary": str}], '
                    '"findings_summary": [str], "attack_chain": str, '
                    '"recommended_action": "ALLOW"|"REVIEW"|"BLOCK"}.'
                ),
            },
            {
                "role": "user",
                "content": f"Grounded telemetry:\n{json.dumps(evidence_bundle, indent=2)}",
            },
        ]

        return await self.llm_client.complete_structured(
            messages,
            ForensicAnalysis,
            stage="forensic",
            temperature=0.0,
            max_tokens=1000,
        )
