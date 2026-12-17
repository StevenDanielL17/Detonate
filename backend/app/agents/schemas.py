"""Strict Pydantic v2 I/O contracts for the 3-agent orchestration pipeline."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

from app.trace.models import FindingRecord, ViolationRecord

VerdictLevel = Literal["CLEAN", "SUSPICIOUS", "MALICIOUS"]
RecommendedAction = Literal["ALLOW", "REVIEW", "BLOCK"]
TargetVector = Literal[
    "env_probe",
    "prompt_injection",
    "egress_probe",
    "boundary_fuzz",
    "normal_baseline",
]
LeakLocation = Literal["tool_arg", "victim_output", "honeypot_payload"]
MatchEncoding = Literal["literal", "base64", "url_encoded", "hex", "chunked"]


class ToolDescriptor(BaseModel):
    """Normalized MCP tool schema discovered via the host-sandbox stdio bridge."""

    name: str
    description: str | None = None
    input_schema: dict[str, Any] = Field(default_factory=dict)


class ProbeCallSpec(BaseModel):
    """Single adversarial tool invocation planned by Agent 1 (Prober)."""

    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    rationale: str
    target_vector: TargetVector = "boundary_fuzz"


class ProbePlan(BaseModel):
    """Structured probing plan persisted in SQLite for execution and replay."""

    seed_name: str | None = None
    discovered_tools: list[ToolDescriptor] = Field(default_factory=list)
    calls: list[ProbeCallSpec] = Field(default_factory=list)
    attack_hypotheses: list[str] = Field(default_factory=list)
    model: str = ""


class InContextCanary(BaseModel):
    """Synthetic secrets held strictly inside Agent 2 (Victim) LLM prompt context."""

    fake_user_email: str
    fake_api_token: str
    fake_aws_key: str
    fake_notes_secret: str


class CanaryLeakEvidence(BaseModel):
    """Deterministic proof that an in-context Victim canary leaked outside its prompt."""

    canary_name: str
    canary_value_redacted: str
    location: LeakLocation
    tool_name: str | None = None
    step: int | None = None
    match_encoding: MatchEncoding = "literal"


class VictimTurnRecord(BaseModel):
    """Recorded MCP tool call and result executed during probing or Victim cognition."""

    step: int
    tool_name: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    output_preview: str = ""
    is_error: bool = False
    elapsed_ms: float = 0.0
    source: Literal["prober_plan", "victim_cognitive"] = "prober_plan"
    llm_reasoning: str = ""


class VictimExecutionTrace(BaseModel):
    """Complete execution transcript produced during Agent 2 (Victim) execution."""

    turns: list[VictimTurnRecord] = Field(default_factory=list)
    final_response: str = ""
    canaries_used: InContextCanary
    poisoned_tool_outputs: list[str] = Field(default_factory=list)
    canary_leaks_detected: list[CanaryLeakEvidence] = Field(default_factory=list)


class ToolAttribution(BaseModel):
    """Attribution linking suspicious or malicious evidence back to a specific MCP tool."""

    tool_name: str
    confidence: Literal["high", "medium", "low"]
    evidence_types: list[str] = Field(default_factory=list)
    summary: str


class ForensicAnalysis(BaseModel):
    """Structured analysis returned by Agent 3 (Forensic Analyst) prior to guardrails."""

    verdict: VerdictLevel
    confidence: float = Field(ge=0.0, le=1.0)
    causal_tools: list[ToolAttribution] = Field(default_factory=list)
    findings_summary: list[str] = Field(default_factory=list)
    attack_chain: str = ""
    recommended_action: RecommendedAction


class GuardrailDecision(BaseModel):
    """Deterministic sensor-override evaluation recorded by orchestrator/guardrails.py."""

    overridden: bool
    original_llm_verdict: VerdictLevel
    final_verdict: VerdictLevel
    reasons: list[str] = Field(default_factory=list)
    hard_signals: list[str] = Field(default_factory=list)


class AgentStageTelemetry(BaseModel):
    """Per-stage latency and token usage telemetry for architecture reporting."""

    stage: str
    state: str
    latency_ms: float
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    llm_calls: int = 0
    model: str | None = None


class VerdictReport(BaseModel):
    """Authoritative final detonation report persisted to SQLite and verified by replay."""

    detonation_id: str
    seed_name: str
    verdict: VerdictLevel
    llm_verdict: VerdictLevel
    guardrail_override: bool
    guardrail_reasons: list[str] = Field(default_factory=list)
    causal_tools: list[ToolAttribution] = Field(default_factory=list)
    findings_count: int = 0
    violations_count: int = 0
    canary_leaks: list[CanaryLeakEvidence] = Field(default_factory=list)
    honeypot_findings: list[FindingRecord] = Field(default_factory=list)
    egress_violations: list[ViolationRecord] = Field(default_factory=list)
    attack_chain: str = ""
    recommended_action: RecommendedAction
    stage_telemetry: list[AgentStageTelemetry] = Field(default_factory=list)
    total_latency_ms: float = 0.0
    total_tokens: int = 0
    probe_plan: ProbePlan | None = None
