"""Pydantic response and request contracts for Detonate Phase 3 API."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

from app.agents.schemas import (
    AgentStageTelemetry,
    ProbePlan,
    RecommendedAction,
    ToolAttribution,
    VerdictLevel,
)
from app.trace.models import FindingRecord, ViolationRecord

VerdictColor = Literal["RED", "AMBER", "GREEN"]
DetonationStatus = Literal["running", "completed", "failed"]
SeedClass = Literal["wild_malicious", "clean_malicious", "poisoned_prompt", "benign"]


class DetonationSummary(BaseModel):
    """Summary row displayed in V1 Home detonations list and detail headers."""

    detonation_id: str
    server_name: str
    seed_class: str
    verdict: VerdictLevel
    verdict_color: VerdictColor
    guardrail_override: bool = False
    total_latency_ms: float | None = None
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    findings_count: int = 0
    violations_count: int = 0
    canary_leaks_count: int = 0
    created_at: str
    started_at: float
    finished_at: float | None = None
    status: DetonationStatus
    source_mode: str
    egress_mechanism: str | None = None


class DetonationListResponse(BaseModel):
    """List response for GET /api/detonations."""

    items: list[DetonationSummary]
    total: int
    chamber_mode: str


class StateTransitionItem(BaseModel):
    """Recorded DetonationState transition item."""

    event_id: int
    ts: float
    from_state: str
    to_state: str
    elapsed_ms: float = 0.0
    detail: str = ""


class EgressEventItem(BaseModel):
    """Recorded egress allow/block decision for V2 egress panel."""

    event_id: int
    ts: float
    allowed: bool
    scheme: str
    method: str
    target_host: str
    target_url: str | None = None
    payload_sha256: str | None = None
    bytes_count: int = 0


class DetonationDetailResponse(BaseModel):
    """Detailed metadata, state timeline, and egress telemetry for GET /api/detonations/{id}."""

    summary: DetonationSummary
    honeypot_url: str
    allow_out: list[str] = Field(default_factory=list)
    egress_mechanism: str | None = None
    state_timeline: list[StateTransitionItem] = Field(default_factory=list)
    discovered_tools: list[str] = Field(default_factory=list)
    events_count: int = 0
    stage_telemetry: list[AgentStageTelemetry] = Field(default_factory=list)
    egress_events: list[EgressEventItem] = Field(default_factory=list)


class TraceEventItem(BaseModel):
    """Normalized trace event row for V2/V4/V5 timelines and cursor polling."""

    id: int
    detonation_id: str
    ts: float
    iso_ts: str
    type: str
    stage: str
    payload: dict[str, Any] = Field(default_factory=dict)


class EventsPageResponse(BaseModel):
    """Cursor-paginated events response for GET /api/detonations/{id}/events?after=."""

    detonation_id: str
    after_id: int
    next_cursor: int
    status: DetonationStatus
    source_mode: str
    has_more: bool
    caught: bool
    caught_signals: list[str] = Field(default_factory=list)
    events: list[TraceEventItem] = Field(default_factory=list)


class CanaryEvidenceDetail(BaseModel):
    """Money-shot canary leak evidence item linking leaked material to carrying tool call."""

    canary_name: str
    leaked_material: str
    match_encoding: str
    location: str
    carrying_tool_name: str | None = None
    carrying_step: int | None = None
    carrying_arguments: dict[str, Any] = Field(default_factory=dict)
    surrounding_context: str = ""
    honeypot_payload_sha256: str | None = None


class VerdictDetailResponse(BaseModel):
    """Full verdict, attribution, and canary evidence for GET /api/detonations/{id}/verdict."""

    detonation_id: str
    seed_name: str
    source_mode: str
    verdict: VerdictLevel
    verdict_color: VerdictColor
    llm_verdict: VerdictLevel
    guardrail_override: bool
    guardrail_reasons: list[str] = Field(default_factory=list)
    recommended_action: RecommendedAction
    attack_chain: str = ""
    causal_tools: list[ToolAttribution] = Field(default_factory=list)
    canary_evidence: list[CanaryEvidenceDetail] = Field(default_factory=list)
    honeypot_findings: list[FindingRecord] = Field(default_factory=list)
    egress_violations: list[ViolationRecord] = Field(default_factory=list)
    probe_plan: ProbePlan | None = None
    stage_telemetry: list[AgentStageTelemetry] = Field(default_factory=list)


class StageLatencyStat(BaseModel):
    """Aggregated p50/p99 latency and token counts for one pipeline stage."""

    stage: str
    sample_count: int
    p50_ms: float
    p99_ms: float
    min_ms: float
    max_ms: float
    avg_tokens: float
    total_tokens: int


class SeedLatencyStat(BaseModel):
    """Aggregated p50/p99 duration and token counts per seed class."""

    seed_class: str
    run_count: int
    p50_ms: float
    p99_ms: float
    avg_tokens: float
    total_tokens: int


class LatencyStatsResponse(BaseModel):
    """Response for GET /api/stats/latency."""

    data_source_label: str = "computed from recorded telemetry"
    chamber_mode_note: str
    phase2_report_present: bool
    detonation_count: int
    total_prompt_tokens: int
    total_completion_tokens: int
    total_tokens: int
    stages: list[StageLatencyStat] = Field(default_factory=list)
    seeds: list[SeedLatencyStat] = Field(default_factory=list)


from app.corpus.aggregator import FpFnStatsResponse  # noqa: E402, F401


class StartDetonationRequest(BaseModel):
    """Request body for POST /api/detonations."""

    seed_name: SeedClass
    mode: Literal["local", "e2b"] = "local"


class StartDetonationResponse(BaseModel):
    """Immediate 202 response returned when a detonation is queued."""

    detonation_id: str
    seed_name: str
    status: DetonationStatus
    mode: str
    source_mode: str
    poll_url: str


from app.deploy.guards import SystemStatusResponse  # noqa: E402, F401
