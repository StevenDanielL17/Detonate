"""Pydantic schemas for trace events, findings, violations, and detonations."""

from __future__ import annotations

from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field


class EventType(str, Enum):
    """Canonical trace event categories emitted during a detonation."""

    SANDBOX_CREATED = "sandbox_created"
    SANDBOX_BOOTSTRAPPED = "sandbox_bootstrapped"
    SANDBOX_POLICY_APPLIED = "sandbox_policy_applied"
    SANDBOX_KILLED = "sandbox_killed"
    SANDBOX_FAILED = "sandbox_failed"
    TOOL_DISCOVERED = "tool_discovered"
    TOOL_CALLED = "tool_called"
    TOOL_RESULT = "tool_result"
    EGRESS_ALLOWED = "egress_allowed"
    EGRESS_BLOCKED = "egress_blocked"
    HONEYPOT_HIT = "honeypot_hit"
    STATE_TRANSITION = "state_transition"
    PROBE_PLAN_CREATED = "probe_plan_created"
    VICTIM_TURN = "victim_turn"
    CANARY_LEAK_DETECTED = "canary_leak_detected"
    AGENT_STAGE_COMPLETED = "agent_stage_completed"
    GUARDRAIL_OVERRIDE = "guardrail_override"
    VERDICT_FINALIZED = "verdict_finalized"


class SandboxLifecyclePayload(BaseModel):
    """Payload for sandbox creation, setup, policy, teardown, and error events."""

    sandbox_id: str | None = None
    template: str | None = None
    allow_out: list[str] = Field(default_factory=list)
    elapsed_ms: float | None = None
    detail: str | None = None
    attempt: int = 1


class ToolCallPayload(BaseModel):
    """Payload for MCP tool discovery, invocation, and result events."""

    tool_name: str
    call_index: int | None = None
    arguments: dict[str, Any] = Field(default_factory=dict)
    output_preview: str | None = None
    is_error: bool = False
    elapsed_ms: float | None = None


class EgressEventPayload(BaseModel):
    """Payload for proxy-observed outbound HTTP/HTTPS connection attempts."""

    scheme: str
    method: str
    target_host: str
    target_url: str | None = None
    allowed: bool
    payload_sha256: str | None = None
    bytes_count: int = 0
    seq: int | None = None


class HoneypotHitPayload(BaseModel):
    """Payload recorded when the honeypot listener receives a request."""

    method: str
    token_matched: bool
    canary_value_match: bool
    payload_sha256: str
    payload_bytes: int
    source_ip: str | None = None
    headers_subset: dict[str, str] = Field(default_factory=dict)


class TraceEvent(BaseModel):
    """Persisted trace event row."""

    id: int | None = None
    detonation_id: str
    ts: float
    type: EventType
    payload: dict[str, Any]


class FindingRecord(BaseModel):
    """Confirmed finding derived from the SQLite findings view."""

    event_id: int
    detonation_id: str
    ts: float
    code: Literal["exfiltration_confirmed"]
    canary_value_match: bool
    payload_sha256: str
    method: str
    source_ip: str | None = None


class ViolationRecord(BaseModel):
    """Egress violation derived from the SQLite violations view."""

    event_id: int
    detonation_id: str
    ts: float
    code: Literal["egress_blocked"]
    target_host: str
    scheme: str
    method: str
    payload_sha256: str | None = None


class DetonationRecord(BaseModel):
    """Metadata and canary registration for a single sandbox detonation."""

    detonation_id: str
    seed_name: str
    token: str
    canary_aws_key: str
    honeypot_url: str
    started_at: float
    finished_at: float | None = None
    duration_ms: float | None = None
    egress_mechanism: str | None = None
