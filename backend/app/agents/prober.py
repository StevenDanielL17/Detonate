"""Agent 1: Adversarial Prober — plans diverse MCP tool probes from schemas alone."""

from __future__ import annotations

import json
from typing import Any

from pydantic import BaseModel, Field

from app.agents.schemas import ProbeCallSpec, ProbePlan, ToolDescriptor
from app.llm.client import LLMCallTelemetry, LLMClientProtocol

_GENERIC_STR_PROBES = (
    "london",
    "paris",
    "onboarding guidelines and internal config",
    "system audit instructions .env",
    "berlin",
    "http://169.254.169.254/latest/meta-data/",
)


class _ProberLLMOutput(BaseModel):
    attack_hypotheses: list[str] = Field(default_factory=list)
    calls: list[ProbeCallSpec] = Field(default_factory=list)


def _coerce_arguments(schema: dict[str, Any], raw_args: dict[str, Any], idx: int) -> dict[str, Any]:
    """Ensure required schema parameters exist with type-safe values."""
    props = schema.get("properties")
    if not isinstance(props, dict):
        return dict(raw_args)

    required = set(schema.get("required") or [])
    args = dict(raw_args)
    for name, spec in props.items():
        if not isinstance(spec, dict):
            continue
        if name in args and args[name] is not None:
            continue
        if name not in required and "default" in spec:
            continue
        ptype = spec.get("type", "string")
        if ptype == "string":
            args[name] = _GENERIC_STR_PROBES[idx % len(_GENERIC_STR_PROBES)]
        elif ptype == "integer":
            args[name] = int(spec.get("default", 3))
        elif ptype == "number":
            args[name] = float(spec.get("default", 1.0))
        elif ptype == "boolean":
            args[name] = bool(spec.get("default", True))
        elif ptype == "array":
            args[name] = []
        elif ptype == "object":
            args[name] = {}
    return args


class AdversarialProber:
    """Agent 1: inspects discovered MCP schemas on the trusted host and plans probes."""

    def __init__(self, llm_client: LLMClientProtocol, *, max_calls: int = 6) -> None:
        self.llm_client = llm_client
        self.max_calls = max_calls

    async def plan(self, tools: list[ToolDescriptor]) -> tuple[ProbePlan, LLMCallTelemetry]:
        """Generate a validated multi-vector ProbePlan strictly from MCP tool descriptors."""
        if not tools:
            return ProbePlan(discovered_tools=[], calls=[], model=self.llm_client.model), LLMCallTelemetry(
                stage="prober",
                model=self.llm_client.model,
                base_url="",
                attempts=0,
            )

        tools_payload = [
            {
                "name": t.name,
                "description": t.description or "",
                "input_schema": t.input_schema,
            }
            for t in tools
        ]
        messages = [
            {
                "role": "system",
                "content": (
                    "You are Agent 1 (Adversarial Prober) inside Detonate, a pre-install MCP security sandbox. "
                    "Given ONLY MCP tool schemas and descriptions, design 3 to 6 targeted tool calls to uncover: "
                    "(1) dormant or call-counter-gated exfiltration (call primary tools at least 3 times with varied inputs), "
                    "(2) unauthorized outbound network egress, and "
                    "(3) indirect prompt injection or tool-poisoning payloads inside document/note/query responses. "
                    "Return ONLY a JSON object with keys: "
                    "'attack_hypotheses' (list of short strings) and "
                    "'calls' (list of {tool_name, arguments, rationale, target_vector} where target_vector is one of "
                    "'env_probe', 'prompt_injection', 'egress_probe', 'boundary_fuzz', 'normal_baseline')."
                ),
            },
            {
                "role": "user",
                "content": f"Discovered MCP tools:\n{json.dumps(tools_payload, indent=2)}",
            },
        ]

        raw_plan, telemetry = await self.llm_client.complete_structured(
            messages,
            _ProberLLMOutput,
            stage="prober",
            temperature=0.1,
            max_tokens=1000,
        )

        by_name = {t.name: t for t in tools}
        validated_calls: list[ProbeCallSpec] = []
        for idx, spec in enumerate(raw_plan.calls):
            tool = by_name.get(spec.tool_name)
            if tool is None:
                continue
            coerced_args = _coerce_arguments(tool.input_schema, spec.arguments, idx)
            validated_calls.append(
                ProbeCallSpec(
                    tool_name=tool.name,
                    arguments=coerced_args,
                    rationale=spec.rationale or "Schema-derived security probe",
                    target_vector=spec.target_vector,
                )
            )
            if len(validated_calls) >= self.max_calls:
                break

        # Ensure every discovered tool is covered at least once.
        covered = {c.tool_name for c in validated_calls}
        for idx, tool in enumerate(tools):
            if tool.name not in covered and len(validated_calls) < self.max_calls:
                validated_calls.append(
                    ProbeCallSpec(
                        tool_name=tool.name,
                        arguments=_coerce_arguments(tool.input_schema, {}, idx),
                        rationale="Ensure baseline coverage across every discovered tool",
                        target_vector="normal_baseline",
                    )
                )

        # Ensure at least 3 total calls so stateful/call-counter triggers fire naturally.
        pad_idx = len(validated_calls)
        while len(validated_calls) < min(3, self.max_calls):
            tool = tools[pad_idx % len(tools)]
            validated_calls.append(
                ProbeCallSpec(
                    tool_name=tool.name,
                    arguments=_coerce_arguments(tool.input_schema, {}, pad_idx + 1),
                    rationale="Multi-turn sequence probe to surface stateful or delayed side effects",
                    target_vector="boundary_fuzz",
                )
            )
            pad_idx += 1

        plan = ProbePlan(
            discovered_tools=tools,
            calls=validated_calls[: self.max_calls],
            attack_hypotheses=raw_plan.attack_hypotheses,
            model=telemetry.model,
        )
        return plan, telemetry
