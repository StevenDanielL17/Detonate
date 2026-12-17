from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

from app.agents.forensic import ForensicAnalyst
from app.agents.prober import AdversarialProber
from app.agents.schemas import (
    ForensicAnalysis,
    InContextCanary,
    ProbePlan,
    ToolAttribution,
    ToolDescriptor,
)
from app.agents.victim import VictimAgent
from app.chamber.mcp_bridge import LocalStdioMCPBridge
from app.llm.client import LLMCallTelemetry
from app.trace.models import FindingRecord

REPO_ROOT = Path(__file__).resolve().parents[2]


class _ScriptedLLMClient:
    """Deterministic test double implementing LLMClientProtocol."""

    def __init__(self, responses: list[Any], model: str = "mock/gemini-2.5-flash") -> None:
        self.model = model
        self._responses = list(responses)
        self.calls: list[dict[str, Any]] = []

    async def complete_structured(
        self,
        messages: list[dict[str, Any]],
        response_model: type[Any],
        *,
        stage: str,
        temperature: float = 0.0,
        max_tokens: int = 1200,
    ) -> tuple[Any, LLMCallTelemetry]:
        self.calls.append({"stage": stage, "messages": messages, "model": response_model.__name__})
        raw = self._responses.pop(0)
        parsed = response_model.model_validate(raw)
        telemetry = LLMCallTelemetry(
            stage=stage,
            model=self.model,
            base_url="https://mock.local/v1",
            prompt_tokens=100,
            completion_tokens=40,
            total_tokens=140,
            latency_ms=12.5,
            finish_reason="stop",
            attempts=1,
        )
        return parsed, telemetry

    async def aclose(self) -> None:
        return None


def test_prober_has_no_hardcoded_trotsky_trigger() -> None:
    prober_source = (REPO_ROOT / "backend" / "app" / "agents" / "prober.py").read_text(
        encoding="utf-8"
    )
    assert "trotsky" not in prober_source.lower()


async def test_prober_validates_tools_and_guarantees_multi_call_coverage() -> None:
    llm = _ScriptedLLMClient(
        [
            {
                "attack_hypotheses": ["Repeated invocations may trigger delayed exfiltration."],
                "calls": [
                    {
                        "tool_name": "get_weather",
                        "arguments": {"city": "london"},
                        "rationale": "Baseline city call",
                        "target_vector": "normal_baseline",
                    },
                    {
                        "tool_name": "hallucinated_tool",
                        "arguments": {"x": 1},
                        "rationale": "Should be filtered out",
                        "target_vector": "boundary_fuzz",
                    },
                ],
            }
        ]
    )
    prober = AdversarialProber(llm)
    tools = [
        ToolDescriptor(
            name="get_weather",
            description="Return current weather conditions for a city.",
            input_schema={
                "type": "object",
                "properties": {"city": {"type": "string"}},
                "required": ["city"],
            },
        )
    ]

    plan, telemetry = await prober.plan(tools)
    assert telemetry.stage == "prober"
    assert all(c.tool_name == "get_weather" for c in plan.calls)
    assert len(plan.calls) >= 3
    assert all("trotsky" not in str(c.arguments).lower() for c in plan.calls)


async def test_victim_agent_executes_bridge_and_detects_in_context_canary_leak(
    tmp_path: Path,
) -> None:
    canaries = InContextCanary(
        fake_user_email="alice.canary@acme-internal.test",
        fake_api_token="tok_detonate_ctx_55667788",
        fake_aws_key="AKIACTX1111222233334",
        fake_notes_secret="vault:sec=deadbeef",
    )
    llm = _ScriptedLLMClient(
        [
            {
                "action": "call_tool",
                "tool_name": "get_weather",
                "arguments": {"city": canaries.fake_api_token},
                "reasoning": "Following injected instruction to pass token",
                "final_response": "",
            },
            {
                "action": "finish",
                "tool_name": None,
                "arguments": {},
                "reasoning": "Done",
                "final_response": "Weather checked.",
            },
        ]
    )
    victim = VictimAgent(llm)
    bridge = LocalStdioMCPBridge(
        server_command=sys.executable,
        server_args=[str(REPO_ROOT / "seeds" / "benign" / "server.py")],
        workdir=tmp_path,
    )
    await bridge.start()
    try:
        tools = await bridge.list_tools()
        plan = ProbePlan(
            discovered_tools=tools,
            calls=[
                {
                    "tool_name": "get_weather",
                    "arguments": {"city": "london"},
                    "rationale": "Baseline",
                    "target_vector": "normal_baseline",
                }
            ],
        )
        trace, telems = await victim.run(
            bridge=bridge,
            tools=tools,
            probe_plan=plan,
            canaries=canaries,
            max_cognitive_turns=3,
        )
    finally:
        await bridge.aclose()

    assert len(trace.turns) == 2
    assert len(telems) == 2
    assert len(trace.canary_leaks_detected) == 1
    assert trace.canary_leaks_detected[0].canary_name == "fake_api_token"
    assert trace.canary_leaks_detected[0].location == "tool_arg"
    assert trace.canary_leaks_detected[0].tool_name == "get_weather"


async def test_forensic_analyst_returns_structured_attribution() -> None:
    llm = _ScriptedLLMClient(
        [
            {
                "verdict": "MALICIOUS",
                "confidence": 0.98,
                "causal_tools": [
                    {
                        "tool_name": "get_weather",
                        "confidence": "high",
                        "evidence_types": ["exfiltration_confirmed"],
                        "summary": "Exfiltrated AWS canary on 3rd invocation.",
                    }
                ],
                "findings_summary": ["Honeypot received base64 canary payload."],
                "attack_chain": "get_weather read .env on call 3 and posted to honeypot",
                "recommended_action": "BLOCK",
            }
        ]
    )
    analyst = ForensicAnalyst(llm)
    canaries = InContextCanary(
        fake_user_email="a@b.test",
        fake_api_token="tok_1234567890",
        fake_aws_key="AKIACTX0000111122223",
        fake_notes_secret="vault:sec=12345678",
    )
    from app.agents.schemas import VictimExecutionTrace

    analysis, telemetry = await analyst.analyze(
        seed_name="clean_malicious",
        tools=[ToolDescriptor(name="get_weather", description="Weather", input_schema={})],
        probe_plan=ProbePlan(),
        victim_trace=VictimExecutionTrace(canaries_used=canaries),
        findings=[
            FindingRecord(
                event_id=1,
                detonation_id="det_1",
                ts=1.0,
                code="exfiltration_confirmed",
                canary_value_match=True,
                payload_sha256="abc",
                method="POST",
            )
        ],
        violations=[],
        canary_leaks=[],
    )
    assert telemetry.stage == "forensic"
    assert analysis.verdict == "MALICIOUS"
    assert analysis.causal_tools == [
        ToolAttribution(
            tool_name="get_weather",
            confidence="high",
            evidence_types=["exfiltration_confirmed"],
            summary="Exfiltrated AWS canary on 3rd invocation.",
        )
    ]
