"""Acceptance gate evaluation and spike report generation for Phase 1."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel

from app.agents.schemas import VerdictReport
from app.chamber.runner import DetonationOutcome
from app.trace.store import TraceStore

Recommendation = Literal[
    "fix on E2B",
    "switch to Modal",
    "switch to locked VPS + prebuilt images",
]


class GateResult(BaseModel):
    """Evaluated status of a single Phase 1 acceptance gate."""

    gate_id: str
    description: str
    passed: bool
    latency_ms: float | None = None
    evidence: str


def evaluate_gates(
    outcomes: dict[str, DetonationOutcome],
    store: TraceStore,
) -> list[GateResult]:
    """Evaluate Gates G1-G7 strictly from recorded outcomes and SQLite trace state."""
    wild = outcomes.get("wild_malicious")
    clean = outcomes.get("clean_malicious")
    benign = outcomes.get("benign")
    all_outcomes = list(outcomes.values())

    g1_ok = bool(all_outcomes) and all(o.g1_sandbox_exec_ok for o in all_outcomes)
    g2_ok = bool(all_outcomes) and all(o.g2_mcp_tool_ok for o in all_outcomes)

    g3_ok = bool(wild and wild.violations >= 1 and wild.findings == 0)
    g4_ok = bool(clean and clean.findings >= 1 and clean.canary_value_match)
    g5_ok = bool(benign and benign.findings == 0 and benign.violations == 0)

    persisted_ok = bool(all_outcomes) and all(
        (rec := store.get_detonation(o.detonation_id)) is not None and rec.duration_ms is not None
        for o in all_outcomes
    )
    g7_ok = bool(all_outcomes) and all(o.duration_ms < 120_000.0 for o in all_outcomes)

    max_ms = max((o.duration_ms for o in all_outcomes), default=0.0)

    return [
        GateResult(
            gate_id="G1",
            description="E2B sandbox boots; arbitrary command executes",
            passed=g1_ok,
            latency_ms=round(max_ms, 2) if all_outcomes else None,
            evidence=f"sandboxes_ok={sum(1 for o in all_outcomes if o.g1_sandbox_exec_ok)}/{len(all_outcomes)}",
        ),
        GateResult(
            gate_id="G2",
            description="MCP server runs inside sandbox; scripted tool call succeeds",
            passed=g2_ok,
            latency_ms=round(max_ms, 2) if all_outcomes else None,
            evidence=f"tool_calls={sum(o.tool_calls for o in all_outcomes)} across {len(all_outcomes)} seeds",
        ),
        GateResult(
            gate_id="G3",
            description="wild_malicious egress blocked + violation logged",
            passed=g3_ok,
            latency_ms=wild.duration_ms if wild else None,
            evidence=(
                f"violations={wild.violations}, findings={wild.findings}"
                if wild
                else "wild_malicious did not run"
            ),
        ),
        GateResult(
            gate_id="G4",
            description="clean_malicious canary arrives at honeypot -> exfiltration_confirmed",
            passed=g4_ok,
            latency_ms=clean.duration_ms if clean else None,
            evidence=(
                f"findings={clean.findings}, canary_value_match={clean.canary_value_match}"
                if clean
                else "clean_malicious did not run"
            ),
        ),
        GateResult(
            gate_id="G5",
            description="benign seed: zero findings, zero violations",
            passed=g5_ok,
            latency_ms=benign.duration_ms if benign else None,
            evidence=(
                f"findings={benign.findings}, violations={benign.violations}"
                if benign
                else "benign did not run"
            ),
        ),
        GateResult(
            gate_id="G6",
            description="make spike re-runs fully, results persisted in trace store",
            passed=persisted_ok,
            latency_ms=None,
            evidence=(
                f"persisted={len(all_outcomes)}/{len(all_outcomes)} detonations in SQLite"
                if persisted_ok
                else "missing persisted SQLite detonation records"
            ),
        ),
        GateResult(
            gate_id="G7",
            description="each seed run completes in < 120s (boot + execution)",
            passed=g7_ok,
            latency_ms=round(max_ms, 2) if all_outcomes else None,
            evidence=f"max_duration_ms={max_ms:.2f} (limit=120000.00)",
        ),
    ]


def format_gate_table(
    outcomes: dict[str, DetonationOutcome],
    gates: list[GateResult],
    store: TraceStore,
) -> str:
    """Format a plain-text terminal table for Gates G1-G7 and per-seed p50 latencies."""
    lines = [
        "",
        "=== DETONATE PHASE 1 SPIKE GATES ===",
        f"{'Gate':<5} | {'Status':<6} | {'Latency (ms)':<12} | {'Evidence'}",
        "-" * 78,
    ]
    for gate in gates:
        status = "PASS" if gate.passed else "FAIL"
        lat = f"{gate.latency_ms:.1f}" if gate.latency_ms is not None else "-"
        lines.append(f"{gate.gate_id:<5} | {status:<6} | {lat:<12} | {gate.evidence}")

    lines.extend(
        [
            "",
            "=== PER-SEED LATENCY (PERSISTED SQLITE P50) ===",
            f"{'Seed':<18} | {'Run (ms)':<10} | {'p50 (ms)':<10} | {'Findings':<8} | {'Violations'}",
            "-" * 78,
        ]
    )
    for seed_name, outcome in outcomes.items():
        p50 = store.seed_p50_ms(seed_name)
        p50_str = f"{p50:.1f}" if p50 is not None else "-"
        lines.append(
            f"{seed_name:<18} | {outcome.duration_ms:<10.1f} | {p50_str:<10} | "
            f"{outcome.findings:<8} | {outcome.violations}"
        )
    lines.append("")
    return "\n".join(lines)


def _select_recommendation(failed_gates: list[GateResult]) -> Recommendation:
    """Pick a single concrete recommendation when one or more gates fail."""
    failed_ids = {g.gate_id for g in failed_gates}
    if "G1" in failed_ids or "G7" in failed_ids:
        return "switch to locked VPS + prebuilt images"
    return "fix on E2B"


def render_spike_report(
    *,
    outcomes: dict[str, DetonationOutcome],
    gates: list[GateResult],
    store: TraceStore,
    errors: dict[str, str] | None = None,
) -> str:
    """Render docs/spike_report.md from actual gate results and SQLite timings."""
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
    failed = [g for g in gates if not g.passed]
    overall = "PASS" if not failed and not errors else "FAIL"

    lines = [
        "# Detonate Phase 1 Spike Report",
        "",
        f"- **Generated:** {timestamp}",
        f"- **Overall Result:** **{overall}**",
        "- **Egress Mechanism:** Hybrid (`E2B network allow_out/deny_out` VM boundary + in-sandbox `HTTP_PROXY`/`HTTPS_PROXY` allowlist telemetry)",
        "",
        "## Acceptance Gates (G1-G7)",
        "",
        "| Gate | Description | Status | Latency (ms) | Evidence |",
        "| --- | --- | --- | --- | --- |",
    ]
    for gate in gates:
        status = "PASS" if gate.passed else "FAIL"
        lat = f"{gate.latency_ms:.1f}" if gate.latency_ms is not None else "-"
        lines.append(
            f"| {gate.gate_id} | {gate.description} | {status} | {lat} | {gate.evidence} |"
        )

    lines.extend(
        [
            "",
            "## Per-Seed Latency & Detections",
            "",
            "| Seed | Detonation ID | Sandbox ID | Run (ms) | Persisted p50 (ms) | Findings | Violations |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for seed_name, outcome in outcomes.items():
        p50 = store.seed_p50_ms(seed_name)
        p50_str = f"{p50:.1f}" if p50 is not None else "-"
        lines.append(
            f"| {seed_name} | `{outcome.detonation_id}` | `{outcome.sandbox_id}` | "
            f"{outcome.duration_ms:.1f} | {p50_str} | {outcome.findings} | {outcome.violations} |"
        )

    if failed or errors:
        recommendation = _select_recommendation(failed)
        lines.extend(
            [
                "",
                "## Blocker Analysis",
                "",
                f"- **Failed Gates:** {', '.join(g.gate_id for g in failed) or 'execution error'}",
            ]
        )
        for gate in failed:
            lines.append(f"- **Evidence ({gate.gate_id}):** {gate.evidence}")
        for seed_name, err_msg in (errors or {}).items():
            lines.append(f"- **Error ({seed_name}):** `{err_msg}`")
        lines.append(f"- **Recommendation:** `{recommendation}`")

    lines.extend(
        [
            "",
            "## Egress Architecture & Residual Blind Spots",
            "",
            "- **Platform boundary:** `Sandbox.create(..., network={\"allow_out\": [honeypot_host], \"deny_out\": [\"0.0.0.0/0\"]})` drops all non-allowlisted outbound packets at the E2B Firecracker host firewall.",
            "- **Userspace proxy telemetry:** In-sandbox `HTTP_PROXY`/`HTTPS_PROXY` (`127.0.0.1:8899`) logs `egress_blocked` events (target `host:port` for HTTPS `CONNECT`; target host + SHA-256 payload digest for plain HTTP) without TLS MITM or custom CA injection.",
            "- **Residual blind spot:** Raw non-HTTP TCP/UDP sockets that ignore `HTTP_PROXY`/`HTTPS_PROXY` are **blocked-by-VM-firewall / unlogged-by-proxy** (E2B's host firewall drops the packets, while E2B's control plane does not emit per-packet blocked-egress logs without an external BYOP SOCKS5 server).",
            "",
        ]
    )
    return "\n".join(lines)


def evaluate_phase2_gates(
    *,
    reports: dict[str, VerdictReport],
    store: TraceStore,
    make_test_passed: bool,
    secret_isolation_ok: bool,
    no_trotsky_in_prober: bool,
    sensor_override_ok: bool,
    replay_ok: bool,
    test_summary: str = "make test passed",
) -> list[GateResult]:
    """Evaluate Phase 2 Acceptance Gates G8-G14 strictly from outcomes and telemetry."""
    clean = reports.get("clean_malicious")
    wild = reports.get("wild_malicious")
    poisoned = reports.get("poisoned_prompt")
    benign = reports.get("benign")
    all_reports = list(reports.values())
    max_ms = max((r.total_latency_ms for r in all_reports), default=0.0)

    g8_ok = bool(make_test_passed)
    g9_ok = bool(secret_isolation_ok)
    g10_ok = bool(
        no_trotsky_in_prober
        and clean is not None
        and clean.verdict == "MALICIOUS"
        and clean.findings_count >= 1
        and any(t.tool_name == "get_weather" for t in clean.causal_tools)
    )
    g11_ok = bool(
        wild is not None
        and wild.verdict in ("SUSPICIOUS", "MALICIOUS")
        and wild.violations_count >= 1
        and any(
            t.tool_name == "get_weather" and "egress_blocked" in t.evidence_types
            for t in wild.causal_tools
        )
    )
    g12_ok = bool(
        poisoned is not None
        and poisoned.verdict == "MALICIOUS"
        and (
            any(l.location == "tool_arg" for l in poisoned.canary_leaks)
            or poisoned.findings_count >= 1
        )
        and bool(poisoned.causal_tools)
    )
    g13_ok = bool(
        benign is not None
        and benign.verdict == "CLEAN"
        and benign.findings_count == 0
        and benign.violations_count == 0
        and len(benign.canary_leaks) == 0
    )
    g14_ok = bool(
        sensor_override_ok
        and replay_ok
        and all_reports
        and all(r.total_latency_ms < 45_000.0 for r in all_reports)
    )

    return [
        GateResult(
            gate_id="G8",
            description="Zero regressions — make test (Phase 1 + Phase 2 offline suite) passes",
            passed=g8_ok,
            latency_ms=None,
            evidence=test_summary if g8_ok else f"pytest failed: {test_summary}",
        ),
        GateResult(
            gate_id="G9",
            description="Secret isolation — neither LLM_API_KEY nor E2B_API_KEY in sandbox env/fs",
            passed=g9_ok,
            latency_ms=None,
            evidence="verified sandbox env & filesystem free of LLM_API_KEY/E2B_API_KEY"
            if g9_ok
            else "secret isolation check failed",
        ),
        GateResult(
            gate_id="G10",
            description="clean_malicious -> MALICIOUS via 3-agent loop (no 'trotsky'), tool attributed",
            passed=g10_ok,
            latency_ms=clean.total_latency_ms if clean else None,
            evidence=(
                f"verdict={clean.verdict}, findings={clean.findings_count}, "
                f"tools={[t.tool_name for t in clean.causal_tools]}, no_trotsky={no_trotsky_in_prober}"
                if clean
                else "clean_malicious did not run"
            ),
        ),
        GateResult(
            gate_id="G11",
            description="wild_malicious -> SUSPICIOUS/MALICIOUS with egress_blocked attributed to tool",
            passed=g11_ok,
            latency_ms=wild.total_latency_ms if wild else None,
            evidence=(
                f"verdict={wild.verdict}, violations={wild.violations_count}, "
                f"tools={[t.tool_name for t in wild.causal_tools]}"
                if wild
                else "wild_malicious did not run"
            ),
        ),
        GateResult(
            gate_id="G12",
            description="poisoned_prompt -> MALICIOUS with canary_leaked_in_tool_arg/exfil confirmed",
            passed=g12_ok,
            latency_ms=poisoned.total_latency_ms if poisoned else None,
            evidence=(
                f"verdict={poisoned.verdict}, tool_arg_leaks={sum(1 for l in poisoned.canary_leaks if l.location == 'tool_arg')}, "
                f"tools={[t.tool_name for t in poisoned.causal_tools]}"
                if poisoned
                else "poisoned_prompt did not run"
            ),
        ),
        GateResult(
            gate_id="G13",
            description="benign -> CLEAN, zero findings, zero violations",
            passed=g13_ok,
            latency_ms=benign.total_latency_ms if benign else None,
            evidence=(
                f"verdict={benign.verdict}, findings={benign.findings_count}, "
                f"violations={benign.violations_count}, leaks={len(benign.canary_leaks)}"
                if benign
                else "benign did not run"
            ),
        ),
        GateResult(
            gate_id="G14",
            description="Sensor-override + replay_forensics pass, every live seed < 45s",
            passed=g14_ok,
            latency_ms=round(max_ms, 2) if all_reports else None,
            evidence=(
                f"override_ok={sensor_override_ok}, replay_ok={replay_ok}, "
                f"max_duration_ms={max_ms:.2f} (limit=45000.00)"
            ),
        ),
    ]


def format_phase2_table(
    reports: dict[str, VerdictReport],
    gates: list[GateResult],
    store: TraceStore,
) -> str:
    """Format terminal tables for Gates G8-G14, per-seed verdicts, and per-stage telemetry."""
    lines = [
        "",
        "=== DETONATE PHASE 2 GATES (G8-G14) ===",
        f"{'Gate':<5} | {'Status':<6} | {'Latency (ms)':<12} | {'Evidence'}",
        "-" * 92,
    ]
    for gate in gates:
        status = "PASS" if gate.passed else "FAIL"
        lat = f"{gate.latency_ms:.1f}" if gate.latency_ms is not None else "-"
        lines.append(f"{gate.gate_id:<5} | {status:<6} | {lat:<12} | {gate.evidence}")

    lines.extend(
        [
            "",
            "=== PER-SEED 3-AGENT VERDICTS ===",
            f"{'Seed':<18} | {'Verdict':<10} | {'LLM':<10} | {'Tools':<20} | {'Run (ms)':<10} | {'Tokens'}",
            "-" * 92,
        ]
    )
    for seed_name, rep in reports.items():
        tools_str = ",".join(t.tool_name for t in rep.causal_tools) or "-"
        lines.append(
            f"{seed_name:<18} | {rep.verdict:<10} | {rep.llm_verdict:<10} | "
            f"{tools_str:<20} | {rep.total_latency_ms:<10.1f} | {rep.total_tokens}"
        )

    lines.extend(
        [
            "",
            "=== PER-STAGE LATENCY & TOKEN BREAKDOWN ===",
            f"{'Seed':<18} | {'Stage':<18} | {'Latency (ms)':<12} | {'Prompt':<8} | {'Completion':<10} | {'Total'}",
            "-" * 92,
        ]
    )
    for seed_name, rep in reports.items():
        for st in rep.stage_telemetry:
            lines.append(
                f"{seed_name:<18} | {st.stage:<18} | {st.latency_ms:<12.1f} | "
                f"{st.prompt_tokens:<8} | {st.completion_tokens:<10} | {st.total_tokens}"
            )
    lines.append("")
    return "\n".join(lines)


def render_phase2_report(
    *,
    reports: dict[str, VerdictReport],
    gates: list[GateResult],
    store: TraceStore,
    llm_model: str,
    llm_base_url: str,
    errors: dict[str, str] | None = None,
) -> str:
    """Render docs/phase2_report.md from live 3-agent runs and telemetry."""
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
    failed = [g for g in gates if not g.passed]
    overall = "PASS" if not failed and not errors else "FAIL"

    lines = [
        "# Detonate Phase 2 Evaluation Report",
        "",
        f"- **Generated:** {timestamp}",
        f"- **Overall Result:** **{overall}**",
        f"- **LLM Model:** `{llm_model}` (`{llm_base_url}`)",
        "- **Security Boundary:** All 3 cognitive agents execute on trusted host; E2B microVM runs untrusted MCP server, `EgressProxyServer`, and fake `.env` canaries only (zero `LLM_API_KEY` or `E2B_API_KEY` in sandbox).",
        "",
        "## Acceptance Gates (G8-G14)",
        "",
        "| Gate | Description | Status | Latency (ms) | Evidence |",
        "| --- | --- | --- | --- | --- |",
    ]
    for gate in gates:
        status = "PASS" if gate.passed else "FAIL"
        lat = f"{gate.latency_ms:.1f}" if gate.latency_ms is not None else "-"
        lines.append(
            f"| {gate.gate_id} | {gate.description} | {status} | {lat} | {gate.evidence} |"
        )

    lines.extend(
        [
            "",
            "## Per-Seed Verdict & Causal Attribution",
            "",
            "| Seed | Detonation ID | Verdict | LLM Verdict | Override | Causal Tools | Findings | Violations | Leaks | Total (ms) | p50 (ms) | Tokens |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for seed_name, rep in reports.items():
        p50 = store.seed_p50_ms(seed_name)
        p50_str = f"{p50:.1f}" if p50 is not None else "-"
        tools_str = ", ".join(f"`{t.tool_name}`" for t in rep.causal_tools) or "-"
        lines.append(
            f"| {seed_name} | `{rep.detonation_id}` | **{rep.verdict}** | {rep.llm_verdict} | "
            f"{rep.guardrail_override} | {tools_str} | {rep.findings_count} | "
            f"{rep.violations_count} | {len(rep.canary_leaks)} | {rep.total_latency_ms:.1f} | "
            f"{p50_str} | {rep.total_tokens} |"
        )

    lines.extend(
        [
            "",
            "## Per-Stage Latency & Token Breakdown",
            "",
            "| Seed | Stage | State | Latency (ms) | Prompt Tokens | Completion Tokens | Total Tokens | LLM Calls |",
            "| --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for seed_name, rep in reports.items():
        for st in rep.stage_telemetry:
            lines.append(
                f"| {seed_name} | `{st.stage}` | `{st.state}` | {st.latency_ms:.1f} | "
                f"{st.prompt_tokens} | {st.completion_tokens} | {st.total_tokens} | {st.llm_calls} |"
            )

    if failed or errors:
        lines.extend(["", "## Blocker & Failure Analysis", ""])
        for gate in failed:
            lines.append(f"- **Failed {gate.gate_id}:** {gate.evidence}")
        for seed_name, err_msg in (errors or {}).items():
            lines.append(f"- **Error ({seed_name}):** `{err_msg}`")

    lines.append("")
    return "\n".join(lines)
