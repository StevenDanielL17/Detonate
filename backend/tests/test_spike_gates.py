from __future__ import annotations

from pathlib import Path

from app.chamber.gates import evaluate_gates, render_spike_report
from app.chamber.runner import DetonationOutcome
from app.trace.store import TraceStore


def _make_outcome(
    seed_name: str,
    *,
    g1: bool = True,
    g2: bool = True,
    findings: int = 0,
    violations: int = 0,
    canary_match: bool = False,
    duration_ms: float = 1500.0,
) -> DetonationOutcome:
    return DetonationOutcome(
        detonation_id=f"det_{seed_name}",
        seed_name=seed_name,
        sandbox_id=f"sbx_{seed_name}",
        template="detonate-mcp-py312",
        egress_mechanism="hybrid:e2b_network_policy+userspace_http_proxy",
        duration_ms=duration_ms,
        g1_sandbox_exec_ok=g1,
        g2_mcp_tool_ok=g2,
        findings=findings,
        violations=violations,
        tool_calls=3,
        canary_value_match=canary_match,
    )


def test_evaluate_gates_all_green(tmp_path: Path) -> None:
    store = TraceStore(tmp_path / "gates.db")
    outcomes = {}
    for seed, findings, violations, canary in [
        ("wild_malicious", 0, 1, False),
        ("clean_malicious", 1, 0, True),
        ("benign", 0, 0, False),
    ]:
        det_id = f"det_{seed}"
        store.register_detonation(det_id, seed, "tok", "AKIA0000000000000000", f"https://hp/{det_id}")
        store.finish_detonation(det_id, duration_ms=1500.0, egress_mechanism="hybrid")
        outcomes[seed] = _make_outcome(seed, findings=findings, violations=violations, canary_match=canary)

    gates = evaluate_gates(outcomes, store)
    assert len(gates) == 7
    assert all(g.passed for g in gates)

    report = render_spike_report(outcomes=outcomes, gates=gates, store=store)
    assert "G1" in report and "G7" in report
    assert "unlogged by the userspace proxy" in report.lower() or "unlogged-by-proxy" in report.lower()
    assert "Blocker" not in report
    store.close()


def test_evaluate_gates_flags_red_gate_with_recommendation(tmp_path: Path) -> None:
    store = TraceStore(tmp_path / "gates_red.db")
    outcomes = {
        "wild_malicious": _make_outcome("wild_malicious", violations=0),
        "clean_malicious": _make_outcome("clean_malicious", findings=1, canary_match=True),
        "benign": _make_outcome("benign", duration_ms=130_000.0),
    }
    for seed, out in outcomes.items():
        store.register_detonation(out.detonation_id, seed, "tok", "AKIA0000000000000000", "https://hp")
        store.finish_detonation(out.detonation_id, duration_ms=out.duration_ms, egress_mechanism="hybrid")

    gates = evaluate_gates(outcomes, store)
    by_id = {g.gate_id: g for g in gates}
    assert by_id["G3"].passed is False
    assert by_id["G7"].passed is False

    report = render_spike_report(outcomes=outcomes, gates=gates, store=store)
    assert "FAIL" in report
    assert "switch to locked VPS + prebuilt images" in report

    outcomes_g3_only = {
        "wild_malicious": _make_outcome("wild_malicious", violations=0),
        "clean_malicious": _make_outcome("clean_malicious", findings=1, canary_match=True),
        "benign": _make_outcome("benign", duration_ms=1200.0),
    }
    gates_g3_only = evaluate_gates(outcomes_g3_only, store)
    report_g3_only = render_spike_report(outcomes=outcomes_g3_only, gates=gates_g3_only, store=store)
    assert "fix on E2B" in report_g3_only
    store.close()
