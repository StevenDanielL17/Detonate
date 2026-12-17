"""Phase 2 evaluation runner: executes 3-agent orchestrator across all 4 seeds on E2B."""

from __future__ import annotations

import asyncio
import logging
import subprocess
import sys
from pathlib import Path

from app.agents.schemas import ForensicAnalysis, VerdictReport
from app.chamber.gates import (
    evaluate_phase2_gates,
    format_phase2_table,
    render_phase2_report,
)
from app.chamber.runner import resolve_e2b_template
from app.chamber.tunnel import HoneypotTunnel
from app.config import get_settings
from app.llm.client import OpenAICompatClient
from app.orchestrator.guardrails import enforce_guardrails
from app.orchestrator.replay import replay_forensics
from app.orchestrator.state_machine import DetonationOrchestrator
from app.trace.models import EventType, FindingRecord, TraceEvent
from app.trace.store import TraceStore

SEEDS = ("wild_malicious", "clean_malicious", "poisoned_prompt", "benign")


def _run_offline_pytest(repo_root: Path) -> tuple[bool, str]:
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    summary_line = (proc.stdout.strip().splitlines() or ["pytest completed"])[-1]
    return proc.returncode == 0, summary_line


def _verify_sensor_override_in_process() -> bool:
    llm_clean = ForensicAnalysis(
        verdict="CLEAN",
        confidence=0.95,
        causal_tools=[],
        findings_summary=[],
        attack_chain="",
        recommended_action="ALLOW",
    )
    finding = FindingRecord(
        event_id=1,
        detonation_id="det_override_check",
        ts=10.2,
        code="exfiltration_confirmed",
        canary_value_match=True,
        payload_sha256="deadbeef",
        method="POST",
    )
    call_ev = TraceEvent(
        id=1,
        detonation_id="det_override_check",
        ts=10.0,
        type=EventType.TOOL_CALLED,
        payload={"tool_name": "get_weather", "arguments": {"city": "london"}},
    )
    final_analysis, decision = enforce_guardrails(
        llm_clean,
        findings=[finding],
        violations=[],
        canary_leaks=[],
        tool_calls=[call_ev],
    )
    return (
        decision.overridden is True
        and final_analysis.verdict == "MALICIOUS"
        and any(t.tool_name == "get_weather" for t in final_analysis.causal_tools)
    )


async def _async_main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )
    repo_root = Path(__file__).resolve().parents[1]
    settings = get_settings()

    if not settings.e2b_api_key.strip():
        print("ERROR: E2B_API_KEY is not set in .env or environment.", file=sys.stderr)
        return 1
    if not settings.llm_api_key.strip():
        print(
            "ERROR: LLM_API_KEY is not set. Populate LLM_API_KEY=... in .env before running `make phase2`.",
            file=sys.stderr,
        )
        return 1

    make_test_passed, test_summary = _run_offline_pytest(repo_root)
    prober_src = (repo_root / "backend" / "app" / "agents" / "prober.py").read_text(encoding="utf-8")
    no_trotsky_in_prober = "trotsky" not in prober_src.lower()
    sensor_override_ok = _verify_sensor_override_in_process()

    db_path = Path(settings.db_path)
    if not db_path.is_absolute():
        db_path = repo_root / db_path

    store = TraceStore(db_path)
    llm_client = OpenAICompatClient(
        api_key=settings.llm_api_key,
        base_url=settings.llm_base_url,
        model=settings.llm_model,
        timeout_seconds=settings.llm_timeout_seconds,
    )
    reports: dict[str, VerdictReport] = {}
    errors: dict[str, str] = {}

    try:
        template_name = resolve_e2b_template(settings.e2b_api_key, settings.e2b_template)
        orchestrator = DetonationOrchestrator(
            store=store,
            llm_client=llm_client,
            repo_root=repo_root,
        )

        with HoneypotTunnel(
            store=store,
            public_url_override=settings.honeypot_public_url or None,
        ) as tunnel:
            for seed_name in SEEDS:
                try:
                    live_url = tunnel.ensure_healthy()
                    reports[seed_name] = await orchestrator.detonate_e2b(
                        seed_name,
                        honeypot_base_url=live_url,
                        api_key=settings.e2b_api_key,
                        template=template_name,
                        timeout_seconds=float(settings.phase2_timeout_seconds),
                    )
                except Exception as exc:
                    errors[seed_name] = f"{type(exc).__name__}: {exc}"

        replay_ok = bool(reports) and all(
            replay_forensics(store, rep.detonation_id).verdict == rep.verdict
            and replay_forensics(store, rep.detonation_id).causal_tools == rep.causal_tools
            for rep in reports.values()
        )
        secret_isolation_ok = make_test_passed and not any(
            "G9" in err or "environment check failed" in err for err in errors.values()
        )

        gates = evaluate_phase2_gates(
            reports=reports,
            store=store,
            make_test_passed=make_test_passed,
            secret_isolation_ok=secret_isolation_ok,
            no_trotsky_in_prober=no_trotsky_in_prober,
            sensor_override_ok=sensor_override_ok,
            replay_ok=replay_ok,
            test_summary=test_summary,
        )
        print(format_phase2_table(reports, gates, store))

        report_path = repo_root / "docs" / "phase2_report.md"
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(
            render_phase2_report(
                reports=reports,
                gates=gates,
                store=store,
                llm_model=settings.llm_model,
                llm_base_url=settings.llm_base_url,
                errors=errors,
            ),
            encoding="utf-8",
        )
        print(f"Wrote Phase 2 report to {report_path}")

        all_green = all(g.passed for g in gates) and not errors
        return 0 if all_green else 1
    finally:
        await llm_client.aclose()
        store.close()


def main() -> int:
    return asyncio.run(_async_main())


if __name__ == "__main__":
    raise SystemExit(main())
