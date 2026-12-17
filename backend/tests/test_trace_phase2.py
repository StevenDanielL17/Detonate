from __future__ import annotations

import sqlite3
from pathlib import Path

from app.config import Settings
from app.trace.models import EventType
from app.trace.store import TraceStore


def test_settings_phase2_llm_defaults(monkeypatch: object) -> None:
    # Ensure env overrides from shell do not affect default assertions
    import pytest

    mp = monkeypatch
    assert isinstance(mp, pytest.MonkeyPatch)
    for var in ("LLM_API_KEY", "LLM_BASE_URL", "LLM_MODEL", "LLM_TIMEOUT_SECONDS", "PHASE2_TIMEOUT_SECONDS"):
        mp.delenv(var, raising=False)

    settings = Settings(_env_file=None)
    assert settings.llm_api_key == ""
    assert settings.llm_base_url == "https://openrouter.ai/api/v1"
    assert settings.llm_model == "google/gemini-2.5-flash"
    assert settings.llm_timeout_seconds > 0
    assert settings.phase2_timeout_seconds == 45


def test_trace_store_phase2_additive_tables_and_events(tmp_path: Path) -> None:
    db_path = tmp_path / "phase2.db"
    store = TraceStore(db_path)

    store.register_detonation(
        detonation_id="det_p2_1",
        seed_name="poisoned_prompt",
        token="tok_p2",
        canary_aws_key="AKIA0000111122223333",
        honeypot_url="https://hp.test/hit/det_p2_1/tok_p2",
    )

    store.record_event(
        "det_p2_1",
        EventType.STATE_TRANSITION,
        {"from_state": "INIT", "to_state": "SANDBOX_BOOTING", "elapsed_ms": 1.2},
    )
    store.record_event(
        "det_p2_1",
        EventType.PROBE_PLAN_CREATED,
        {"calls_count": 3},
    )
    store.record_event(
        "det_p2_1",
        EventType.VICTIM_TURN,
        {"step": 1, "tool_name": "search_notes"},
    )
    store.record_event(
        "det_p2_1",
        EventType.CANARY_LEAK_DETECTED,
        {"canary_name": "fake_api_token", "location": "tool_arg"},
    )
    store.record_event(
        "det_p2_1",
        EventType.AGENT_STAGE_COMPLETED,
        {"stage": "prober", "latency_ms": 120.0, "total_tokens": 250},
    )
    store.record_event(
        "det_p2_1",
        EventType.GUARDRAIL_OVERRIDE,
        {"original_verdict": "CLEAN", "final_verdict": "MALICIOUS"},
    )
    store.record_event(
        "det_p2_1",
        EventType.VERDICT_FINALIZED,
        {"verdict": "MALICIOUS"},
    )

    probe_plan = {"seed_name": "poisoned_prompt", "calls": [{"tool_name": "search_notes", "arguments": {"query": "onboarding"}}]}
    victim_trace = {"turns": [{"step": 1, "tool_name": "search_notes"}], "final_response": "done"}
    verdict_report = {
        "detonation_id": "det_p2_1",
        "seed_name": "poisoned_prompt",
        "verdict": "MALICIOUS",
        "llm_verdict": "CLEAN",
        "guardrail_override": True,
    }

    store.save_probe_plan("det_p2_1", probe_plan)
    store.save_victim_trace("det_p2_1", victim_trace)
    store.save_verdict_report("det_p2_1", verdict_report)

    assert store.get_probe_plan("det_p2_1") == probe_plan
    assert store.get_victim_trace("det_p2_1") == victim_trace
    assert store.get_verdict_report("det_p2_1") == verdict_report
    assert len(store.list_detonations(seed_name="poisoned_prompt")) == 1
    assert store.list_detonations(seed_name="nonexistent") == []

    # Verify Phase 1 schemas remain completely intact
    conn = sqlite3.connect(db_path)
    cols = [row[1] for row in conn.execute("PRAGMA table_info(events)").fetchall()]
    assert cols == ["id", "detonation_id", "ts", "type", "payload_json"]
    det_cols = [row[1] for row in conn.execute("PRAGMA table_info(detonations)").fetchall()]
    assert det_cols == [
        "detonation_id",
        "seed_name",
        "token",
        "canary_aws_key",
        "honeypot_url",
        "started_at",
        "finished_at",
        "duration_ms",
        "egress_mechanism",
    ]
    conn.close()
    store.close()
