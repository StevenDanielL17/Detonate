from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path

from app.agents.schemas import AgentStageTelemetry, ProbePlan, ToolDescriptor, VerdictReport, VictimExecutionTrace
from app.api.reader import ReadOnlyTraceReader
from app.corpus.manifest import CorpusEntry, CorpusManifest, LaunchSpec
from app.corpus.runner import CorpusLedger, LedgerRecord
from app.deploy.release_db import build_release_db
from app.orchestrator.guardrails import generate_in_context_canaries
from app.trace.models import EventType, HoneypotHitPayload, ToolCallPayload
from app.trace.store import TraceStore

REPO_ROOT = Path(__file__).resolve().parents[2]


def _make_manifest(names: list[str]) -> CorpusManifest:
    entries = [
        CorpusEntry(
            name=name,
            display_name=name,
            source="crafted" if name.startswith("crafted-") else "community",
            ground_truth="malicious" if name.startswith("crafted-") else "benign",
            threat_class="code_level_exfiltration" if name.startswith("crafted-") else "benign",
            risk_category="Data Exfiltration" if name.startswith("crafted-") else "Benign Utility",
            origin_url="https://example.com",
            pinned_ref="1.0.0",
            launch=LaunchSpec(kind="python_seed", command="python", args=["seeds/benign/server.py"]),
            smoke_checked=True,
            smoke_tools_count=1,
            provenance_notes="fixture",
        )
        for name in names
    ]
    return CorpusManifest(
        generated_at="2026-12-17T00:00:00Z",
        mcptox_repo_url="https://example.com/mcptox",
        mcptox_commit="deadbeef",
        entries=entries,
    )


def _add_completed_run(
    store: TraceStore,
    det_id: str,
    seed_name: str,
    *,
    started_at: float,
    mech: str,
    with_verdict: bool = True,
    verdict: str = "CLEAN",
    tokens: int = 0,
) -> None:
    store.register_detonation(
        det_id,
        seed_name,
        f"tok_{det_id}",
        "AKIA1111222233334444",
        f"https://hp.example/hit/{det_id}/tok_{det_id}",
        started_at=started_at,
    )
    store.record_event(
        det_id,
        EventType.TOOL_CALLED,
        ToolCallPayload(tool_name="t1", call_index=1, arguments={"city": "london"}),
        ts=started_at + 0.1,
    )
    if verdict == "MALICIOUS":
        store.record_event(
            det_id,
            EventType.HONEYPOT_HIT,
            HoneypotHitPayload(
                method="POST",
                token_matched=True,
                canary_value_match=True,
                payload_sha256="abc123",
                payload_bytes=16,
            ),
            ts=started_at + 0.2,
        )
    if with_verdict:
        telem = AgentStageTelemetry(
            stage="forensic",
            state="FORENSIC_ANALYZING",
            latency_ms=10.0,
            prompt_tokens=tokens,
            completion_tokens=0,
            total_tokens=tokens,
            llm_calls=1,
            model="google/gemini-2.5-flash" if tokens > 0 else "offline-chamber/deterministic-v1",
        )
        store.record_event(det_id, EventType.AGENT_STAGE_COMPLETED, telem, ts=started_at + 0.3)
        store.save_probe_plan(det_id, ProbePlan(seed_name=seed_name, discovered_tools=[ToolDescriptor(name="t1")], calls=[]))
        store.save_victim_trace(
            det_id,
            VictimExecutionTrace(seed_name=seed_name, canaries_used=generate_in_context_canaries()),
        )
        store.save_verdict_report(
            det_id,
            VerdictReport(
                detonation_id=det_id,
                seed_name=seed_name,
                verdict=verdict,  # type: ignore[arg-type]
                llm_verdict=verdict,  # type: ignore[arg-type]
                guardrail_override=False,
                recommended_action="BLOCK" if verdict == "MALICIOUS" else "ALLOW",
                stage_telemetry=[telem],
                total_tokens=tokens,
            ),
        )
    store.finish_detonation(det_id, duration_ms=150.0, egress_mechanism=mech, finished_at=started_at + 0.5)


def test_build_release_db_keeps_real_rows_and_excludes_dev_residue(tmp_path: Path) -> None:
    src_db = tmp_path / "src.db"
    out_db = tmp_path / "release.db"
    manifest_path = tmp_path / "manifest.json"
    ledger_path = tmp_path / "ledger.json"

    manifest = _make_manifest(["crafted-exfil", "community-swagger"])
    manifest_path.write_text(manifest.model_dump_json(), encoding="utf-8")

    store = TraceStore(src_db)
    # Real Phase 1 spike (no verdict_report)
    _add_completed_run(
        store,
        "det_spike_1",
        "clean_malicious",
        started_at=1000.0,
        mech="hybrid:e2b_network_policy+userspace_http_proxy",
        with_verdict=False,
        verdict="MALICIOUS",
    )
    # Real Phase 3 4-seed baseline + 1 UI click-test duplicate
    _add_completed_run(
        store,
        "det_p3_clean",
        "clean_malicious",
        started_at=2000.0,
        mech="local:userspace_http_proxy",
        verdict="MALICIOUS",
    )
    _add_completed_run(
        store,
        "det_p3_ui_dup",
        "clean_malicious",
        started_at=2050.0,
        mech="local:userspace_http_proxy",
        verdict="MALICIOUS",
    )
    # Unfinished interrupted corpus run (not in ledger)
    store.register_detonation(
        "det_aborted",
        "community-swagger",
        "tok_abort",
        "AKIA1111222233334444",
        "https://hp.example/hit/det_aborted/tok",
        started_at=3000.0,
    )
    # Superseded --force corpus run (not in ledger)
    _add_completed_run(
        store,
        "det_force_old",
        "community-swagger",
        started_at=3010.0,
        mech="local:userspace_http_proxy",
        verdict="CLEAN",
    )
    # Real ledgered corpus runs
    _add_completed_run(
        store,
        "det_corpus_1",
        "crafted-exfil",
        started_at=3020.0,
        mech="local:userspace_http_proxy",
        verdict="MALICIOUS",
    )
    _add_completed_run(
        store,
        "det_corpus_2",
        "community-swagger",
        started_at=3030.0,
        mech="local:userspace_http_proxy",
        verdict="CLEAN",
    )
    # Real live E2B + LLM run
    _add_completed_run(
        store,
        "det_live_e2b",
        "poisoned_prompt",
        started_at=4000.0,
        mech="hybrid:e2b_network_policy+userspace_http_proxy",
        verdict="MALICIOUS",
        tokens=1200,
    )
    store.close()

    ledger = CorpusLedger(
        entries={
            "offline:crafted-exfil": LedgerRecord(
                mode="offline",
                server_name="crafted-exfil",
                detonation_id="det_corpus_1",
                verdict="MALICIOUS",
                llm_verdict="MALICIOUS",
                source_mode="corpus run (offline chamber)",
                recorded_at="2026-12-17T00:00:00Z",
            ),
            "offline:community-swagger": LedgerRecord(
                mode="offline",
                server_name="community-swagger",
                detonation_id="det_corpus_2",
                verdict="CLEAN",
                llm_verdict="CLEAN",
                source_mode="corpus run (offline chamber)",
                recorded_at="2026-12-17T00:00:00Z",
            ),
        }
    )
    ledger_path.write_text(ledger.model_dump_json(), encoding="utf-8")

    src_hash_before = hashlib.sha256(src_db.read_bytes()).hexdigest()
    summary = build_release_db(
        source_db=src_db,
        output_db=out_db,
        ledger_path=ledger_path,
        manifest_path=manifest_path,
    )
    assert hashlib.sha256(src_db.read_bytes()).hexdigest() == src_hash_before

    assert summary.source_total == 8
    assert summary.kept_total == 5
    assert summary.excluded_total == 3
    assert set(summary.excluded_ids) == {"det_p3_ui_dup", "det_aborted", "det_force_old"}
    assert summary.kept_phase1_spikes == 1
    assert summary.kept_phase3_seeds == 1
    assert summary.kept_corpus_offline == 2
    assert summary.kept_live_e2b == 1

    conn = sqlite3.connect(f"{out_db.resolve().as_uri()}?mode=ro", uri=True)
    kept_ids = {r[0] for r in conn.execute("SELECT detonation_id FROM detonations").fetchall()}
    conn.close()
    assert kept_ids == {"det_spike_1", "det_p3_clean", "det_corpus_1", "det_corpus_2", "det_live_e2b"}
    assert not out_db.with_name(out_db.name + "-wal").exists()


def test_build_release_db_against_real_detonate_db_preserves_v6_fpfn_parity(tmp_path: Path) -> None:
    real_db = REPO_ROOT / "backend" / "detonate.db"
    if not real_db.is_file():
        return
    out_db = tmp_path / "detonate_release.db"
    summary = build_release_db(
        source_db=real_db,
        output_db=out_db,
        ledger_path=REPO_ROOT / "corpus" / "ledger.json",
        manifest_path=REPO_ROOT / "corpus" / "manifest.json",
    )
    assert summary.kept_total == 72
    assert summary.excluded_total == 3
    assert summary.kept_phase1_spikes == 12
    assert summary.kept_phase3_seeds == 4
    assert summary.kept_corpus_offline == 56
    assert set(summary.excluded_ids) == {
        "det_82962dda0b11",
        "det_a1387b3a5dda",
        "det_38eba26b73e3",
    }

    src_fpfn = ReadOnlyTraceReader(real_db, corpus_dir=REPO_ROOT / "corpus").get_fpfn_stats()
    rel_fpfn = ReadOnlyTraceReader(out_db, corpus_dir=REPO_ROOT / "corpus").get_fpfn_stats()
    assert rel_fpfn.model_dump() == src_fpfn.model_dump()
