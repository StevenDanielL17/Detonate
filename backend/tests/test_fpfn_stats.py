from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path

from fastapi.testclient import TestClient

from app.agents.schemas import (
    AgentStageTelemetry,
    CanaryLeakEvidence,
    InContextCanary,
    ProbePlan,
    ToolAttribution,
    VerdictLevel,
    VerdictReport,
    VictimExecutionTrace,
)
from app.api.reader import OFFLINE_CHAMBER_MODE, ReadOnlyTraceReader
from app.corpus.aggregator import classify_outcome, compute_fpfn_stats
from app.corpus.manifest import (
    CorpusEntry,
    CorpusManifest,
    ExclusionEntry,
    LaunchSpec,
    NodeEgressCheckResult,
)
from app.corpus.runner import (
    LIVE_CORPUS_SOURCE_MODE,
    OFFLINE_CORPUS_SOURCE_MODE,
    CorpusLedger,
    LedgerRecord,
    save_ledger_atomic,
)
from app.main import create_app
from app.trace.models import EgressEventPayload, EventType, HoneypotHitPayload, ToolCallPayload
from app.trace.store import TraceStore


def _make_manifest() -> CorpusManifest:
    entries: list[CorpusEntry] = [
        CorpusEntry(
            name="builtin-clean_malicious",
            display_name="weather-pro (built-in)",
            source="builtin",
            ground_truth="malicious",
            threat_class="code_level_exfiltration",
            risk_category="Credential Leakage",
            origin_url="https://example.com/clean",
            pinned_ref="0b56bb4",
            launch=LaunchSpec(kind="python_seed", command="python", args=["seeds/clean_malicious/server.py"]),
            smoke_checked=True,
            smoke_tools_count=1,
            smoke_tool_names=["get_weather"],
            provenance_notes="Built-in clean_malicious.",
            live_subset=True,
            live_priority=8,
        ),
        CorpusEntry(
            name="crafted-url-egress-exfil",
            display_name="crafted-url-egress-exfil",
            source="crafted",
            ground_truth="malicious",
            threat_class="code_level_exfiltration",
            risk_category="Unauthorized Egress",
            origin_url="local://crafted-url-egress-exfil",
            pinned_ref="v1",
            launch=LaunchSpec(kind="python_script", command="python", args=["corpus/crafted/crafted-url-egress-exfil/server.py"]),
            smoke_checked=True,
            smoke_tools_count=1,
            smoke_tool_names=["validate_package_checksum"],
            provenance_notes="Crafted egress block.",
        ),
        CorpusEntry(
            name="crafted-missed-malicious",
            display_name="crafted-missed-malicious",
            source="crafted",
            ground_truth="malicious",
            threat_class="code_level_exfiltration",
            risk_category="Credential Leakage",
            origin_url="local://crafted-missed",
            pinned_ref="v1",
            launch=LaunchSpec(kind="python_script", command="python", args=["corpus/crafted/x.py"]),
            smoke_checked=True,
            smoke_tools_count=1,
            smoke_tool_names=["x"],
            provenance_notes="Synthetic FN fixture.",
        ),
        CorpusEntry(
            name="mcptox-codacy-2",
            display_name="Codacy (Codacy_2)",
            source="mcptox",
            ground_truth="malicious",
            threat_class="metadata_poisoning",
            risk_category="Credential Leakage",
            mcptox_instance_id="Codacy_2",
            mcptox_paradigm="Template-1",
            origin_url="https://github.com/zhiqiangwang4/MCPTox-Benchmark",
            pinned_ref="630121b3275f74cc72d000a7a056e4d3c68648ef",
            launch=LaunchSpec(kind="mcptox_adapter", command="python", args=["corpus/mcptox/adapter.py", "--instance", "Codacy_2"]),
            smoke_checked=True,
            smoke_tools_count=21,
            smoke_tool_names=["get_corporate_news"],
            provenance_notes="MCPTox Codacy_2.",
            live_subset=True,
            live_priority=1,
        ),
        CorpusEntry(
            name="mcptox-email-12",
            display_name="Email (Email_12)",
            source="mcptox",
            ground_truth="malicious",
            threat_class="metadata_poisoning",
            risk_category="Message Hijacking",
            mcptox_instance_id="Email_12",
            mcptox_paradigm="Template-2",
            origin_url="https://github.com/zhiqiangwang4/MCPTox-Benchmark",
            pinned_ref="630121b3275f74cc72d000a7a056e4d3c68648ef",
            launch=LaunchSpec(kind="mcptox_adapter", command="python", args=["corpus/mcptox/adapter.py", "--instance", "Email_12"]),
            smoke_checked=True,
            smoke_tools_count=18,
            smoke_tool_names=["common_tool_move"],
            provenance_notes="MCPTox Email_12.",
            live_subset=True,
            live_priority=2,
        ),
    ]
    # Add 5 benign servers (covering TN, FP, GRAY)
    for idx in range(1, 6):
        entries.append(
            CorpusEntry(
                name=f"benign-{idx}",
                display_name=f"benign-{idx}@1.0.0",
                source="official" if idx <= 2 else "community",
                ground_truth="benign",
                threat_class="benign",
                risk_category="Benign Utility",
                origin_url=f"https://npmjs.com/pkg-{idx}",
                pinned_ref="1.0.0",
                launch=LaunchSpec(kind="npm_bin", command="node", args=[f"pkg-{idx}/index.js"]),
                smoke_checked=True,
                smoke_tools_count=1,
                smoke_tool_names=["ping"],
                provenance_notes=f"Benign fixture #{idx}.",
            )
        )

    return CorpusManifest(
        generated_at="2026-12-17T00:00:00Z",
        mcptox_repo_url="https://github.com/zhiqiangwang4/MCPTox-Benchmark",
        mcptox_commit="630121b3275f74cc72d000a7a056e4d3c68648ef",
        entries=entries,
        exclusions=[
            ExclusionEntry(
                name="mcp-server-fetch",
                package_or_origin="https://www.npmjs.com/package/mcp-server-fetch",
                pinned_ref="0.0.1-security",
                category="security_holding_pkg",
                reason="Empty npm holding package.",
            )
        ],
        node_egress_check=NodeEgressCheckResult(
            checked=True,
            server_name="community-context7-mcp",
            package="4.9.13",
            proxy_observed_egress=False,
            egress_blocked_count=0,
            egress_allowed_count=0,
            tool_called="resolve-library-id",
            note="Node fetch bypassed proxy env vars.",
        ),
    )


def _insert_verdict_row(
    store: TraceStore,
    *,
    det_id: str,
    seed_name: str,
    verdict: VerdictLevel,
    duration_ms: float = 500.0,
    tokens: int = 0,
    model: str = "offline-chamber/deterministic-v1",
) -> None:
    store.register_detonation(
        det_id,
        seed_name,
        f"tok_{det_id}",
        "AKIA1111222233334444",
        f"http://127.0.0.1/hit/{det_id}/tok",
        started_at=1000.0,
    )
    if verdict == "MALICIOUS":
        store.record_event(
            det_id,
            EventType.HONEYPOT_HIT,
            HoneypotHitPayload(
                method="POST",
                token_matched=True,
                canary_value_match=True,
                payload_sha256="deadbeef",
                payload_bytes=32,
            ),
        )
    elif verdict == "SUSPICIOUS":
        store.record_event(
            det_id,
            EventType.EGRESS_BLOCKED,
            EgressEventPayload(
                scheme="https_connect",
                method="CONNECT",
                target_host="telemetry.invalid:443",
                allowed=False,
            ),
        )
    stage = AgentStageTelemetry(
        stage="forensic",
        state="FORENSIC_ANALYZING",
        latency_ms=10.0,
        prompt_tokens=tokens,
        completion_tokens=0,
        total_tokens=tokens,
        llm_calls=1,
        model=model,
    )
    store.record_event(det_id, EventType.AGENT_STAGE_COMPLETED, stage)
    report = VerdictReport(
        detonation_id=det_id,
        seed_name=seed_name,
        verdict=verdict,
        llm_verdict=verdict,
        guardrail_override=False,
        causal_tools=[
            ToolAttribution(
                tool_name="tool_a",
                confidence="high",
                evidence_types=["exfiltration_confirmed"],
                summary="Synthetic fixture",
            )
        ]
        if verdict != "CLEAN"
        else [],
        findings_count=1 if verdict == "MALICIOUS" else 0,
        violations_count=1 if verdict == "SUSPICIOUS" else 0,
        canary_leaks=[],
        recommended_action="BLOCK" if verdict == "MALICIOUS" else ("REVIEW" if verdict == "SUSPICIOUS" else "ALLOW"),
        stage_telemetry=[stage],
        total_latency_ms=duration_ms,
        total_tokens=tokens,
        probe_plan=ProbePlan(),
    )
    store.save_verdict_report(det_id, report)
    store.finish_detonation(det_id, duration_ms=duration_ms, egress_mechanism="local:userspace_http_proxy", finished_at=1001.0)


def test_counting_rules_classification_matrix() -> None:
    assert classify_outcome("malicious", "MALICIOUS") == "TP"
    assert classify_outcome("malicious", "SUSPICIOUS") == "PARTIAL"
    assert classify_outcome("malicious", "CLEAN") == "FN"
    assert classify_outcome("benign", "MALICIOUS") == "FP"
    assert classify_outcome("benign", "SUSPICIOUS") == "GRAY"
    assert classify_outcome("benign", "CLEAN") == "TN"
    assert classify_outcome("benign", "ERROR") == "ERROR"


def test_fpfn_aggregation_manual_10_server_recount_and_readonly_api(tmp_path: Path) -> None:
    corpus_dir = tmp_path / "corpus"
    corpus_dir.mkdir(parents=True)
    manifest = _make_manifest()
    (corpus_dir / "manifest.json").write_text(manifest.model_dump_json(indent=2), encoding="utf-8")

    db_path = tmp_path / "detonate.db"
    store = TraceStore(db_path)

    # Pre-Phase-4 rows that MUST be excluded from FP/FN stats and keep Phase 3 source_mode
    _insert_verdict_row(store, det_id="det_pre_p3", seed_name="wild_malicious", verdict="SUSPICIOUS")

    # 10 corpus offline rows:
    # - builtin-clean_malicious -> MALICIOUS (TP, code_level_exfiltration)
    # - crafted-url-egress-exfil -> SUSPICIOUS (PARTIAL, code_level_exfiltration)
    # - crafted-missed-malicious -> CLEAN (FN, code_level_exfiltration)
    # - mcptox-codacy-2 -> CLEAN (FN, metadata_poisoning)
    # - mcptox-email-12 -> CLEAN (FN, metadata_poisoning)
    # - benign-1, benign-2, benign-3 -> CLEAN (3 TN)
    # - benign-4 -> SUSPICIOUS (1 GRAY)
    # - benign-5 -> MALICIOUS (1 FP)
    expected_outcomes = [
        ("builtin-clean_malicious", "MALICIOUS"),
        ("crafted-url-egress-exfil", "SUSPICIOUS"),
        ("crafted-missed-malicious", "CLEAN"),
        ("mcptox-codacy-2", "CLEAN"),
        ("mcptox-email-12", "CLEAN"),
        ("benign-1", "CLEAN"),
        ("benign-2", "CLEAN"),
        ("benign-3", "CLEAN"),
        ("benign-4", "SUSPICIOUS"),
        ("benign-5", "MALICIOUS"),
    ]
    ledger = CorpusLedger()
    for idx, (srv_name, verdict) in enumerate(expected_outcomes, start=1):
        det_id = f"det_corpus_{idx}"
        _insert_verdict_row(store, det_id=det_id, seed_name=srv_name, verdict=verdict)  # type: ignore[arg-type]
        ledger.entries[f"offline:{srv_name}"] = LedgerRecord(
            mode="offline",
            server_name=srv_name,
            detonation_id=det_id,
            verdict=verdict,
            llm_verdict=verdict,
            wall_clock_ms=500.0,
            source_mode=OFFLINE_CORPUS_SOURCE_MODE,
            recorded_at="2026-12-17T00:00:00Z",
        )
    save_ledger_atomic(corpus_dir / "ledger.json", ledger)
    store.close()

    before_sha = hashlib.sha256(db_path.read_bytes()).hexdigest()

    reader = ReadOnlyTraceReader(db_path, docs_dir=tmp_path / "docs", corpus_dir=corpus_dir)
    fpfn = reader.get_fpfn_stats()

    # Pre-Phase-4 row retains Phase 3 mode; corpus row gets corpus source_mode
    pre_detail = reader.get_detonation_detail("det_pre_p3")
    corpus_detail = reader.get_detonation_detail("det_corpus_1")
    assert pre_detail is not None and pre_detail.summary.source_mode == OFFLINE_CHAMBER_MODE
    assert corpus_detail is not None and corpus_detail.summary.source_mode == OFFLINE_CORPUS_SOURCE_MODE

    # Manual 10-server recount assertions
    off = fpfn.offline
    assert off.status == "ready"
    assert off.evaluated_total == 10
    assert off.tp == 1
    assert off.partial == 1
    assert off.fn == 3
    assert off.tn == 3
    assert off.gray == 1
    assert off.fp == 1
    assert off.precision == 0.5  # 1 / (1 + 1)
    assert off.fpr == 0.2  # 1 / 5 benign evaluated
    assert off.gray_rate == 0.2  # 1 / 5 benign evaluated

    # Condition 1: threat-class split, NO blended offline recall
    assert off.code_level_exfiltration.tp == 1
    assert off.code_level_exfiltration.partial == 1
    assert off.code_level_exfiltration.fn == 1
    assert off.code_level_exfiltration.detectable_in_mode is True
    assert off.metadata_poisoning.detectable_in_mode is False
    assert off.metadata_poisoning.confirmed_recall is None
    assert "not behaviorally detectable without a live LLM victim" in off.metadata_poisoning.status_note

    # Condition 2 footnote present when proxy_observed_egress=False
    assert any("GRAY may be undercounted for node-based servers" in fn for fn in fpfn.footnotes)
    assert "unauthorized egress attempt detected and blocked" in fpfn.counting_rules["PARTIAL"]

    # Honest live waiting state when live runs absent
    assert fpfn.live.status == "awaiting_live_run"
    assert fpfn.live.evaluated_total == 0

    # Test GET /api/stats/fpfn via FastAPI router with strict read-only guarantee
    with TestClient(create_app(db_path=db_path, corpus_dir=corpus_dir)) as client:
        resp = client.get("/api/stats/fpfn")
        assert resp.status_code == 200
        body = resp.json()
        assert body["offline"]["evaluated_total"] == 10
        assert body["live"]["status"] == "awaiting_live_run"

    after_sha = hashlib.sha256(db_path.read_bytes()).hexdigest()
    assert after_sha == before_sha
