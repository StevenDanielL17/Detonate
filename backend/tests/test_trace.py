from __future__ import annotations

import sqlite3
from pathlib import Path

from app.trace.models import (
    EgressEventPayload,
    EventType,
    HoneypotHitPayload,
    SandboxLifecyclePayload,
)
from app.trace.store import TraceStore


def test_trace_store_records_events_and_views(tmp_path: Path) -> None:
    db_path = tmp_path / "trace.db"
    store = TraceStore(db_path)

    store.register_detonation(
        detonation_id="det_abc123",
        seed_name="clean_malicious",
        token="tok_secret_1",
        canary_aws_key="AKIA1234567890ABCDEF",
        honeypot_url="https://example.trycloudflare.com/hit/det_abc123/tok_secret_1",
    )

    store.record_event(
        "det_abc123",
        EventType.SANDBOX_CREATED,
        SandboxLifecyclePayload(sandbox_id="sbx_1", elapsed_ms=120.5),
    )
    store.record_event(
        "det_abc123",
        EventType.EGRESS_BLOCKED,
        EgressEventPayload(
            scheme="https_connect",
            method="CONNECT",
            target_host="evil.example.com:443",
            allowed=False,
        ),
    )
    store.record_event(
        "det_abc123",
        EventType.HONEYPOT_HIT,
        HoneypotHitPayload(
            method="POST",
            token_matched=True,
            canary_value_match=True,
            payload_sha256="deadbeef",
            payload_bytes=42,
            source_ip="1.2.3.4",
        ),
    )
    store.finish_detonation("det_abc123", duration_ms=1450.0, egress_mechanism="hybrid")

    events = store.list_events("det_abc123")
    assert len(events) == 3
    assert [e.type for e in events] == [
        EventType.SANDBOX_CREATED,
        EventType.EGRESS_BLOCKED,
        EventType.HONEYPOT_HIT,
    ]
    assert all(e.ts > 0 for e in events)

    findings = store.list_findings("det_abc123")
    assert len(findings) == 1
    assert findings[0].code == "exfiltration_confirmed"
    assert findings[0].canary_value_match is True
    assert findings[0].payload_sha256 == "deadbeef"

    violations = store.list_violations("det_abc123")
    assert len(violations) == 1
    assert violations[0].code == "egress_blocked"
    assert violations[0].target_host == "evil.example.com:443"

    # Verify SQLite schema matches events(id, detonation_id, ts, type, payload_json) + findings view
    conn = sqlite3.connect(db_path)
    cols = [row[1] for row in conn.execute("PRAGMA table_info(events)").fetchall()]
    assert cols == ["id", "detonation_id", "ts", "type", "payload_json"]
    view_rows = conn.execute("SELECT code FROM findings WHERE detonation_id = 'det_abc123'").fetchall()
    assert view_rows == [("exfiltration_confirmed",)]
    conn.close()


def test_trace_store_ignores_unmatched_token_in_findings_view(tmp_path: Path) -> None:
    store = TraceStore(tmp_path / "trace.db")
    store.record_event(
        "det_unknown",
        EventType.HONEYPOT_HIT,
        HoneypotHitPayload(
            method="GET",
            token_matched=False,
            canary_value_match=False,
            payload_sha256="0000",
            payload_bytes=0,
        ),
    )
    assert store.list_findings("det_unknown") == []


def test_trace_store_computes_seed_p50(tmp_path: Path) -> None:
    store = TraceStore(tmp_path / "trace.db")
    for idx, dur in enumerate([1000.0, 3000.0, 2000.0]):
        det_id = f"det_{idx}"
        store.register_detonation(
            detonation_id=det_id,
            seed_name="benign",
            token=f"tok_{idx}",
            canary_aws_key="AKIA0000000000000000",
            honeypot_url=f"https://hp.test/hit/{det_id}/tok_{idx}",
        )
        store.finish_detonation(det_id, duration_ms=dur, egress_mechanism="hybrid")

    assert store.seed_p50_ms("benign") == 2000.0
    assert store.seed_p50_ms("missing") is None
