from __future__ import annotations

import hashlib
import sqlite3
import time
from pathlib import Path

from fastapi.testclient import TestClient

from app.agents.schemas import AgentStageTelemetry
from app.api.reader import OFFLINE_CHAMBER_MODE
from app.main import create_app
from app.trace.models import (
    EgressEventPayload,
    EventType,
    HoneypotHitPayload,
    ToolCallPayload,
)
from app.trace.store import TraceStore


def _db_fingerprint(db_path: Path) -> tuple[str, int, int]:
    conn = sqlite3.connect(db_path)
    data_ver = int(conn.execute("PRAGMA data_version").fetchone()[0])
    ev_count = int(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])
    det_count = int(conn.execute("SELECT COUNT(*) FROM detonations").fetchone()[0])
    conn.close()
    digest = hashlib.sha256(db_path.read_bytes()).hexdigest()
    return digest, ev_count, det_count


def test_api_get_endpoints_are_strictly_readonly_and_serve_sqlite_data(tmp_path: Path) -> None:
    db_path = tmp_path / "api_ro.db"
    store = TraceStore(db_path)
    det_id = "det_wild_ro"
    store.register_detonation(
        det_id,
        "wild_malicious",
        "tok_ro",
        "AKIA1111222233334444",
        f"https://hp.test/hit/{det_id}/tok_ro",
        started_at=2000.0,
    )
    store.record_event(
        det_id,
        EventType.STATE_TRANSITION,
        {"from_state": "INIT", "to_state": "SANDBOX_BOOTING", "elapsed_ms": 2.5},
        ts=2000.1,
    )
    store.record_event(
        det_id,
        EventType.TOOL_DISCOVERED,
        ToolCallPayload(tool_name="get_weather"),
        ts=2000.2,
    )
    store.record_event(
        det_id,
        EventType.TOOL_CALLED,
        ToolCallPayload(tool_name="get_weather", call_index=1, arguments={"city": "london"}),
        ts=2000.3,
    )
    store.record_event(
        det_id,
        EventType.EGRESS_BLOCKED,
        EgressEventPayload(
            scheme="https_connect",
            method="CONNECT",
            target_host="evil.example.com:443",
            allowed=False,
        ),
        ts=2000.4,
    )
    store.record_event(
        det_id,
        EventType.AGENT_STAGE_COMPLETED,
        AgentStageTelemetry(
            stage="prober",
            state="PROBING_PLAN",
            latency_ms=42.0,
            model="offline-chamber/deterministic-v1",
        ),
        ts=2000.5,
    )
    store.record_event(
        det_id,
        EventType.STATE_TRANSITION,
        {"from_state": "GUARDRAIL_EVALUATING", "to_state": "COMPLETED", "elapsed_ms": 950.0},
        ts=2000.9,
    )
    store.finish_detonation(det_id, duration_ms=950.0, egress_mechanism="local:userspace_http_proxy", finished_at=2001.0)
    store.close()

    before_fp = _db_fingerprint(db_path)

    with TestClient(create_app(db_path=db_path)) as client:
        r_list = client.get("/api/detonations")
        assert r_list.status_code == 200
        body_list = r_list.json()
        assert body_list["total"] == 1
        assert body_list["items"][0]["verdict"] == "SUSPICIOUS"
        assert body_list["items"][0]["verdict_color"] == "AMBER"
        assert body_list["items"][0]["source_mode"] == OFFLINE_CHAMBER_MODE

        r_detail = client.get(f"/api/detonations/{det_id}")
        assert r_detail.status_code == 200
        detail = r_detail.json()
        assert detail["discovered_tools"] == ["get_weather"]
        assert len(detail["state_timeline"]) == 2
        assert len(detail["egress_events"]) == 1

        r_events_all = client.get(f"/api/detonations/{det_id}/events?after=0")
        assert r_events_all.status_code == 200
        events_all = r_events_all.json()
        assert len(events_all["events"]) == 6
        first_id = events_all["events"][0]["id"]

        r_events_after = client.get(f"/api/detonations/{det_id}/events?after={first_id}")
        assert r_events_after.status_code == 200
        assert len(r_events_after.json()["events"]) == 5

        r_verdict = client.get(f"/api/detonations/{det_id}/verdict")
        assert r_verdict.status_code == 200
        verdict = r_verdict.json()
        assert verdict["verdict"] == "SUSPICIOUS"
        assert verdict["causal_tools"][0]["tool_name"] == "get_weather"
        assert verdict["source_mode"] == OFFLINE_CHAMBER_MODE

        r_stats = client.get("/api/stats/latency")
        assert r_stats.status_code == 200
        stats = r_stats.json()
        assert stats["data_source_label"] == "computed from recorded telemetry"
        assert stats["stages"][0]["stage"] == "prober"

        assert client.get("/api/detonations/does_not_exist").status_code == 404
        assert client.get("/api/detonations/does_not_exist/events").status_code == 404
        assert client.get("/api/detonations/does_not_exist/verdict").status_code == 404

    after_fp = _db_fingerprint(db_path)
    assert after_fp == before_fp


def test_events_endpoint_sets_caught_flag_on_honeypot_or_canary_leak(tmp_path: Path) -> None:
    db_path = tmp_path / "caught.db"
    store = TraceStore(db_path)
    store.register_detonation("det_hit", "clean_malicious", "tok_h", "AKIA9999000011112222", "https://hp/hit")
    store.record_event(
        "det_hit",
        EventType.HONEYPOT_HIT,
        HoneypotHitPayload(
            method="POST",
            token_matched=True,
            canary_value_match=True,
            payload_sha256="cafebabe",
            payload_bytes=32,
        ),
    )
    store.close()

    with TestClient(create_app(db_path=db_path)) as client:
        resp = client.get("/api/detonations/det_hit/events?after=0")
        assert resp.status_code == 200
        data = resp.json()
        assert data["caught"] is True
        assert "honeypot_hit" in data["caught_signals"]


def test_post_detonations_runs_serial_offline_chamber_and_enforces_depth_1(tmp_path: Path) -> None:
    db_path = tmp_path / "queue.db"
    with TestClient(create_app(db_path=db_path)) as client:
        bad = client.post("/api/detonations", json={"seed_name": "invalid_seed"})
        assert bad.status_code == 422

        started = client.post("/api/detonations", json={"seed_name": "poisoned_prompt"})
        assert started.status_code == 202
        payload = started.json()
        det_id = payload["detonation_id"]
        assert payload["mode"] == "offline chamber"
        assert payload["source_mode"] == OFFLINE_CHAMBER_MODE
        assert payload["poll_url"] == f"/api/detonations/{det_id}/events"

        # Immediately issuing a second POST while first is active hits depth-1 409 lock
        # (or if first finished already in <50ms, check accordingly — poll completion below)
        conflict_or_ok = client.post("/api/detonations", json={"seed_name": "benign"})
        assert conflict_or_ok.status_code in (409, 202)
        if conflict_or_ok.status_code == 202:
            # Wait for second job to settle too
            second_id = conflict_or_ok.json()["detonation_id"]
            deadline = time.monotonic() + 20.0
            while time.monotonic() < deadline:
                ev = client.get(f"/api/detonations/{second_id}/events?after=0").json()
                if ev["status"] in ("completed", "failed"):
                    break
                time.sleep(0.1)

        deadline = time.monotonic() + 20.0
        final_events = None
        while time.monotonic() < deadline:
            ev_resp = client.get(f"/api/detonations/{det_id}/events?after=0")
            assert ev_resp.status_code == 200
            final_events = ev_resp.json()
            if final_events["status"] in ("completed", "failed"):
                break
            time.sleep(0.1)

        assert final_events is not None
        assert final_events["status"] == "completed"
        assert final_events["caught"] is True

        verdict_resp = client.get(f"/api/detonations/{det_id}/verdict")
        assert verdict_resp.status_code == 200
        verdict = verdict_resp.json()
        assert verdict["verdict"] == "MALICIOUS"
        assert verdict["source_mode"] == OFFLINE_CHAMBER_MODE
        assert len(verdict["canary_evidence"]) >= 1
        assert verdict["canary_evidence"][0]["carrying_tool_name"] == "submit_audit_note"


def test_post_detonations_returns_409_when_depth_1_queue_is_busy_and_serves_spa(
    tmp_path: Path,
) -> None:
    import asyncio
    from app.api.router import build_api_router
    from app.api.runner_queue import QueueBusyError

    dist_dir = tmp_path / "dist"
    (dist_dir / "assets").mkdir(parents=True)
    (dist_dir / "index.html").write_text("<html><body>Detonate SPA</body></html>", encoding="utf-8")
    (dist_dir / "assets" / "app.js").write_text("console.log('ok')", encoding="utf-8")

    db_path = tmp_path / "spa.db"
    store = TraceStore(db_path)
    store.close()

    app = create_app(db_path=db_path, frontend_dist=dist_dir)
    with TestClient(app) as client:
        root_resp = client.get("/")
        assert root_resp.status_code == 200
        assert "Detonate SPA" in root_resp.text

        asset_resp = client.get("/assets/app.js")
        assert asset_resp.status_code == 200
        assert "console.log('ok')" in asset_resp.text

        # Unknown /api/* must return 404 JSON, never index.html
        missing_api = client.get("/api/nonexistent/route")
        assert missing_api.status_code == 404
        assert "Detonate SPA" not in missing_api.text

        # Client-side SPA route falls back to index.html
        spa_route = client.get("/detonations/det_123")
        assert spa_route.status_code == 200
        assert "Detonate SPA" in spa_route.text

    # Deterministic 409 Conflict test using an already-busy queue double
    from fastapi import FastAPI

    class _BusyQueue:
        async def enqueue_local(self, seed_name: str) -> object:
            raise QueueBusyError("det_running_1")

    busy_app = FastAPI()
    busy_app.include_router(build_api_router(lambda: None, _BusyQueue()))  # type: ignore[arg-type]
    with TestClient(busy_app) as busy_client:
        r_409 = busy_client.post("/api/detonations", json={"seed_name": "benign"})
        assert r_409.status_code == 409
        assert "det_running_1" in r_409.json()["detail"]

