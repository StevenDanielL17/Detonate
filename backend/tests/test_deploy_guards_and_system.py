from __future__ import annotations

import asyncio
import hashlib
import logging
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.agents.schemas import AgentStageTelemetry
from app.config import Settings
from app.deploy.guards import (
    LiveBudgetGuard,
    SecretRedactionFilter,
    ensure_working_db,
    prune_old_runtime_rows,
)
from app.main import create_app
from app.trace.models import EventType
from app.trace.store import TraceStore


def _db_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_public_mode_blocks_local_post_with_403_and_system_status_is_readonly(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = tmp_path / "public.db"
    store = TraceStore(db_path)
    store.register_detonation(
        "det_seed_1",
        "benign",
        "tok_1",
        "AKIA1111222233334444",
        "https://detonate.example/hit/det_seed_1/tok_1",
        started_at=1000.0,
    )
    store.finish_detonation("det_seed_1", duration_ms=100.0, egress_mechanism="local:userspace_http_proxy")
    store.close()

    monkeypatch.setenv("DETONATE_DEPLOY_MODE", "public")
    monkeypatch.setenv("DETONATE_ALLOW_LOCAL", "false")
    monkeypatch.setenv("DETONATE_LIVE_ENABLED", "false")
    monkeypatch.setenv("E2B_API_KEY", "")
    monkeypatch.setenv("LLM_API_KEY", "")

    before_hash = _db_sha256(db_path)
    with TestClient(create_app(db_path=db_path)) as client:
        # Both omitted mode (default local) and explicit mode=local must return 403
        r1 = client.post("/api/detonations", json={"seed_name": "benign"})
        assert r1.status_code == 403
        assert "local chamber disabled in public mode" in r1.json()["detail"]

        r2 = client.post("/api/detonations", json={"seed_name": "poisoned_prompt", "mode": "local"})
        assert r2.status_code == 403
        assert "Replay or Live" in r2.json()["detail"]

        sys_resp = client.get("/api/stats/system")
        assert sys_resp.status_code == 200
        body = sys_resp.json()
        assert body["mode"] == "replay"
        assert body["deploy_mode"] == "public"
        assert body["allow_local"] is False
        assert body["live_enabled"] is False
        assert body["live_available"] is False
        assert body["detonations_remaining_today"] == 10
        assert body["token_budget_remaining"] == 100000
        assert body["uptime_note"]
        assert body["live_disabled_reason"]

    assert _db_sha256(db_path) == before_hash


def test_post_rate_limiter_never_throttles_honeypot_hit_endpoint(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = tmp_path / "ratelimit.db"
    store = TraceStore(db_path)
    store.register_detonation(
        "det_hp_burst",
        "clean_malicious",
        "secret_tok_hp",
        "AKIA2222333344445555",
        "https://detonate.example/hit/det_hp_burst/secret_tok_hp",
    )
    store.close()

    monkeypatch.setenv("DETONATE_DEPLOY_MODE", "public")
    monkeypatch.setenv("DETONATE_ALLOW_LOCAL", "false")
    monkeypatch.setenv("DETONATE_LIVE_ENABLED", "true")
    monkeypatch.setenv("DETONATE_PUBLIC_URL", "https://detonate.example")
    monkeypatch.setenv("DETONATE_RATE_LIMIT_PER_MIN", "2")
    monkeypatch.setenv("DETONATE_DAILY_DETONATION_CAP", "0")
    monkeypatch.setenv("E2B_API_KEY", "e2b_test_key")
    monkeypatch.setenv("LLM_API_KEY", "sk-test-llm")

    with TestClient(create_app(db_path=db_path)) as client:
        # First 2 POST /api/detonations hit budget guard (429/exhausted or 429 rate-limit)
        # Wait: rate limit check runs BEFORE budget guard or tracks every POST /api/detonations!
        r1 = client.post("/api/detonations", json={"seed_name": "benign", "mode": "e2b"})
        r2 = client.post("/api/detonations", json={"seed_name": "benign", "mode": "e2b"})
        r3 = client.post("/api/detonations", json={"seed_name": "benign", "mode": "e2b"})
        assert r3.status_code == 429
        assert "rate limit" in r3.json()["detail"].lower()

        # Condition 1: /hit/{id}/{token} from same IP MUST NEVER be 429 even across a burst
        for i in range(15):
            hp = client.post(
                "/hit/det_hp_burst/secret_tok_hp",
                json={"aws_access_key_id": "AKIA2222333344445555", "seq": i},
            )
            assert hp.status_code == 200
            assert hp.json()["token_matched"] is True
            assert hp.json()["canary_value_match"] is True


def test_fake_low_daily_caps_and_kill_switch_trip_honestly(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = tmp_path / "caps.db"
    now = time.time()
    store = TraceStore(db_path)
    store.register_detonation(
        "det_today_1",
        "clean_malicious",
        "tok_cap",
        "AKIA3333444455556666",
        "https://detonate.example/hit/det_today_1/tok_cap",
        started_at=now - 5.0,
    )
    store.record_event(
        "det_today_1",
        EventType.AGENT_STAGE_COMPLETED,
        AgentStageTelemetry(
            stage="victim",
            state="VICTIM_COGNITIVE_LOOP",
            latency_ms=100.0,
            prompt_tokens=150,
            completion_tokens=20,
            total_tokens=170,
            llm_calls=1,
            model="google/gemini-2.5-flash",
        ),
        ts=now - 4.0,
    )
    store.finish_detonation(
        "det_today_1",
        duration_ms=200.0,
        egress_mechanism="hybrid:e2b_network_policy+userspace_http_proxy",
        finished_at=now - 3.0,
    )
    store.close()

    monkeypatch.setenv("DETONATE_DEPLOY_MODE", "public")
    monkeypatch.setenv("DETONATE_ALLOW_LOCAL", "false")
    monkeypatch.setenv("DETONATE_PUBLIC_URL", "https://detonate.example")
    monkeypatch.setenv("DETONATE_LIVE_ENABLED", "true")
    monkeypatch.setenv("DETONATE_DAILY_DETONATION_CAP", "1")
    monkeypatch.setenv("DETONATE_DAILY_PROMPT_TOKEN_CAP", "100")
    monkeypatch.setenv("DETONATE_RATE_LIMIT_PER_MIN", "30")
    monkeypatch.setenv("E2B_API_KEY", "e2b_fake_secret_xyz")
    monkeypatch.setenv("LLM_API_KEY", "sk-or-v1-fake-secret-xyz")

    with TestClient(create_app(db_path=db_path)) as client:
        sys_resp = client.get("/api/stats/system").json()
        assert sys_resp["live_available"] is False
        assert sys_resp["detonations_remaining_today"] == 0
        assert sys_resp["token_budget_remaining"] == 0
        assert "cap" in (sys_resp["live_disabled_reason"] or "").lower() or "budget" in (
            sys_resp["live_disabled_reason"] or ""
        ).lower()

        post_resp = client.post("/api/detonations", json={"seed_name": "benign", "mode": "e2b"})
        assert post_resp.status_code == 429
        assert "cap" in post_resp.json()["detail"].lower() or "budget" in post_resp.json()["detail"].lower()

    # Kill switch flips live_available off cleanly with 503 even when budget remains
    monkeypatch.setenv("DETONATE_DAILY_DETONATION_CAP", "10")
    monkeypatch.setenv("DETONATE_DAILY_PROMPT_TOKEN_CAP", "100000")
    monkeypatch.setenv("DETONATE_LIVE_ENABLED", "false")

    with TestClient(create_app(db_path=db_path)) as client:
        ks_sys = client.get("/api/stats/system").json()
        assert ks_sys["live_enabled"] is False
        assert ks_sys["live_available"] is False
        assert "kill switch" in (ks_sys["live_disabled_reason"] or "").lower()

        ks_post = client.post("/api/detonations", json={"seed_name": "benign", "mode": "e2b"})
        assert ks_post.status_code == 503
        assert "kill switch" in ks_post.json()["detail"].lower()


@dataclass
class _HangingSandbox:
    sandbox_id: str = "sbx_hung_test"
    killed: bool = False

    def __post_init__(self) -> None:
        class _Cmds:
            async def run(self, cmd: str, **kwargs: Any) -> Any:
                await asyncio.sleep(5.0)
                return None

        class _Files:
            async def write_files(self, entries: list[dict[str, Any]]) -> None:
                return None

            async def read(self, path: str) -> str:
                return ""

        self.commands = _Cmds()
        self.files = _Files()

    async def kill(self) -> bool:
        self.killed = True
        return True


def test_enqueue_e2b_kills_hung_sandbox_in_finally_and_redacts_secrets(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = tmp_path / "hung_e2b.db"
    hung_sbx = _HangingSandbox()

    async def fake_sandbox_create(**kwargs: Any) -> _HangingSandbox:
        return hung_sbx

    monkeypatch.setenv("DETONATE_DEPLOY_MODE", "public")
    monkeypatch.setenv("DETONATE_ALLOW_LOCAL", "false")
    monkeypatch.setenv("DETONATE_PUBLIC_URL", "https://detonate-203-0-113-5.sslip.io")
    monkeypatch.setenv("DETONATE_LIVE_ENABLED", "true")
    monkeypatch.setenv("DETONATE_LIVE_TIMEOUT_SECONDS", "0.2")
    monkeypatch.setenv("DETONATE_E2B_TEMPLATE", "detonate-mcp-py312")
    monkeypatch.setenv("E2B_API_KEY", "e2b_secret_value_should_never_leak")
    monkeypatch.setenv("LLM_API_KEY", "sk-or-secret_value_should_never_leak")

    app = create_app(db_path=db_path, sandbox_creator=fake_sandbox_create)
    with TestClient(app) as client:
        sys_before = client.get("/api/stats/system").json()
        assert sys_before["mode"] == "live_guarded"
        assert sys_before["live_available"] is True

        resp = client.post("/api/detonations", json={"seed_name": "benign", "mode": "e2b"})
        assert resp.status_code == 202
        det_id = resp.json()["detonation_id"]
        assert resp.json()["mode"] == "live E2B + LLM"

        # Immediate second Live POST while first is hung must return 409 Conflict (depth-1 queue)
        conflict = client.post("/api/detonations", json={"seed_name": "clean_malicious", "mode": "e2b"})
        assert conflict.status_code == 409
        assert det_id in conflict.json()["detail"] or "busy" in conflict.json()["detail"].lower()

        # Poll until timeout kills the hung sandbox and marks FAILED
        deadline = time.monotonic() + 5.0
        final_ev = None
        while time.monotonic() < deadline:
            ev = client.get(f"/api/detonations/{det_id}/events?after=0").json()
            if ev["status"] in ("completed", "failed"):
                final_ev = ev
                break
            time.sleep(0.05)

        assert final_ev is not None
        assert final_ev["status"] == "failed"
        assert hung_sbx.killed is True

        detail = client.get(f"/api/detonations/{det_id}").json()
        assert detail["honeypot_url"].startswith("https://detonate-203-0-113-5.sslip.io/hit/")
        assert "detonate-203-0-113-5.sslip.io" in detail["allow_out"]

    # Also test secret redaction filter directly
    flt = SecretRedactionFilter(["e2b_secret_value_should_never_leak", "sk-or-secret_value_should_never_leak"])
    rec = logging.LogRecord("detonate", logging.ERROR, __file__, 1, "Failed key=%s", ("e2b_secret_value_should_never_leak",), None)
    flt.filter(rec)
    assert "e2b_secret_value_should_never_leak" not in rec.getMessage()
    assert "[REDACTED]" in rec.getMessage()


def test_working_db_copy_and_retention_pruning_preserve_curated_baseline_rows(tmp_path: Path) -> None:
    baseline_db = tmp_path / "baseline.db"
    working_db = tmp_path / "runtime" / "detonate.db"

    now = time.time()
    old_ts = now - (30 * 86400)  # 30 days old (simulates Jan judging week vs Dec 17 baseline)

    b_store = TraceStore(baseline_db)
    b_store.register_detonation("det_curated_1", "benign", "t1", "AKIA1111222233334444", "https://hp/1", started_at=old_ts)
    b_store.finish_detonation("det_curated_1", 100.0, "local:userspace_http_proxy", finished_at=old_ts + 1.0)
    b_store.close()

    baseline_hash = _db_sha256(baseline_db)
    copied = ensure_working_db(working_db, baseline_db)
    assert copied is True
    assert working_db.is_file()

    # Add 1 old runtime row (> 7d) and 1 recent runtime row (< 7d)
    w_store = TraceStore(working_db)
    w_store.register_detonation("det_runtime_old", "benign", "t2", "AKIA1111222233334444", "https://hp/2", started_at=now - 10 * 86400)
    w_store.finish_detonation("det_runtime_old", 100.0, "hybrid:e2b_network_policy+userspace_http_proxy", finished_at=now - 10 * 86400 + 1.0)
    w_store.register_detonation("det_runtime_new", "benign", "t3", "AKIA1111222233334444", "https://hp/3", started_at=now - 3600)
    w_store.finish_detonation("det_runtime_new", 100.0, "hybrid:e2b_network_policy+userspace_http_proxy", finished_at=now - 3599)

    pruned = prune_old_runtime_rows(
        working_db,
        retention_days=7,
        protected_ids={"det_curated_1"},
        now=now,
    )
    assert pruned == 1

    remaining_ids = {d.detonation_id for d in w_store.list_detonations()}
    assert remaining_ids == {"det_curated_1", "det_runtime_new"}
    w_store.close()
    assert _db_sha256(baseline_db) == baseline_hash
