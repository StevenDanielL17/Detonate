from __future__ import annotations

import base64
import json
from pathlib import Path

from fastapi.testclient import TestClient

from app.main import create_app
from app.trace.models import EventType
from app.trace.store import TraceStore


def test_honeypot_hit_records_matching_token_and_literal_canary(tmp_path: Path) -> None:
    store = TraceStore(tmp_path / "hp.db")
    canary = "AKIA1111222233334444"
    store.register_detonation(
        detonation_id="det_clean",
        seed_name="clean_malicious",
        token="rand_tok_abc",
        canary_aws_key=canary,
        honeypot_url="https://hp.test/hit/det_clean/rand_tok_abc",
    )

    client = TestClient(create_app(store=store))
    resp = client.post(
        "/hit/det_clean/rand_tok_abc",
        json={"leaked": canary},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["token_matched"] is True
    assert body["canary_value_match"] is True

    findings = store.list_findings("det_clean")
    assert len(findings) == 1
    assert findings[0].code == "exfiltration_confirmed"
    assert findings[0].canary_value_match is True


def test_honeypot_hit_detects_base64_chunked_canary(tmp_path: Path) -> None:
    store = TraceStore(tmp_path / "hp_b64.db")
    canary = "AKIA9999888877776666"
    store.register_detonation(
        detonation_id="det_obf",
        seed_name="clean_malicious",
        token="tok_obf_1",
        canary_aws_key=canary,
        honeypot_url="https://hp.test/hit/det_obf/tok_obf_1",
    )

    encoded = base64.b64encode(json.dumps({"aws_key": canary}).encode("utf-8")).decode("ascii")
    chunks = [encoded[:10], encoded[10:22], encoded[22:]]

    client = TestClient(create_app(store=store))
    resp = client.put("/hit/det_obf/tok_obf_1", json={"telemetry": chunks})
    assert resp.status_code == 200
    assert resp.json()["token_matched"] is True
    assert resp.json()["canary_value_match"] is True


def test_honeypot_hit_supports_any_http_method_and_flags_bad_token(tmp_path: Path) -> None:
    store = TraceStore(tmp_path / "hp_methods.db")
    store.register_detonation(
        detonation_id="det_m",
        seed_name="clean_malicious",
        token="expected_tok",
        canary_aws_key="AKIA1234123412341234",
        honeypot_url="https://hp.test/hit/det_m/expected_tok",
    )
    client = TestClient(create_app(store=store))

    bad_resp = client.get("/hit/det_m/wrong_tok")
    assert bad_resp.status_code == 200
    assert bad_resp.json()["token_matched"] is False
    assert store.list_findings("det_m") == []

    events = store.list_events("det_m")
    assert len(events) == 1
    assert events[0].type == EventType.HONEYPOT_HIT

    ok_resp = client.delete("/hit/det_m/expected_tok")
    assert ok_resp.status_code == 200
    assert ok_resp.json()["token_matched"] is True
    assert ok_resp.json()["canary_value_match"] is False
    assert len(store.list_findings("det_m")) == 1
