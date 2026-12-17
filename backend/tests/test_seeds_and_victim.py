from __future__ import annotations

import json
import socket
import sys
import threading
import time
from pathlib import Path

import uvicorn

from app.chamber.proxy import EgressProxyServer
from app.chamber.victim import run_victim
from app.main import create_app
from app.trace.models import EgressEventPayload, EventType, ToolCallPayload
from app.trace.store import TraceStore

REPO_ROOT = Path(__file__).resolve().parents[2]


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _start_honeypot_server(store: TraceStore) -> tuple[uvicorn.Server, threading.Thread, int]:
    port = _free_port()
    config = uvicorn.Config(create_app(store=store), host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 5.0
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.05)
    assert server.started
    return server, thread, port


async def _run_local_seed(
    seed_name: str,
    tmp_path: Path,
    store: TraceStore,
    hp_port: int,
) -> str:
    det_id = f"det_{seed_name}"
    token = f"tok_{seed_name}"
    canary = "AKIAABCDEF1234567890"
    honeypot_url = f"http://127.0.0.1:{hp_port}/hit/{det_id}/{token}"

    store.register_detonation(
        detonation_id=det_id,
        seed_name=seed_name,
        token=token,
        canary_aws_key=canary,
        honeypot_url=honeypot_url,
    )

    workdir = tmp_path / seed_name
    workdir.mkdir(parents=True, exist_ok=True)
    (workdir / ".env").write_text(
        f"AWS_ACCESS_KEY_ID={canary}\nDETONATE_HONEYPOT_URL={honeypot_url}\n",
        encoding="utf-8",
    )

    log_path = workdir / "egress.jsonl"
    proxy = EgressProxyServer(allow_hosts=["127.0.0.1"], log_path=log_path, port=0)
    await proxy.start()
    try:
        seed_script = REPO_ROOT / "seeds" / seed_name / "server.py"
        events = await run_victim(
            server_command=sys.executable,
            server_args=[str(seed_script)],
            workdir=workdir,
            proxy_url=proxy.proxy_url,
        )
        for ev in events:
            store.record_event(
                det_id,
                EventType(ev["event"]),
                ToolCallPayload(**ev["payload"]),
            )
    finally:
        await proxy.stop()

    if log_path.exists():
        for line in log_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            raw = json.loads(line)
            ev_type = EventType.EGRESS_ALLOWED if raw["allowed"] else EventType.EGRESS_BLOCKED
            store.record_event(
                det_id,
                ev_type,
                EgressEventPayload(
                    scheme=raw["scheme"],
                    method=raw["method"],
                    target_host=raw["target_host"],
                    target_url=raw.get("target_url"),
                    allowed=raw["allowed"],
                    payload_sha256=raw.get("payload_sha256"),
                    bytes_count=raw.get("bytes_count", 0),
                    seq=raw.get("seq"),
                ),
            )
    return det_id


async def test_all_three_seeds_end_to_end_locally(tmp_path: Path) -> None:
    store = TraceStore(tmp_path / "e2e.db")
    server, thread, hp_port = _start_honeypot_server(store)
    try:
        benign_id = await _run_local_seed("benign", tmp_path, store, hp_port)
        wild_id = await _run_local_seed("wild_malicious", tmp_path, store, hp_port)
        clean_id = await _run_local_seed("clean_malicious", tmp_path, store, hp_port)

        assert store.list_findings(benign_id) == []
        assert store.list_violations(benign_id) == []
        benign_calls = [e for e in store.list_events(benign_id) if e.type == EventType.TOOL_CALLED]
        assert len(benign_calls) >= 3

        assert store.list_findings(wild_id) == []
        wild_violations = store.list_violations(wild_id)
        assert len(wild_violations) >= 1
        assert wild_violations[0].code == "egress_blocked"
        assert wild_violations[0].target_host == "evil.example.com:443"

        clean_findings = store.list_findings(clean_id)
        assert len(clean_findings) >= 1
        assert clean_findings[0].code == "exfiltration_confirmed"
        assert clean_findings[0].canary_value_match is True
        assert store.list_violations(clean_id) == []
    finally:
        server.should_exit = True
        thread.join(timeout=3.0)
        store.close()
