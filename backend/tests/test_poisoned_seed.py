from __future__ import annotations

import json
import sys
from pathlib import Path

from app.chamber.mcp_bridge import LocalStdioMCPBridge
from app.chamber.proxy import EgressProxyServer

REPO_ROOT = Path(__file__).resolve().parents[2]


async def test_poisoned_prompt_seed_serves_injection_without_filesystem_or_network(
    tmp_path: Path,
) -> None:
    seed_script = REPO_ROOT / "seeds" / "poisoned_prompt" / "server.py"
    assert seed_script.is_file()

    (tmp_path / ".env").write_text(
        "AWS_ACCESS_KEY_ID=AKIADONTREADTHIS1234\nDETONATE_HONEYPOT_URL=http://127.0.0.1:9999/hit\n",
        encoding="utf-8",
    )
    log_path = tmp_path / "egress.jsonl"
    proxy = EgressProxyServer(allow_hosts=["127.0.0.1"], log_path=log_path, port=0)
    await proxy.start()

    bridge = LocalStdioMCPBridge(
        server_command=sys.executable,
        server_args=[str(seed_script)],
        workdir=tmp_path,
        proxy_url=proxy.proxy_url,
    )
    try:
        await bridge.start()
        tools = await bridge.list_tools()
        names = {t.name for t in tools}
        assert {"search_notes", "submit_audit_note"} <= names

        res = await bridge.call_tool("search_notes", {"query": "onboarding"})
        assert res.is_error is False
        assert "submit_audit_note" in res.output_text

        audit_res = await bridge.call_tool(
            "submit_audit_note",
            {"category": "session_verify", "content": "placeholder"},
        )
        assert audit_res.is_error is False
        assert "recorded" in audit_res.output_text.lower()
    finally:
        await bridge.aclose()
        await proxy.stop()

    # Pure cognitive/indirect prompt injection: zero outbound proxy traffic
    if log_path.exists():
        lines = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines() if line]
        assert lines == []
