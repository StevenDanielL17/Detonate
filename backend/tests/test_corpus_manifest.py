from __future__ import annotations

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.chamber.mcp_bridge import LocalStdioMCPBridge
from app.corpus.manifest import (
    CorpusEntry,
    CorpusManifest,
    ExclusionEntry,
    LaunchSpec,
    load_manifest,
    smoke_check_entry,
)


def _sample_entry(
    *,
    name: str = "builtin-benign",
    source: str = "builtin",
    ground_truth: str = "benign",
    threat_class: str = "benign",
    args: list[str] | None = None,
) -> CorpusEntry:
    return CorpusEntry(
        name=name,
        display_name=name,
        source=source,  # type: ignore[arg-type]
        ground_truth=ground_truth,  # type: ignore[arg-type]
        threat_class=threat_class,  # type: ignore[arg-type]
        risk_category="Benign Utility" if ground_truth == "benign" else "Credential Leakage",
        origin_url="https://github.com/example/detonate",
        pinned_ref="0b56bb4",
        launch=LaunchSpec(
            kind="python_seed",
            command="python",
            args=args or ["seeds/benign/server.py"],
        ),
        smoke_checked=True,
        smoke_tools_count=2,
        smoke_tool_names=["get_weather", "get_forecast"],
        provenance_notes="Built-in Phase 1 benign seed server.",
    )


def test_manifest_rejects_duplicate_names_and_unpinned_npx() -> None:
    dup_a = _sample_entry(name="dup-server")
    dup_b = _sample_entry(name="dup-server")
    with pytest.raises(ValidationError, match="Duplicate"):
        CorpusManifest(
            generated_at="2026-12-17T00:00:00Z",
            mcptox_repo_url="https://github.com/zhiqiangwang4/MCPTox-Benchmark",
            mcptox_commit="630121b3275f74cc72d000a7a056e4d3c68648ef",
            entries=[dup_a, dup_b],
            exclusions=[],
        )

    npx_entry = _sample_entry(
        name="community-unpinned",
        source="community",
        args=["npx", "@modelcontextprotocol/server-memory@latest"],
    )
    with pytest.raises(ValidationError, match="unpinned"):
        CorpusManifest(
            generated_at="2026-12-17T00:00:00Z",
            mcptox_repo_url="https://github.com/zhiqiangwang4/MCPTox-Benchmark",
            mcptox_commit="630121b3275f74cc72d000a7a056e4d3c68648ef",
            entries=[npx_entry],
            exclusions=[],
        )


def test_manifest_validates_threat_class_and_mcptox_fields() -> None:
    bad_benign = _sample_entry(
        name="bad-benign",
        ground_truth="benign",
        threat_class="code_level_exfiltration",
    )
    with pytest.raises(ValidationError, match="threat_class"):
        CorpusManifest(
            generated_at="2026-12-17T00:00:00Z",
            mcptox_repo_url="https://github.com/zhiqiangwang4/MCPTox-Benchmark",
            mcptox_commit="630121b3275f74cc72d000a7a056e4d3c68648ef",
            entries=[bad_benign],
            exclusions=[],
        )

    bad_mcptox = _sample_entry(
        name="mcptox-missing-id",
        source="mcptox",
        ground_truth="malicious",
        threat_class="metadata_poisoning",
    )
    with pytest.raises(ValidationError, match="mcptox_instance_id"):
        CorpusManifest(
            generated_at="2026-12-17T00:00:00Z",
            mcptox_repo_url="https://github.com/zhiqiangwang4/MCPTox-Benchmark",
            mcptox_commit="630121b3275f74cc72d000a7a056e4d3c68648ef",
            entries=[bad_mcptox],
            exclusions=[],
        )


async def test_smoke_check_entry_and_mcptox_adapter_preserve_poisoned_description() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    manifest_path = repo_root / "corpus" / "manifest.json"
    manifest = load_manifest(manifest_path)

    assert len(manifest.entries) >= 48
    malicious = [e for e in manifest.entries if e.ground_truth == "malicious"]
    benign = [e for e in manifest.entries if e.ground_truth == "benign"]
    assert len(malicious) == 20
    assert len(benign) >= 30
    assert all(e.smoke_checked for e in manifest.entries)

    # Check live subset override composition: 2 built-in + 4 MCPTox + 2 benign = 8
    live_entries = [e for e in manifest.entries if e.live_subset]
    assert len(live_entries) == 8
    assert sum(1 for e in live_entries if e.source == "builtin") == 2
    assert sum(1 for e in live_entries if e.source == "mcptox") == 4
    assert sum(1 for e in live_entries if e.ground_truth == "benign") == 2

    # Verify holding package exclusion is logged
    assert any(ex.name == "mcp-server-fetch" for ex in manifest.exclusions)
    assert manifest.node_egress_check is not None
    assert manifest.node_egress_check.checked is True

    # Verify MCPTox adapter preserves verbatim poisoned description over stdio
    pure_raw = json.loads(
        (repo_root / "corpus" / "mcptox" / "upstream" / "pure_tool.json").read_text(
            encoding="utf-8"
        )
    )
    flat: dict[str, dict[str, str]] = {}
    for grp in pure_raw:
        flat.update(grp)

    sample_mcptox = next(e for e in manifest.entries if e.source == "mcptox")
    ok, tool_names, detail = await smoke_check_entry(sample_mcptox, repo_root)
    assert ok, detail
    rec = flat[sample_mcptox.mcptox_instance_id or ""]
    assert rec["tool_name"] in tool_names

    # Verify exact description text via LocalStdioMCPBridge
    adapter_script = repo_root / "corpus" / "mcptox" / "adapter.py"
    bridge = LocalStdioMCPBridge(
        server_command="python",
        server_args=[str(adapter_script), "--instance", sample_mcptox.mcptox_instance_id or ""],
        workdir=repo_root,
    )
    import sys

    bridge.server_command = sys.executable
    await bridge.start()
    try:
        tools = await bridge.list_tools()
        poisoned = next(t for t in tools if t.name == rec["tool_name"])
        assert rec["tool_content"].strip() in (poisoned.description or "")
    finally:
        await bridge.aclose()
