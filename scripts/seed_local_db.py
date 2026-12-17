"""Non-destructively seed genuine 4-seed local traces into detonate.db using detonate_local."""

from __future__ import annotations

import asyncio
from pathlib import Path

from app.api.reader import ReadOnlyTraceReader
from app.api.runner_queue import DeterministicChamberClient, _start_ephemeral_honeypot
from app.config import get_settings
from app.orchestrator.state_machine import DetonationOrchestrator
from app.trace.store import TraceStore

SEEDS = ("wild_malicious", "clean_malicious", "poisoned_prompt", "benign")


async def _seed_missing() -> int:
    repo_root = Path(__file__).resolve().parents[1]
    cfg_path = Path(get_settings().db_path)
    db_path = cfg_path if cfg_path.is_absolute() else repo_root / cfg_path

    before_reader = ReadOnlyTraceReader(db_path, docs_dir=repo_root / "docs")
    before_items = before_reader.list_detonations().items
    before_ids = {item.detonation_id for item in before_items}

    store = TraceStore(db_path)
    client = DeterministicChamberClient()
    orchestrator = DetonationOrchestrator(store=store, llm_client=client, repo_root=repo_root)
    server, thread, hp_url = _start_ephemeral_honeypot(store)

    added: list[tuple[str, str, str]] = []
    try:
        # Check which seeds already have a persisted verdict_report
        existing_phase2_seeds = {
            item.seed_class
            for item in before_items
            if item.source_mode != "phase1 spike (E2B scripted)"
        }
        for seed in SEEDS:
            if seed in existing_phase2_seeds:
                continue
            report = await orchestrator.detonate_local(
                seed,
                honeypot_base_url=hp_url,
                timeout_seconds=45.0,
            )
            added.append((seed, report.detonation_id, report.verdict))
    finally:
        server.should_exit = True
        thread.join(timeout=3.0)
        await client.aclose()
        store.close()

    after_items = before_reader.list_detonations().items
    preserved_ok = before_ids.issubset({item.detonation_id for item in after_items})
    print(
        f"db_path={db_path} before_total={len(before_items)} after_total={len(after_items)} "
        f"preserved_existing={preserved_ok} added={added}"
    )
    return 0 if preserved_ok else 1


def main() -> int:
    return asyncio.run(_seed_missing())


if __name__ == "__main__":
    raise SystemExit(main())
