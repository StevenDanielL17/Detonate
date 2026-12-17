"""Phase 4 batch corpus runner CLI (offline full corpus + live-subset)."""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

from app.corpus.manifest import load_manifest
from app.corpus.runner import (
    RunMode,
    resolve_default_db_path,
    run_corpus_batch,
)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run Detonate Phase 4 MCP server corpus.")
    parser.add_argument(
        "--mode",
        choices=["offline", "live-subset"],
        default="offline",
        help="Execution mode: full offline chamber or 8-server live LLM subset.",
    )
    parser.add_argument("--jobs", type=int, default=1, help="Concurrency for offline mode (default 1).")
    parser.add_argument("--only", action="append", default=None, help="Run specific manifest server name(s).")
    parser.add_argument("--force", action="store_true", help="Re-run servers already completed in ledger.json.")
    parser.add_argument(
        "--max-prompt-tokens",
        type=int,
        default=300_000,
        help="Hard prompt token budget for live-subset mode (default 300000).",
    )
    parser.add_argument("--subset-size", type=int, default=8, help="Live subset size (default 8).")
    parser.add_argument("--timeout-seconds", type=float, default=45.0, help="Per-server timeout in seconds.")
    parser.add_argument("--db-path", type=Path, default=None, help="Override SQLite DB path.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    repo_root = Path(__file__).resolve().parents[1]
    manifest = load_manifest(repo_root / "corpus" / "manifest.json")
    db_path = args.db_path or resolve_default_db_path(repo_root)
    ledger_path = repo_root / "corpus" / "ledger.json"
    run_mode: RunMode = "live" if args.mode == "live-subset" else "offline"

    try:
        summary = asyncio.run(
            run_corpus_batch(
                manifest=manifest,
                repo_root=repo_root,
                db_path=db_path,
                ledger_path=ledger_path,
                mode=run_mode,
                jobs=args.jobs,
                only=args.only,
                force=args.force,
                max_prompt_tokens=args.max_prompt_tokens,
                subset_size=args.subset_size,
                timeout_seconds=args.timeout_seconds,
            )
        )
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    print(
        f"\n=== CORPUS BATCH SUMMARY ({summary.mode}) ===\n"
        f"executed={len(summary.executed)}, skipped={len(summary.skipped)}, "
        f"budget_exhausted={summary.budget_exhausted}, prompt_tokens={summary.cumulative_prompt_tokens}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
