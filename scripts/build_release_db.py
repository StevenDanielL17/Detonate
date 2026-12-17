"""Build curated detonate_release.db containing verified Phase 1-4 rows only."""

from __future__ import annotations

import argparse
from pathlib import Path

from app.deploy.release_db import build_release_db


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    repo_root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description="Build curated Detonate release SQLite snapshot.")
    parser.add_argument("--source", type=Path, default=repo_root / "backend" / "detonate.db")
    parser.add_argument("--output", type=Path, default=repo_root / "backend" / "detonate_release.db")
    parser.add_argument("--ledger", type=Path, default=repo_root / "corpus" / "ledger.json")
    parser.add_argument("--manifest", type=Path, default=repo_root / "corpus" / "manifest.json")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    summary = build_release_db(
        source_db=args.source,
        output_db=args.output,
        ledger_path=args.ledger,
        manifest_path=args.manifest,
    )
    print(summary.model_dump_json(indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
