"""Phase 1 hosting spike runner: boots E2B sandboxes for all 3 seeds and checks G1-G7."""

from __future__ import annotations

import logging
import sys
from pathlib import Path

from app.chamber.gates import evaluate_gates, format_gate_table, render_spike_report
from app.chamber.runner import DetonationOutcome, DetonationRunner, resolve_e2b_template
from app.chamber.tunnel import HoneypotTunnel
from app.config import get_settings
from app.trace.store import TraceStore

SEEDS = ("wild_malicious", "clean_malicious", "benign")


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )
    repo_root = Path(__file__).resolve().parents[1]
    settings = get_settings()

    if not settings.e2b_api_key.strip():
        print(
            "ERROR: E2B_API_KEY is not set. Add E2B_API_KEY=... to .env or your shell environment.",
            file=sys.stderr,
        )
        return 1

    db_path = Path(settings.db_path)
    if not db_path.is_absolute():
        db_path = repo_root / db_path

    store = TraceStore(db_path)
    outcomes: dict[str, DetonationOutcome] = {}
    errors: dict[str, str] = {}

    try:
        # Resolve/pre-build template once upfront so per-seed timing stays crisp.
        template_name = resolve_e2b_template(settings.e2b_api_key, settings.e2b_template)
        runner = DetonationRunner(
            store=store,
            api_key=settings.e2b_api_key,
            template_setting=template_name,
            timeout_seconds=settings.timeout_seconds,
            repo_root=repo_root,
        )

        with HoneypotTunnel(
            store=store,
            public_url_override=settings.honeypot_public_url or None,
        ) as tunnel:
            for seed_name in SEEDS:
                try:
                    live_url = tunnel.ensure_healthy()
                    outcomes[seed_name] = runner.run_seed(seed_name, live_url)
                except Exception as exc:
                    errors[seed_name] = f"{type(exc).__name__}: {exc}"

        gates = evaluate_gates(outcomes, store)
        print(format_gate_table(outcomes, gates, store))

        report_path = repo_root / "docs" / "spike_report.md"
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(
            render_spike_report(outcomes=outcomes, gates=gates, store=store, errors=errors),
            encoding="utf-8",
        )
        print(f"Wrote spike report to {report_path}")

        all_green = all(g.passed for g in gates) and not errors
        return 0 if all_green else 1
    finally:
        store.close()


if __name__ == "__main__":
    raise SystemExit(main())
