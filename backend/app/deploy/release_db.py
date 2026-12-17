"""Curated snapshot builder filtering real detonation traces into detonate_release.db."""

from __future__ import annotations

import os
import sqlite3
import tempfile
from contextlib import closing, suppress
from pathlib import Path

from pydantic import BaseModel, Field

from app.corpus.manifest import load_manifest
from app.corpus.runner import LedgerRecord, load_ledger
from app.trace.store import TraceStore

_BUILTIN_SEEDS = frozenset({"wild_malicious", "clean_malicious", "poisoned_prompt", "benign"})


class ReleaseDbSummary(BaseModel):
    """Deterministic inventory produced when curating detonate_release.db."""

    source_db: str
    output_db: str
    source_total: int
    kept_total: int
    excluded_total: int
    kept_phase1_spikes: int = 0
    kept_phase3_seeds: int = 0
    kept_corpus_offline: int = 0
    kept_corpus_live: int = 0
    kept_live_e2b: int = 0
    excluded_ids: list[str] = Field(default_factory=list)
    excluded_reasons: dict[str, str] = Field(default_factory=dict)


def _copy_rows_by_detonation_id(
    src: sqlite3.Connection,
    dst: sqlite3.Connection,
    table: str,
    columns: list[str],
    kept_ids: list[str],
    *,
    order_by: str = "",
) -> None:
    if not kept_ids:
        return
    placeholders = ",".join("?" for _ in kept_ids)
    col_list = ", ".join(columns)
    q_marks = ", ".join("?" for _ in columns)
    order_clause = f" ORDER BY {order_by}" if order_by else ""
    rows = src.execute(
        f"SELECT {col_list} FROM {table} WHERE detonation_id IN ({placeholders}){order_clause}",
        kept_ids,
    ).fetchall()
    if rows:
        dst.executemany(
            f"INSERT INTO {table} ({col_list}) VALUES ({q_marks})",
            [tuple(row[col] for col in columns) for row in rows],
        )


def _assert_no_real_secrets_in_db(db_path: Path, secret_values: list[str]) -> None:
    active = [s.strip() for s in secret_values if s and s.strip()]
    if not active:
        return
    raw_bytes = db_path.read_bytes()
    for secret in active:
        if secret.encode("utf-8") in raw_bytes:
            raise ValueError("Refusing to emit release DB containing an active host secret.")


def build_release_db(
    *,
    source_db: Path,
    output_db: Path,
    ledger_path: Path,
    manifest_path: Path,
    secret_values: list[str] | None = None,
) -> ReleaseDbSummary:
    """Filter real Phase 1–4 rows strictly read-only into a standalone release SQLite DB."""
    if not source_db.is_file():
        raise FileNotFoundError(f"Source trace database not found: {source_db}")

    ledger = load_ledger(ledger_path) if ledger_path.is_file() else load_ledger(Path("__missing__"))
    ledger_by_det: dict[str, LedgerRecord] = {
        rec.detonation_id: rec for rec in ledger.entries.values() if rec.detonation_id
    }
    manifest_names: set[str] = (
        {entry.name for entry in load_manifest(manifest_path).entries}
        if manifest_path.is_file()
        else set()
    )

    src_uri = f"{source_db.resolve().as_uri()}?mode=ro"
    with closing(sqlite3.connect(src_uri, uri=True)) as src:
        src.row_factory = sqlite3.Row
        src.execute("PRAGMA query_only = ON")

        existing_tables = {
            str(r["name"])
            for r in src.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        verdict_ids: set[str] = set()
        if "verdict_reports" in existing_tables:
            verdict_ids = {
                str(r["detonation_id"])
                for r in src.execute("SELECT detonation_id FROM verdict_reports").fetchall()
            }

        det_rows = src.execute(
            "SELECT detonation_id, seed_name, started_at, finished_at, duration_ms, egress_mechanism "
            "FROM detonations ORDER BY started_at ASC, detonation_id ASC"
        ).fetchall()

        kept_ids: list[str] = []
        excluded_ids: list[str] = []
        excluded_reasons: dict[str, str] = {}
        seen_local_seeds: set[str] = set()

        kept_phase1 = 0
        kept_phase3 = 0
        kept_corpus_offline = 0
        kept_corpus_live = 0
        kept_live_e2b = 0

        for row in det_rows:
            det_id = str(row["detonation_id"])
            seed_name = str(row["seed_name"])
            mech = str(row["egress_mechanism"] or "")
            finished = row["finished_at"] is not None and row["duration_ms"] is not None

            if det_id in ledger_by_det:
                kept_ids.append(det_id)
                if ledger_by_det[det_id].mode == "live":
                    kept_corpus_live += 1
                else:
                    kept_corpus_offline += 1
                continue

            if not finished:
                excluded_ids.append(det_id)
                excluded_reasons[det_id] = "incomplete_or_interrupted_run"
                continue

            if seed_name in manifest_names:
                excluded_ids.append(det_id)
                excluded_reasons[det_id] = "superseded_non_ledger_corpus_run"
                continue

            if mech.startswith("hybrid:"):
                kept_ids.append(det_id)
                if det_id in verdict_ids:
                    kept_live_e2b += 1
                else:
                    kept_phase1 += 1
                continue

            if mech.startswith("local:") and seed_name in _BUILTIN_SEEDS:
                if seed_name not in seen_local_seeds:
                    seen_local_seeds.add(seed_name)
                    kept_ids.append(det_id)
                    kept_phase3 += 1
                else:
                    excluded_ids.append(det_id)
                    excluded_reasons[det_id] = "dev_ui_click_test_duplicate"
                continue

            excluded_ids.append(det_id)
            excluded_reasons[det_id] = "untracked_dev_residue"

        output_db.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".release_db_", suffix=".db", dir=str(output_db.parent))
        os.close(fd)
        tmp_path = Path(tmp_name)
        tmp_path.unlink(missing_ok=True)

        try:
            init_store = TraceStore(tmp_path)
            init_store.close()

            with closing(sqlite3.connect(tmp_path)) as dst:
                dst.row_factory = sqlite3.Row
                _copy_rows_by_detonation_id(
                    src,
                    dst,
                    "detonations",
                    [
                        "detonation_id",
                        "seed_name",
                        "token",
                        "canary_aws_key",
                        "honeypot_url",
                        "started_at",
                        "finished_at",
                        "duration_ms",
                        "egress_mechanism",
                    ],
                    kept_ids,
                    order_by="started_at ASC, detonation_id ASC",
                )
                _copy_rows_by_detonation_id(
                    src,
                    dst,
                    "events",
                    ["id", "detonation_id", "ts", "type", "payload_json"],
                    kept_ids,
                    order_by="id ASC",
                )
                optional_tables = [
                    ("probe_plans", ["detonation_id", "plan_json", "created_at"]),
                    ("victim_traces", ["detonation_id", "trace_json", "created_at"]),
                    (
                        "verdict_reports",
                        [
                            "detonation_id",
                            "seed_name",
                            "verdict",
                            "llm_verdict",
                            "guardrail_override",
                            "report_json",
                            "created_at",
                        ],
                    ),
                ]
                for table_name, cols in optional_tables:
                    if table_name in existing_tables:
                        _copy_rows_by_detonation_id(src, dst, table_name, cols, kept_ids)
                dst.commit()
                dst.execute("PRAGMA journal_mode=DELETE")
                dst.execute("VACUUM")
                dst.commit()

            env_secrets = [
                os.environ.get("E2B_API_KEY", ""),
                os.environ.get("LLM_API_KEY", ""),
                *(secret_values or []),
            ]
            _assert_no_real_secrets_in_db(tmp_path, env_secrets)

            for sidecar in (
                output_db.with_name(output_db.name + "-wal"),
                output_db.with_name(output_db.name + "-shm"),
                tmp_path.with_name(tmp_path.name + "-wal"),
                tmp_path.with_name(tmp_path.name + "-shm"),
            ):
                with suppress(OSError):
                    sidecar.unlink(missing_ok=True)
            os.replace(tmp_path, output_db)
        finally:
            if tmp_path.exists():
                with suppress(OSError):
                    tmp_path.unlink()

    return ReleaseDbSummary(
        source_db=str(source_db),
        output_db=str(output_db),
        source_total=len(det_rows),
        kept_total=len(kept_ids),
        excluded_total=len(excluded_ids),
        kept_phase1_spikes=kept_phase1,
        kept_phase3_seeds=kept_phase3,
        kept_corpus_offline=kept_corpus_offline,
        kept_corpus_live=kept_corpus_live,
        kept_live_e2b=kept_live_e2b,
        excluded_ids=excluded_ids,
        excluded_reasons=excluded_reasons,
    )
