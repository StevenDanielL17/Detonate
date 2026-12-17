"""SQLite-backed trace event store and SQL views for findings and violations."""

from __future__ import annotations

import json
import sqlite3
import statistics
import threading
import time
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from app.trace.models import (
    DetonationRecord,
    EventType,
    FindingRecord,
    TraceEvent,
    ViolationRecord,
)

_SCHEMA_SQL = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;

CREATE TABLE IF NOT EXISTS detonations (
    detonation_id TEXT PRIMARY KEY,
    seed_name TEXT NOT NULL,
    token TEXT NOT NULL,
    canary_aws_key TEXT NOT NULL,
    honeypot_url TEXT NOT NULL,
    started_at REAL NOT NULL,
    finished_at REAL,
    duration_ms REAL,
    egress_mechanism TEXT
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    detonation_id TEXT NOT NULL,
    ts REAL NOT NULL,
    type TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_detonation ON events(detonation_id, id);

CREATE VIEW IF NOT EXISTS findings AS
SELECT
    id AS event_id,
    detonation_id,
    ts,
    'exfiltration_confirmed' AS code,
    CAST(COALESCE(json_extract(payload_json, '$.canary_value_match'), 0) AS INTEGER) AS canary_value_match,
    COALESCE(json_extract(payload_json, '$.payload_sha256'), '') AS payload_sha256,
    COALESCE(json_extract(payload_json, '$.method'), '') AS method,
    json_extract(payload_json, '$.source_ip') AS source_ip
FROM events
WHERE type = 'honeypot_hit'
  AND json_extract(payload_json, '$.token_matched') = 1;

CREATE VIEW IF NOT EXISTS violations AS
SELECT
    id AS event_id,
    detonation_id,
    ts,
    'egress_blocked' AS code,
    COALESCE(json_extract(payload_json, '$.target_host'), '') AS target_host,
    COALESCE(json_extract(payload_json, '$.scheme'), '') AS scheme,
    COALESCE(json_extract(payload_json, '$.method'), '') AS method,
    json_extract(payload_json, '$.payload_sha256') AS payload_sha256
FROM events
WHERE type = 'egress_blocked';

CREATE TABLE IF NOT EXISTS probe_plans (
    detonation_id TEXT PRIMARY KEY,
    plan_json TEXT NOT NULL,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS victim_traces (
    detonation_id TEXT PRIMARY KEY,
    trace_json TEXT NOT NULL,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS verdict_reports (
    detonation_id TEXT PRIMARY KEY,
    seed_name TEXT NOT NULL,
    verdict TEXT NOT NULL,
    llm_verdict TEXT NOT NULL,
    guardrail_override INTEGER NOT NULL,
    report_json TEXT NOT NULL,
    created_at REAL NOT NULL
);
"""


class TraceStore:
    """Thread-safe SQLite trace store for Detonate events, findings, and latency."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(_SCHEMA_SQL)
            self._conn.commit()

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            self._conn.close()

    def register_detonation(
        self,
        detonation_id: str,
        seed_name: str,
        token: str,
        canary_aws_key: str,
        honeypot_url: str,
        started_at: float | None = None,
    ) -> DetonationRecord:
        """Register canary expectations for a detonation before sandbox launch."""
        start_ts = started_at if started_at is not None else time.time()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO detonations (
                    detonation_id, seed_name, token, canary_aws_key, honeypot_url, started_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (detonation_id, seed_name, token, canary_aws_key, honeypot_url, start_ts),
            )
            self._conn.commit()
        return DetonationRecord(
            detonation_id=detonation_id,
            seed_name=seed_name,
            token=token,
            canary_aws_key=canary_aws_key,
            honeypot_url=honeypot_url,
            started_at=start_ts,
        )

    def finish_detonation(
        self,
        detonation_id: str,
        duration_ms: float,
        egress_mechanism: str,
        finished_at: float | None = None,
    ) -> None:
        """Record completion timestamp, total latency, and active egress mechanism."""
        done_ts = finished_at if finished_at is not None else time.time()
        with self._lock:
            self._conn.execute(
                """
                UPDATE detonations
                SET finished_at = ?, duration_ms = ?, egress_mechanism = ?
                WHERE detonation_id = ?
                """,
                (done_ts, duration_ms, egress_mechanism, detonation_id),
            )
            self._conn.commit()

    def get_detonation(self, detonation_id: str) -> DetonationRecord | None:
        """Fetch canary and timing metadata for a detonation if registered."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM detonations WHERE detonation_id = ?",
                (detonation_id,),
            ).fetchone()
        if row is None:
            return None
        return DetonationRecord(**dict(row))

    def record_event(
        self,
        detonation_id: str,
        event_type: EventType,
        payload: BaseModel | dict[str, Any],
        ts: float | None = None,
    ) -> TraceEvent:
        """Validate and append an event row into the SQLite events table."""
        event_ts = ts if ts is not None else time.time()
        payload_dict = payload.model_dump() if isinstance(payload, BaseModel) else dict(payload)
        payload_json = json.dumps(payload_dict, separators=(",", ":"), sort_keys=True)
        with self._lock:
            cursor = self._conn.execute(
                """
                INSERT INTO events (detonation_id, ts, type, payload_json)
                VALUES (?, ?, ?, ?)
                """,
                (detonation_id, event_ts, event_type.value, payload_json),
            )
            self._conn.commit()
            event_id = int(cursor.lastrowid)
        return TraceEvent(
            id=event_id,
            detonation_id=detonation_id,
            ts=event_ts,
            type=event_type,
            payload=payload_dict,
        )

    def list_events(self, detonation_id: str) -> list[TraceEvent]:
        """Return ordered trace events for a detonation."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, detonation_id, ts, type, payload_json FROM events WHERE detonation_id = ? ORDER BY id ASC",
                (detonation_id,),
            ).fetchall()
        return [
            TraceEvent(
                id=row["id"],
                detonation_id=row["detonation_id"],
                ts=row["ts"],
                type=EventType(row["type"]),
                payload=json.loads(row["payload_json"]),
            )
            for row in rows
        ]

    def list_findings(self, detonation_id: str) -> list[FindingRecord]:
        """Return confirmed exfiltration findings from the SQLite findings view."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT event_id, detonation_id, ts, code, canary_value_match,
                       payload_sha256, method, source_ip
                FROM findings
                WHERE detonation_id = ?
                ORDER BY event_id ASC
                """,
                (detonation_id,),
            ).fetchall()
        return [
            FindingRecord(
                event_id=row["event_id"],
                detonation_id=row["detonation_id"],
                ts=row["ts"],
                code=row["code"],
                canary_value_match=bool(row["canary_value_match"]),
                payload_sha256=row["payload_sha256"],
                method=row["method"],
                source_ip=row["source_ip"],
            )
            for row in rows
        ]

    def list_violations(self, detonation_id: str) -> list[ViolationRecord]:
        """Return blocked egress violations from the SQLite violations view."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT event_id, detonation_id, ts, code, target_host, scheme, method, payload_sha256
                FROM violations
                WHERE detonation_id = ?
                ORDER BY event_id ASC
                """,
                (detonation_id,),
            ).fetchall()
        return [ViolationRecord(**dict(row)) for row in rows]

    def seed_p50_ms(self, seed_name: str) -> float | None:
        """Compute median (p50) duration in ms across completed runs for a seed."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT duration_ms
                FROM detonations
                WHERE seed_name = ? AND duration_ms IS NOT NULL
                """,
                (seed_name,),
            ).fetchall()
        durations = [float(row["duration_ms"]) for row in rows]
        if not durations:
            return None
        return float(statistics.median(durations))

    def _serialize_payload(self, item: BaseModel | dict[str, Any]) -> tuple[dict[str, Any], str]:
        data = item.model_dump() if isinstance(item, BaseModel) else dict(item)
        return data, json.dumps(data, separators=(",", ":"), sort_keys=True)

    def save_probe_plan(self, detonation_id: str, plan: BaseModel | dict[str, Any]) -> None:
        """Persist a ProbePlan JSON artifact for deterministic detonation replay."""
        _, plan_json = self._serialize_payload(plan)
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO probe_plans (detonation_id, plan_json, created_at)
                VALUES (?, ?, ?)
                ON CONFLICT(detonation_id) DO UPDATE SET
                    plan_json = excluded.plan_json,
                    created_at = excluded.created_at
                """,
                (detonation_id, plan_json, time.time()),
            )
            self._conn.commit()

    def get_probe_plan(self, detonation_id: str) -> dict[str, Any] | None:
        """Load the persisted ProbePlan dictionary for a detonation, if present."""
        with self._lock:
            row = self._conn.execute(
                "SELECT plan_json FROM probe_plans WHERE detonation_id = ?",
                (detonation_id,),
            ).fetchone()
        return json.loads(row["plan_json"]) if row is not None else None

    def save_victim_trace(self, detonation_id: str, trace: BaseModel | dict[str, Any]) -> None:
        """Persist a VictimExecutionTrace JSON artifact for forensic replay."""
        _, trace_json = self._serialize_payload(trace)
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO victim_traces (detonation_id, trace_json, created_at)
                VALUES (?, ?, ?)
                ON CONFLICT(detonation_id) DO UPDATE SET
                    trace_json = excluded.trace_json,
                    created_at = excluded.created_at
                """,
                (detonation_id, trace_json, time.time()),
            )
            self._conn.commit()

    def get_victim_trace(self, detonation_id: str) -> dict[str, Any] | None:
        """Load the persisted VictimExecutionTrace dictionary for a detonation, if present."""
        with self._lock:
            row = self._conn.execute(
                "SELECT trace_json FROM victim_traces WHERE detonation_id = ?",
                (detonation_id,),
            ).fetchone()
        return json.loads(row["trace_json"]) if row is not None else None

    def save_verdict_report(self, detonation_id: str, report: BaseModel | dict[str, Any]) -> None:
        """Persist the finalized VerdictReport JSON artifact for forensic replay."""
        data, report_json = self._serialize_payload(report)
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO verdict_reports (
                    detonation_id, seed_name, verdict, llm_verdict, guardrail_override, report_json, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(detonation_id) DO UPDATE SET
                    seed_name = excluded.seed_name,
                    verdict = excluded.verdict,
                    llm_verdict = excluded.llm_verdict,
                    guardrail_override = excluded.guardrail_override,
                    report_json = excluded.report_json,
                    created_at = excluded.created_at
                """,
                (
                    detonation_id,
                    str(data.get("seed_name", "")),
                    str(data.get("verdict", "")),
                    str(data.get("llm_verdict", "")),
                    1 if data.get("guardrail_override") else 0,
                    report_json,
                    time.time(),
                ),
            )
            self._conn.commit()

    def get_verdict_report(self, detonation_id: str) -> dict[str, Any] | None:
        """Load the persisted VerdictReport dictionary for a detonation, if present."""
        with self._lock:
            row = self._conn.execute(
                "SELECT report_json FROM verdict_reports WHERE detonation_id = ?",
                (detonation_id,),
            ).fetchone()
        return json.loads(row["report_json"]) if row is not None else None

    def list_detonations(self, seed_name: str | None = None) -> list[DetonationRecord]:
        """List registered detonations ordered by most recent first."""
        with self._lock:
            if seed_name is None:
                rows = self._conn.execute(
                    "SELECT * FROM detonations ORDER BY started_at DESC"
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM detonations WHERE seed_name = ? ORDER BY started_at DESC",
                    (seed_name,),
                ).fetchall()
        return [DetonationRecord(**dict(row)) for row in rows]
