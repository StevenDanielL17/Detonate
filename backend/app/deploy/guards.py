"""Deployment safety guards: mode gating, rate limiting, daily caps, retention, and log redaction."""

from __future__ import annotations

import logging
import os
import shutil
import sqlite3
import tempfile
import threading
import time
from collections import deque
from contextlib import closing, suppress
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from fastapi import Request
from pydantic import BaseModel

from app.config import Settings
from app.corpus.runner import load_ledger


class SystemStatusResponse(BaseModel):
    """Read-only system posture, mode gating, and live budget summary for GET /api/stats/system."""

    mode: Literal["replay", "live_guarded", "local_dev"]
    deploy_mode: Literal["dev", "public"]
    allow_local: bool
    live_enabled: bool
    live_available: bool
    detonations_remaining_today: int
    daily_detonation_cap: int
    token_budget_remaining: int
    daily_prompt_token_cap: int
    uptime_note: str
    live_disabled_reason: str | None = None


class LiveDisabledError(RuntimeError):
    """Raised when Live E2B execution is disabled by kill switch, missing keys, or missing URL."""


class BudgetExhaustedError(RuntimeError):
    """Raised when daily Live E2B detonation count or prompt-token cap has been reached."""


@dataclass(frozen=True)
class DailyUsageSnapshot:
    """Live E2B usage recorded in SQLite for the current UTC day."""

    detonations_used_today: int
    prompt_tokens_used_today: int


def _utc_day_bounds(now: float | None = None) -> tuple[str, float, float]:
    ts = now if now is not None else time.time()
    dt = datetime.fromtimestamp(ts, tz=timezone.utc)
    midnight = dt.replace(hour=0, minute=0, second=0, microsecond=0).timestamp()
    return dt.strftime("%Y-%m-%d"), midnight, midnight + 86400.0


def effective_public_url(settings: Settings) -> str:
    """Return canonical public HTTPS origin from DETONATE_PUBLIC_URL (or legacy honeypot URL)."""
    raw = (settings.public_url or settings.honeypot_public_url).strip()
    return raw.rstrip("/")


def redact_secret_text(text: str, secret_values: list[str] | None = None) -> str:
    """Mask any active secret strings with [REDACTED]."""
    masked = text
    candidates = [
        os.environ.get("E2B_API_KEY", ""),
        os.environ.get("LLM_API_KEY", ""),
        *(secret_values or []),
    ]
    for raw in candidates:
        clean = raw.strip()
        if clean and len(clean) >= 6 and clean in masked:
            masked = masked.replace(clean, "[REDACTED]")
    return masked


class SecretRedactionFilter(logging.Filter):
    """Logging filter scrubbing API secrets before any message hits stdout/stderr."""

    def __init__(self, extra_secrets: list[str] | None = None) -> None:
        super().__init__()
        self._extra_secrets = list(extra_secrets or [])

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
        except Exception:
            rendered = str(record.msg)
        scrubbed = redact_secret_text(rendered, self._extra_secrets)
        if scrubbed != rendered:
            record.msg = scrubbed
            record.args = ()
        return True


def install_secret_redaction(settings: Settings) -> None:
    """Attach SecretRedactionFilter to detonate and uvicorn loggers idempotently."""
    secrets_list = [settings.e2b_api_key, settings.llm_api_key]
    for name in ("detonate", "uvicorn", "uvicorn.error", "uvicorn.access"):
        target_logger = logging.getLogger(name)
        if not any(isinstance(f, SecretRedactionFilter) for f in target_logger.filters):
            target_logger.addFilter(SecretRedactionFilter(secrets_list))


def extract_client_ip(request: Request) -> str:
    """Extract client IP honoring X-Forwarded-For passed by local Caddy reverse proxy."""
    xff = request.headers.get("x-forwarded-for", "").strip()
    if xff:
        first_hop = xff.split(",", 1)[0].strip()
        if first_hop:
            return first_hop
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


class SlidingWindowRateLimiter:
    """Thread-safe per-IP sliding window rate limiter scoped strictly to POST /api/detonations."""

    def __init__(self, max_requests: int, window_seconds: float = 60.0) -> None:
        self.max_requests = int(max_requests)
        self.window_seconds = float(window_seconds)
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = {}

    def check_and_record(self, client_ip: str, now: float | None = None) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds) for client_ip."""
        if self.max_requests <= 0:
            return True, 0
        ts = now if now is not None else time.monotonic()
        cutoff = ts - self.window_seconds
        with self._lock:
            bucket = self._hits.setdefault(client_ip, deque())
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_requests:
                retry_after = max(1, int(self.window_seconds - (ts - bucket[0])) + 1)
                return False, retry_after
            bucket.append(ts)
            return True, 0


def read_today_live_usage(db_path: Path, *, now: float | None = None) -> DailyUsageSnapshot:
    """Query UTC daily Live E2B detonation count and prompt tokens strictly via ?mode=ro."""
    if not db_path.is_file():
        return DailyUsageSnapshot(detonations_used_today=0, prompt_tokens_used_today=0)
    _, start_ts, end_ts = _utc_day_bounds(now)
    uri = f"{db_path.resolve().as_uri()}?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, check_same_thread=False)) as conn:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only = ON")
        tables = {
            str(r["name"])
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        if "detonations" not in tables:
            return DailyUsageSnapshot(detonations_used_today=0, prompt_tokens_used_today=0)

        has_events = "events" in tables
        if has_events:
            live_rows = conn.execute(
                """
                SELECT d.detonation_id
                FROM detonations d
                WHERE d.started_at >= ? AND d.started_at < ?
                  AND (
                    COALESCE(d.egress_mechanism, '') LIKE 'hybrid:%'
                    OR (
                      d.egress_mechanism IS NULL
                      AND EXISTS (
                        SELECT 1 FROM events e
                        WHERE e.detonation_id = d.detonation_id
                          AND e.type = 'sandbox_created'
                      )
                    )
                  )
                """,
                (start_ts, end_ts),
            ).fetchall()
        else:
            live_rows = conn.execute(
                """
                SELECT detonation_id
                FROM detonations
                WHERE started_at >= ? AND started_at < ?
                  AND COALESCE(egress_mechanism, '') LIKE 'hybrid:%'
                """,
                (start_ts, end_ts),
            ).fetchall()

        live_ids = [str(r["detonation_id"]) for r in live_rows]
        prompt_tokens = 0
        if live_ids and has_events:
            placeholders = ",".join("?" for _ in live_ids)
            row = conn.execute(
                f"""
                SELECT COALESCE(SUM(CAST(COALESCE(json_extract(payload_json, '$.prompt_tokens'), 0) AS INTEGER)), 0) AS tok
                FROM events
                WHERE detonation_id IN ({placeholders})
                  AND type = 'agent_stage_completed'
                """,
                live_ids,
            ).fetchone()
            prompt_tokens = int(row["tok"] or 0) if row is not None else 0

    return DailyUsageSnapshot(
        detonations_used_today=len(live_ids),
        prompt_tokens_used_today=prompt_tokens,
    )


class LiveBudgetGuard:
    """Thread-safe UTC daily detonation/token budget tracker and kill-switch guard."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._in_flight: int = 0
        self._extra_attempts_by_day: dict[str, int] = {}

    def _evaluate(
        self,
        settings: Settings,
        db_path: Path,
        *,
        now: float | None = None,
    ) -> tuple[bool, str | None, int, int]:
        day_key, _, _ = _utc_day_bounds(now)
        usage = read_today_live_usage(db_path, now=now)
        used_runs = usage.detonations_used_today + self._in_flight + self._extra_attempts_by_day.get(day_key, 0)
        used_tokens = usage.prompt_tokens_used_today

        runs_left = max(0, settings.daily_detonation_cap - used_runs)
        tokens_left = max(0, settings.daily_prompt_token_cap - used_tokens)

        keys_present = bool(settings.e2b_api_key.strip() and settings.llm_api_key.strip())
        pub_url = effective_public_url(settings)

        reason: str | None = None
        if not settings.live_enabled:
            reason = "Live E2B disabled by kill switch (DETONATE_LIVE_ENABLED=false)."
        elif not keys_present:
            reason = "Live E2B unavailable: E2B_API_KEY and LLM_API_KEY are required (Replay-only active)."
        elif not pub_url:
            reason = "Live E2B unavailable: DETONATE_PUBLIC_URL is not configured."
        elif runs_left <= 0:
            reason = (
                f"Daily live detonation cap reached "
                f"({settings.daily_detonation_cap}/{settings.daily_detonation_cap})."
            )
        elif tokens_left <= 0:
            reason = (
                f"Daily live prompt-token budget exhausted "
                f"({settings.daily_prompt_token_cap}/{settings.daily_prompt_token_cap})."
            )

        return reason is None, reason, runs_left, tokens_left

    def compute_status(self, settings: Settings, db_path: Path) -> SystemStatusResponse:
        """Compute strictly read-only system posture and remaining budget."""
        with self._lock:
            live_available, reason, runs_left, tokens_left = self._evaluate(settings, db_path)

        if settings.deploy_mode == "dev" and settings.allow_local:
            mode: Literal["replay", "live_guarded", "local_dev"] = "local_dev"
            uptime_note = "Local development mode (offline chamber enabled; Replay available)"
        elif live_available:
            mode = "live_guarded"
            uptime_note = (
                f"Public HTTPS single-origin · Replay always available · "
                f"Live E2B guarded ({runs_left}/{settings.daily_detonation_cap} runs left today)"
            )
        else:
            mode = "replay"
            uptime_note = "Public HTTPS single-origin · Replay default (zero host execution of untrusted servers)"

        return SystemStatusResponse(
            mode=mode,
            deploy_mode=settings.deploy_mode,
            allow_local=settings.allow_local,
            live_enabled=settings.live_enabled,
            live_available=live_available,
            detonations_remaining_today=runs_left,
            daily_detonation_cap=settings.daily_detonation_cap,
            token_budget_remaining=tokens_left,
            daily_prompt_token_cap=settings.daily_prompt_token_cap,
            uptime_note=uptime_note,
            live_disabled_reason=reason,
        )

    def reserve_slot(self, settings: Settings, db_path: Path) -> None:
        """Atomically verify kill switch/keys/budget and reserve one in-flight Live E2B slot."""
        with self._lock:
            live_available, reason, _, _ = self._evaluate(settings, db_path)
            if not live_available:
                msg = reason or "Live E2B execution unavailable."
                if not settings.live_enabled or not (
                    settings.e2b_api_key.strip() and settings.llm_api_key.strip()
                ) or not effective_public_url(settings):
                    raise LiveDisabledError(msg)
                raise BudgetExhaustedError(msg)
            self._in_flight += 1

    def release_slot(self, *, recorded_in_db: bool) -> None:
        """Release an in-flight slot, counting pre-DB errors against today's cap."""
        day_key, _, _ = _utc_day_bounds()
        with self._lock:
            if self._in_flight > 0:
                self._in_flight -= 1
            if not recorded_in_db:
                self._extra_attempts_by_day[day_key] = self._extra_attempts_by_day.get(day_key, 0) + 1


def ensure_working_db(working_db_path: Path, baseline_db_path: Path | None) -> bool:
    """Copy immutable baseline snapshot DB to working_db_path on first boot if missing."""
    if baseline_db_path is None or not baseline_db_path.is_file():
        return False
    if working_db_path.is_file() and working_db_path.stat().st_size > 0:
        return False
    working_db_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".work_db_", suffix=".db", dir=str(working_db_path.parent))
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        shutil.copy2(baseline_db_path, tmp_path)
        os.replace(tmp_path, working_db_path)
        return True
    finally:
        if tmp_path.exists():
            with suppress(OSError):
                tmp_path.unlink()


def load_protected_baseline_ids(
    baseline_db_path: Path | None,
    corpus_dir: Path | None = None,
) -> set[str]:
    """Load curated detonation IDs that must never be deleted by runtime retention cleanup."""
    protected: set[str] = set()
    if baseline_db_path is not None and baseline_db_path.is_file():
        uri = f"{baseline_db_path.resolve().as_uri()}?mode=ro"
        with closing(sqlite3.connect(uri, uri=True, check_same_thread=False)) as conn:
            conn.execute("PRAGMA query_only = ON")
            has_det = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='detonations'"
            ).fetchone()
            if has_det:
                protected.update(
                    str(r[0]) for r in conn.execute("SELECT detonation_id FROM detonations").fetchall()
                )
    if corpus_dir is not None:
        ledger_path = corpus_dir / "ledger.json"
        if ledger_path.is_file():
            ledger = load_ledger(ledger_path)
            protected.update(rec.detonation_id for rec in ledger.entries.values() if rec.detonation_id)
    return protected


def prune_old_runtime_rows(
    db_path: Path,
    *,
    retention_days: int,
    protected_ids: set[str],
    now: float | None = None,
) -> int:
    """Delete post-baseline runtime rows older than retention_days while preserving curated rows."""
    if retention_days <= 0 or not db_path.is_file():
        return 0
    cutoff = (now if now is not None else time.time()) - (retention_days * 86400.0)
    with closing(sqlite3.connect(db_path, check_same_thread=False)) as conn:
        conn.row_factory = sqlite3.Row
        tables = {
            str(r["name"])
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        if "detonations" not in tables:
            return 0
        rows = conn.execute(
            "SELECT detonation_id FROM detonations WHERE started_at < ?",
            (cutoff,),
        ).fetchall()
        to_delete = [str(r["detonation_id"]) for r in rows if str(r["detonation_id"]) not in protected_ids]
        if not to_delete:
            return 0
        placeholders = ",".join("?" for _ in to_delete)
        for tbl in ("events", "probe_plans", "victim_traces", "verdict_reports", "detonations"):
            if tbl in tables:
                conn.execute(f"DELETE FROM {tbl} WHERE detonation_id IN ({placeholders})", to_delete)
        conn.commit()
        return len(to_delete)
