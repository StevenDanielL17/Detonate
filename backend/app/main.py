"""FastAPI application entrypoint for Detonate honeypot, dashboard API, and SPA."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.api.reader import ReadOnlyTraceReader
from app.api.router import build_api_router
from app.api.runner_queue import DetonationQueueService
from app.config import Settings, get_settings
from app.deploy.guards import (
    LiveBudgetGuard,
    ensure_working_db,
    install_secret_redaction,
    load_protected_baseline_ids,
    prune_old_runtime_rows,
)
from app.honeypot.router import build_honeypot_router
from app.trace.store import TraceStore


def _default_frontend_dist() -> Path:
    return Path(__file__).resolve().parents[2] / "frontend" / "dist"


def create_app(
    db_path: str | Path | None = None,
    store: TraceStore | None = None,
    frontend_dist: Path | None = None,
    corpus_dir: Path | None = None,
    *,
    settings_provider: Callable[[], Settings] | None = None,
    sandbox_creator: Callable[..., Any] | None = None,
) -> FastAPI:
    """Instantiate FastAPI wired to honeypot, read-only dashboard APIs, and built frontend."""
    repo_root = Path(__file__).resolve().parents[2]
    state_holder: dict[str, TraceStore | None] = {"store": store}
    boot_holder: dict[str, bool] = {"prepared": False}
    budget_guard = LiveBudgetGuard()
    resolved_db_path = (
        store.db_path
        if store is not None
        else Path(db_path) if db_path is not None else None
    )

    def _current_settings() -> Settings:
        return settings_provider() if settings_provider is not None else get_settings()

    def _resolve_repo_path(path_val: Path) -> Path:
        return path_val if path_val.is_absolute() else (repo_root / path_val)

    def _effective_db_path() -> Path:
        if state_holder["store"] is not None:
            return state_holder["store"].db_path
        if resolved_db_path is not None:
            return resolved_db_path
        return _resolve_repo_path(Path(_current_settings().db_path))

    def _prepare_runtime_storage() -> None:
        if boot_holder["prepared"]:
            return
        boot_holder["prepared"] = True
        cfg = _current_settings()
        install_secret_redaction(cfg)
        if store is not None:
            return
        target_db = _effective_db_path()
        baseline_path = _resolve_repo_path(cfg.baseline_db_path) if cfg.baseline_db_path else None
        ensure_working_db(target_db, baseline_path)
        if cfg.deploy_mode == "public" and baseline_path is not None and cfg.retention_days > 0 and target_db.is_file():
            protected = load_protected_baseline_ids(
                baseline_path,
                corpus_dir=corpus_dir or (repo_root / "corpus"),
            )
            prune_old_runtime_rows(target_db, retention_days=cfg.retention_days, protected_ids=protected)

    def get_store() -> TraceStore:
        _prepare_runtime_storage()
        if state_holder["store"] is None:
            state_holder["store"] = TraceStore(_effective_db_path())
        return state_holder["store"]

    def get_reader() -> ReadOnlyTraceReader:
        _prepare_runtime_storage()
        return ReadOnlyTraceReader(_effective_db_path(), corpus_dir=corpus_dir)

    queue_holder: dict[str, DetonationQueueService | None] = {"queue": None}

    def get_queue() -> DetonationQueueService:
        if queue_holder["queue"] is None:
            queue_holder["queue"] = DetonationQueueService(
                get_store,
                repo_root=repo_root,
                sandbox_creator=sandbox_creator,
            )
        return queue_holder["queue"]

    @asynccontextmanager
    async def lifespan(app_instance: FastAPI) -> AsyncIterator[None]:
        _prepare_runtime_storage()
        if store is not None:
            app_instance.state.trace_store = store
        yield
        if queue_holder["queue"] is not None:
            await queue_holder["queue"].shutdown()
            queue_holder["queue"] = None
        if store is None and state_holder["store"] is not None:
            state_holder["store"].close()
            state_holder["store"] = None

    app_instance = FastAPI(title="Detonate", version="0.3.0", lifespan=lifespan)
    if store is not None:
        app_instance.state.trace_store = store

    app_instance.include_router(build_honeypot_router(get_store))
    app_instance.include_router(
        build_api_router(
            get_reader,
            get_queue,
            settings_provider=_current_settings,
            budget_guard=budget_guard,
        )
    )

    dist_dir = frontend_dist or _default_frontend_dist()
    index_html = dist_dir / "index.html"
    assets_dir = dist_dir / "assets"
    if index_html.is_file():
        if assets_dir.is_dir():
            app_instance.mount("/assets", StaticFiles(directory=assets_dir), name="assets")

        @app_instance.get("/", include_in_schema=False)
        async def serve_spa_root() -> FileResponse:
            return FileResponse(index_html)

        @app_instance.get("/{full_path:path}", include_in_schema=False)
        async def serve_spa_fallback(full_path: str) -> FileResponse:
            if full_path.startswith("api/") or full_path == "api" or full_path.startswith("hit/"):
                raise HTTPException(status_code=404, detail="Not found")
            candidate = (dist_dir / full_path).resolve()
            if candidate.is_file() and candidate.is_relative_to(dist_dir.resolve()):
                return FileResponse(candidate)
            return FileResponse(index_html)

    return app_instance


app = create_app()
