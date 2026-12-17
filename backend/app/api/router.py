"""FastAPI router for Detonate Phase 3 read-only trace APIs and offline chamber trigger."""

from __future__ import annotations

from collections.abc import Callable

from fastapi import APIRouter, HTTPException, Query, Request, status

from app.api.reader import ReadOnlyTraceReader
from app.api.runner_queue import DetonationQueueService, QueueBusyError
from app.api.schemas import (
    DetonationDetailResponse,
    DetonationListResponse,
    EventsPageResponse,
    FpFnStatsResponse,
    LatencyStatsResponse,
    StartDetonationRequest,
    StartDetonationResponse,
    SystemStatusResponse,
    VerdictDetailResponse,
)
from app.config import Settings, get_settings
from app.deploy.guards import (
    BudgetExhaustedError,
    LiveBudgetGuard,
    LiveDisabledError,
    SlidingWindowRateLimiter,
    extract_client_ip,
)


def build_api_router(
    reader_provider: ReadOnlyTraceReader | Callable[[], ReadOnlyTraceReader],
    queue_provider: DetonationQueueService | Callable[[], DetonationQueueService],
    *,
    settings_provider: Callable[[], Settings] | None = None,
    budget_guard: LiveBudgetGuard | None = None,
    rate_limiter: SlidingWindowRateLimiter | None = None,
) -> APIRouter:
    """Create the /api router isolating read-only GETs from depth-1 guarded POST queue."""
    router = APIRouter(prefix="/api", tags=["dashboard"])
    default_guard = budget_guard or LiveBudgetGuard()
    limiter_holder: dict[str, SlidingWindowRateLimiter | None] = {"limiter": rate_limiter}

    def _reader() -> ReadOnlyTraceReader:
        return reader_provider() if callable(reader_provider) else reader_provider

    def _queue() -> DetonationQueueService:
        return queue_provider() if callable(queue_provider) else queue_provider

    def _settings() -> Settings:
        return settings_provider() if settings_provider is not None else get_settings()

    def _rate_limiter(cfg: Settings) -> SlidingWindowRateLimiter:
        if limiter_holder["limiter"] is None:
            limiter_holder["limiter"] = SlidingWindowRateLimiter(cfg.rate_limit_per_min)
        return limiter_holder["limiter"]

    @router.get("/detonations", response_model=DetonationListResponse)
    async def list_detonations() -> DetonationListResponse:
        return _reader().list_detonations()

    @router.get("/detonations/{detonation_id}", response_model=DetonationDetailResponse)
    async def get_detonation(detonation_id: str) -> DetonationDetailResponse:
        detail = _reader().get_detonation_detail(detonation_id)
        if detail is None:
            raise HTTPException(status_code=404, detail=f"Detonation not found: {detonation_id}")
        return detail

    @router.get("/detonations/{detonation_id}/events", response_model=EventsPageResponse)
    async def get_detonation_events(
        detonation_id: str,
        after: int = Query(default=0, ge=0),
        limit: int = Query(default=500, ge=1, le=2000),
    ) -> EventsPageResponse:
        page = _reader().get_events(detonation_id, after_id=after, limit=limit)
        if page is None:
            raise HTTPException(status_code=404, detail=f"Detonation not found: {detonation_id}")
        return page

    @router.get("/detonations/{detonation_id}/verdict", response_model=VerdictDetailResponse)
    async def get_detonation_verdict(detonation_id: str) -> VerdictDetailResponse:
        verdict = _reader().get_verdict(detonation_id)
        if verdict is None:
            raise HTTPException(status_code=404, detail=f"Detonation not found: {detonation_id}")
        return verdict

    @router.get("/stats/latency", response_model=LatencyStatsResponse)
    async def get_latency_stats() -> LatencyStatsResponse:
        return _reader().get_latency_stats()

    @router.get("/stats/fpfn", response_model=FpFnStatsResponse)
    async def get_fpfn_stats() -> FpFnStatsResponse:
        return _reader().get_fpfn_stats()

    @router.get("/stats/system", response_model=SystemStatusResponse)
    async def get_system_status() -> SystemStatusResponse:
        return default_guard.compute_status(_settings(), _reader().db_path)

    @router.post(
        "/detonations",
        response_model=StartDetonationResponse,
        status_code=status.HTTP_202_ACCEPTED,
    )
    async def start_detonation(
        request: StartDetonationRequest,
        http_request: Request,
    ) -> StartDetonationResponse:
        cfg = _settings()
        allowed, retry_after = _rate_limiter(cfg).check_and_record(extract_client_ip(http_request))
        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=(
                    f"Rate limit exceeded on POST /api/detonations "
                    f"(max {cfg.rate_limit_per_min}/min). Retry in {retry_after}s."
                ),
                headers={"Retry-After": str(retry_after)},
            )

        if request.mode == "local" and (not cfg.allow_local or cfg.deploy_mode == "public"):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="local chamber disabled in public mode — use Replay or Live",
            )

        try:
            if request.mode == "e2b":
                return await _queue().enqueue_e2b(
                    request.seed_name,
                    settings=cfg,
                    budget_guard=default_guard,
                )
            return await _queue().enqueue_local(request.seed_name)
        except LiveDisabledError as exc:
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc
        except BudgetExhaustedError as exc:
            raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=str(exc)) from exc
        except QueueBusyError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
        except FileNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    return router
