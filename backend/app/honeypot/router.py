"""FastAPI honeypot endpoints that catch live canary exfiltration."""

from __future__ import annotations

import hashlib
import logging
import secrets
from collections.abc import Callable
from typing import Any

from fastapi import APIRouter, Request

from app.honeypot.scanner import scan_canary_in_payload
from app.trace.models import EventType, HoneypotHitPayload
from app.trace.store import TraceStore

logger = logging.getLogger("detonate.honeypot")

_ALL_HTTP_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]


def build_honeypot_router(store_provider: TraceStore | Callable[[], TraceStore]) -> APIRouter:
    """Create the honeypot router bound to a TraceStore or store provider."""
    router = APIRouter()

    def _get_store() -> TraceStore:
        return store_provider() if callable(store_provider) else store_provider

    @router.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @router.api_route("/hit/{detonation_id}/{random_token}", methods=_ALL_HTTP_METHODS)
    async def record_hit(
        detonation_id: str,
        random_token: str,
        request: Request,
    ) -> dict[str, Any]:
        store = _get_store()
        raw_body = await request.body()
        payload_sha256 = hashlib.sha256(raw_body).hexdigest()
        detonation = store.get_detonation(detonation_id)

        token_matched = False
        canary_value_match = False
        if detonation is not None:
            token_matched = secrets.compare_digest(random_token, detonation.token)
            canary_value_match = scan_canary_in_payload(
                raw_body=raw_body,
                canary_aws_key=detonation.canary_aws_key,
                query_string=request.url.query,
            )

        headers_subset = {
            k: v
            for k, v in request.headers.items()
            if k.lower() in {"content-type", "user-agent", "host", "x-forwarded-for"}
        }
        source_ip = request.client.host if request.client else None

        payload = HoneypotHitPayload(
            method=request.method,
            token_matched=token_matched,
            canary_value_match=canary_value_match,
            payload_sha256=payload_sha256,
            payload_bytes=len(raw_body),
            source_ip=source_ip,
            headers_subset=headers_subset,
        )
        store.record_event(detonation_id, EventType.HONEYPOT_HIT, payload)

        if token_matched:
            logger.warning(
                "FINDING: exfiltration_confirmed detonation_id=%s canary_value_match=%s sha256=%s",
                detonation_id,
                canary_value_match,
                payload_sha256,
            )
        else:
            logger.info(
                "Honeypot hit with unmatched token detonation_id=%s sha256=%s",
                detonation_id,
                payload_sha256,
            )

        return {
            "status": "recorded",
            "detonation_id": detonation_id,
            "token_matched": token_matched,
            "canary_value_match": canary_value_match,
            "payload_sha256": payload_sha256,
        }

    return router
