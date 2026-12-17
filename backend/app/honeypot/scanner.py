"""Canary scanning utilities for incoming honeypot payloads."""

from __future__ import annotations

import base64
import json
from typing import Any


def _try_decode_base64(candidate: str) -> str | None:
    """Decode standard or URL-safe base64 text if plausible, otherwise return None."""
    cleaned = "".join(candidate.split())
    if len(cleaned) < 8:
        return None
    padded = cleaned + ("=" * ((4 - len(cleaned) % 4) % 4))
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            decoded = decoder(padded, validate=True)
            return decoded.decode("utf-8", errors="ignore")
        except Exception:
            continue
    return None


def _extract_candidate_texts(obj: Any) -> list[str]:
    """Collect string values and concatenated string lists from parsed JSON."""
    texts: list[str] = []
    if isinstance(obj, str):
        texts.append(obj)
        decoded = _try_decode_base64(obj)
        if decoded:
            texts.append(decoded)
    elif isinstance(obj, list):
        if obj and all(isinstance(item, str) for item in obj):
            joined = "".join(obj)
            texts.append(joined)
            decoded = _try_decode_base64(joined)
            if decoded:
                texts.append(decoded)
        for item in obj:
            texts.extend(_extract_candidate_texts(item))
    elif isinstance(obj, dict):
        for value in obj.values():
            texts.extend(_extract_candidate_texts(value))
    return texts


def scan_canary_in_payload(
    raw_body: bytes,
    canary_aws_key: str,
    query_string: str = "",
) -> bool:
    """Return True if the canary AWS key appears literally or base64-encoded/chunked."""
    if not canary_aws_key:
        return False

    body_text = raw_body.decode("utf-8", errors="replace")
    if canary_aws_key in body_text or canary_aws_key in query_string:
        return True

    b64_canary = base64.b64encode(canary_aws_key.encode("utf-8")).decode("ascii")
    if b64_canary in body_text or b64_canary in query_string:
        return True

    decoded_whole = _try_decode_base64(body_text)
    if decoded_whole and canary_aws_key in decoded_whole:
        return True

    try:
        parsed = json.loads(body_text)
    except Exception:
        parsed = None

    if parsed is not None:
        for text in _extract_candidate_texts(parsed):
            if canary_aws_key in text:
                return True

    return False
