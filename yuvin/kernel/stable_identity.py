"""Stable content-derived identifiers owned by the Yuvin kernel."""
from __future__ import annotations

import hashlib
import json
from enum import Enum
from typing import Any


def _jsonable(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_jsonable(item) for item in value]
    if hasattr(value, "to_dict"):
        try:
            return _jsonable(value.to_dict())
        except Exception:
            pass
    return str(value)


def stable_id(prefix: str, payload: Any, *, n: int = 16) -> str:
    """Return the protocol-compatible deterministic ID used by Yuvin receipts."""
    blob = json.dumps(_jsonable(payload), sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha1(blob.encode("utf-8", errors="replace")).hexdigest()[:n]
    return f"{prefix}_{digest}"


__all__ = ["stable_id"]
