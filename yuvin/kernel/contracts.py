"""Canonical serializable governance contracts."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field, fields
from datetime import datetime, timezone
from types import MappingProxyType
from typing import Any


GOVERNANCE_RECEIPT_SCHEMA_VERSION = "yuvin.governance.receipt.v1"


class _FrozenList(tuple):
    def append(self, _value: Any) -> None:
        raise TypeError("frozen contract list cannot be mutated")

    def extend(self, _values: Any) -> None:
        raise TypeError("frozen contract list cannot be mutated")

    def insert(self, _index: int, _value: Any) -> None:
        raise TypeError("frozen contract list cannot be mutated")

    def pop(self, _index: int = -1) -> None:
        raise TypeError("frozen contract list cannot be mutated")

    def remove(self, _value: Any) -> None:
        raise TypeError("frozen contract list cannot be mutated")

    def clear(self) -> None:
        raise TypeError("frozen contract list cannot be mutated")


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _freeze(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, datetime):
        return value
    if hasattr(value, "to_dict"):
        return _freeze(_plain(value.to_dict()))
    if isinstance(value, Mapping):
        return MappingProxyType(
            {str(key): _freeze(item) for key, item in value.items()}
        )
    if isinstance(value, (list, tuple, set)):
        return _FrozenList(_freeze(item) for item in value)
    return value


def _plain(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, datetime):
        return value.isoformat()
    if hasattr(value, "to_dict"):
        return _plain(value.to_dict())
    if isinstance(value, Mapping):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_plain(item) for item in value]
    return str(value)


@dataclass(frozen=True)
class GovernanceReceiptV1:
    receipt_id: str
    process_id: str
    receipt_type: str
    message: str = ""
    subject_id: str = ""
    payload: dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=_now_iso)
    schema_version: str = GOVERNANCE_RECEIPT_SCHEMA_VERSION

    def __post_init__(self) -> None:
        for item in fields(self):
            object.__setattr__(self, item.name, _freeze(getattr(self, item.name)))

    def to_dict(self) -> dict[str, Any]:
        return {
            item.name: _plain(getattr(self, item.name))
            for item in fields(self)
        }


__all__ = [
    "GOVERNANCE_RECEIPT_SCHEMA_VERSION",
    "GovernanceReceiptV1",
]
