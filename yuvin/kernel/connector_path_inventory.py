"""Executable inventory and drift guard for connector/external-call paths.

This is a control-plane safety surface.  It classifies existing paths and
fails when a new outbound-call site appears without an inventory decision.
It does not grant execution authority to compatibility or benchmark code.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping


CONNECTOR_PATH_INVENTORY_SCHEMA_VERSION = "yuvin.connector_path_inventory.v1"
DEFAULT_INVENTORY_PATH = Path(
    "yuvin/connectors/connector_path_inventory.v1.json"
)
_ALLOWED_CLASSIFICATIONS = frozenset({"canonical"})
_ALLOWED_AUTHORITY_PATHS = frozenset(
    {
        "canonical_membrane",
        "not_applicable",
    }
)
_EXTERNAL_CALL_PATTERNS = (
    re.compile(r"\burlopen\s*\("),
    re.compile(r"\burllib\.request\b"),
    re.compile(r"\brequests\.(?:get|post|put|patch|delete|request)\s*\("),
    re.compile(r"\bhttpx\.(?:get|post|put|patch|delete|request|Client|AsyncClient)\b"),
)
_SCAN_ROOTS = (
    Path("yuvin/connectors"),
)


@dataclass(frozen=True)
class ConnectorPathRecordV1:
    path: str
    classification: str
    purpose: str
    external_call_capable: bool
    effect_capable: bool
    authority_path: str
    owner: str

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ConnectorPathRecordV1":
        path = str(value.get("path") or "").replace("\\", "/").strip("/")
        classification = str(value.get("classification") or "").strip()
        authority_path = str(value.get("authority_path") or "").strip()
        if not path or ".." in Path(path).parts or Path(path).is_absolute():
            raise ValueError("connector_path_inventory.path_invalid")
        if classification not in _ALLOWED_CLASSIFICATIONS:
            raise ValueError("connector_path_inventory.classification_invalid")
        if authority_path not in _ALLOWED_AUTHORITY_PATHS:
            raise ValueError("connector_path_inventory.authority_path_invalid")
        external = value.get("external_call_capable")
        effect = value.get("effect_capable")
        if not isinstance(external, bool) or not isinstance(effect, bool):
            raise ValueError("connector_path_inventory.boolean_required")
        if effect and not external:
            raise ValueError("connector_path_inventory.effect_requires_external_call")
        return cls(
            path=path,
            classification=classification,
            purpose=str(value.get("purpose") or "").strip(),
            external_call_capable=external,
            effect_capable=effect,
            authority_path=authority_path,
            owner=str(value.get("owner") or "").strip(),
        )


@dataclass(frozen=True)
class ConnectorPathInventoryV1:
    records: tuple[ConnectorPathRecordV1, ...]
    schema_version: str = CONNECTOR_PATH_INVENTORY_SCHEMA_VERSION

    @property
    def allowed_classifications(self) -> frozenset[str]:
        return _ALLOWED_CLASSIFICATIONS

    @property
    def record_map(self) -> Mapping[str, ConnectorPathRecordV1]:
        return {record.path: record for record in self.records}


def load_connector_path_inventory(repo_root: Path | str) -> ConnectorPathInventoryV1:
    root = Path(repo_root).resolve()
    path = root / DEFAULT_INVENTORY_PATH
    payload = json.loads(path.read_text(encoding="utf-8"))
    if payload.get("schema_version") != CONNECTOR_PATH_INVENTORY_SCHEMA_VERSION:
        raise ValueError("connector_path_inventory.schema_version_mismatch")
    raw_records = payload.get("records")
    if not isinstance(raw_records, list):
        raise ValueError("connector_path_inventory.records_required")
    records = tuple(ConnectorPathRecordV1.from_dict(item) for item in raw_records)
    paths = [record.path for record in records]
    if len(paths) != len(set(paths)):
        raise ValueError("connector_path_inventory.duplicate_path")
    missing = [record.path for record in records if not (root / record.path).is_file()]
    if missing:
        raise ValueError(
            "connector_path_inventory.missing_paths:" + ",".join(sorted(missing))
        )
    return ConnectorPathInventoryV1(records=records)


def discover_external_call_paths(repo_root: Path | str) -> tuple[str, ...]:
    root = Path(repo_root).resolve()
    discovered: set[str] = set()
    for item in _SCAN_ROOTS:
        candidate = root / item
        files = candidate.rglob("*.py") if candidate.is_dir() else (candidate,)
        for path in files:
            if not path.is_file() or "__pycache__" in path.parts:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            if any(pattern.search(text) for pattern in _EXTERNAL_CALL_PATTERNS):
                discovered.add(path.relative_to(root).as_posix())
    return tuple(sorted(discovered))


def scan_unclassified_external_call_paths(
    repo_root: Path | str,
    *,
    inventory: ConnectorPathInventoryV1 | None = None,
) -> tuple[str, ...]:
    resolved = inventory or load_connector_path_inventory(repo_root)
    known = {
        record.path
        for record in resolved.records
        if record.external_call_capable
    }
    return tuple(
        path for path in discover_external_call_paths(repo_root) if path not in known
    )


__all__ = [
    "CONNECTOR_PATH_INVENTORY_SCHEMA_VERSION",
    "ConnectorPathInventoryV1",
    "ConnectorPathRecordV1",
    "discover_external_call_paths",
    "load_connector_path_inventory",
    "scan_unclassified_external_call_paths",
]
