"""Trusted action descriptor binding for Phase 5 readers and commands."""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from yuvin.kernel.action_lifecycle import ActionIdentity
from yuvin.kernel.action_read_models import ActionDescriptor, canonical_payload_hash


@dataclass(frozen=True)
class DescriptorBindingResult:
    descriptor: ActionDescriptor
    idempotent_replay: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "descriptor": self.descriptor.to_dict(),
            "idempotent_replay": self.idempotent_replay,
        }


class InMemoryActionDescriptorStore:
    """Small immutable descriptor store used by the query and command services."""

    def __init__(self) -> None:
        self._descriptors: dict[tuple[str, str], ActionDescriptor] = {}

    def bind_descriptor(
        self,
        identity: ActionIdentity,
        *,
        target: Any,
        parameters: dict[str, Any] | None = None,
        descriptor_id: str = "",
    ) -> DescriptorBindingResult:
        descriptor = ActionDescriptor(
            tenant_id=identity.tenant_id,
            action_id=identity.action_id,
            target=target,
            parameters=dict(parameters or {}),
            descriptor_id=descriptor_id,
            target_hash=canonical_payload_hash(target),
            parameters_hash=canonical_payload_hash(dict(parameters or {})),
        )
        if not descriptor.matches_identity(identity):
            raise ValueError("action descriptor hashes do not match canonical identity")
        key = (identity.tenant_id, identity.action_id)
        existing = self._descriptors.get(key)
        if existing is not None:
            if existing.descriptor_hash != descriptor.descriptor_hash:
                raise ValueError("action descriptor drift detected")
            return DescriptorBindingResult(descriptor=existing, idempotent_replay=True)
        self._descriptors[key] = descriptor
        return DescriptorBindingResult(descriptor=descriptor)

    def get_descriptor(self, tenant_id: str, action_id: str) -> ActionDescriptor | None:
        return self._descriptors.get((str(tenant_id or "").strip(), str(action_id or "").strip()))

    def require_descriptor(self, identity: ActionIdentity) -> ActionDescriptor:
        descriptor = self.get_descriptor(identity.tenant_id, identity.action_id)
        if descriptor is None:
            raise ValueError("action descriptor is missing")
        if not descriptor.matches_identity(identity):
            raise ValueError("action descriptor hashes do not match canonical identity")
        return descriptor


class SQLiteActionDescriptorStore:
    """Durable immutable descriptor store for production console/API commands."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self):
        connection = sqlite3.connect(self.path, timeout=30.0)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 5000")
        try:
            connection.execute("PRAGMA journal_mode = WAL")
        except sqlite3.OperationalError as exc:
            if "locked" not in str(exc).lower():
                raise
        try:
            yield connection
        except Exception:
            connection.rollback()
            raise
        else:
            connection.commit()
        finally:
            connection.close()

    def _init_schema(self) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS action_descriptors_v1 (
                    tenant_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    descriptor_hash TEXT NOT NULL,
                    descriptor_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, action_id)
                )
                """
            )

    def bind_descriptor(
        self,
        identity: ActionIdentity,
        *,
        target: Any,
        parameters: dict[str, Any] | None = None,
        descriptor_id: str = "",
    ) -> DescriptorBindingResult:
        descriptor = ActionDescriptor(
            tenant_id=identity.tenant_id,
            action_id=identity.action_id,
            target=target,
            parameters=dict(parameters or {}),
            descriptor_id=descriptor_id,
            target_hash=canonical_payload_hash(target),
            parameters_hash=canonical_payload_hash(dict(parameters or {})),
        )
        if not descriptor.matches_identity(identity):
            raise ValueError("action descriptor hashes do not match canonical identity")
        key = (identity.tenant_id, identity.action_id)
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM action_descriptors_v1 WHERE tenant_id = ? AND action_id = ?",
                key,
            ).fetchone()
            if row is not None:
                existing = self._descriptor_from_row(row)
                if existing.descriptor_hash != descriptor.descriptor_hash:
                    raise ValueError("action descriptor drift detected")
                return DescriptorBindingResult(descriptor=existing, idempotent_replay=True)
            connection.execute(
                """
                INSERT INTO action_descriptors_v1 (
                    tenant_id, action_id, descriptor_hash, descriptor_json, created_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    descriptor.tenant_id,
                    descriptor.action_id,
                    descriptor.descriptor_hash,
                    json.dumps(descriptor.to_dict(), ensure_ascii=True, sort_keys=True, separators=(",", ":")),
                    descriptor.created_at,
                ),
            )
        return DescriptorBindingResult(descriptor=descriptor)

    def get_descriptor(self, tenant_id: str, action_id: str) -> ActionDescriptor | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM action_descriptors_v1 WHERE tenant_id = ? AND action_id = ?",
                (str(tenant_id or "").strip(), str(action_id or "").strip()),
            ).fetchone()
        return self._descriptor_from_row(row) if row is not None else None

    def require_descriptor(self, identity: ActionIdentity) -> ActionDescriptor:
        descriptor = self.get_descriptor(identity.tenant_id, identity.action_id)
        if descriptor is None:
            raise ValueError("action descriptor is missing")
        if not descriptor.matches_identity(identity):
            raise ValueError("action descriptor hashes do not match canonical identity")
        return descriptor

    def _descriptor_from_row(self, row: sqlite3.Row) -> ActionDescriptor:
        payload = json.loads(row["descriptor_json"])
        return ActionDescriptor(
            tenant_id=payload["tenant_id"],
            action_id=payload["action_id"],
            target=payload.get("target"),
            parameters=dict(payload.get("parameters") or {}),
            descriptor_id=str(payload.get("descriptor_id") or ""),
            target_hash=str(payload.get("target_hash") or ""),
            parameters_hash=str(payload.get("parameters_hash") or ""),
            descriptor_hash=str(payload.get("descriptor_hash") or ""),
            created_at=str(payload.get("created_at") or row["created_at"]),
            schema_version=str(payload.get("schema_version") or "yuvin.action_read_model.v1"),
        )


__all__ = ["DescriptorBindingResult", "InMemoryActionDescriptorStore", "SQLiteActionDescriptorStore"]
