"""Receipted proof holds for Phase 5 request-more-proof commands."""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from yuvin.kernel.stable_identity import stable_id


ACTION_PROOF_HOLD_SCHEMA_VERSION = "yuvin.action_proof_hold.v1"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class ProofHoldRecord:
    tenant_id: str
    action_id: str
    state_version: int
    command_id: str
    actor_principal_id: str
    reason: str = ""
    status: str = "open"
    hold_id: str = ""
    created_at: str = field(default_factory=_now_iso)
    closed_at: str = ""
    schema_version: str = ACTION_PROOF_HOLD_SCHEMA_VERSION

    def __post_init__(self) -> None:
        for field_name in ("tenant_id", "action_id", "command_id", "actor_principal_id"):
            value = str(getattr(self, field_name) or "").strip()
            if not value:
                raise ValueError(f"{field_name} is required")
            object.__setattr__(self, field_name, value)
        if int(self.state_version) < 1:
            raise ValueError("state_version must be positive")
        object.__setattr__(self, "state_version", int(self.state_version))
        status = str(self.status or "").strip() or "open"
        if status not in {"open", "closed"}:
            raise ValueError("proof hold status must be open or closed")
        object.__setattr__(self, "status", status)
        if not self.hold_id:
            object.__setattr__(
                self,
                "hold_id",
                stable_id(
                    "action_proof_hold",
                    {
                        "tenant_id": self.tenant_id,
                        "action_id": self.action_id,
                        "state_version": self.state_version,
                        "command_id": self.command_id,
                    },
                    n=24,
                ),
            )

    @property
    def open(self) -> bool:
        return self.status == "open"

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "tenant_id": self.tenant_id,
            "action_id": self.action_id,
            "state_version": self.state_version,
            "command_id": self.command_id,
            "actor_principal_id": self.actor_principal_id,
            "reason": self.reason,
            "status": self.status,
            "hold_id": self.hold_id,
            "created_at": self.created_at,
            "closed_at": self.closed_at,
        }


class InMemoryProofHoldStore:
    def __init__(self) -> None:
        self._holds: dict[str, ProofHoldRecord] = {}
        self._commands: dict[tuple[str, str], str] = {}

    def open_hold(
        self,
        *,
        tenant_id: str,
        action_id: str,
        state_version: int,
        command_id: str,
        actor_principal_id: str,
        reason: str = "",
    ) -> ProofHoldRecord:
        command_key = (str(tenant_id or "").strip(), str(command_id or "").strip())
        existing_id = self._commands.get(command_key)
        if existing_id:
            return self._holds[existing_id]
        record = ProofHoldRecord(
            tenant_id=tenant_id,
            action_id=action_id,
            state_version=state_version,
            command_id=command_id,
            actor_principal_id=actor_principal_id,
            reason=reason,
        )
        self._holds[record.hold_id] = record
        self._commands[command_key] = record.hold_id
        return record

    def open_hold_for_action(self, tenant_id: str, action_id: str) -> ProofHoldRecord | None:
        normalized_tenant = str(tenant_id or "").strip()
        normalized_action = str(action_id or "").strip()
        for hold in self._holds.values():
            if hold.tenant_id == normalized_tenant and hold.action_id == normalized_action and hold.open:
                return hold
        return None

    def get_by_command(self, tenant_id: str, command_id: str) -> ProofHoldRecord | None:
        hold_id = self._commands.get((str(tenant_id or "").strip(), str(command_id or "").strip()))
        return self._holds.get(hold_id or "")

    def close_holds_for_action(self, tenant_id: str, action_id: str) -> tuple[ProofHoldRecord, ...]:
        closed: list[ProofHoldRecord] = []
        normalized_tenant = str(tenant_id or "").strip()
        normalized_action = str(action_id or "").strip()
        for hold_id, hold in list(self._holds.items()):
            if hold.tenant_id == normalized_tenant and hold.action_id == normalized_action and hold.open:
                replacement = ProofHoldRecord(
                    tenant_id=hold.tenant_id,
                    action_id=hold.action_id,
                    state_version=hold.state_version,
                    command_id=hold.command_id,
                    actor_principal_id=hold.actor_principal_id,
                    reason=hold.reason,
                    status="closed",
                    hold_id=hold.hold_id,
                    created_at=hold.created_at,
                    closed_at=_now_iso(),
                )
                self._holds[hold_id] = replacement
                closed.append(replacement)
        return tuple(closed)


class SQLiteProofHoldStore:
    """Durable proof-hold store used by production action commands."""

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
                CREATE TABLE IF NOT EXISTS action_proof_holds_v1 (
                    tenant_id TEXT NOT NULL,
                    hold_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    state_version INTEGER NOT NULL,
                    command_id TEXT NOT NULL,
                    actor_principal_id TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    closed_at TEXT NOT NULL,
                    schema_version TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, hold_id),
                    UNIQUE (tenant_id, command_id)
                )
                """
            )

    def open_hold(
        self,
        *,
        tenant_id: str,
        action_id: str,
        state_version: int,
        command_id: str,
        actor_principal_id: str,
        reason: str = "",
    ) -> ProofHoldRecord:
        record = ProofHoldRecord(
            tenant_id=tenant_id,
            action_id=action_id,
            state_version=state_version,
            command_id=command_id,
            actor_principal_id=actor_principal_id,
            reason=reason,
        )
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM action_proof_holds_v1 WHERE tenant_id = ? AND command_id = ?",
                (record.tenant_id, record.command_id),
            ).fetchone()
            if row is not None:
                return self._record_from_row(row)
            connection.execute(
                """
                INSERT INTO action_proof_holds_v1 (
                    tenant_id, hold_id, action_id, state_version, command_id,
                    actor_principal_id, reason, status, created_at, closed_at,
                    schema_version
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.tenant_id,
                    record.hold_id,
                    record.action_id,
                    record.state_version,
                    record.command_id,
                    record.actor_principal_id,
                    record.reason,
                    record.status,
                    record.created_at,
                    record.closed_at,
                    record.schema_version,
                ),
            )
        return record

    def open_hold_for_action(self, tenant_id: str, action_id: str) -> ProofHoldRecord | None:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT * FROM action_proof_holds_v1
                 WHERE tenant_id = ? AND action_id = ? AND status = 'open'
                 ORDER BY created_at
                 LIMIT 1
                """,
                (str(tenant_id or "").strip(), str(action_id or "").strip()),
            ).fetchone()
        return self._record_from_row(row) if row is not None else None

    def get_by_command(self, tenant_id: str, command_id: str) -> ProofHoldRecord | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM action_proof_holds_v1 WHERE tenant_id = ? AND command_id = ?",
                (str(tenant_id or "").strip(), str(command_id or "").strip()),
            ).fetchone()
        return self._record_from_row(row) if row is not None else None

    def close_holds_for_action(self, tenant_id: str, action_id: str) -> tuple[ProofHoldRecord, ...]:
        normalized_tenant = str(tenant_id or "").strip()
        normalized_action = str(action_id or "").strip()
        closed_at = _now_iso()
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            rows = connection.execute(
                """
                SELECT * FROM action_proof_holds_v1
                 WHERE tenant_id = ? AND action_id = ? AND status = 'open'
                 ORDER BY created_at
                """,
                (normalized_tenant, normalized_action),
            ).fetchall()
            connection.execute(
                """
                UPDATE action_proof_holds_v1
                   SET status = 'closed', closed_at = ?
                 WHERE tenant_id = ? AND action_id = ? AND status = 'open'
                """,
                (closed_at, normalized_tenant, normalized_action),
            )
        return tuple(
            ProofHoldRecord(
                tenant_id=row["tenant_id"],
                action_id=row["action_id"],
                state_version=row["state_version"],
                command_id=row["command_id"],
                actor_principal_id=row["actor_principal_id"],
                reason=row["reason"],
                status="closed",
                hold_id=row["hold_id"],
                created_at=row["created_at"],
                closed_at=closed_at,
                schema_version=row["schema_version"],
            )
            for row in rows
        )

    def _record_from_row(self, row: sqlite3.Row) -> ProofHoldRecord:
        return ProofHoldRecord(
            tenant_id=row["tenant_id"],
            action_id=row["action_id"],
            state_version=int(row["state_version"]),
            command_id=row["command_id"],
            actor_principal_id=row["actor_principal_id"],
            reason=row["reason"],
            status=row["status"],
            hold_id=row["hold_id"],
            created_at=row["created_at"],
            closed_at=row["closed_at"],
            schema_version=row["schema_version"],
        )


__all__ = ["ACTION_PROOF_HOLD_SCHEMA_VERSION", "InMemoryProofHoldStore", "ProofHoldRecord", "SQLiteProofHoldStore"]
