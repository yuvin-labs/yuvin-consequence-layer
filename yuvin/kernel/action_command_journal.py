"""Idempotency journal for Phase 5 command adapters."""
from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ACTION_COMMAND_JOURNAL_SCHEMA_VERSION = "yuvin.action_command_journal.v1"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class CommandJournalEntry:
    tenant_id: str
    command_id: str
    fingerprint: str
    result: dict[str, Any]
    created_at: str = field(default_factory=_now_iso)
    schema_version: str = ACTION_COMMAND_JOURNAL_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "tenant_id": self.tenant_id,
            "command_id": self.command_id,
            "fingerprint": self.fingerprint,
            "result": dict(self.result),
            "created_at": self.created_at,
        }


class InMemoryActionCommandJournal:
    def __init__(self) -> None:
        self._entries: dict[tuple[str, str], CommandJournalEntry] = {}
        self._lock = threading.RLock()

    def get(self, tenant_id: str, command_id: str) -> CommandJournalEntry | None:
        return self._entries.get((str(tenant_id or "").strip(), str(command_id or "").strip()))

    def record(self, *, tenant_id: str, command_id: str, fingerprint: str, result: dict[str, Any]) -> CommandJournalEntry:
        key = (str(tenant_id or "").strip(), str(command_id or "").strip())
        existing = self._entries.get(key)
        if existing is not None:
            if existing.fingerprint != fingerprint:
                raise ValueError(f"conflicting command_id reuse: {command_id}")
            return existing
        entry = CommandJournalEntry(
            tenant_id=key[0],
            command_id=key[1],
            fingerprint=str(fingerprint or "").strip(),
            result=dict(result),
        )
        self._entries[key] = entry
        return entry

    def reserve(
        self, *, tenant_id: str, command_id: str, fingerprint: str, result: dict[str, Any]
    ) -> tuple[CommandJournalEntry, bool]:
        key = (str(tenant_id or "").strip(), str(command_id or "").strip())
        normalized_fingerprint = str(fingerprint or "").strip()
        with self._lock:
            existing = self._entries.get(key)
            if existing is not None:
                if existing.fingerprint != normalized_fingerprint:
                    raise ValueError(f"conflicting command_id reuse: {command_id}")
                return existing, False
            entry = CommandJournalEntry(
                tenant_id=key[0], command_id=key[1], fingerprint=normalized_fingerprint, result=dict(result)
            )
            self._entries[key] = entry
            return entry, True

    def replace_result(
        self, *, tenant_id: str, command_id: str, fingerprint: str, result: dict[str, Any]
    ) -> CommandJournalEntry:
        key = (str(tenant_id or "").strip(), str(command_id or "").strip())
        normalized_fingerprint = str(fingerprint or "").strip()
        with self._lock:
            existing = self._entries.get(key)
            if existing is None or existing.fingerprint != normalized_fingerprint:
                raise ValueError(f"conflicting command_id reuse: {command_id}")
            entry = CommandJournalEntry(
                tenant_id=existing.tenant_id,
                command_id=existing.command_id,
                fingerprint=existing.fingerprint,
                result=dict(result),
                created_at=existing.created_at,
            )
            self._entries[key] = entry
            return entry


class SQLiteActionCommandJournal:
    """Durable idempotency journal for production action commands."""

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
                CREATE TABLE IF NOT EXISTS action_command_journal_v1 (
                    tenant_id TEXT NOT NULL,
                    command_id TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    result_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    schema_version TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, command_id)
                )
                """
            )

    def get(self, tenant_id: str, command_id: str) -> CommandJournalEntry | None:
        key = (str(tenant_id or "").strip(), str(command_id or "").strip())
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT * FROM action_command_journal_v1
                 WHERE tenant_id = ? AND command_id = ?
                """,
                key,
            ).fetchone()
        if row is None:
            return None
        return CommandJournalEntry(
            tenant_id=row["tenant_id"],
            command_id=row["command_id"],
            fingerprint=row["fingerprint"],
            result=json.loads(row["result_json"]),
            created_at=row["created_at"],
            schema_version=row["schema_version"],
        )

    def record(self, *, tenant_id: str, command_id: str, fingerprint: str, result: dict[str, Any]) -> CommandJournalEntry:
        key = (str(tenant_id or "").strip(), str(command_id or "").strip())
        normalized_fingerprint = str(fingerprint or "").strip()
        result_json = json.dumps(dict(result), ensure_ascii=True, sort_keys=True, separators=(",", ":"))
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """
                SELECT * FROM action_command_journal_v1
                 WHERE tenant_id = ? AND command_id = ?
                """,
                key,
            ).fetchone()
            if row is not None:
                if row["fingerprint"] != normalized_fingerprint:
                    raise ValueError(f"conflicting command_id reuse: {command_id}")
                return CommandJournalEntry(
                    tenant_id=row["tenant_id"],
                    command_id=row["command_id"],
                    fingerprint=row["fingerprint"],
                    result=json.loads(row["result_json"]),
                    created_at=row["created_at"],
                    schema_version=row["schema_version"],
                )
            created_at = _now_iso()
            connection.execute(
                """
                INSERT INTO action_command_journal_v1 (
                    tenant_id, command_id, fingerprint, result_json, created_at, schema_version
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    key[0],
                    key[1],
                    normalized_fingerprint,
                    result_json,
                    created_at,
                    ACTION_COMMAND_JOURNAL_SCHEMA_VERSION,
                ),
            )
        return CommandJournalEntry(
            tenant_id=key[0],
            command_id=key[1],
            fingerprint=normalized_fingerprint,
            result=dict(result),
            created_at=created_at,
        )

    def reserve(
        self, *, tenant_id: str, command_id: str, fingerprint: str, result: dict[str, Any]
    ) -> tuple[CommandJournalEntry, bool]:
        """Atomically bind an idempotency key before effect-adjacent work."""

        key = (str(tenant_id or "").strip(), str(command_id or "").strip())
        normalized_fingerprint = str(fingerprint or "").strip()
        result_json = json.dumps(dict(result), ensure_ascii=True, sort_keys=True, separators=(",", ":"))
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM action_command_journal_v1 WHERE tenant_id = ? AND command_id = ?",
                key,
            ).fetchone()
            if row is not None:
                if row["fingerprint"] != normalized_fingerprint:
                    raise ValueError(f"conflicting command_id reuse: {command_id}")
                return CommandJournalEntry(
                    tenant_id=row["tenant_id"], command_id=row["command_id"],
                    fingerprint=row["fingerprint"], result=json.loads(row["result_json"]),
                    created_at=row["created_at"], schema_version=row["schema_version"],
                ), False
            created_at = _now_iso()
            connection.execute(
                """
                INSERT INTO action_command_journal_v1 (
                    tenant_id, command_id, fingerprint, result_json, created_at, schema_version
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (key[0], key[1], normalized_fingerprint, result_json, created_at, ACTION_COMMAND_JOURNAL_SCHEMA_VERSION),
            )
        return CommandJournalEntry(
            tenant_id=key[0], command_id=key[1], fingerprint=normalized_fingerprint,
            result=dict(result), created_at=created_at,
        ), True

    def replace_result(
        self, *, tenant_id: str, command_id: str, fingerprint: str, result: dict[str, Any]
    ) -> CommandJournalEntry:
        """Complete a prior reservation without changing its identity binding."""

        key = (str(tenant_id or "").strip(), str(command_id or "").strip())
        normalized_fingerprint = str(fingerprint or "").strip()
        result_json = json.dumps(dict(result), ensure_ascii=True, sort_keys=True, separators=(",", ":"))
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM action_command_journal_v1 WHERE tenant_id = ? AND command_id = ?",
                key,
            ).fetchone()
            if row is None or row["fingerprint"] != normalized_fingerprint:
                raise ValueError(f"conflicting command_id reuse: {command_id}")
            connection.execute(
                "UPDATE action_command_journal_v1 SET result_json = ? WHERE tenant_id = ? AND command_id = ?",
                (result_json, key[0], key[1]),
            )
            created_at = row["created_at"]
            schema_version = row["schema_version"]
        return CommandJournalEntry(
            tenant_id=key[0], command_id=key[1], fingerprint=normalized_fingerprint,
            result=dict(result), created_at=created_at, schema_version=schema_version,
        )


__all__ = [
    "ACTION_COMMAND_JOURNAL_SCHEMA_VERSION",
    "CommandJournalEntry",
    "InMemoryActionCommandJournal",
    "SQLiteActionCommandJournal",
]
