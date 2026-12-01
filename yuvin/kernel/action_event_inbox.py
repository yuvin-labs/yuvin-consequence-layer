"""Idempotent consumer inboxes for at-least-once Yuvin event delivery."""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Mapping

from yuvin.kernel.action_proposal_intake_contracts import (
    sha256_payload,
)
from yuvin.kernel.postgresql_action_state_store import (
    PostgreSQLActionStateStore,
    _iso,
)


ACTION_EVENT_INBOX_SCHEMA_VERSION = "yuvin.action_event_inbox.v1"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class ActionInboxReceiptV1:
    consumer_id: str
    event_id: str
    receipt_id: str
    event_hash: str
    processed_at: str
    result: dict[str, Any]
    idempotent_replay: bool = False
    schema_version: str = ACTION_EVENT_INBOX_SCHEMA_VERSION


class SQLiteActionEventInbox:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS action_event_inbox_v1 (
                    consumer_id TEXT NOT NULL,
                    event_id TEXT NOT NULL,
                    receipt_id TEXT NOT NULL,
                    event_hash TEXT NOT NULL,
                    result_json TEXT NOT NULL,
                    processed_at TEXT NOT NULL,
                    PRIMARY KEY (consumer_id, event_id)
                )
                """
            )

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.path, timeout=30.0)
        connection.row_factory = sqlite3.Row
        try:
            yield connection
        except Exception:
            connection.rollback()
            raise
        else:
            connection.commit()
        finally:
            connection.close()

    @staticmethod
    def _receipt(row: Mapping[str, Any], *, replay: bool) -> ActionInboxReceiptV1:
        return ActionInboxReceiptV1(
            consumer_id=str(row["consumer_id"]),
            event_id=str(row["event_id"]),
            receipt_id=str(row["receipt_id"]),
            event_hash=str(row["event_hash"]),
            processed_at=str(row["processed_at"]),
            result=json.loads(str(row["result_json"])),
            idempotent_replay=replay,
        )

    def consume(
        self,
        *,
        consumer_id: str,
        event_id: str,
        receipt_id: str,
        payload: Mapping[str, Any],
        result: Mapping[str, Any],
    ) -> ActionInboxReceiptV1:
        consumer = str(consumer_id or "").strip()
        event = str(event_id or "").strip()
        receipt = str(receipt_id or "").strip()
        if not consumer or not event or not receipt:
            raise ValueError("consumer inbox identity is incomplete")
        event_hash = sha256_payload(dict(payload))
        result_json = json.dumps(
            dict(result),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        )
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """
                SELECT * FROM action_event_inbox_v1
                 WHERE consumer_id = ? AND event_id = ?
                """,
                (consumer, event),
            ).fetchone()
            if row:
                if (
                    str(row["receipt_id"]) != receipt
                    or str(row["event_hash"]) != event_hash
                ):
                    raise ValueError("consumer inbox event identity drift")
                return self._receipt(row, replay=True)
            processed_at = _now_iso()
            connection.execute(
                """
                INSERT INTO action_event_inbox_v1 (
                    consumer_id, event_id, receipt_id, event_hash,
                    result_json, processed_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    consumer,
                    event,
                    receipt,
                    event_hash,
                    result_json,
                    processed_at,
                ),
            )
            row = connection.execute(
                """
                SELECT * FROM action_event_inbox_v1
                 WHERE consumer_id = ? AND event_id = ?
                """,
                (consumer, event),
            ).fetchone()
        return self._receipt(row, replay=False)


class PostgreSQLActionEventInbox:
    def __init__(self, state_store: PostgreSQLActionStateStore) -> None:
        self.state_store = state_store
        with state_store._transaction() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS action_event_inbox_v1 (
                    consumer_id TEXT NOT NULL,
                    event_id TEXT NOT NULL,
                    receipt_id TEXT NOT NULL,
                    event_hash TEXT NOT NULL,
                    result_json JSONB NOT NULL,
                    processed_at TIMESTAMPTZ NOT NULL,
                    PRIMARY KEY (consumer_id, event_id)
                )
                """
            )

    @staticmethod
    def _receipt(row: Mapping[str, Any], *, replay: bool) -> ActionInboxReceiptV1:
        return ActionInboxReceiptV1(
            consumer_id=str(row["consumer_id"]),
            event_id=str(row["event_id"]),
            receipt_id=str(row["receipt_id"]),
            event_hash=str(row["event_hash"]),
            processed_at=_iso(row["processed_at"]),
            result=dict(row["result_json"]),
            idempotent_replay=replay,
        )

    def consume(
        self,
        *,
        consumer_id: str,
        event_id: str,
        receipt_id: str,
        payload: Mapping[str, Any],
        result: Mapping[str, Any],
    ) -> ActionInboxReceiptV1:
        from psycopg.types.json import Jsonb

        consumer = str(consumer_id or "").strip()
        event = str(event_id or "").strip()
        receipt = str(receipt_id or "").strip()
        if not consumer or not event or not receipt:
            raise ValueError("consumer inbox identity is incomplete")
        event_hash = sha256_payload(dict(payload))
        with self.state_store._transaction() as connection:
            self.state_store._lock_keys(
                connection,
                f"consumer-inbox:{consumer}:{event}",
            )
            row = connection.execute(
                """
                SELECT * FROM action_event_inbox_v1
                 WHERE consumer_id = %s AND event_id = %s
                 FOR UPDATE
                """,
                (consumer, event),
            ).fetchone()
            if row:
                if (
                    str(row["receipt_id"]) != receipt
                    or str(row["event_hash"]) != event_hash
                ):
                    raise ValueError("consumer inbox event identity drift")
                return self._receipt(row, replay=True)
            row = connection.execute(
                """
                INSERT INTO action_event_inbox_v1 (
                    consumer_id, event_id, receipt_id, event_hash,
                    result_json, processed_at
                ) VALUES (%s, %s, %s, %s, %s, clock_timestamp())
                RETURNING *
                """,
                (
                    consumer,
                    event,
                    receipt,
                    event_hash,
                    Jsonb(dict(result)),
                ),
            ).fetchone()
        return self._receipt(row, replay=False)


__all__ = [
    "ACTION_EVENT_INBOX_SCHEMA_VERSION",
    "ActionInboxReceiptV1",
    "PostgreSQLActionEventInbox",
    "SQLiteActionEventInbox",
]
