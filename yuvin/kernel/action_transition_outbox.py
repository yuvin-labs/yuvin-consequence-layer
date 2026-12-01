"""SQLite v2 action-transition outbox leasing helpers.

This module manages durable outbox row claims. It does not append receipts to
the JSONL ledger; Task 3.4 owns publication.
"""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from yuvin.kernel.contracts import GovernanceReceiptV1
from yuvin.kernel.receipt_ledger import append_receipt_idempotent


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_iso(value: str | None) -> datetime:
    text = str(value or "").strip()
    if not text:
        return datetime.now(timezone.utc)
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    return datetime.fromisoformat(text).astimezone(timezone.utc)


def _plus_seconds(value: str, seconds: int) -> str:
    return (_parse_iso(value) + timedelta(seconds=max(0, int(seconds or 0)))).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class ActionOutboxRow:
    outbox_id: int
    event_id: str
    receipt_id: str
    event_type: str
    tenant_id: str
    action_id: str
    transition_id: str
    payload: dict[str, Any]
    created_at: str
    claim_owner: str
    claim_until: str
    attempt_count: int
    next_attempt_at: str
    published_at: str
    last_error_code: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "outbox_id": self.outbox_id,
            "event_id": self.event_id,
            "receipt_id": self.receipt_id,
            "event_type": self.event_type,
            "tenant_id": self.tenant_id,
            "action_id": self.action_id,
            "transition_id": self.transition_id,
            "payload": dict(self.payload),
            "created_at": self.created_at,
            "claim_owner": self.claim_owner,
            "claim_until": self.claim_until,
            "attempt_count": self.attempt_count,
            "next_attempt_at": self.next_attempt_at,
            "published_at": self.published_at,
            "last_error_code": self.last_error_code,
        }


class SQLiteActionTransitionOutbox:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.path, timeout=30.0)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 5000")
        try:
            yield connection
        except Exception:
            connection.rollback()
            raise
        else:
            connection.commit()
        finally:
            connection.close()

    def rows(self) -> tuple[ActionOutboxRow, ...]:
        with self._connect() as connection:
            rows = connection.execute("SELECT * FROM action_outbox_v2 ORDER BY outbox_id").fetchall()
        return tuple(_row_from_sqlite(row) for row in rows)

    def claim_batch(
        self,
        *,
        owner: str,
        limit: int = 10,
        lease_seconds: int = 60,
        now: str | None = None,
    ) -> tuple[ActionOutboxRow, ...]:
        normalized_owner = str(owner or "").strip()
        if not normalized_owner:
            raise ValueError("owner is required")
        now_iso = str(now or _now_iso())
        claim_until = _plus_seconds(now_iso, lease_seconds)
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            rows = connection.execute(
                """
                SELECT * FROM action_outbox_v2
                 WHERE published_at = ''
                   AND (next_attempt_at = '' OR next_attempt_at <= ?)
                   AND (claim_owner = '' OR claim_until <= ?)
                 ORDER BY outbox_id
                 LIMIT ?
                """,
                (now_iso, now_iso, max(1, int(limit or 1))),
            ).fetchall()
            claimed: list[ActionOutboxRow] = []
            for row in rows:
                connection.execute(
                    """
                    UPDATE action_outbox_v2
                       SET claim_owner = ?,
                           claim_until = ?,
                           attempt_count = attempt_count + 1
                     WHERE outbox_id = ? AND published_at = ''
                    """,
                    (normalized_owner, claim_until, row["outbox_id"]),
                )
                claimed_row = connection.execute(
                    "SELECT * FROM action_outbox_v2 WHERE outbox_id = ?",
                    (row["outbox_id"],),
                ).fetchone()
                claimed.append(_row_from_sqlite(claimed_row))
            return tuple(claimed)

    def publish_claimed_batch(
        self,
        *,
        owner: str,
        ledger_path: str | Path,
        limit: int = 10,
        lease_seconds: int = 60,
        now: str | None = None,
    ) -> dict[str, int]:
        normalized_owner = str(owner or "").strip()
        if not normalized_owner:
            raise ValueError("owner is required")
        rows = list(self._claimed_rows_for_owner(normalized_owner))
        remaining = max(0, int(limit or 1) - len(rows))
        if remaining:
            rows.extend(
                self.claim_batch(
                    owner=normalized_owner,
                    limit=remaining,
                    lease_seconds=lease_seconds,
                    now=now,
                )
            )

        published_count = 0
        idempotent_replay_count = 0
        for row in rows[: max(1, int(limit or 1))]:
            receipt = receipt_from_outbox_row(row)
            try:
                append_result = append_receipt_idempotent(ledger_path, receipt)
            except ValueError as exc:
                error_code = "receipt_id_payload_conflict" if "receipt_id payload conflict" in str(exc) else "receipt_append_failed"
                self.mark_failed(
                    event_id=row.event_id,
                    owner=normalized_owner,
                    error_code=error_code,
                    retry_after_seconds=60,
                    now=now,
                )
                raise
            self.mark_published(
                event_id=row.event_id,
                owner=normalized_owner,
                receipt_id=row.receipt_id,
                published_at=now,
            )
            published_count += 1
            if append_result["idempotent_replay"]:
                idempotent_replay_count += 1
        return {
            "published_count": published_count,
            "idempotent_replay_count": idempotent_replay_count,
        }

    def _claimed_rows_for_owner(self, owner: str) -> tuple[ActionOutboxRow, ...]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT * FROM action_outbox_v2
                 WHERE published_at = '' AND claim_owner = ?
                 ORDER BY outbox_id
                """,
                (owner,),
            ).fetchall()
        return tuple(_row_from_sqlite(row) for row in rows)

    def mark_published(
        self,
        *,
        event_id: str,
        owner: str,
        receipt_id: str,
        published_at: str | None = None,
    ) -> None:
        normalized_event = str(event_id or "").strip()
        normalized_owner = str(owner or "").strip()
        normalized_receipt = str(receipt_id or "").strip()
        if not normalized_event or not normalized_owner or not normalized_receipt:
            raise ValueError("event_id, owner, and receipt_id are required")
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM action_outbox_v2 WHERE event_id = ?",
                (normalized_event,),
            ).fetchone()
            if row is None:
                raise ValueError(f"unknown outbox event_id: {event_id}")
            if row["receipt_id"] != normalized_receipt:
                raise ValueError("receipt_id mismatch for outbox publish")
            if row["claim_owner"] != normalized_owner:
                raise ValueError("outbox row is not claimed by owner")
            connection.execute(
                """
                UPDATE action_outbox_v2
                   SET published_at = ?,
                       claim_owner = '',
                       claim_until = '',
                       last_error_code = ''
                 WHERE event_id = ?
                """,
                (str(published_at or _now_iso()), normalized_event),
            )

    def mark_failed(
        self,
        *,
        event_id: str,
        owner: str,
        error_code: str,
        retry_after_seconds: int,
        now: str | None = None,
    ) -> None:
        normalized_event = str(event_id or "").strip()
        normalized_owner = str(owner or "").strip()
        normalized_error = str(error_code or "").strip()
        if not normalized_event or not normalized_owner or not normalized_error:
            raise ValueError("event_id, owner, and error_code are required")
        now_iso = str(now or _now_iso())
        next_attempt_at = _plus_seconds(now_iso, retry_after_seconds)
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM action_outbox_v2 WHERE event_id = ?",
                (normalized_event,),
            ).fetchone()
            if row is None:
                raise ValueError(f"unknown outbox event_id: {event_id}")
            if row["claim_owner"] != normalized_owner:
                raise ValueError("outbox row is not claimed by owner")
            connection.execute(
                """
                UPDATE action_outbox_v2
                   SET claim_owner = '',
                       claim_until = '',
                       next_attempt_at = ?,
                       last_error_code = ?
                 WHERE event_id = ?
                """,
                (next_attempt_at, normalized_error, normalized_event),
            )


def _row_from_sqlite(row: sqlite3.Row) -> ActionOutboxRow:
    return ActionOutboxRow(
        outbox_id=int(row["outbox_id"]),
        event_id=row["event_id"],
        receipt_id=row["receipt_id"],
        event_type=row["event_type"],
        tenant_id=row["tenant_id"],
        action_id=row["action_id"],
        transition_id=row["transition_id"],
        payload=json.loads(row["payload_json"]),
        created_at=row["created_at"],
        claim_owner=row["claim_owner"],
        claim_until=row["claim_until"],
        attempt_count=int(row["attempt_count"]),
        next_attempt_at=row["next_attempt_at"],
        published_at=row["published_at"],
        last_error_code=row["last_error_code"],
    )


def receipt_from_outbox_row(row: ActionOutboxRow) -> GovernanceReceiptV1:
    record = row.payload.get("record") if isinstance(row.payload, dict) else None
    identity = record.get("identity") if isinstance(record, dict) else None
    process_id = ""
    if isinstance(identity, dict):
        process_id = str(identity.get("process_id") or "")
    message = "Yuvin canonical action-state event published."
    return GovernanceReceiptV1(
        receipt_id=row.receipt_id,
        process_id=process_id or row.tenant_id,
        receipt_type=row.event_type,
        message=message,
        subject_id=row.action_id,
        payload=dict(row.payload),
        created_at=row.created_at,
    )


__all__ = [
    "ActionOutboxRow",
    "SQLiteActionTransitionOutbox",
    "receipt_from_outbox_row",
]
