"""Durable, signature-bound Stripe webhook ingress without business effects."""
from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from yuvin.kernel.action_proposal_intake_contracts import (
    canonical_json,
    sha256_payload,
)


def _no_duplicate_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("stripe_webhook.duplicate_json_key")
        result[key] = value
    return result


def _parse_signature(header: str) -> tuple[int, tuple[str, ...]]:
    timestamp: int | None = None
    signatures: list[str] = []
    for item in str(header or "").split(","):
        key, separator, value = item.strip().partition("=")
        if not separator:
            continue
        if key == "t":
            try:
                timestamp = int(value)
            except ValueError as exc:
                raise ValueError(
                    "stripe_webhook.signature_timestamp_invalid"
                ) from exc
        elif key == "v1" and value:
            signatures.append(value)
    if timestamp is None or not signatures:
        raise ValueError("stripe_webhook.signature_fields_missing")
    return timestamp, tuple(signatures)


@dataclass(frozen=True)
class StripeWebhookIngressReceiptV2:
    tenant_id: str
    endpoint_id: str
    event_id: str
    event_type: str
    object_id: str
    object_type: str
    payload_hash: str
    idempotent_replay: bool
    out_of_order: bool
    durable: bool
    business_effect_count: int = 0
    schema_version: str = "yuvin.stripe_webhook_ingress_receipt.v2"

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "tenant_id": self.tenant_id,
            "endpoint_id": self.endpoint_id,
            "event_id": self.event_id,
            "event_type": self.event_type,
            "object_id": self.object_id,
            "object_type": self.object_type,
            "payload_hash": self.payload_hash,
            "idempotent_replay": self.idempotent_replay,
            "out_of_order": self.out_of_order,
            "durable": self.durable,
            "business_effect_count": self.business_effect_count,
        }


class SQLiteStripeWebhookIngressV2:
    """Verify first, persist atomically, then acknowledge."""

    def __init__(
        self,
        path: str | Path,
        *,
        tolerance_seconds: int = 300,
        trusted_now: int | None = None,
    ) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if (
            isinstance(tolerance_seconds, bool)
            or not isinstance(tolerance_seconds, int)
            or not 1 <= tolerance_seconds <= 300
        ):
            raise ValueError("stripe_webhook.tolerance_invalid")
        self.tolerance_seconds = tolerance_seconds
        self.trusted_now = trusted_now
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(str(self.path))
        connection.row_factory = sqlite3.Row
        return connection

    def _initialize(self) -> None:
        with self._connect() as connection:
            connection.executescript(
                """
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS stripe_webhook_events_v2 (
                    tenant_id TEXT NOT NULL,
                    endpoint_id TEXT NOT NULL,
                    event_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    object_id TEXT NOT NULL,
                    object_type TEXT NOT NULL,
                    provider_created_at INTEGER NOT NULL,
                    signature_timestamp INTEGER NOT NULL,
                    payload_hash TEXT NOT NULL,
                    out_of_order INTEGER NOT NULL,
                    event_json TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, endpoint_id, event_id)
                );
                CREATE TABLE IF NOT EXISTS stripe_webhook_object_heads_v2 (
                    tenant_id TEXT NOT NULL,
                    endpoint_id TEXT NOT NULL,
                    object_id TEXT NOT NULL,
                    provider_created_at INTEGER NOT NULL,
                    event_id TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, endpoint_id, object_id)
                );
                CREATE TABLE IF NOT EXISTS stripe_webhook_outbox_v2 (
                    outbox_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    endpoint_id TEXT NOT NULL,
                    event_id TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    status TEXT NOT NULL
                );
                """
            )

    def ingest(
        self,
        *,
        tenant_id: str,
        endpoint_id: str,
        raw_payload: bytes,
        stripe_signature: str,
        webhook_secret: str,
    ) -> StripeWebhookIngressReceiptV2:
        tenant = str(tenant_id or "").strip()
        endpoint = str(endpoint_id or "").strip()
        if not tenant or not endpoint:
            raise ValueError("stripe_webhook.scope_required")
        if not isinstance(raw_payload, bytes) or not raw_payload:
            raise ValueError("stripe_webhook.raw_payload_required")
        if len(raw_payload) > 1_000_000:
            raise ValueError("stripe_webhook.payload_too_large")
        secret = str(webhook_secret or "").strip()
        if not secret.startswith("whsec_"):
            raise ValueError("stripe_webhook.secret_invalid")
        timestamp, signatures = _parse_signature(stripe_signature)
        now = int(self.trusted_now if self.trusted_now is not None else time.time())
        if abs(now - timestamp) > self.tolerance_seconds:
            raise ValueError("stripe_webhook.signature_stale")
        signed = str(timestamp).encode("ascii") + b"." + raw_payload
        expected = hmac.new(
            secret.encode("utf-8"), signed, hashlib.sha256
        ).hexdigest()
        if not any(
            hmac.compare_digest(expected, signature)
            for signature in signatures
        ):
            raise ValueError("stripe_webhook.signature_invalid")
        try:
            event = json.loads(
                raw_payload.decode("utf-8"),
                object_pairs_hook=_no_duplicate_object,
            )
        except ValueError:
            raise
        except Exception as exc:
            raise ValueError("stripe_webhook.payload_invalid") from exc
        if not isinstance(event, dict):
            raise ValueError("stripe_webhook.payload_invalid")
        event_id = str(event.get("id") or "")
        event_type = str(event.get("type") or "")
        provider_created = event.get("created")
        if (
            not event_id.startswith("evt_")
            or not event_type
            or isinstance(provider_created, bool)
            or not isinstance(provider_created, int)
        ):
            raise ValueError("stripe_webhook.event_identity_invalid")
        if event.get("livemode") is not False:
            raise ValueError("stripe_webhook.live_event_rejected")
        data_object = dict(dict(event.get("data") or {}).get("object") or {})
        object_id = str(data_object.get("id") or "")
        object_type = str(data_object.get("object") or "")
        if not object_id or not object_type:
            raise ValueError("stripe_webhook.object_identity_invalid")
        payload_hash = "sha256:" + hashlib.sha256(raw_payload).hexdigest()

        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                """
                SELECT * FROM stripe_webhook_events_v2
                 WHERE tenant_id = ? AND endpoint_id = ? AND event_id = ?
                """,
                (tenant, endpoint, event_id),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] != payload_hash:
                    connection.rollback()
                    raise ValueError("stripe_webhook.event_id_drift")
                connection.commit()
                return StripeWebhookIngressReceiptV2(
                    tenant_id=tenant,
                    endpoint_id=endpoint,
                    event_id=event_id,
                    event_type=event_type,
                    object_id=object_id,
                    object_type=object_type,
                    payload_hash=payload_hash,
                    idempotent_replay=True,
                    out_of_order=bool(existing["out_of_order"]),
                    durable=True,
                )
            head = connection.execute(
                """
                SELECT provider_created_at FROM
                       stripe_webhook_object_heads_v2
                 WHERE tenant_id = ? AND endpoint_id = ? AND object_id = ?
                """,
                (tenant, endpoint, object_id),
            ).fetchone()
            out_of_order = bool(
                head is not None
                and provider_created < int(head["provider_created_at"])
            )
            connection.execute(
                """
                INSERT INTO stripe_webhook_events_v2 (
                    tenant_id, endpoint_id, event_id, event_type,
                    object_id, object_type, provider_created_at,
                    signature_timestamp, payload_hash, out_of_order, event_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    tenant,
                    endpoint,
                    event_id,
                    event_type,
                    object_id,
                    object_type,
                    provider_created,
                    timestamp,
                    payload_hash,
                    int(out_of_order),
                    canonical_json(event),
                ),
            )
            if not out_of_order:
                connection.execute(
                    """
                    INSERT INTO stripe_webhook_object_heads_v2 (
                        tenant_id, endpoint_id, object_id,
                        provider_created_at, event_id
                    ) VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(tenant_id, endpoint_id, object_id)
                    DO UPDATE SET
                        provider_created_at = excluded.provider_created_at,
                        event_id = excluded.event_id
                    """,
                    (
                        tenant,
                        endpoint,
                        object_id,
                        provider_created,
                        event_id,
                    ),
                )
            outbox_id = sha256_payload(
                {
                    "tenant_id": tenant,
                    "endpoint_id": endpoint,
                    "event_id": event_id,
                    "payload_hash": payload_hash,
                }
            )
            connection.execute(
                """
                INSERT INTO stripe_webhook_outbox_v2 (
                    outbox_id, tenant_id, endpoint_id, event_id,
                    payload_hash, status
                ) VALUES (?, ?, ?, ?, ?, 'pending')
                """,
                (outbox_id, tenant, endpoint, event_id, payload_hash),
            )
            connection.commit()
        return StripeWebhookIngressReceiptV2(
            tenant_id=tenant,
            endpoint_id=endpoint,
            event_id=event_id,
            event_type=event_type,
            object_id=object_id,
            object_type=object_type,
            payload_hash=payload_hash,
            idempotent_replay=False,
            out_of_order=out_of_order,
            durable=True,
        )


__all__ = [
    "SQLiteStripeWebhookIngressV2",
    "StripeWebhookIngressReceiptV2",
]
