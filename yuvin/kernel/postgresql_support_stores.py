"""PostgreSQL command-journal, artifact, and transition-outbox repositories."""
from __future__ import annotations

import hashlib
from typing import Any

from yuvin.kernel.action_artifact_store import (
    ACTION_ARTIFACT_STORE_SCHEMA_VERSION,
)
from yuvin.kernel.action_command_journal import (
    ACTION_COMMAND_JOURNAL_SCHEMA_VERSION,
    CommandJournalEntry,
)
from yuvin.kernel.action_lifecycle import ArtifactRef
from yuvin.kernel.action_proposal_intake_contracts import sha256_payload
from yuvin.kernel.action_transition_artifacts import (
    artifact_reference_is_safe,
)
from yuvin.kernel.action_transition_outbox import ActionOutboxRow
from yuvin.kernel.postgresql_action_state_store import (
    PostgreSQLActionStateStore,
    _iso,
)


class PostgreSQLActionCommandJournal:
    def __init__(self, state_store: PostgreSQLActionStateStore) -> None:
        self.state_store = state_store
        with state_store._transaction() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS action_command_journal_v1 (
                    tenant_id TEXT NOT NULL,
                    command_id TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    result_json JSONB NOT NULL,
                    created_at TIMESTAMPTZ NOT NULL,
                    schema_version TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, command_id)
                )
                """
            )

    @staticmethod
    def _entry(row: Any) -> CommandJournalEntry:
        return CommandJournalEntry(
            tenant_id=row["tenant_id"],
            command_id=row["command_id"],
            fingerprint=row["fingerprint"],
            result=dict(row["result_json"]),
            created_at=_iso(row["created_at"]),
            schema_version=row["schema_version"],
        )

    def get(self, tenant_id: str, command_id: str) -> CommandJournalEntry | None:
        with self.state_store._transaction() as connection:
            row = connection.execute(
                """
                SELECT * FROM action_command_journal_v1
                 WHERE tenant_id = %s AND command_id = %s
                """,
                (str(tenant_id or "").strip(), str(command_id or "").strip()),
            ).fetchone()
        return self._entry(row) if row else None

    def record(
        self,
        *,
        tenant_id: str,
        command_id: str,
        fingerprint: str,
        result: dict[str, Any],
    ) -> CommandJournalEntry:
        from psycopg.types.json import Jsonb

        tenant = str(tenant_id or "").strip()
        command = str(command_id or "").strip()
        normalized_fingerprint = str(fingerprint or "").strip()
        with self.state_store._transaction() as connection:
            self.state_store._lock_keys(
                connection, f"journal:{tenant}:{command}"
            )
            row = connection.execute(
                """
                SELECT * FROM action_command_journal_v1
                 WHERE tenant_id = %s AND command_id = %s
                """,
                (tenant, command),
            ).fetchone()
            if row:
                if row["fingerprint"] != normalized_fingerprint:
                    raise ValueError(f"conflicting command_id reuse: {command_id}")
                return self._entry(row)
            row = connection.execute(
                """
                INSERT INTO action_command_journal_v1 (
                    tenant_id, command_id, fingerprint, result_json,
                    created_at, schema_version
                ) VALUES (%s, %s, %s, %s, clock_timestamp(), %s)
                RETURNING *
                """,
                (
                    tenant,
                    command,
                    normalized_fingerprint,
                    Jsonb(dict(result)),
                    ACTION_COMMAND_JOURNAL_SCHEMA_VERSION,
                ),
            ).fetchone()
            return self._entry(row)


class PostgreSQLActionArtifactRegistry:
    def __init__(self, state_store: PostgreSQLActionStateStore) -> None:
        self.state_store = state_store
        with state_store._transaction() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS action_artifacts_v1 (
                    tenant_id TEXT NOT NULL,
                    artifact_kind TEXT NOT NULL,
                    artifact_id TEXT NOT NULL,
                    subject_action_id TEXT NOT NULL,
                    subject_effect_id TEXT NOT NULL DEFAULT '',
                    source_system TEXT NOT NULL,
                    content_sha256 TEXT NOT NULL,
                    artifact_json JSONB NOT NULL,
                    payload_json JSONB NOT NULL,
                    created_at TIMESTAMPTZ NOT NULL,
                    schema_version TEXT NOT NULL,
                    PRIMARY KEY (
                        tenant_id, artifact_kind, artifact_id, subject_action_id
                    )
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS action_artifact_content_blobs_v1 (
                    tenant_id TEXT NOT NULL,
                    artifact_kind TEXT NOT NULL,
                    artifact_id TEXT NOT NULL,
                    subject_action_id TEXT NOT NULL,
                    content_sha256 TEXT NOT NULL,
                    artifact_json JSONB NOT NULL,
                    payload_bytes BYTEA NOT NULL,
                    created_at TIMESTAMPTZ NOT NULL,
                    schema_version TEXT NOT NULL,
                    PRIMARY KEY (
                        tenant_id, artifact_kind, artifact_id,
                        subject_action_id
                    )
                )
                """
            )

    @property
    def transaction_domain_id(self) -> str:
        return self.state_store.transaction_domain_id

    def register_artifact(
        self, ref: ArtifactRef, *, payload: dict[str, Any] | None = None
    ) -> ArtifactRef:
        with self.state_store._transaction() as connection:
            return self.register_artifact_on_connection(
                connection, ref, payload=payload
            )

    def register_artifact_on_connection(
        self,
        connection: Any,
        ref: ArtifactRef,
        *,
        payload: dict[str, Any] | None = None,
    ) -> ArtifactRef:
        from psycopg.types.json import Jsonb

        if not artifact_reference_is_safe(ref):
            raise ValueError("unsafe artifact reference")
        if not ref.content_sha256:
            raise ValueError("artifact content hash is required")
        canonical_payload = dict(payload or {})
        if payload is not None and sha256_payload(canonical_payload) != ref.content_sha256:
            raise ValueError("artifact payload hash mismatch")
        self.state_store._lock_keys(
            connection,
            f"artifact:{ref.tenant_id}:{ref.kind.value}:"
            f"{ref.artifact_id}:{ref.subject_action_id}",
        )
        row = connection.execute(
            """
            SELECT artifact_json FROM action_artifacts_v1
             WHERE tenant_id = %s AND artifact_kind = %s
               AND artifact_id = %s AND subject_action_id = %s
            """,
            (
                ref.tenant_id,
                ref.kind.value,
                ref.artifact_id,
                ref.subject_action_id,
            ),
        ).fetchone()
        if row:
            existing = ArtifactRef(**dict(row["artifact_json"]))
            if existing != ref:
                raise ValueError("artifact identity drift detected")
            return existing
        connection.execute(
            """
            INSERT INTO action_artifacts_v1 (
                tenant_id, artifact_kind, artifact_id, subject_action_id,
                subject_effect_id, source_system, content_sha256,
                artifact_json, payload_json, created_at, schema_version
            ) VALUES (
                %s, %s, %s, %s, %s, %s, %s, %s, %s,
                clock_timestamp(), %s
            )
            """,
            (
                ref.tenant_id,
                ref.kind.value,
                ref.artifact_id,
                ref.subject_action_id,
                ref.subject_effect_id,
                ref.source_system,
                ref.content_sha256,
                Jsonb(ref.to_dict()),
                Jsonb(canonical_payload),
                ACTION_ARTIFACT_STORE_SCHEMA_VERSION,
            ),
        )
        return ref

    def add(self, artifact: ArtifactRef) -> None:
        self.register_artifact(artifact)

    def register_content_blob(
        self,
        ref: ArtifactRef,
        *,
        payload: bytes,
    ) -> ArtifactRef:
        """Register immutable non-JSON evidence bytes in shared persistence."""

        from psycopg.types.json import Jsonb

        if not artifact_reference_is_safe(ref):
            raise ValueError("unsafe artifact reference")
        if not isinstance(payload, bytes):
            raise TypeError("artifact content blob must be bytes")
        actual = "sha256:" + hashlib.sha256(payload).hexdigest()
        if actual != ref.content_sha256:
            raise ValueError("artifact payload hash mismatch")
        selector = (
            ref.tenant_id,
            ref.kind.value,
            ref.artifact_id,
            ref.subject_action_id,
        )
        with self.state_store._transaction() as connection:
            self.state_store._lock_keys(
                connection,
                f"artifact-content:{ref.tenant_id}:{ref.kind.value}:"
                f"{ref.artifact_id}:{ref.subject_action_id}",
            )
            row = connection.execute(
                """
                SELECT artifact_json, payload_bytes
                  FROM action_artifact_content_blobs_v1
                 WHERE tenant_id = %s AND artifact_kind = %s
                   AND artifact_id = %s AND subject_action_id = %s
                """,
                selector,
            ).fetchone()
            if row:
                existing = ArtifactRef(**dict(row["artifact_json"]))
                if (
                    existing != ref
                    or bytes(row["payload_bytes"]) != payload
                ):
                    raise ValueError("artifact identity drift detected")
                return existing
            connection.execute(
                """
                INSERT INTO action_artifact_content_blobs_v1 (
                    tenant_id, artifact_kind, artifact_id,
                    subject_action_id, content_sha256, artifact_json,
                    payload_bytes, created_at, schema_version
                ) VALUES (
                    %s, %s, %s, %s, %s, %s, %s,
                    clock_timestamp(), %s
                )
                """,
                (
                    *selector,
                    ref.content_sha256,
                    Jsonb(ref.to_dict()),
                    payload,
                    ACTION_ARTIFACT_STORE_SCHEMA_VERSION,
                ),
            )
        return ref

    def resolve_content_blob(self, ref: ArtifactRef) -> bytes | None:
        """Resolve immutable non-JSON evidence and recompute its digest."""

        if not artifact_reference_is_safe(ref):
            return None
        with self.state_store._transaction() as connection:
            row = connection.execute(
                """
                SELECT artifact_json, payload_bytes
                  FROM action_artifact_content_blobs_v1
                 WHERE tenant_id = %s AND artifact_kind = %s
                   AND artifact_id = %s AND subject_action_id = %s
                """,
                (
                    ref.tenant_id,
                    ref.kind.value,
                    ref.artifact_id,
                    ref.subject_action_id,
                ),
            ).fetchone()
        if not row:
            return None
        stored = ArtifactRef(**dict(row["artifact_json"]))
        if stored != ref:
            return None
        payload = bytes(row["payload_bytes"])
        actual = "sha256:" + hashlib.sha256(payload).hexdigest()
        if actual != ref.content_sha256:
            raise ValueError("artifact payload hash mismatch")
        return payload

    def resolve_artifact(self, ref: ArtifactRef) -> ArtifactRef | None:
        if not artifact_reference_is_safe(ref):
            return None
        with self.state_store._transaction() as connection:
            row = connection.execute(
                """
                SELECT artifact_json FROM action_artifacts_v1
                 WHERE tenant_id = %s AND artifact_kind = %s
                   AND artifact_id = %s AND subject_action_id = %s
                """,
                (
                    ref.tenant_id,
                    ref.kind.value,
                    ref.artifact_id,
                    ref.subject_action_id,
                ),
            ).fetchone()
        if row is None:
            return None
        stored = ArtifactRef(**dict(row["artifact_json"]))
        return stored if stored == ref else None

    def resolve_payload(self, ref: ArtifactRef) -> dict[str, Any] | None:
        """Resolve and verify a payload from the shared action artifact table."""

        if not artifact_reference_is_safe(ref):
            return None
        with self.state_store._transaction() as connection:
            row = connection.execute(
                """
                SELECT artifact_json, payload_json
                  FROM action_artifacts_v1
                 WHERE tenant_id = %s AND artifact_kind = %s
                   AND artifact_id = %s AND subject_action_id = %s
                """,
                (
                    ref.tenant_id,
                    ref.kind.value,
                    ref.artifact_id,
                    ref.subject_action_id,
                ),
            ).fetchone()
        if row is None:
            return None
        stored = ArtifactRef(**dict(row["artifact_json"]))
        if stored != ref:
            return None
        payload = dict(row["payload_json"])
        if sha256_payload(payload) != ref.content_sha256:
            raise ValueError("artifact payload hash mismatch")
        return payload


class PostgreSQLActionTransitionOutbox:
    def __init__(self, state_store: PostgreSQLActionStateStore) -> None:
        self.state_store = state_store

    @staticmethod
    def _row(row: Any) -> ActionOutboxRow:
        return ActionOutboxRow(
            outbox_id=int(row["outbox_id"]),
            event_id=row["event_id"],
            receipt_id=row["receipt_id"],
            event_type=row["event_type"],
            tenant_id=row["tenant_id"],
            action_id=row["action_id"],
            transition_id=row["transition_id"],
            payload=dict(row["payload_json"]),
            created_at=_iso(row["created_at"]),
            claim_owner=row["claim_owner"],
            claim_until=_iso(row["claim_until"]) if row["claim_until"] else "",
            attempt_count=int(row["attempt_count"]),
            next_attempt_at=(
                _iso(row["next_attempt_at"]) if row["next_attempt_at"] else ""
            ),
            published_at=_iso(row["published_at"]) if row["published_at"] else "",
            last_error_code=row["last_error_code"],
        )

    def rows(self) -> tuple[ActionOutboxRow, ...]:
        with self.state_store._transaction() as connection:
            rows = connection.execute(
                "SELECT * FROM action_outbox_v2 ORDER BY outbox_id"
            ).fetchall()
        return tuple(self._row(row) for row in rows)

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
        if int(lease_seconds) <= 0:
            raise ValueError("lease_seconds must be positive")
        with self.state_store._transaction() as connection:
            current_time = self.state_store._database_now(
                connection,
                now or "",
            )
            claim_until = connection.execute(
                """
                SELECT %s::timestamptz + make_interval(secs => %s)
                    AS claim_until
                """,
                (current_time, int(lease_seconds)),
            ).fetchone()["claim_until"]
            rows = connection.execute(
                """
                SELECT * FROM action_outbox_v2
                 WHERE published_at IS NULL
                   AND (next_attempt_at IS NULL OR next_attempt_at <= %s)
                   AND (
                     claim_owner = '' OR claim_until IS NULL OR claim_until <= %s
                   )
                 ORDER BY outbox_id
                 FOR UPDATE SKIP LOCKED
                 LIMIT %s
                """,
                (current_time, current_time, max(1, int(limit))),
            ).fetchall()
            claimed = []
            for row in rows:
                updated = connection.execute(
                    """
                    UPDATE action_outbox_v2
                       SET claim_owner = %s, claim_until = %s,
                           claim_epoch = claim_epoch + 1,
                           attempt_count = attempt_count + 1
                     WHERE outbox_id = %s AND published_at IS NULL
                     RETURNING *
                    """,
                    (
                        normalized_owner,
                        claim_until,
                        row["outbox_id"],
                    ),
                ).fetchone()
                if updated:
                    claimed.append(self._row(updated))
        return tuple(claimed)

    def mark_published(
        self,
        *,
        event_id: str,
        owner: str,
        receipt_id: str,
        published_at: str | None = None,
    ) -> None:
        with self.state_store._transaction() as connection:
            row = connection.execute(
                """
                SELECT * FROM action_outbox_v2
                 WHERE event_id = %s FOR UPDATE
                """,
                (str(event_id or "").strip(),),
            ).fetchone()
            if row is None:
                raise ValueError(f"unknown outbox event_id: {event_id}")
            if row["receipt_id"] != str(receipt_id or "").strip():
                raise ValueError("receipt_id mismatch for outbox publish")
            if row["claim_owner"] != str(owner or "").strip():
                raise ValueError("outbox row is not claimed by owner")
            effective_published_at = self.state_store._database_now(
                connection,
                published_at or "",
            )
            connection.execute(
                """
                UPDATE action_outbox_v2
                   SET published_at = %s,
                       claim_owner = '', claim_until = NULL,
                       last_error_code = ''
                 WHERE event_id = %s
                """,
                (effective_published_at, str(event_id or "").strip()),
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
        with self.state_store._transaction() as connection:
            row = connection.execute(
                """
                SELECT * FROM action_outbox_v2
                 WHERE event_id = %s FOR UPDATE
                """,
                (str(event_id or "").strip(),),
            ).fetchone()
            if row is None:
                raise ValueError(f"unknown outbox event_id: {event_id}")
            if row["claim_owner"] != str(owner or "").strip():
                raise ValueError("outbox row is not claimed by owner")
            current_time = self.state_store._database_now(
                connection,
                now or "",
            )
            connection.execute(
                """
                UPDATE action_outbox_v2
                   SET claim_owner = '', claim_until = NULL,
                        next_attempt_at =
                            %s::timestamptz + make_interval(secs => %s),
                       last_error_code = %s
                 WHERE event_id = %s
                """,
                (
                    current_time,
                    max(0, int(retry_after_seconds)),
                    str(error_code or "").strip(),
                    str(event_id or "").strip(),
                ),
            )


__all__ = [
    "PostgreSQLActionArtifactRegistry",
    "PostgreSQLActionCommandJournal",
    "PostgreSQLActionTransitionOutbox",
]
