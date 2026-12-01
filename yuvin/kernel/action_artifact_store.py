"""Durable action artifact registry for Phase 9 transition evidence."""
from __future__ import annotations

import json
import hashlib
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from yuvin.kernel.action_lifecycle import ArtifactKind, ArtifactRef
from yuvin.kernel.action_proposal_intake_contracts import canonical_json, sha256_payload
from yuvin.kernel.action_transition_artifacts import artifact_reference_is_safe


ACTION_ARTIFACT_STORE_SCHEMA_VERSION = "yuvin.action_artifact_store.v1"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class SQLiteActionArtifactRegistry:
    """SQLite-backed `ArtifactResolver` implementation.

    The key includes tenant, artifact kind, artifact ID, and subject action. A
    caller holding a real artifact ID still cannot resolve it for another
    action.
    """

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @property
    def transaction_domain_id(self) -> str:
        return f"sqlite:{self.path.resolve()}"

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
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
                CREATE TABLE IF NOT EXISTS action_artifacts_v1 (
                    tenant_id TEXT NOT NULL,
                    artifact_kind TEXT NOT NULL,
                    artifact_id TEXT NOT NULL,
                    subject_action_id TEXT NOT NULL,
                    subject_effect_id TEXT NOT NULL DEFAULT '',
                    source_system TEXT NOT NULL,
                    content_sha256 TEXT NOT NULL,
                    artifact_json TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    schema_version TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, artifact_kind, artifact_id, subject_action_id)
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
                    artifact_json TEXT NOT NULL,
                    payload_bytes BLOB NOT NULL,
                    created_at TEXT NOT NULL,
                    schema_version TEXT NOT NULL,
                    PRIMARY KEY (
                        tenant_id, artifact_kind, artifact_id,
                        subject_action_id
                    )
                )
                """
            )

    def register_artifact(self, ref: ArtifactRef, *, payload: dict[str, Any] | None = None) -> ArtifactRef:
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            return self.register_artifact_on_connection(
                connection,
                ref,
                payload=payload,
            )

    def register_artifact_on_connection(
        self,
        connection: sqlite3.Connection,
        ref: ArtifactRef,
        *,
        payload: dict[str, Any] | None = None,
    ) -> ArtifactRef:
        """Persist one artifact within the caller's canonical SQLite transaction.

        Authority approval uses this only for typed, pre-validated material
        whose hash is already bound by the transition evidence.  Keeping this
        insert in the same transaction as the transition prevents an
        ``AUTHORIZED`` record from referring to an absent or empty artifact.
        """

        if not isinstance(connection, sqlite3.Connection):
            raise TypeError("artifact connection is required")
        if not artifact_reference_is_safe(ref):
            raise ValueError("unsafe artifact reference")
        if not ref.content_sha256:
            raise ValueError("artifact content hash is required")
        canonical_payload = payload or {}
        if payload is not None and sha256_payload(canonical_payload) != ref.content_sha256:
            raise ValueError("artifact payload hash mismatch")
        row = connection.execute(
            """
            SELECT * FROM action_artifacts_v1
             WHERE tenant_id = ? AND artifact_kind = ? AND artifact_id = ? AND subject_action_id = ?
            """,
            (ref.tenant_id, ref.kind.value, ref.artifact_id, ref.subject_action_id),
        ).fetchone()
        if row is not None:
            existing = self._ref_from_row(row)
            if existing != ref:
                raise ValueError("artifact identity drift detected")
            existing_payload = json.loads(str(row["payload_json"]))
            if sha256_payload(existing_payload) != ref.content_sha256:
                raise ValueError("artifact payload identity drift detected")
            return existing
        connection.execute(
            """
            INSERT INTO action_artifacts_v1 (
                tenant_id, artifact_kind, artifact_id, subject_action_id,
                subject_effect_id, source_system, content_sha256, artifact_json,
                payload_json, created_at, schema_version
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ref.tenant_id,
                ref.kind.value,
                ref.artifact_id,
                ref.subject_action_id,
                ref.subject_effect_id,
                ref.source_system,
                ref.content_sha256,
                canonical_json(ref.to_dict()),
                canonical_json(canonical_payload),
                _now_iso(),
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
        """Register immutable non-JSON content without weakening artifact identity."""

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
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """
                SELECT artifact_json, payload_bytes
                  FROM action_artifact_content_blobs_v1
                 WHERE tenant_id = ? AND artifact_kind = ?
                   AND artifact_id = ? AND subject_action_id = ?
                """,
                selector,
            ).fetchone()
            if row is not None:
                existing = self._ref_from_payload(
                    json.loads(row["artifact_json"])
                )
                if existing != ref or bytes(row["payload_bytes"]) != payload:
                    raise ValueError("artifact identity drift detected")
                return existing
            connection.execute(
                """
                INSERT INTO action_artifact_content_blobs_v1 (
                    tenant_id, artifact_kind, artifact_id,
                    subject_action_id, content_sha256, artifact_json,
                    payload_bytes, created_at, schema_version
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    *selector,
                    ref.content_sha256,
                    canonical_json(ref.to_dict()),
                    sqlite3.Binary(payload),
                    _now_iso(),
                    ACTION_ARTIFACT_STORE_SCHEMA_VERSION,
                ),
            )
        return ref

    def resolve_content_blob(self, ref: ArtifactRef) -> bytes | None:
        """Resolve immutable non-JSON content and recompute its digest."""

        if not artifact_reference_is_safe(ref):
            return None
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT artifact_json, payload_bytes
                  FROM action_artifact_content_blobs_v1
                 WHERE tenant_id = ? AND artifact_kind = ?
                   AND artifact_id = ? AND subject_action_id = ?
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
        stored = self._ref_from_payload(json.loads(row["artifact_json"]))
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
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT * FROM action_artifacts_v1
                 WHERE tenant_id = ? AND artifact_kind = ? AND artifact_id = ? AND subject_action_id = ?
                """,
                (ref.tenant_id, ref.kind.value, ref.artifact_id, ref.subject_action_id),
            ).fetchone()
        if row is None:
            return None
        stored = self._ref_from_row(row)
        if stored != ref:
            return None
        return stored

    def resolve_payload(self, ref: ArtifactRef) -> dict[str, Any] | None:
        """Resolve and re-hash a durable artifact payload.

        This is a read adapter over the canonical artifact registry; it does
        not create a second action or evidence authority.
        """

        if not artifact_reference_is_safe(ref):
            return None
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT artifact_json, payload_json
                  FROM action_artifacts_v1
                 WHERE tenant_id = ? AND artifact_kind = ?
                   AND artifact_id = ? AND subject_action_id = ?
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
        stored = self._ref_from_row(row)
        if stored != ref:
            return None
        payload = json.loads(row["payload_json"])
        if not isinstance(payload, dict):
            raise ValueError("artifact payload must be an object")
        if sha256_payload(payload) != ref.content_sha256:
            raise ValueError("artifact payload hash mismatch")
        return payload

    def _ref_from_row(self, row: sqlite3.Row) -> ArtifactRef:
        return self._ref_from_payload(json.loads(row["artifact_json"]))

    @staticmethod
    def _ref_from_payload(payload: dict[str, Any]) -> ArtifactRef:
        return ArtifactRef(
            tenant_id=payload["tenant_id"],
            kind=ArtifactKind(payload["kind"]),
            artifact_id=payload["artifact_id"],
            subject_action_id=payload["subject_action_id"],
            subject_effect_id=str(payload.get("subject_effect_id") or ""),
            source_system=payload["source_system"],
            content_sha256=payload["content_sha256"],
            schema_version=str(payload.get("schema_version") or "yuvin.action_lifecycle.v2"),
        )


__all__ = ["ACTION_ARTIFACT_STORE_SCHEMA_VERSION", "SQLiteActionArtifactRegistry"]
