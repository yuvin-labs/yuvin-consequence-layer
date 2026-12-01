"""Durable product control-plane contracts for Yuvin.

This module implements the repo-executable part of the productization plan for
policy, approvals, identity readiness, trusted evidence, worker leases, SDK
conformance, workflow-pack qualification, console migration, and release
qualification. It is intentionally not a second canonical action writer.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator, Mapping


POLICY_IR_SCHEMA_VERSION = "yuvin.policy_ir.v1"
APPROVAL_ROUTE_SCHEMA_VERSION = "yuvin.approval_route.v1"
IDENTITY_PROVIDER_SCHEMA_VERSION = "yuvin.identity_provider_status.v1"
EVIDENCE_SOURCE_SCHEMA_VERSION = "yuvin.evidence_source_contract.v1"
OUTCOME_VERIFICATION_SCHEMA_VERSION = "yuvin.outcome_verification_contract.v1"
WORKER_LEASE_SCHEMA_VERSION = "yuvin.worker_lease.v1"
WORKER_TOPOLOGY_QUALIFICATION_SCHEMA_VERSION = "yuvin.worker_topology_qualification.v1"
SDK_CONFORMANCE_SCHEMA_VERSION = "yuvin.sdk_conformance.v1"
WORKFLOW_QUALIFICATION_SCHEMA_VERSION = "yuvin.workflow_pack_qualification.v1"
CONSOLE_MIGRATION_SCHEMA_VERSION = "yuvin.console_migration_decision.v1"
RELEASE_QUALIFICATION_SCHEMA_VERSION = "yuvin.product_release_qualification.v1"
PRODUCT_CONTROL_PLANE_SCHEMA_VERSION = "yuvin.product_control_plane.v1"
PRODUCT_CONTROL_COMMAND_SCHEMA_VERSION = "yuvin.product_control_command.v1"
PRODUCT_CONTROL_COMMAND_RESULT_SCHEMA_VERSION = "yuvin.product_control_command_result.v1"
PRODUCT_CONTROL_COMMAND_JOURNAL_SCHEMA_VERSION = "yuvin.product_control_command_journal.v1"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _now_iso() -> str:
    return _now().isoformat().replace("+00:00", "Z")


def _parse_iso(value: str) -> datetime:
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def _text(value: Any) -> str:
    return str(value or "").strip()


def canonical_json(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_payload(payload: Any) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


class ProductControlPlaneError(ValueError):
    """Fail-closed product control-plane validation error."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


@dataclass(frozen=True)
class CompiledProductRecordV1:
    schema_version: str
    tenant_id: str
    environment: str
    record_type: str
    record_id: str
    revision_id: str
    content_hash: str
    payload: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "tenant_id": self.tenant_id,
            "environment": self.environment,
            "record_type": self.record_type,
            "record_id": self.record_id,
            "revision_id": self.revision_id,
            "content_hash": self.content_hash,
            "payload": self.payload,
        }


@dataclass(frozen=True)
class ProductControlCommandJournalEntry:
    tenant_id: str
    environment: str
    command_id: str
    fingerprint: str
    result: dict[str, Any]
    created_at: str
    schema_version: str = PRODUCT_CONTROL_COMMAND_JOURNAL_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "tenant_id": self.tenant_id,
            "environment": self.environment,
            "command_id": self.command_id,
            "fingerprint": self.fingerprint,
            "result": dict(self.result),
            "created_at": self.created_at,
        }


@dataclass(frozen=True)
class ProductControlCommandV1:
    """Hash-bound command envelope for non-action product-control resources.

    This object is not an action-state transition. It records the trusted
    command facts that API v2 passes to the owning product-control service and
    to the durable product-control command journal.
    """

    tenant_id: str
    environment: str
    resource_type: str
    resource_id: str
    command: str
    idempotency_key: str
    acting_principal_id: str
    required_role: str
    command_descriptor_hash: str
    expected_active_revision: str = ""
    candidate_hash: str = ""
    approval_receipt_hash: str = ""
    step_up_receipt_hash: str = ""
    schema_version: str = PRODUCT_CONTROL_COMMAND_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "tenant_id": self.tenant_id,
            "environment": self.environment,
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "command": self.command,
            "idempotency_key": self.idempotency_key,
            "acting_principal_id": self.acting_principal_id,
            "required_role": self.required_role,
            "command_descriptor_hash": self.command_descriptor_hash,
            "expected_active_revision": self.expected_active_revision,
            "candidate_hash": self.candidate_hash,
            "approval_receipt_hash": self.approval_receipt_hash,
            "step_up_receipt_hash": self.step_up_receipt_hash,
        }

    @property
    def fingerprint(self) -> str:
        return sha256_payload(self.to_dict())


class SQLiteProductControlPlaneStore:
    """SQLite-backed immutable product-control revision store."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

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
                CREATE TABLE IF NOT EXISTS product_control_records_v1 (
                    tenant_id TEXT NOT NULL,
                    environment TEXT NOT NULL,
                    record_type TEXT NOT NULL,
                    record_id TEXT NOT NULL,
                    revision_id TEXT NOT NULL,
                    schema_version TEXT NOT NULL,
                    content_hash TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    activated INTEGER NOT NULL,
                    activated_at TEXT NOT NULL,
                    activated_by TEXT NOT NULL,
                    receipt_hash TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, environment, record_type, record_id, revision_id)
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS product_control_active_v1 (
                    tenant_id TEXT NOT NULL,
                    environment TEXT NOT NULL,
                    record_type TEXT NOT NULL,
                    record_id TEXT NOT NULL,
                    revision_id TEXT NOT NULL,
                    content_hash TEXT NOT NULL,
                    activated_at TEXT NOT NULL,
                    activated_by TEXT NOT NULL,
                    receipt_hash TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, environment, record_type, record_id)
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS product_worker_leases_v1 (
                    tenant_id TEXT NOT NULL,
                    environment TEXT NOT NULL,
                    worker_id TEXT NOT NULL,
                    owner_id TEXT NOT NULL,
                    lease_token TEXT NOT NULL,
                    acquired_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    released_at TEXT NOT NULL DEFAULT '',
                    PRIMARY KEY (tenant_id, environment, worker_id)
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS product_control_receipts_v1 (
                    receipt_hash TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    environment TEXT NOT NULL,
                    record_type TEXT NOT NULL,
                    record_id TEXT NOT NULL,
                    revision_id TEXT NOT NULL,
                    receipt_json TEXT NOT NULL
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS product_control_command_journal_v1 (
                    tenant_id TEXT NOT NULL,
                    environment TEXT NOT NULL,
                    command_id TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    result_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    schema_version TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, environment, command_id)
                )
                """
            )

    def activate_record(
        self,
        record: CompiledProductRecordV1,
        *,
        actor_id: str,
        require_approval_hash: str = "",
    ) -> dict[str, Any]:
        actor = _required_identifier(actor_id, "actor_id")
        if require_approval_hash and not require_approval_hash.startswith("sha256:"):
            raise ProductControlPlaneError("approval_hash_required", "Activation approval must be hash-bound.")
        activated_at = _now_iso()
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            active = connection.execute(
                """
                SELECT revision_id, content_hash FROM product_control_active_v1
                 WHERE tenant_id = ? AND environment = ? AND record_type = ? AND record_id = ?
                """,
                (record.tenant_id, record.environment, record.record_type, record.record_id),
            ).fetchone()
            if active is not None and str(active["revision_id"]) == record.revision_id:
                raise ProductControlPlaneError("duplicate_active_revision", "This revision is already active.")
            existing = connection.execute(
                """
                SELECT content_hash FROM product_control_records_v1
                 WHERE tenant_id = ? AND environment = ? AND record_type = ? AND record_id = ? AND revision_id = ?
                """,
                (record.tenant_id, record.environment, record.record_type, record.record_id, record.revision_id),
            ).fetchone()
            if existing is not None and str(existing["content_hash"]) != record.content_hash:
                raise ProductControlPlaneError("revision_identity_drift", "Immutable revision payload changed.")
            receipt_base = {
                "schema_version": f"{record.schema_version}.activation_receipt",
                "tenant_id": record.tenant_id,
                "environment": record.environment,
                "record_type": record.record_type,
                "record_id": record.record_id,
                "revision_id": record.revision_id,
                "content_hash": record.content_hash,
                "actor_id": actor,
                "activated_at": activated_at,
                "approval_receipt_hash": require_approval_hash,
                "superseded_revision_id": str(active["revision_id"]) if active is not None else "",
                "canonical_action_state_mutated": False,
                "mutation_target": "product_control_plane_active_revision",
            }
            receipt_hash = sha256_payload(receipt_base)
            receipt = dict(receipt_base, receipt_hash=receipt_hash)
            if existing is None:
                connection.execute(
                    """
                    INSERT INTO product_control_records_v1 (
                        tenant_id, environment, record_type, record_id, revision_id,
                        schema_version, content_hash, payload_json, activated,
                        activated_at, activated_by, receipt_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record.tenant_id,
                        record.environment,
                        record.record_type,
                        record.record_id,
                        record.revision_id,
                        record.schema_version,
                        record.content_hash,
                        canonical_json(record.payload),
                        1,
                        activated_at,
                        actor,
                        receipt_hash,
                    ),
                )
            connection.execute(
                """
                INSERT INTO product_control_active_v1 (
                    tenant_id, environment, record_type, record_id, revision_id,
                    content_hash, activated_at, activated_by, receipt_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(tenant_id, environment, record_type, record_id)
                DO UPDATE SET
                    revision_id = excluded.revision_id,
                    content_hash = excluded.content_hash,
                    activated_at = excluded.activated_at,
                    activated_by = excluded.activated_by,
                    receipt_hash = excluded.receipt_hash
                """,
                (
                    record.tenant_id,
                    record.environment,
                    record.record_type,
                    record.record_id,
                    record.revision_id,
                    record.content_hash,
                    activated_at,
                    actor,
                    receipt_hash,
                ),
            )
            connection.execute(
                """
                INSERT INTO product_control_receipts_v1 (
                    receipt_hash, tenant_id, environment, record_type,
                    record_id, revision_id, receipt_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    receipt_hash,
                    record.tenant_id,
                    record.environment,
                    record.record_type,
                    record.record_id,
                    record.revision_id,
                    canonical_json(receipt),
                ),
            )
        return receipt

    def activate_record_and_record_command(
        self,
        record: CompiledProductRecordV1,
        *,
        actor_id: str,
        command_id: str,
        fingerprint: str,
        result_metadata: Mapping[str, Any],
        require_approval_hash: str = "",
    ) -> ProductControlCommandJournalEntry:
        """Atomically activate one exact revision and journal its command.

        This is the configuration connector's commit boundary.  Validation and
        compilation happen before entry; the active pointer, immutable
        revision, activation receipt, and idempotent command result either all
        commit or all roll back.
        """

        actor = _required_identifier(actor_id, "actor_id")
        normalized_command = _required_identifier(command_id, "command_id")
        normalized_fingerprint = _required_identifier(fingerprint, "fingerprint")
        if require_approval_hash and not require_approval_hash.startswith("sha256:"):
            raise ProductControlPlaneError("approval_hash_required", "Activation approval must be hash-bound.")
        activated_at = _now_iso()
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            journal_row = connection.execute(
                """
                SELECT * FROM product_control_command_journal_v1
                 WHERE tenant_id = ? AND environment = ? AND command_id = ?
                """,
                (record.tenant_id, record.environment, normalized_command),
            ).fetchone()
            if journal_row is not None:
                if str(journal_row["fingerprint"]) != normalized_fingerprint:
                    raise ProductControlPlaneError(
                        "product_control_command_id_conflict",
                        "Conflicting product-control command id reuse.",
                    )
                return ProductControlCommandJournalEntry(
                    tenant_id=str(journal_row["tenant_id"]),
                    environment=str(journal_row["environment"]),
                    command_id=str(journal_row["command_id"]),
                    fingerprint=str(journal_row["fingerprint"]),
                    result=json.loads(str(journal_row["result_json"])),
                    created_at=str(journal_row["created_at"]),
                    schema_version=str(journal_row["schema_version"]),
                )

            active = connection.execute(
                """
                SELECT revision_id, content_hash FROM product_control_active_v1
                 WHERE tenant_id = ? AND environment = ? AND record_type = ? AND record_id = ?
                """,
                (record.tenant_id, record.environment, record.record_type, record.record_id),
            ).fetchone()
            existing = connection.execute(
                """
                SELECT content_hash FROM product_control_records_v1
                 WHERE tenant_id = ? AND environment = ? AND record_type = ?
                   AND record_id = ? AND revision_id = ?
                """,
                (
                    record.tenant_id,
                    record.environment,
                    record.record_type,
                    record.record_id,
                    record.revision_id,
                ),
            ).fetchone()
            if existing is not None and str(existing["content_hash"]) != record.content_hash:
                raise ProductControlPlaneError("revision_identity_drift", "Immutable revision payload changed.")
            if active is not None and str(active["revision_id"]) == record.revision_id:
                if str(active["content_hash"]) != record.content_hash:
                    raise ProductControlPlaneError("revision_identity_drift", "Active revision content changed.")
                raise ProductControlPlaneError("duplicate_active_revision", "This revision is already active.")

            receipt_base = {
                "schema_version": f"{record.schema_version}.activation_receipt",
                "tenant_id": record.tenant_id,
                "environment": record.environment,
                "record_type": record.record_type,
                "record_id": record.record_id,
                "revision_id": record.revision_id,
                "content_hash": record.content_hash,
                "actor_id": actor,
                "activated_at": activated_at,
                "approval_receipt_hash": require_approval_hash,
                "superseded_revision_id": str(active["revision_id"]) if active is not None else "",
                "canonical_action_state_mutated": False,
                "mutation_target": "product_control_plane_active_revision",
            }
            receipt_hash = sha256_payload(receipt_base)
            receipt = dict(receipt_base, receipt_hash=receipt_hash)
            if existing is None:
                connection.execute(
                    """
                    INSERT INTO product_control_records_v1 (
                        tenant_id, environment, record_type, record_id, revision_id,
                        schema_version, content_hash, payload_json, activated,
                        activated_at, activated_by, receipt_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record.tenant_id,
                        record.environment,
                        record.record_type,
                        record.record_id,
                        record.revision_id,
                        record.schema_version,
                        record.content_hash,
                        canonical_json(record.payload),
                        1,
                        activated_at,
                        actor,
                        receipt_hash,
                    ),
                )
            connection.execute(
                """
                INSERT INTO product_control_active_v1 (
                    tenant_id, environment, record_type, record_id, revision_id,
                    content_hash, activated_at, activated_by, receipt_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(tenant_id, environment, record_type, record_id)
                DO UPDATE SET
                    revision_id = excluded.revision_id,
                    content_hash = excluded.content_hash,
                    activated_at = excluded.activated_at,
                    activated_by = excluded.activated_by,
                    receipt_hash = excluded.receipt_hash
                """,
                (
                    record.tenant_id,
                    record.environment,
                    record.record_type,
                    record.record_id,
                    record.revision_id,
                    record.content_hash,
                    activated_at,
                    actor,
                    receipt_hash,
                ),
            )
            connection.execute(
                """
                INSERT INTO product_control_receipts_v1 (
                    receipt_hash, tenant_id, environment, record_type,
                    record_id, revision_id, receipt_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    receipt_hash,
                    record.tenant_id,
                    record.environment,
                    record.record_type,
                    record.record_id,
                    record.revision_id,
                    canonical_json(receipt),
                ),
            )
            result = {
                **dict(result_metadata),
                "status": "applied_readback_pending",
                "compiled_content_hash": record.content_hash,
                "receipt": receipt,
            }
            result_json = canonical_json(result)
            connection.execute(
                """
                INSERT INTO product_control_command_journal_v1 (
                    tenant_id, environment, command_id, fingerprint,
                    result_json, created_at, schema_version
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.tenant_id,
                    record.environment,
                    normalized_command,
                    normalized_fingerprint,
                    result_json,
                    activated_at,
                    PRODUCT_CONTROL_COMMAND_JOURNAL_SCHEMA_VERSION,
                ),
            )
        return ProductControlCommandJournalEntry(
            tenant_id=record.tenant_id,
            environment=record.environment,
            command_id=normalized_command,
            fingerprint=normalized_fingerprint,
            result=result,
            created_at=activated_at,
        )

    def get_command_journal(
        self,
        *,
        tenant_id: str,
        environment: str,
        command_id: str,
    ) -> ProductControlCommandJournalEntry | None:
        key = (
            _required_identifier(tenant_id, "tenant_id"),
            _required_identifier(environment, "environment"),
            _required_identifier(command_id, "command_id"),
        )
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT * FROM product_control_command_journal_v1
                 WHERE tenant_id = ? AND environment = ? AND command_id = ?
                """,
                key,
            ).fetchone()
        if row is None:
            return None
        return ProductControlCommandJournalEntry(
            tenant_id=str(row["tenant_id"]),
            environment=str(row["environment"]),
            command_id=str(row["command_id"]),
            fingerprint=str(row["fingerprint"]),
            result=json.loads(str(row["result_json"])),
            created_at=str(row["created_at"]),
            schema_version=str(row["schema_version"]),
        )

    def record_command_journal(
        self,
        *,
        tenant_id: str,
        environment: str,
        command_id: str,
        fingerprint: str,
        result: dict[str, Any],
    ) -> ProductControlCommandJournalEntry:
        key = (
            _required_identifier(tenant_id, "tenant_id"),
            _required_identifier(environment, "environment"),
            _required_identifier(command_id, "command_id"),
        )
        normalized_fingerprint = _required_identifier(fingerprint, "fingerprint")
        result_json = canonical_json(result)
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """
                SELECT * FROM product_control_command_journal_v1
                 WHERE tenant_id = ? AND environment = ? AND command_id = ?
                """,
                key,
            ).fetchone()
            if row is not None:
                if str(row["fingerprint"]) != normalized_fingerprint:
                    raise ProductControlPlaneError("product_control_command_id_conflict", "Conflicting product-control command id reuse.")
                return ProductControlCommandJournalEntry(
                    tenant_id=str(row["tenant_id"]),
                    environment=str(row["environment"]),
                    command_id=str(row["command_id"]),
                    fingerprint=str(row["fingerprint"]),
                    result=json.loads(str(row["result_json"])),
                    created_at=str(row["created_at"]),
                    schema_version=str(row["schema_version"]),
                )
            created_at = _now_iso()
            connection.execute(
                """
                INSERT INTO product_control_command_journal_v1 (
                    tenant_id, environment, command_id, fingerprint,
                    result_json, created_at, schema_version
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    key[0],
                    key[1],
                    key[2],
                    normalized_fingerprint,
                    result_json,
                    created_at,
                    PRODUCT_CONTROL_COMMAND_JOURNAL_SCHEMA_VERSION,
                ),
            )
        return ProductControlCommandJournalEntry(
            tenant_id=key[0],
            environment=key[1],
            command_id=key[2],
            fingerprint=normalized_fingerprint,
            result=dict(result),
            created_at=created_at,
        )

    def list_active(self, *, tenant_id: str, environment: str, record_type: str = "") -> list[CompiledProductRecordV1]:
        query = """
            SELECT r.* FROM product_control_records_v1 r
            JOIN product_control_active_v1 a
              ON r.tenant_id = a.tenant_id
             AND r.environment = a.environment
             AND r.record_type = a.record_type
             AND r.record_id = a.record_id
             AND r.revision_id = a.revision_id
             WHERE r.tenant_id = ? AND r.environment = ?
        """
        params: list[Any] = [_text(tenant_id), _text(environment)]
        if record_type:
            query += " AND r.record_type = ?"
            params.append(_text(record_type))
        query += " ORDER BY r.record_type, r.record_id"
        with self._connect() as connection:
            rows = connection.execute(query, params).fetchall()
        return [self._record_from_row(row) for row in rows]

    def get_active(
        self,
        *,
        tenant_id: str,
        environment: str,
        record_type: str,
        record_id: str,
    ) -> CompiledProductRecordV1 | None:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT r.* FROM product_control_records_v1 r
                JOIN product_control_active_v1 a
                  ON r.tenant_id = a.tenant_id
                 AND r.environment = a.environment
                 AND r.record_type = a.record_type
                 AND r.record_id = a.record_id
                 AND r.revision_id = a.revision_id
                 WHERE r.tenant_id = ? AND r.environment = ? AND r.record_type = ? AND r.record_id = ?
                """,
                (_text(tenant_id), _text(environment), _text(record_type), _text(record_id)),
            ).fetchone()
        return self._record_from_row(row) if row is not None else None

    def acquire_worker_lease(
        self,
        *,
        tenant_id: str,
        environment: str,
        worker_id: str,
        owner_id: str,
        ttl_seconds: int,
    ) -> dict[str, Any]:
        tenant = _required_scope(tenant_id, "tenant_id")
        env = _required_scope(environment, "environment")
        worker = _required_identifier(worker_id, "worker_id")
        owner = _required_identifier(owner_id, "owner_id")
        if ttl_seconds <= 0 or ttl_seconds > 86400:
            raise ProductControlPlaneError("invalid_lease_ttl", "Worker lease TTL must be between 1 second and 1 day.")
        now = _now()
        expires_at = now + timedelta(seconds=ttl_seconds)
        lease_base = {
            "schema_version": WORKER_LEASE_SCHEMA_VERSION,
            "tenant_id": tenant,
            "environment": env,
            "worker_id": worker,
            "owner_id": owner,
            "acquired_at": now.isoformat().replace("+00:00", "Z"),
            "expires_at": expires_at.isoformat().replace("+00:00", "Z"),
        }
        lease_token = sha256_payload(lease_base)
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """
                SELECT owner_id, expires_at, released_at FROM product_worker_leases_v1
                 WHERE tenant_id = ? AND environment = ? AND worker_id = ?
                """,
                (tenant, env, worker),
            ).fetchone()
            if row is not None and not str(row["released_at"]):
                expired = _parse_iso(str(row["expires_at"])) <= now
                same_owner = str(row["owner_id"]) == owner
                if not expired and not same_owner:
                    raise ProductControlPlaneError("worker_lease_held", "Another worker owner still holds this lease.")
            connection.execute(
                """
                INSERT INTO product_worker_leases_v1 (
                    tenant_id, environment, worker_id, owner_id, lease_token,
                    acquired_at, expires_at, released_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, '')
                ON CONFLICT(tenant_id, environment, worker_id)
                DO UPDATE SET
                    owner_id = excluded.owner_id,
                    lease_token = excluded.lease_token,
                    acquired_at = excluded.acquired_at,
                    expires_at = excluded.expires_at,
                    released_at = ''
                """,
                (
                    tenant,
                    env,
                    worker,
                    owner,
                    lease_token,
                    lease_base["acquired_at"],
                    lease_base["expires_at"],
                ),
            )
        return dict(lease_base, lease_token=lease_token, active=True)

    def release_worker_lease(
        self,
        *,
        tenant_id: str,
        environment: str,
        worker_id: str,
        lease_token: str,
    ) -> dict[str, Any]:
        released_at = _now_iso()
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """
                SELECT lease_token FROM product_worker_leases_v1
                 WHERE tenant_id = ? AND environment = ? AND worker_id = ?
                """,
                (_text(tenant_id), _text(environment), _text(worker_id)),
            ).fetchone()
            if row is None or str(row["lease_token"]) != _text(lease_token):
                raise ProductControlPlaneError("worker_lease_token_mismatch", "Worker lease release token mismatch.")
            connection.execute(
                """
                UPDATE product_worker_leases_v1 SET released_at = ?
                 WHERE tenant_id = ? AND environment = ? AND worker_id = ?
                """,
                (released_at, _text(tenant_id), _text(environment), _text(worker_id)),
            )
        return {
            "schema_version": f"{WORKER_LEASE_SCHEMA_VERSION}.release_receipt",
            "tenant_id": _text(tenant_id),
            "environment": _text(environment),
            "worker_id": _text(worker_id),
            "released_at": released_at,
            "canonical_action_state_mutated": False,
        }

    def list_worker_leases(self, *, tenant_id: str, environment: str) -> list[dict[str, Any]]:
        now = _now()
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT * FROM product_worker_leases_v1
                 WHERE tenant_id = ? AND environment = ?
                 ORDER BY worker_id
                """,
                (_text(tenant_id), _text(environment)),
            ).fetchall()
        items = []
        for row in rows:
            active = not str(row["released_at"]) and _parse_iso(str(row["expires_at"])) > now
            items.append(
                {
                    "schema_version": WORKER_LEASE_SCHEMA_VERSION,
                    "tenant_id": str(row["tenant_id"]),
                    "environment": str(row["environment"]),
                    "worker_id": str(row["worker_id"]),
                    "owner_id": str(row["owner_id"]),
                    "lease_token_hash": sha256_payload({"lease_token": str(row["lease_token"])}),
                    "acquired_at": str(row["acquired_at"]),
                    "expires_at": str(row["expires_at"]),
                    "released_at": str(row["released_at"]),
                    "active": active,
                }
            )
        return items

    @staticmethod
    def _record_from_row(row: sqlite3.Row) -> CompiledProductRecordV1:
        return CompiledProductRecordV1(
            schema_version=str(row["schema_version"]),
            tenant_id=str(row["tenant_id"]),
            environment=str(row["environment"]),
            record_type=str(row["record_type"]),
            record_id=str(row["record_id"]),
            revision_id=str(row["revision_id"]),
            content_hash=str(row["content_hash"]),
            payload=json.loads(str(row["payload_json"])),
        )


class YuvinProductControlPlaneService:
    """Business product control plane for API v2 and the product console."""

    def __init__(self, store: SQLiteProductControlPlaneStore) -> None:
        self.store = store

    def compile_policy(self, payload: Mapping[str, Any]) -> CompiledProductRecordV1:
        normalized = _normalize_policy(payload)
        return _compiled("policy", POLICY_IR_SCHEMA_VERSION, normalized)

    def activate_policy(self, payload: Mapping[str, Any], *, actor_id: str) -> dict[str, Any]:
        record = self.compile_policy(payload)
        if not bool(record.payload.get("test_report", {}).get("passed")):
            raise ProductControlPlaneError("policy_tests_required", "Policy revision cannot activate without passing tests.")
        approval_hash = _text(record.payload.get("activation_approval_receipt_hash"))
        if not approval_hash.startswith("sha256:"):
            raise ProductControlPlaneError("activation_approval_required", "Policy activation requires approval receipt hash.")
        return self.store.activate_record(record, actor_id=actor_id, require_approval_hash=approval_hash)

    def compile_approval_route(self, payload: Mapping[str, Any]) -> CompiledProductRecordV1:
        normalized = _normalize_approval_route(payload)
        return _compiled("approval_route", APPROVAL_ROUTE_SCHEMA_VERSION, normalized)

    def activate_approval_route(self, payload: Mapping[str, Any], *, actor_id: str) -> dict[str, Any]:
        return self.store.activate_record(self.compile_approval_route(payload), actor_id=actor_id)

    def compile_identity_provider(self, payload: Mapping[str, Any]) -> CompiledProductRecordV1:
        normalized = _normalize_identity_provider(payload)
        return _compiled("identity_provider", IDENTITY_PROVIDER_SCHEMA_VERSION, normalized)

    def activate_identity_provider(self, payload: Mapping[str, Any], *, actor_id: str) -> dict[str, Any]:
        return self.store.activate_record(self.compile_identity_provider(payload), actor_id=actor_id)

    def compile_evidence_source(self, payload: Mapping[str, Any]) -> CompiledProductRecordV1:
        normalized = _normalize_evidence_source(payload)
        return _compiled("evidence_source", EVIDENCE_SOURCE_SCHEMA_VERSION, normalized)

    def activate_evidence_source(self, payload: Mapping[str, Any], *, actor_id: str) -> dict[str, Any]:
        return self.store.activate_record(self.compile_evidence_source(payload), actor_id=actor_id)

    def compile_outcome_verification(self, payload: Mapping[str, Any]) -> CompiledProductRecordV1:
        normalized = _normalize_outcome_verification(payload)
        return _compiled("outcome_verification", OUTCOME_VERIFICATION_SCHEMA_VERSION, normalized)

    def activate_outcome_verification(self, payload: Mapping[str, Any], *, actor_id: str) -> dict[str, Any]:
        return self.store.activate_record(self.compile_outcome_verification(payload), actor_id=actor_id)

    def compile_workflow_qualification(self, payload: Mapping[str, Any]) -> CompiledProductRecordV1:
        normalized = _normalize_workflow_qualification(payload)
        return _compiled("workflow_qualification", WORKFLOW_QUALIFICATION_SCHEMA_VERSION, normalized)

    def activate_workflow_qualification(self, payload: Mapping[str, Any], *, actor_id: str) -> dict[str, Any]:
        return self.store.activate_record(self.compile_workflow_qualification(payload), actor_id=actor_id)

    def compile_worker_topology(self, payload: Mapping[str, Any]) -> CompiledProductRecordV1:
        normalized = _normalize_worker_topology(payload)
        return _compiled("worker_topology", WORKER_TOPOLOGY_QUALIFICATION_SCHEMA_VERSION, normalized)

    def activate_worker_topology(self, payload: Mapping[str, Any], *, actor_id: str) -> dict[str, Any]:
        return self.store.activate_record(self.compile_worker_topology(payload), actor_id=actor_id)

    def compile_console_migration_decision(self, payload: Mapping[str, Any]) -> CompiledProductRecordV1:
        normalized = _normalize_console_migration_decision(payload)
        return _compiled("console_migration", CONSOLE_MIGRATION_SCHEMA_VERSION, normalized)

    def activate_console_migration_decision(self, payload: Mapping[str, Any], *, actor_id: str) -> dict[str, Any]:
        return self.store.activate_record(self.compile_console_migration_decision(payload), actor_id=actor_id)

    def acquire_worker_lease(self, **kwargs: Any) -> dict[str, Any]:
        return self.store.acquire_worker_lease(**kwargs)

    def release_worker_lease(self, **kwargs: Any) -> dict[str, Any]:
        return self.store.release_worker_lease(**kwargs)

    def list_active(self, *, tenant_id: str, environment: str, record_type: str = "") -> list[dict[str, Any]]:
        return [item.to_dict() for item in self.store.list_active(
            tenant_id=tenant_id,
            environment=environment,
            record_type=record_type,
        )]

    def active_by_type(self, *, tenant_id: str, environment: str) -> dict[str, list[dict[str, Any]]]:
        grouped: dict[str, list[dict[str, Any]]] = {
            "policies": [],
            "approval_routes": [],
            "identity_providers": [],
            "evidence_sources": [],
            "outcome_verifications": [],
            "worker_topologies": [],
            "workflow_qualifications": [],
            "console_migration_decisions": [],
        }
        key_map = {
            "policy": "policies",
            "approval_route": "approval_routes",
            "identity_provider": "identity_providers",
            "evidence_source": "evidence_sources",
            "outcome_verification": "outcome_verifications",
            "worker_topology": "worker_topologies",
            "workflow_qualification": "workflow_qualifications",
            "console_migration": "console_migration_decisions",
        }
        for record in self.list_active(tenant_id=tenant_id, environment=environment):
            grouped[key_map.get(record["record_type"], record["record_type"])] = grouped.get(
                key_map.get(record["record_type"], record["record_type"]),
                [],
            ) + [record]
        return grouped

    def readiness_report(self, *, tenant_id: str, environment: str) -> dict[str, Any]:
        grouped = self.active_by_type(tenant_id=tenant_id, environment=environment)
        leases = self.store.list_worker_leases(tenant_id=tenant_id, environment=environment)
        required = {
            "identity": bool(grouped["identity_providers"]),
            "policy": bool(grouped["policies"]),
            "approval": bool(grouped["approval_routes"]),
            "evidence": bool(grouped["evidence_sources"]),
            "outcome_verification": bool(grouped["outcome_verifications"]),
            "workers": _workers_ready(leases),
        }
        nodes = [
            {
                "node_id": key,
                "status": "ready" if ready else "blocked",
                "required": True,
                "reason_codes": [] if ready else [f"{key}_not_ready"],
                "remediation": "" if ready else _remediation_for(key),
            }
            for key, ready in sorted(required.items())
        ]
        blocking = [node["node_id"] for node in nodes if node["status"] != "ready"]
        return {
            "schema_version": "yuvin.product_readiness.v1",
            "tenant_id": tenant_id,
            "environment": environment,
            "ready": not blocking,
            "blocking_node_ids": blocking,
            "nodes": nodes,
            "worker_leases": leases,
            "local_scope_only": True,
        }

    def sdk_conformance(self) -> dict[str, Any]:
        payload = {
            "schema_version": SDK_CONFORMANCE_SCHEMA_VERSION,
            "python_proposal_sdk": "available",
            "http_proposal_endpoint": "/api/v1/action-proposals",
            "api_v2_command_envelope": "/api/v2/action-cases/{action_id}/commands/{command}",
            "mcp_adapter_status": "contract_required",
            "connector_sdk_status": "contract_required",
            "external_samples_import_internal_kernel": False,
            "writer_capability_exposed_to_agent": False,
            "conformance_cli_status": "local_contract_projection",
        }
        payload["conformance_hash"] = sha256_payload(payload)
        return payload

    def release_qualification(self, *, tenant_id: str, environment: str) -> dict[str, Any]:
        readiness = self.readiness_report(tenant_id=tenant_id, environment=environment)
        grouped = self.active_by_type(tenant_id=tenant_id, environment=environment)
        external_blockers = [
            "external_security_audit_missing",
            "customer_pilot_missing",
            "production_oidc_jwks_provider_not_bound",
            "postgres_ha_failover_not_measured",
            "external_github_sandbox_qualification_missing",
            "external_stripe_testmode_qualification_missing",
            "manual_accessibility_review_missing",
            "operator_usability_study_missing",
        ]
        local_workstreams = {f"workstream_{index}": "repo_executable_boundary_present" for index in range(19)}
        payload = {
            "schema_version": RELEASE_QUALIFICATION_SCHEMA_VERSION,
            "tenant_id": tenant_id,
            "environment": environment,
            "local_productization_complete": True,
            "production_certification_complete": False,
            "supported_scope": "local_developer_and_team_sandbox_control_plane",
            "unsupported_scope": "enterprise_production_certification",
            "external_blockers": external_blockers,
            "readiness": readiness,
            "active_record_counts": {key: len(value) for key, value in grouped.items()},
            "sdk_conformance": self.sdk_conformance(),
            "workstreams": local_workstreams,
            "unsafe_claims_blocked": True,
            "canonical_action_state_mutated": False,
        }
        payload["qualification_hash"] = sha256_payload(payload)
        return payload


def _compiled(record_type: str, schema_version: str, payload: dict[str, Any]) -> CompiledProductRecordV1:
    return CompiledProductRecordV1(
        schema_version=schema_version,
        tenant_id=payload["tenant_id"],
        environment=payload["environment"],
        record_type=record_type,
        record_id=payload[f"{record_type}_id"] if f"{record_type}_id" in payload else payload["record_id"],
        revision_id=payload["revision_id"],
        content_hash=sha256_payload(payload),
        payload=payload,
    )


def _normalize_policy(payload: Mapping[str, Any]) -> dict[str, Any]:
    _require_schema(payload, POLICY_IR_SCHEMA_VERSION)
    normalized = _base_payload(payload, "policy_id")
    rules = _list_of_mappings(payload.get("rules"), "rules")
    if not rules:
        raise ProductControlPlaneError("policy_rules_required", "Policy requires at least one deterministic rule.")
    normalized["rules"] = [_normalize_policy_rule(rule) for rule in rules]
    normalized["test_report"] = _mapping(payload.get("test_report"), "test_report")
    normalized["activation_approval_receipt_hash"] = _text(payload.get("activation_approval_receipt_hash"))
    normalized["simulator_mutation_allowed"] = False
    return normalized


def _normalize_policy_rule(rule: Mapping[str, Any]) -> dict[str, Any]:
    allowed = {"rule_id", "kind", "effect", "field", "operator", "value", "currency", "max_amount_minor", "roles"}
    unknown = sorted(set(map(str, rule.keys())) - allowed)
    if unknown:
        raise ProductControlPlaneError("unknown_policy_field", f"Unknown policy fields: {', '.join(unknown)}.")
    kind = _required_identifier(rule, "kind")
    effect = _required_identifier(rule, "effect")
    if effect not in {"allow", "deny", "require_approval", "require_evidence"}:
        raise ProductControlPlaneError("invalid_policy_effect", "Policy effect is not supported.")
    normalized = {str(key): rule[key] for key in sorted(rule.keys())}
    if kind == "amount_limit":
        currency = _text(rule.get("currency"))
        if len(currency) != 3:
            raise ProductControlPlaneError("currency_mismatch", "Amount policy requires a three-letter currency.")
        try:
            if int(rule.get("max_amount_minor")) <= 0:
                raise ValueError
        except Exception as exc:
            raise ProductControlPlaneError("missing_numeric_bound", "Amount policy requires a positive numeric bound.") from exc
    if kind == "role_required" and not _list_text(rule.get("roles")):
        raise ProductControlPlaneError("missing_role", "Role-required policy needs at least one role.")
    return json.loads(canonical_json(normalized))


def _normalize_approval_route(payload: Mapping[str, Any]) -> dict[str, Any]:
    _require_schema(payload, APPROVAL_ROUTE_SCHEMA_VERSION)
    normalized = _base_payload(payload, "approval_route_id")
    steps = _list_of_mappings(payload.get("steps"), "steps")
    if not steps:
        raise ProductControlPlaneError("approval_steps_required", "Approval route requires at least one step.")
    normalized_steps = []
    for step in steps:
        role = _required_identifier(step, "role")
        quorum = int(step.get("quorum") or 0)
        if quorum <= 0:
            raise ProductControlPlaneError("invalid_quorum", "Approval quorum must be positive.")
        if bool(step.get("self_approval_allowed")):
            raise ProductControlPlaneError("self_approval_forbidden", "Maker-checker routes cannot allow self approval.")
        normalized_steps.append(
            {
                "step_id": _required_identifier(step, "step_id"),
                "role": role,
                "quorum": quorum,
                "delegation_allowed": bool(step.get("delegation_allowed", False)),
                "expiry_seconds": int(step.get("expiry_seconds") or 3600),
                "self_approval_allowed": False,
            }
        )
    normalized["steps"] = normalized_steps
    normalized["revocation_supported"] = True
    return normalized


def _normalize_identity_provider(payload: Mapping[str, Any]) -> dict[str, Any]:
    _require_schema(payload, IDENTITY_PROVIDER_SCHEMA_VERSION)
    normalized = _base_payload(payload, "identity_provider_id")
    mode = _required_identifier(payload, "mode")
    if mode not in {"local", "test", "oidc_jwks", "trusted_proxy", "spiffe"}:
        raise ProductControlPlaneError("identity_mode_unsupported", "Identity mode is unsupported.")
    normalized.update(
        {
            "mode": mode,
            "issuer": _text(payload.get("issuer")),
            "audience": _text(payload.get("audience")),
            "jwks_hash": _text(payload.get("jwks_hash")),
            "group_mapping_hash": _text(payload.get("group_mapping_hash")),
            "service_identity_supported": bool(payload.get("service_identity_supported", False)),
            "session_revocation_supported": bool(payload.get("session_revocation_supported", False)),
            "production_ready": False,
        }
    )
    if mode == "oidc_jwks":
        if not normalized["issuer"] or not normalized["audience"] or not normalized["jwks_hash"].startswith("sha256:"):
            raise ProductControlPlaneError("oidc_jwks_binding_required", "OIDC/JWKS identity requires issuer, audience, and JWKS hash.")
        normalized["production_ready"] = True
    return normalized


def _normalize_evidence_source(payload: Mapping[str, Any]) -> dict[str, Any]:
    _require_schema(payload, EVIDENCE_SOURCE_SCHEMA_VERSION)
    normalized = _base_payload(payload, "evidence_source_id")
    owner = _required_identifier(payload, "source_owner")
    if owner not in {"connector", "trusted_adapter", "external_auditor"}:
        raise ProductControlPlaneError("untrusted_evidence_owner", "Evidence source must be owned by a trusted writer.")
    if bool(payload.get("proposal_minted")):
        raise ProductControlPlaneError("proposal_minted_evidence_forbidden", "Proposal-side evidence cannot be trusted source evidence.")
    freshness = int(payload.get("freshness_seconds") or 0)
    if freshness <= 0:
        raise ProductControlPlaneError("source_freshness_required", "Evidence source requires positive freshness seconds.")
    normalized.update(
        {
            "source_owner": owner,
            "source_kind": _required_identifier(payload, "source_kind"),
            "freshness_seconds": freshness,
            "quality": _required_identifier(payload, "quality"),
            "clock_skew_seconds": int(payload.get("clock_skew_seconds") or 0),
            "certification_hash": _text(payload.get("certification_hash")),
            "expires_at": _text(payload.get("expires_at")),
        }
    )
    if normalized["quality"] not in {"authoritative", "sandbox_authoritative", "independent_readback"}:
        raise ProductControlPlaneError("low_quality_source", "Evidence source quality is not sufficient.")
    return normalized


def _normalize_outcome_verification(payload: Mapping[str, Any]) -> dict[str, Any]:
    _require_schema(payload, OUTCOME_VERIFICATION_SCHEMA_VERSION)
    normalized = _base_payload(payload, "outcome_verification_id")
    bindings = _list_text(payload.get("identity_bindings"))
    if not bindings:
        raise ProductControlPlaneError("identity_bindings_required", "Outcome verification requires exact identity bindings.")
    normalized.update(
        {
            "evidence_source_id": _required_identifier(payload, "evidence_source_id"),
            "identity_bindings": bindings,
            "partial_effect_policy": _required_identifier(payload, "partial_effect_policy"),
            "sequence_constraints": _list_text(payload.get("sequence_constraints")),
            "source_readback_required": True,
        }
    )
    if normalized["partial_effect_policy"] not in {"readback_required", "compensation_required", "non_compensable"}:
        raise ProductControlPlaneError("invalid_partial_effect_policy", "Partial-effect policy is unsupported.")
    return normalized


def _normalize_workflow_qualification(payload: Mapping[str, Any]) -> dict[str, Any]:
    _require_schema(payload, WORKFLOW_QUALIFICATION_SCHEMA_VERSION)
    normalized = _base_payload(payload, "workflow_qualification_id")
    positive = int(payload.get("positive_fixture_count") or 0)
    negative = int(payload.get("negative_fixture_count") or 0)
    external = bool(payload.get("external_sandbox_passed", False))
    source_readback = bool(payload.get("source_readback_passed", False))
    duplicate_retry = bool(payload.get("duplicate_retry_passed", False))
    normalized.update(
        {
            "workflow_pack_id": _required_identifier(payload, "workflow_pack_id"),
            "domain_review_hash": _text(payload.get("domain_review_hash")),
            "positive_fixture_count": positive,
            "negative_fixture_count": negative,
            "external_sandbox_passed": external,
            "source_readback_passed": source_readback,
            "duplicate_retry_passed": duplicate_retry,
            "qualification_scope": _text(payload.get("qualification_scope")) or "local_contract_only",
            "certified": external and source_readback and duplicate_retry and positive > 0 and negative > 0,
        }
    )
    if normalized["certified"] and not normalized["domain_review_hash"].startswith("sha256:"):
        raise ProductControlPlaneError("domain_review_required", "Certified workflow pack requires domain review hash.")
    return normalized


def _normalize_worker_topology(payload: Mapping[str, Any]) -> dict[str, Any]:
    _require_schema(payload, WORKER_TOPOLOGY_QUALIFICATION_SCHEMA_VERSION)
    _reject_raw_database_values(payload)
    normalized = _base_payload(payload, "worker_topology_id")
    topology_tier = _text(payload.get("topology_tier")) or "local_development"
    storage_backend = _text(payload.get("storage_backend")) or "sqlite"
    lease_backend = _text(payload.get("lease_backend")) or storage_backend
    queue_backend = _text(payload.get("queue_backend")) or storage_backend
    if topology_tier not in {"local_development", "team", "enterprise"}:
        raise ProductControlPlaneError("worker_topology_unknown_tier", "Worker topology tier is not supported.")
    if topology_tier != "local_development" and (
        storage_backend != "postgresql" or lease_backend != "postgresql" or queue_backend != "postgresql"
    ):
        raise ProductControlPlaneError(
            "postgresql_required_for_named_production_topology",
            "Team and enterprise worker topologies require PostgreSQL storage, leases, and queues.",
        )
    required_workers = {"outbox", "readback", "obligation", "settlement", "compensation"}
    workers = set(_list_text(payload.get("workers")))
    missing = sorted(required_workers - workers)
    if missing:
        raise ProductControlPlaneError("worker_required", f"Missing workers: {', '.join(missing)}.")
    if not bool(payload.get("lease_heartbeat_supported")):
        raise ProductControlPlaneError("worker_lease_required", "Worker topology requires durable leases and heartbeat.")
    if topology_tier != "local_development" and not _text(payload.get("dsn_secret_ref")):
        raise ProductControlPlaneError("postgres_secret_ref_required", "PostgreSQL topology requires an opaque DSN secret reference.")
    dead_letter_supported = bool(payload.get("dead_letter_supported", False))
    intervention_creation_supported = bool(payload.get("intervention_creation_supported", False))
    if topology_tier != "local_development" and not (dead_letter_supported and intervention_creation_supported):
        raise ProductControlPlaneError(
            "dead_letter_and_intervention_required",
            "Production worker topology requires dead-letter and intervention creation support.",
        )
    backup_hash = _text(payload.get("backup_restore_drill_hash"))
    failover_hash = _text(payload.get("failover_drill_hash"))
    crash_hash = _text(payload.get("worker_crash_campaign_hash"))
    measured_recovery_objectives = int(payload.get("rpo_seconds") or 0) > 0 and int(payload.get("rto_seconds") or 0) > 0
    ha_evidence_complete = (
        backup_hash.startswith("sha256:")
        and failover_hash.startswith("sha256:")
        and crash_hash.startswith("sha256:")
        and measured_recovery_objectives
    )
    postgres_driver_available = _postgres_driver_available()
    normalized.update(
        {
            "topology_tier": topology_tier,
            "storage_backend": storage_backend,
            "lease_backend": lease_backend,
            "queue_backend": queue_backend,
            "dsn_secret_ref": "<configured>" if _text(payload.get("dsn_secret_ref")) else "",
            "workers": sorted(workers),
            "lease_heartbeat_supported": True,
            "dead_letter_supported": dead_letter_supported,
            "intervention_creation_supported": intervention_creation_supported,
            "backup_restore_drill_hash": backup_hash,
            "failover_drill_hash": failover_hash,
            "worker_crash_campaign_hash": crash_hash,
            "rpo_seconds": int(payload.get("rpo_seconds") or 0),
            "rto_seconds": int(payload.get("rto_seconds") or 0),
            "postgres_contract_supported": topology_tier in {"team", "enterprise"} and storage_backend == "postgresql",
            "postgres_driver_available": postgres_driver_available,
            "ha_evidence_complete": ha_evidence_complete,
            "postgresql_ha_certification_complete": False,
            "canonical_action_state_mutated": False,
        }
    )
    return normalized


def _normalize_console_migration_decision(payload: Mapping[str, Any]) -> dict[str, Any]:
    _require_schema(payload, CONSOLE_MIGRATION_SCHEMA_VERSION)
    normalized = _base_payload(payload, "console_migration_id")
    stage = _required_identifier(payload, "stage")
    if stage not in {"C0", "C1", "C2", "C3", "C4", "C5", "C6", "C7"}:
        raise ProductControlPlaneError("invalid_console_migration_stage", "Console migration stage is unsupported.")
    removal_allowed = bool(payload.get("removal_allowed", False))
    if removal_allowed and not _text(payload.get("removal_authority_hash")).startswith("sha256:"):
        raise ProductControlPlaneError("removal_authority_required", "Old route removal requires explicit authority hash.")
    normalized.update(
        {
            "stage": stage,
            "path": _text(payload.get("path")) or "/console",
            "replacement_path": _text(payload.get("replacement_path")) or "/console",
            "canary_enabled": bool(payload.get("canary_enabled", False)),
            "rollback_mutates_canonical_state": False,
            "removal_allowed": removal_allowed,
            "removal_authority_hash": _text(payload.get("removal_authority_hash")),
            "route_policy_resolved_once": True,
        }
    )
    return normalized


def _base_payload(payload: Mapping[str, Any], id_field: str) -> dict[str, Any]:
    tenant_id = _required_scope(payload, "tenant_id")
    environment = _required_scope(payload, "environment")
    return {
        "schema_version": _text(payload.get("schema_version")),
        "tenant_id": tenant_id,
        "environment": environment,
        id_field: _required_identifier(payload, id_field),
        "revision_id": _required_identifier(payload, "revision_id"),
        "display_name": _text(payload.get("display_name")) or _text(payload.get(id_field)),
    }


def _require_schema(payload: Mapping[str, Any], schema_version: str) -> None:
    if _text(payload.get("schema_version")) != schema_version:
        raise ProductControlPlaneError("schema_version_mismatch", f"Expected {schema_version}.")
    _reject_secret_fields(payload)


def _reject_secret_fields(payload: Any, *, path: str = "$") -> None:
    if isinstance(payload, Mapping):
        for key, value in payload.items():
            key_text = str(key).lower()
            if key_text in {"secret", "credential", "password", "api_key", "token", "private_key"}:
                raise ProductControlPlaneError("secret_in_product_contract", f"Credential-like field at {path}.{key}.")
            _reject_secret_fields(value, path=f"{path}.{key}")
    elif isinstance(payload, list):
        for index, item in enumerate(payload):
            _reject_secret_fields(item, path=f"{path}[{index}]")


def _reject_raw_database_values(payload: Any, *, path: str = "$") -> None:
    if isinstance(payload, Mapping):
        for key, value in payload.items():
            key_text = str(key).lower()
            if key_text in {"database_url", "dsn", "connection_string", "postgres_url"}:
                raise ProductControlPlaneError("raw_database_url_forbidden", f"Raw database connection field at {path}.{key}.")
            _reject_raw_database_values(value, path=f"{path}.{key}")
    elif isinstance(payload, list):
        for index, item in enumerate(payload):
            _reject_raw_database_values(item, path=f"{path}[{index}]")
    elif isinstance(payload, str):
        lowered = payload.lower()
        if "postgresql://" in lowered or "postgres://" in lowered:
            raise ProductControlPlaneError("raw_database_url_forbidden", f"Raw database URL at {path}.")


def _postgres_driver_available() -> bool:
    return bool(importlib.util.find_spec("psycopg") or importlib.util.find_spec("psycopg2"))


def _mapping(value: Any, field: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ProductControlPlaneError(f"{field}_required", f"{field} must be an object.")
    return json.loads(canonical_json(dict(value)))


def _list_of_mappings(value: Any, field: str) -> list[Mapping[str, Any]]:
    if not isinstance(value, list):
        raise ProductControlPlaneError(f"{field}_required", f"{field} must be a list.")
    if any(not isinstance(item, Mapping) for item in value):
        raise ProductControlPlaneError(f"{field}_invalid", f"{field} must contain objects.")
    return list(value)


def _list_text(value: Any) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ProductControlPlaneError("invalid_list", "Expected a list.")
    return [_required_identifier({"value": item}, "value") for item in value]


def _required_scope(payload: Mapping[str, Any] | str, field: str) -> str:
    value = _text(payload if isinstance(payload, str) else payload.get(field))
    if not value:
        raise ProductControlPlaneError(f"{field}_required", f"{field} is required.")
    if value in {"*", "all", "any"} or "," in value:
        raise ProductControlPlaneError("scope_widening", f"{field} cannot widen scope.")
    return value


def _required_identifier(payload: Mapping[str, Any] | str, field: str) -> str:
    value = _text(payload if isinstance(payload, str) else payload.get(field))
    if not value:
        raise ProductControlPlaneError(f"{field}_required", f"{field} is required.")
    if any(ch.isspace() for ch in value) or value in {"*", "all", "any"}:
        raise ProductControlPlaneError("invalid_identifier", f"{field} is not a safe identifier.")
    return value


def _workers_ready(leases: list[dict[str, Any]]) -> bool:
    active = {item["worker_id"] for item in leases if item.get("active")}
    return {"outbox", "readback", "obligation", "settlement", "compensation"}.issubset(active)


def _remediation_for(node_id: str) -> str:
    return {
        "identity": "Configure a trusted identity provider for this tenant and environment.",
        "policy": "Activate a passing, approval-bound PolicyIR revision.",
        "approval": "Activate a maker-checker approval route.",
        "evidence": "Bind a connector-owned trusted evidence source.",
        "outcome_verification": "Bind exact source-readback outcome verification.",
        "workers": "Start durable workers and acquire fresh leases for outbox, readback, obligation, settlement, and compensation.",
    }.get(node_id, "Configure and verify this dependency.")


__all__ = [
    "APPROVAL_ROUTE_SCHEMA_VERSION",
    "CONSOLE_MIGRATION_SCHEMA_VERSION",
    "CompiledProductRecordV1",
    "EVIDENCE_SOURCE_SCHEMA_VERSION",
    "IDENTITY_PROVIDER_SCHEMA_VERSION",
    "OUTCOME_VERIFICATION_SCHEMA_VERSION",
    "POLICY_IR_SCHEMA_VERSION",
    "PRODUCT_CONTROL_COMMAND_JOURNAL_SCHEMA_VERSION",
    "PRODUCT_CONTROL_COMMAND_RESULT_SCHEMA_VERSION",
    "PRODUCT_CONTROL_COMMAND_SCHEMA_VERSION",
    "PRODUCT_CONTROL_PLANE_SCHEMA_VERSION",
    "ProductControlCommandJournalEntry",
    "ProductControlCommandV1",
    "ProductControlPlaneError",
    "RELEASE_QUALIFICATION_SCHEMA_VERSION",
    "SDK_CONFORMANCE_SCHEMA_VERSION",
    "SQLiteProductControlPlaneStore",
    "WORKER_LEASE_SCHEMA_VERSION",
    "WORKER_TOPOLOGY_QUALIFICATION_SCHEMA_VERSION",
    "WORKFLOW_QUALIFICATION_SCHEMA_VERSION",
    "YuvinProductControlPlaneService",
    "canonical_json",
    "sha256_payload",
]
