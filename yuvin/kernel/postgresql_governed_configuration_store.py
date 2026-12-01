"""PostgreSQL persistence for governed configuration and its read projection.

These repositories share the canonical PostgreSQL action-store pool and schema.
They intentionally contain persistence mechanics only; compilation, authority,
canonical action transitions, connector execution, and readback remain owned by
the existing semantic services.
"""
from __future__ import annotations

import hashlib
import hmac
from datetime import timedelta
from typing import Any, Mapping

from yuvin.kernel.governed_configuration_mutations import (
    TENANT_GOVERNANCE_CONSTITUTION_SCHEMA_VERSION,
    TenantGovernanceConstitutionV1,
    _required,
    _sha256,
    _signature,
)
from yuvin.kernel.postgresql_action_state_store import (
    PostgreSQLActionStateStore,
    _iso,
)
from yuvin.kernel.product_control_plane import (
    PRODUCT_CONTROL_COMMAND_JOURNAL_SCHEMA_VERSION,
    WORKER_LEASE_SCHEMA_VERSION,
    CompiledProductRecordV1,
    ProductControlCommandJournalEntry,
    ProductControlPlaneError,
    _required_identifier,
    _required_scope,
    canonical_json,
    sha256_payload,
)


def _jsonb(payload: Any) -> Any:
    from psycopg.types.json import Jsonb

    return Jsonb(payload)


class PostgreSQLProductControlPlaneStore:
    """PostgreSQL operator projection and non-action configuration records."""

    def __init__(self, state_store: PostgreSQLActionStateStore) -> None:
        self.state_store = state_store
        with state_store._transaction() as connection:
            for statement in (
                """
                CREATE TABLE IF NOT EXISTS product_control_records_v1 (
                    tenant_id TEXT NOT NULL,
                    environment TEXT NOT NULL,
                    record_type TEXT NOT NULL,
                    record_id TEXT NOT NULL,
                    revision_id TEXT NOT NULL,
                    schema_version TEXT NOT NULL,
                    content_hash TEXT NOT NULL,
                    payload_json JSONB NOT NULL,
                    activated BOOLEAN NOT NULL,
                    activated_at TIMESTAMPTZ NOT NULL,
                    activated_by TEXT NOT NULL,
                    receipt_hash TEXT NOT NULL,
                    PRIMARY KEY (
                        tenant_id, environment, record_type, record_id,
                        revision_id
                    )
                )
                """,
                """
                CREATE TABLE IF NOT EXISTS product_control_active_v1 (
                    tenant_id TEXT NOT NULL,
                    environment TEXT NOT NULL,
                    record_type TEXT NOT NULL,
                    record_id TEXT NOT NULL,
                    revision_id TEXT NOT NULL,
                    content_hash TEXT NOT NULL,
                    activated_at TIMESTAMPTZ NOT NULL,
                    activated_by TEXT NOT NULL,
                    receipt_hash TEXT NOT NULL,
                    PRIMARY KEY (
                        tenant_id, environment, record_type, record_id
                    )
                )
                """,
                """
                CREATE TABLE IF NOT EXISTS product_worker_leases_v1 (
                    tenant_id TEXT NOT NULL,
                    environment TEXT NOT NULL,
                    worker_id TEXT NOT NULL,
                    owner_id TEXT NOT NULL,
                    lease_token TEXT NOT NULL,
                    lease_epoch BIGINT NOT NULL,
                    process_incarnation_id TEXT NOT NULL,
                    acquired_at TIMESTAMPTZ NOT NULL,
                    expires_at TIMESTAMPTZ NOT NULL,
                    released_at TIMESTAMPTZ,
                    PRIMARY KEY (tenant_id, environment, worker_id)
                )
                """,
                """
                CREATE SEQUENCE IF NOT EXISTS product_worker_lease_epoch_seq
                """,
                """
                CREATE TABLE IF NOT EXISTS product_control_receipts_v1 (
                    receipt_hash TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    environment TEXT NOT NULL,
                    record_type TEXT NOT NULL,
                    record_id TEXT NOT NULL,
                    revision_id TEXT NOT NULL,
                    receipt_json JSONB NOT NULL
                )
                """,
                """
                CREATE TABLE IF NOT EXISTS product_control_command_journal_v1 (
                    tenant_id TEXT NOT NULL,
                    environment TEXT NOT NULL,
                    command_id TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    result_json JSONB NOT NULL,
                    created_at TIMESTAMPTZ NOT NULL,
                    schema_version TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, environment, command_id)
                )
                """,
            ):
                connection.execute(statement)

    @staticmethod
    def _record(row: Mapping[str, Any]) -> CompiledProductRecordV1:
        return CompiledProductRecordV1(
            schema_version=str(row["schema_version"]),
            tenant_id=str(row["tenant_id"]),
            environment=str(row["environment"]),
            record_type=str(row["record_type"]),
            record_id=str(row["record_id"]),
            revision_id=str(row["revision_id"]),
            content_hash=str(row["content_hash"]),
            payload=dict(row["payload_json"]),
        )

    @staticmethod
    def _journal(row: Mapping[str, Any]) -> ProductControlCommandJournalEntry:
        return ProductControlCommandJournalEntry(
            tenant_id=str(row["tenant_id"]),
            environment=str(row["environment"]),
            command_id=str(row["command_id"]),
            fingerprint=str(row["fingerprint"]),
            result=dict(row["result_json"]),
            created_at=_iso(row["created_at"]),
            schema_version=str(row["schema_version"]),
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
            raise ProductControlPlaneError(
                "approval_hash_required",
                "Activation approval must be hash-bound.",
            )
        with self.state_store._transaction() as connection:
            self.state_store._lock_keys(
                connection,
                (
                    f"product-control:{record.tenant_id}:{record.environment}:"
                    f"{record.record_type}:{record.record_id}"
                ),
            )
            now = self.state_store._database_now(connection)
            active = connection.execute(
                """
                SELECT revision_id, content_hash
                  FROM product_control_active_v1
                 WHERE tenant_id = %s AND environment = %s
                   AND record_type = %s AND record_id = %s
                 FOR UPDATE
                """,
                (
                    record.tenant_id,
                    record.environment,
                    record.record_type,
                    record.record_id,
                ),
            ).fetchone()
            existing = connection.execute(
                """
                SELECT content_hash FROM product_control_records_v1
                 WHERE tenant_id = %s AND environment = %s
                   AND record_type = %s AND record_id = %s
                   AND revision_id = %s
                """,
                (
                    record.tenant_id,
                    record.environment,
                    record.record_type,
                    record.record_id,
                    record.revision_id,
                ),
            ).fetchone()
            if existing and str(existing["content_hash"]) != record.content_hash:
                raise ProductControlPlaneError(
                    "revision_identity_drift",
                    "Immutable revision payload changed.",
                )
            if active and str(active["revision_id"]) == record.revision_id:
                if str(active["content_hash"]) != record.content_hash:
                    raise ProductControlPlaneError(
                        "revision_identity_drift",
                        "Active revision content changed.",
                    )
                raise ProductControlPlaneError(
                    "duplicate_active_revision",
                    "This revision is already active.",
                )
            receipt_base = {
                "schema_version": f"{record.schema_version}.activation_receipt",
                "tenant_id": record.tenant_id,
                "environment": record.environment,
                "record_type": record.record_type,
                "record_id": record.record_id,
                "revision_id": record.revision_id,
                "content_hash": record.content_hash,
                "actor_id": actor,
                "activated_at": _iso(now),
                "approval_receipt_hash": require_approval_hash,
                "superseded_revision_id": (
                    str(active["revision_id"]) if active else ""
                ),
                "canonical_action_state_mutated": False,
                "mutation_target": "product_control_plane_active_revision",
            }
            receipt = dict(
                receipt_base,
                receipt_hash=sha256_payload(receipt_base),
            )
            self._write_record_and_active(
                connection,
                record=record,
                actor_id=actor,
                activated_at=now,
                receipt=receipt,
                existing=existing is not None,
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
        actor = _required_identifier(actor_id, "actor_id")
        command = _required_identifier(command_id, "command_id")
        normalized_fingerprint = _required_identifier(fingerprint, "fingerprint")
        if require_approval_hash and not require_approval_hash.startswith("sha256:"):
            raise ProductControlPlaneError(
                "approval_hash_required",
                "Activation approval must be hash-bound.",
            )
        with self.state_store._transaction() as connection:
            self.state_store._lock_keys(
                connection,
                (
                    f"product-control:{record.tenant_id}:{record.environment}:"
                    f"{record.record_type}:{record.record_id}"
                ),
                f"product-control-command:{record.tenant_id}:{record.environment}:{command}",
            )
            journal = connection.execute(
                """
                SELECT * FROM product_control_command_journal_v1
                 WHERE tenant_id = %s AND environment = %s AND command_id = %s
                 FOR UPDATE
                """,
                (record.tenant_id, record.environment, command),
            ).fetchone()
            if journal:
                if str(journal["fingerprint"]) != normalized_fingerprint:
                    raise ProductControlPlaneError(
                        "product_control_command_id_conflict",
                        "Conflicting product-control command id reuse.",
                    )
                return self._journal(journal)
            now = self.state_store._database_now(connection)
            active = connection.execute(
                """
                SELECT revision_id, content_hash FROM product_control_active_v1
                 WHERE tenant_id = %s AND environment = %s
                   AND record_type = %s AND record_id = %s
                 FOR UPDATE
                """,
                (
                    record.tenant_id,
                    record.environment,
                    record.record_type,
                    record.record_id,
                ),
            ).fetchone()
            existing = connection.execute(
                """
                SELECT content_hash FROM product_control_records_v1
                 WHERE tenant_id = %s AND environment = %s
                   AND record_type = %s AND record_id = %s
                   AND revision_id = %s
                """,
                (
                    record.tenant_id,
                    record.environment,
                    record.record_type,
                    record.record_id,
                    record.revision_id,
                ),
            ).fetchone()
            if existing and str(existing["content_hash"]) != record.content_hash:
                raise ProductControlPlaneError(
                    "revision_identity_drift",
                    "Immutable revision payload changed.",
                )
            if active and str(active["revision_id"]) == record.revision_id:
                if str(active["content_hash"]) != record.content_hash:
                    raise ProductControlPlaneError(
                        "revision_identity_drift",
                        "Active revision content changed.",
                    )
                raise ProductControlPlaneError(
                    "duplicate_active_revision",
                    "This revision is already active.",
                )
            receipt_base = {
                "schema_version": f"{record.schema_version}.activation_receipt",
                "tenant_id": record.tenant_id,
                "environment": record.environment,
                "record_type": record.record_type,
                "record_id": record.record_id,
                "revision_id": record.revision_id,
                "content_hash": record.content_hash,
                "actor_id": actor,
                "activated_at": _iso(now),
                "approval_receipt_hash": require_approval_hash,
                "superseded_revision_id": (
                    str(active["revision_id"]) if active else ""
                ),
                "canonical_action_state_mutated": False,
                "mutation_target": "product_control_plane_active_revision",
            }
            receipt = dict(
                receipt_base,
                receipt_hash=sha256_payload(receipt_base),
            )
            self._write_record_and_active(
                connection,
                record=record,
                actor_id=actor,
                activated_at=now,
                receipt=receipt,
                existing=existing is not None,
            )
            result = {
                **dict(result_metadata),
                "status": "applied_readback_pending",
                "compiled_content_hash": record.content_hash,
                "activation_receipt": receipt,
            }
            connection.execute(
                """
                INSERT INTO product_control_command_journal_v1 (
                    tenant_id, environment, command_id, fingerprint,
                    result_json, created_at, schema_version
                ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    record.tenant_id,
                    record.environment,
                    command,
                    normalized_fingerprint,
                    _jsonb(result),
                    now,
                    PRODUCT_CONTROL_COMMAND_JOURNAL_SCHEMA_VERSION,
                ),
            )
        return ProductControlCommandJournalEntry(
            tenant_id=record.tenant_id,
            environment=record.environment,
            command_id=command,
            fingerprint=normalized_fingerprint,
            result=result,
            created_at=_iso(now),
        )

    def _write_record_and_active(
        self,
        connection: Any,
        *,
        record: CompiledProductRecordV1,
        actor_id: str,
        activated_at: Any,
        receipt: Mapping[str, Any],
        existing: bool,
    ) -> None:
        if not existing:
            connection.execute(
                """
                INSERT INTO product_control_records_v1 (
                    tenant_id, environment, record_type, record_id, revision_id,
                    schema_version, content_hash, payload_json, activated,
                    activated_at, activated_by, receipt_hash
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, TRUE, %s, %s, %s)
                """,
                (
                    record.tenant_id,
                    record.environment,
                    record.record_type,
                    record.record_id,
                    record.revision_id,
                    record.schema_version,
                    record.content_hash,
                    _jsonb(record.payload),
                    activated_at,
                    actor_id,
                    receipt["receipt_hash"],
                ),
            )
        connection.execute(
            """
            INSERT INTO product_control_active_v1 (
                tenant_id, environment, record_type, record_id, revision_id,
                content_hash, activated_at, activated_by, receipt_hash
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (tenant_id, environment, record_type, record_id)
            DO UPDATE SET
                revision_id = EXCLUDED.revision_id,
                content_hash = EXCLUDED.content_hash,
                activated_at = EXCLUDED.activated_at,
                activated_by = EXCLUDED.activated_by,
                receipt_hash = EXCLUDED.receipt_hash
            """,
            (
                record.tenant_id,
                record.environment,
                record.record_type,
                record.record_id,
                record.revision_id,
                record.content_hash,
                activated_at,
                actor_id,
                receipt["receipt_hash"],
            ),
        )
        connection.execute(
            """
            INSERT INTO product_control_receipts_v1 (
                receipt_hash, tenant_id, environment, record_type,
                record_id, revision_id, receipt_json
            ) VALUES (%s, %s, %s, %s, %s, %s, %s)
            """,
            (
                receipt["receipt_hash"],
                record.tenant_id,
                record.environment,
                record.record_type,
                record.record_id,
                record.revision_id,
                _jsonb(dict(receipt)),
            ),
        )

    def get_command_journal(
        self,
        *,
        tenant_id: str,
        environment: str,
        command_id: str,
    ) -> ProductControlCommandJournalEntry | None:
        with self.state_store._transaction() as connection:
            row = connection.execute(
                """
                SELECT * FROM product_control_command_journal_v1
                 WHERE tenant_id = %s AND environment = %s AND command_id = %s
                """,
                (
                    _required_identifier(tenant_id, "tenant_id"),
                    _required_identifier(environment, "environment"),
                    _required_identifier(command_id, "command_id"),
                ),
            ).fetchone()
        return self._journal(row) if row else None

    def record_command_journal(
        self,
        *,
        tenant_id: str,
        environment: str,
        command_id: str,
        fingerprint: str,
        result: dict[str, Any],
    ) -> ProductControlCommandJournalEntry:
        tenant = _required_identifier(tenant_id, "tenant_id")
        env = _required_identifier(environment, "environment")
        command = _required_identifier(command_id, "command_id")
        normalized_fingerprint = _required_identifier(fingerprint, "fingerprint")
        with self.state_store._transaction() as connection:
            self.state_store._lock_keys(
                connection,
                f"product-control-command:{tenant}:{env}:{command}",
            )
            row = connection.execute(
                """
                SELECT * FROM product_control_command_journal_v1
                 WHERE tenant_id = %s AND environment = %s AND command_id = %s
                 FOR UPDATE
                """,
                (tenant, env, command),
            ).fetchone()
            if row:
                if str(row["fingerprint"]) != normalized_fingerprint:
                    raise ProductControlPlaneError(
                        "product_control_command_id_conflict",
                        "Conflicting product-control command id reuse.",
                    )
                return self._journal(row)
            now = self.state_store._database_now(connection)
            connection.execute(
                """
                INSERT INTO product_control_command_journal_v1 (
                    tenant_id, environment, command_id, fingerprint,
                    result_json, created_at, schema_version
                ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    tenant,
                    env,
                    command,
                    normalized_fingerprint,
                    _jsonb(result),
                    now,
                    PRODUCT_CONTROL_COMMAND_JOURNAL_SCHEMA_VERSION,
                ),
            )
        return ProductControlCommandJournalEntry(
            tenant_id=tenant,
            environment=env,
            command_id=command,
            fingerprint=normalized_fingerprint,
            result=dict(result),
            created_at=_iso(now),
        )

    def list_active(
        self,
        *,
        tenant_id: str,
        environment: str,
        record_type: str = "",
    ) -> list[CompiledProductRecordV1]:
        params: list[Any] = [str(tenant_id or "").strip(), str(environment or "").strip()]
        where = "r.tenant_id = %s AND r.environment = %s"
        if record_type:
            where += " AND r.record_type = %s"
            params.append(str(record_type).strip())
        with self.state_store._transaction() as connection:
            rows = connection.execute(
                f"""
                SELECT r.* FROM product_control_records_v1 r
                JOIN product_control_active_v1 a
                  ON r.tenant_id = a.tenant_id
                 AND r.environment = a.environment
                 AND r.record_type = a.record_type
                 AND r.record_id = a.record_id
                 AND r.revision_id = a.revision_id
                 WHERE {where}
                 ORDER BY r.record_type, r.record_id
                """,
                tuple(params),
            ).fetchall()
        return [self._record(row) for row in rows]

    def get_active(
        self,
        *,
        tenant_id: str,
        environment: str,
        record_type: str,
        record_id: str,
    ) -> CompiledProductRecordV1 | None:
        with self.state_store._transaction() as connection:
            row = connection.execute(
                """
                SELECT r.* FROM product_control_records_v1 r
                JOIN product_control_active_v1 a
                  ON r.tenant_id = a.tenant_id
                 AND r.environment = a.environment
                 AND r.record_type = a.record_type
                 AND r.record_id = a.record_id
                 AND r.revision_id = a.revision_id
                 WHERE r.tenant_id = %s AND r.environment = %s
                   AND r.record_type = %s AND r.record_id = %s
                """,
                (
                    str(tenant_id or "").strip(),
                    str(environment or "").strip(),
                    str(record_type or "").strip(),
                    str(record_id or "").strip(),
                ),
            ).fetchone()
        return self._record(row) if row else None

    def acquire_worker_lease(
        self,
        *,
        tenant_id: str,
        environment: str,
        worker_id: str,
        owner_id: str,
        ttl_seconds: int,
        process_incarnation_id: str = "",
    ) -> dict[str, Any]:
        tenant = _required_scope(tenant_id, "tenant_id")
        env = _required_scope(environment, "environment")
        worker = _required_identifier(worker_id, "worker_id")
        owner = _required_identifier(owner_id, "owner_id")
        process = str(process_incarnation_id or owner).strip()
        if ttl_seconds <= 0 or ttl_seconds > 86400:
            raise ProductControlPlaneError(
                "invalid_lease_ttl",
                "Worker lease TTL must be between 1 second and 1 day.",
            )
        with self.state_store._transaction() as connection:
            self.state_store._lock_keys(
                connection,
                f"product-worker:{tenant}:{env}:{worker}",
            )
            now = self.state_store._database_now(connection)
            row = connection.execute(
                """
                SELECT * FROM product_worker_leases_v1
                 WHERE tenant_id = %s AND environment = %s AND worker_id = %s
                 FOR UPDATE
                """,
                (tenant, env, worker),
            ).fetchone()
            if row and row["released_at"] is None and row["expires_at"] > now:
                if str(row["owner_id"]) != owner:
                    raise ProductControlPlaneError(
                        "worker_lease_held",
                        "Another worker owner still holds this lease.",
                    )
            epoch = int(
                connection.execute(
                    "SELECT nextval('product_worker_lease_epoch_seq') AS value"
                ).fetchone()["value"]
            )
            expires = now + timedelta(seconds=int(ttl_seconds))
            lease_base = {
                "schema_version": WORKER_LEASE_SCHEMA_VERSION,
                "tenant_id": tenant,
                "environment": env,
                "worker_id": worker,
                "owner_id": owner,
                "process_incarnation_id": process,
                "lease_epoch": epoch,
                "acquired_at": _iso(now),
                "expires_at": _iso(expires),
            }
            token = sha256_payload(lease_base)
            connection.execute(
                """
                INSERT INTO product_worker_leases_v1 (
                    tenant_id, environment, worker_id, owner_id, lease_token,
                    lease_epoch, process_incarnation_id, acquired_at,
                    expires_at, released_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, NULL)
                ON CONFLICT (tenant_id, environment, worker_id)
                DO UPDATE SET
                    owner_id = EXCLUDED.owner_id,
                    lease_token = EXCLUDED.lease_token,
                    lease_epoch = EXCLUDED.lease_epoch,
                    process_incarnation_id = EXCLUDED.process_incarnation_id,
                    acquired_at = EXCLUDED.acquired_at,
                    expires_at = EXCLUDED.expires_at,
                    released_at = NULL
                """,
                (
                    tenant,
                    env,
                    worker,
                    owner,
                    token,
                    epoch,
                    process,
                    now,
                    expires,
                ),
            )
        return dict(lease_base, lease_token=token, active=True)

    def release_worker_lease(
        self,
        *,
        tenant_id: str,
        environment: str,
        worker_id: str,
        lease_token: str,
    ) -> dict[str, Any]:
        with self.state_store._transaction() as connection:
            row = connection.execute(
                """
                SELECT lease_token FROM product_worker_leases_v1
                 WHERE tenant_id = %s AND environment = %s AND worker_id = %s
                 FOR UPDATE
                """,
                (tenant_id, environment, worker_id),
            ).fetchone()
            if not row or str(row["lease_token"]) != str(lease_token or "").strip():
                raise ProductControlPlaneError(
                    "worker_lease_token_mismatch",
                    "Worker lease release token mismatch.",
                )
            now = self.state_store._database_now(connection)
            connection.execute(
                """
                UPDATE product_worker_leases_v1 SET released_at = %s
                 WHERE tenant_id = %s AND environment = %s AND worker_id = %s
                """,
                (now, tenant_id, environment, worker_id),
            )
        return {
            "schema_version": f"{WORKER_LEASE_SCHEMA_VERSION}.release_receipt",
            "tenant_id": str(tenant_id),
            "environment": str(environment),
            "worker_id": str(worker_id),
            "released_at": _iso(now),
            "canonical_action_state_mutated": False,
        }

    def list_worker_leases(
        self,
        *,
        tenant_id: str,
        environment: str,
    ) -> list[dict[str, Any]]:
        with self.state_store._transaction() as connection:
            now = self.state_store._database_now(connection)
            rows = connection.execute(
                """
                SELECT * FROM product_worker_leases_v1
                 WHERE tenant_id = %s AND environment = %s
                 ORDER BY worker_id
                """,
                (tenant_id, environment),
            ).fetchall()
        return [
            {
                "schema_version": WORKER_LEASE_SCHEMA_VERSION,
                "tenant_id": str(row["tenant_id"]),
                "environment": str(row["environment"]),
                "worker_id": str(row["worker_id"]),
                "owner_id": str(row["owner_id"]),
                "lease_token_hash": sha256_payload(
                    {"lease_token": str(row["lease_token"])}
                ),
                "lease_epoch": int(row["lease_epoch"]),
                "process_incarnation_id": str(row["process_incarnation_id"]),
                "acquired_at": _iso(row["acquired_at"]),
                "expires_at": _iso(row["expires_at"]),
                "released_at": _iso(row["released_at"]) if row["released_at"] else "",
                "active": row["released_at"] is None and row["expires_at"] > now,
            }
            for row in rows
        ]


class PostgreSQLGovernedConfigurationCommandStore:
    """Durable candidate/action binding in the canonical transaction domain."""

    def __init__(self, state_store: PostgreSQLActionStateStore) -> None:
        self.state_store = state_store
        with state_store._transaction() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS governed_configuration_commands_v1 (
                    tenant_id TEXT NOT NULL,
                    environment TEXT NOT NULL,
                    command_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    command_fingerprint TEXT NOT NULL,
                    record_type TEXT NOT NULL,
                    record_id TEXT NOT NULL,
                    candidate_hash TEXT NOT NULL,
                    compiled_content_hash TEXT NOT NULL,
                    candidate_json JSONB NOT NULL,
                    compiled_json JSONB NOT NULL,
                    requested_by TEXT NOT NULL,
                    created_at TIMESTAMPTZ NOT NULL,
                    PRIMARY KEY (tenant_id, environment, command_id),
                    UNIQUE (tenant_id, action_id)
                )
                """
            )

    @staticmethod
    def _row(row: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "tenant_id": str(row["tenant_id"]),
            "environment": str(row["environment"]),
            "command_id": str(row["command_id"]),
            "action_id": str(row["action_id"]),
            "command_fingerprint": str(row["command_fingerprint"]),
            "record_type": str(row["record_type"]),
            "record_id": str(row["record_id"]),
            "candidate_hash": str(row["candidate_hash"]),
            "compiled_content_hash": str(row["compiled_content_hash"]),
            "candidate": dict(row["candidate_json"]),
            "compiled": dict(row["compiled_json"]),
            "requested_by": str(row["requested_by"]),
            "created_at": _iso(row["created_at"]),
        }

    def bind(
        self,
        *,
        tenant_id: str,
        environment: str,
        command_id: str,
        action_id: str,
        command_fingerprint: str,
        record: CompiledProductRecordV1,
        candidate: Mapping[str, Any],
        requested_by: str,
    ) -> tuple[dict[str, Any], bool]:
        tenant = _required(tenant_id, "tenant_id")
        env = _required(environment, "environment")
        command = _required(command_id, "command_id")
        with self.state_store._transaction() as connection:
            self.state_store._lock_keys(
                connection,
                f"governed-configuration-command:{tenant}:{env}:{command}",
            )
            row = connection.execute(
                """
                SELECT * FROM governed_configuration_commands_v1
                 WHERE tenant_id = %s AND environment = %s AND command_id = %s
                 FOR UPDATE
                """,
                (tenant, env, command),
            ).fetchone()
            if row:
                if str(row["command_fingerprint"]) != command_fingerprint:
                    raise ValueError("configuration_command_id_conflict")
                return self._row(row), True
            now = self.state_store._database_now(connection)
            connection.execute(
                """
                INSERT INTO governed_configuration_commands_v1 (
                    tenant_id, environment, command_id, action_id,
                    command_fingerprint, record_type, record_id, candidate_hash,
                    compiled_content_hash, candidate_json, compiled_json,
                    requested_by, created_at
                ) VALUES (
                    %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s
                )
                """,
                (
                    tenant,
                    env,
                    command,
                    action_id,
                    command_fingerprint,
                    record.record_type,
                    record.record_id,
                    sha256_payload(candidate),
                    record.content_hash,
                    _jsonb(dict(candidate)),
                    _jsonb(record.to_dict()),
                    requested_by,
                    now,
                ),
            )
            row = connection.execute(
                """
                SELECT * FROM governed_configuration_commands_v1
                 WHERE tenant_id = %s AND environment = %s AND command_id = %s
                """,
                (tenant, env, command),
            ).fetchone()
        return self._row(row), False

    def for_action(self, tenant_id: str, action_id: str) -> dict[str, Any]:
        with self.state_store._transaction() as connection:
            row = connection.execute(
                """
                SELECT * FROM governed_configuration_commands_v1
                 WHERE tenant_id = %s AND action_id = %s
                """,
                (
                    _required(tenant_id, "tenant_id"),
                    _required(action_id, "action_id"),
                ),
            ).fetchone()
        if not row:
            raise ValueError("governed_configuration_action_missing")
        return self._row(row)

    def get(
        self,
        *,
        tenant_id: str,
        environment: str,
        command_id: str,
    ) -> dict[str, Any] | None:
        with self.state_store._transaction() as connection:
            row = connection.execute(
                """
                SELECT * FROM governed_configuration_commands_v1
                 WHERE tenant_id = %s AND environment = %s AND command_id = %s
                """,
                (
                    _required(tenant_id, "tenant_id"),
                    _required(environment, "environment"),
                    _required(command_id, "command_id"),
                ),
            ).fetchone()
        return self._row(row) if row else None


class PostgreSQLTenantGovernanceConstitutionStore:
    """Deployment-root-verified constitutions in the shared backend."""

    def __init__(
        self,
        state_store: PostgreSQLActionStateStore,
        *,
        trusted_deployment_keys: Mapping[str, bytes],
    ) -> None:
        self.state_store = state_store
        self._trusted_deployment_keys = {
            _required(key_id, "deployment_key_id"): bytes(key)
            for key_id, key in dict(trusted_deployment_keys or {}).items()
        }
        if not self._trusted_deployment_keys or any(
            len(key) < 32 for key in self._trusted_deployment_keys.values()
        ):
            raise ValueError("trusted_deployment_keys_invalid")
        with state_store._transaction() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS tenant_governance_constitutions_v1 (
                    tenant_id TEXT NOT NULL,
                    environment TEXT NOT NULL,
                    constitution_id TEXT NOT NULL,
                    revision_id TEXT NOT NULL,
                    content_hash TEXT NOT NULL,
                    payload_json JSONB NOT NULL,
                    bootstrap_principal_id TEXT NOT NULL,
                    bootstrap_proof_hash TEXT NOT NULL,
                    bootstrapped_at TIMESTAMPTZ NOT NULL,
                    PRIMARY KEY (tenant_id, environment)
                )
                """
            )

    def bootstrap(
        self,
        constitution: TenantGovernanceConstitutionV1,
        *,
        bootstrap_principal_id: str,
        bootstrap_proof_hash: str,
    ) -> TenantGovernanceConstitutionV1:
        key = self._trusted_deployment_keys.get(constitution.deployment_key_id)
        if key is None or not hmac.compare_digest(
            constitution.signature,
            _signature(key, constitution.content_hash),
        ):
            raise ValueError("constitution_signature_invalid")
        principal = _required(bootstrap_principal_id, "bootstrap_principal_id")
        proof = _sha256(bootstrap_proof_hash, "bootstrap_proof_hash")
        with self.state_store._transaction() as connection:
            self.state_store._lock_keys(
                connection,
                f"tenant-constitution:{constitution.tenant_id}:{constitution.environment}",
            )
            existing = connection.execute(
                """
                SELECT 1 FROM tenant_governance_constitutions_v1
                 WHERE tenant_id = %s AND environment = %s
                 FOR UPDATE
                """,
                (constitution.tenant_id, constitution.environment),
            ).fetchone()
            if existing:
                raise ValueError("constitution_already_bootstrapped")
            now = self.state_store._database_now(connection)
            connection.execute(
                """
                INSERT INTO tenant_governance_constitutions_v1 (
                    tenant_id, environment, constitution_id, revision_id,
                    content_hash, payload_json, bootstrap_principal_id,
                    bootstrap_proof_hash, bootstrapped_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    constitution.tenant_id,
                    constitution.environment,
                    constitution.constitution_id,
                    constitution.revision_id,
                    constitution.content_hash,
                    _jsonb(constitution.to_dict()),
                    principal,
                    proof,
                    now,
                ),
            )
        return constitution

    def require_active(
        self,
        tenant_id: str,
        environment: str,
    ) -> TenantGovernanceConstitutionV1:
        with self.state_store._transaction() as connection:
            row = connection.execute(
                """
                SELECT payload_json FROM tenant_governance_constitutions_v1
                 WHERE tenant_id = %s AND environment = %s
                """,
                (
                    _required(tenant_id, "tenant_id"),
                    _required(environment, "environment"),
                ),
            ).fetchone()
        if not row:
            raise ValueError("tenant_governance_constitution_missing")
        constitution = TenantGovernanceConstitutionV1(**dict(row["payload_json"]))
        if constitution.schema_version != TENANT_GOVERNANCE_CONSTITUTION_SCHEMA_VERSION:
            raise ValueError("constitution_schema_version_mismatch")
        key = self._trusted_deployment_keys.get(constitution.deployment_key_id)
        if key is None or not hmac.compare_digest(
            constitution.signature,
            _signature(key, constitution.content_hash),
        ):
            raise ValueError("constitution_signature_invalid")
        return constitution


__all__ = [
    "PostgreSQLGovernedConfigurationCommandStore",
    "PostgreSQLProductControlPlaneStore",
    "PostgreSQLTenantGovernanceConstitutionStore",
]
