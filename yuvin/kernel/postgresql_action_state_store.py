"""PostgreSQL canonical action-state repository.

This backend implements the same semantic operations consumed by the canonical
transition, reservation, connector-attempt, and outbox services.  PostgreSQL
owns transaction time, row locking, globally monotonic ownership epochs, and
cross-process uniqueness; callers never receive a raw connection.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import re
from typing import Any, Iterator

from yuvin.kernel.action_lifecycle import (
    ACTION_LIFECYCLE_V2_SCHEMA_VERSION,
    ActionIdentity,
    ActionState,
    ArtifactRef,
    ConnectorAttemptStatus,
    allowed_connector_attempt_transition,
    normalize_connector_attempt_status,
)
from yuvin.kernel.action_proposal_intake_contracts import sha256_payload
from yuvin.kernel.action_transition_service import (
    CreateActionCommand,
    CreateActionResult,
    StoredActionRecord,
    StoredActionTransition,
    TransitionActionCommand,
    TransitionActionResult,
)
from yuvin.kernel.stable_identity import stable_id


POSTGRES_ACTION_STATE_SCHEMA_VERSION = "yuvin.postgresql_action_state.v1"
_SAFE_SCHEMA = re.compile(r"^[a-z][a-z0-9_]{0,62}$")


def _iso(value: datetime | str) -> str:
    if isinstance(value, str):
        return value
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


class PostgreSQLActionStateStore:
    """Shared canonical store for a single PostgreSQL write topology."""

    supports_attempt_resolution_v2 = True

    def __init__(
        self,
        dsn: str,
        *,
        schema: str = "yuvin",
        min_pool_size: int = 1,
        max_pool_size: int = 8,
        allow_test_time_override: bool = False,
    ) -> None:
        try:
            import psycopg
            from psycopg import sql
            from psycopg.rows import dict_row
            from psycopg_pool import ConnectionPool
        except ImportError as exc:  # pragma: no cover - environment boundary
            raise RuntimeError(
                "PostgreSQL support requires `pip install igm[postgres]`"
            ) from exc
        normalized_dsn = str(dsn or "").strip()
        normalized_schema = str(schema or "").strip().lower()
        if not normalized_dsn:
            raise ValueError("PostgreSQL DSN is required")
        if not _SAFE_SCHEMA.fullmatch(normalized_schema):
            raise ValueError("PostgreSQL schema name is invalid")
        self._psycopg = psycopg
        self._sql = sql
        self.schema = normalized_schema
        self._dsn = normalized_dsn
        self._allow_test_time_override = bool(allow_test_time_override)
        with psycopg.connect(normalized_dsn, autocommit=True) as connection:
            connection.execute(
                sql.SQL("CREATE SCHEMA IF NOT EXISTS {}").format(
                    sql.Identifier(normalized_schema)
                )
            )
        self._pool = ConnectionPool(
            conninfo=normalized_dsn,
            min_size=max(1, int(min_pool_size)),
            max_size=max(max(1, int(min_pool_size)), int(max_pool_size)),
            kwargs={"row_factory": dict_row},
            open=True,
        )
        self._pool.wait()
        self._init_schema()

    @property
    def transaction_domain_id(self) -> str:
        return (
            f"postgresql:{self.schema}:"
            f"{hashlib.sha256(self._dsn.encode('utf-8')).hexdigest()[:16]}"
        )

    def close(self) -> None:
        self._pool.close()

    @contextmanager
    def _transaction(self) -> Iterator[Any]:
        with self._pool.connection() as connection:
            with connection.transaction():
                connection.execute(
                    self._sql.SQL("SET LOCAL search_path TO {}").format(
                        self._sql.Identifier(self.schema)
                    )
                )
                yield connection

    def _init_schema(self) -> None:
        statements = (
            """
            CREATE TABLE IF NOT EXISTS schema_migrations (
                component TEXT PRIMARY KEY,
                schema_version TEXT NOT NULL,
                applied_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS action_records_v2 (
                tenant_id TEXT NOT NULL,
                action_id TEXT NOT NULL,
                identity_json JSONB NOT NULL,
                state TEXT NOT NULL,
                state_version BIGINT NOT NULL CHECK (state_version > 0),
                last_transition_id TEXT NOT NULL DEFAULT '',
                created_at TIMESTAMPTZ NOT NULL,
                updated_at TIMESTAMPTZ NOT NULL,
                schema_version TEXT NOT NULL,
                PRIMARY KEY (tenant_id, action_id)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS action_creation_commands_v2 (
                tenant_id TEXT NOT NULL,
                command_id TEXT NOT NULL,
                action_id TEXT NOT NULL,
                command_fingerprint TEXT NOT NULL,
                event_id TEXT NOT NULL,
                receipt_id TEXT NOT NULL,
                created_at TIMESTAMPTZ NOT NULL,
                PRIMARY KEY (tenant_id, command_id),
                FOREIGN KEY (tenant_id, action_id)
                    REFERENCES action_records_v2(tenant_id, action_id)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS action_transitions_v2 (
                tenant_id TEXT NOT NULL,
                transition_id TEXT NOT NULL,
                action_id TEXT NOT NULL,
                from_state TEXT NOT NULL,
                to_state TEXT NOT NULL,
                expected_state_version BIGINT NOT NULL CHECK (expected_state_version > 0),
                state_version BIGINT NOT NULL CHECK (state_version > 1),
                command_id TEXT NOT NULL,
                command_actor_principal_id TEXT NOT NULL,
                reason_code TEXT NOT NULL,
                evidence_refs_json JSONB NOT NULL,
                event_id TEXT NOT NULL,
                receipt_id TEXT NOT NULL,
                created_at TIMESTAMPTZ NOT NULL,
                schema_version TEXT NOT NULL,
                PRIMARY KEY (tenant_id, transition_id),
                UNIQUE (tenant_id, action_id, state_version),
                UNIQUE (tenant_id, command_id),
                FOREIGN KEY (tenant_id, action_id)
                    REFERENCES action_records_v2(tenant_id, action_id)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS action_transition_commands_v2 (
                tenant_id TEXT NOT NULL,
                command_id TEXT NOT NULL,
                action_id TEXT NOT NULL,
                transition_id TEXT NOT NULL,
                command_fingerprint TEXT NOT NULL,
                PRIMARY KEY (tenant_id, command_id),
                FOREIGN KEY (tenant_id, transition_id)
                    REFERENCES action_transitions_v2(tenant_id, transition_id)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS action_outbox_v2 (
                outbox_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                event_id TEXT NOT NULL UNIQUE,
                receipt_id TEXT NOT NULL UNIQUE,
                event_type TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                action_id TEXT NOT NULL,
                transition_id TEXT NOT NULL DEFAULT '',
                payload_json JSONB NOT NULL,
                created_at TIMESTAMPTZ NOT NULL,
                claim_owner TEXT NOT NULL DEFAULT '',
                claim_until TIMESTAMPTZ,
                claim_epoch BIGINT NOT NULL DEFAULT 0,
                attempt_count INTEGER NOT NULL DEFAULT 0,
                next_attempt_at TIMESTAMPTZ,
                published_at TIMESTAMPTZ,
                last_error_code TEXT NOT NULL DEFAULT ''
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS action_cluster_generation_v1 (
                singleton_id SMALLINT PRIMARY KEY CHECK (singleton_id = 1),
                cluster_generation BIGINT NOT NULL CHECK (cluster_generation > 0),
                updated_at TIMESTAMPTZ NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS action_cluster_promotion_commands_v1 (
                command_id TEXT PRIMARY KEY,
                expected_cluster_generation BIGINT NOT NULL,
                cluster_generation BIGINT NOT NULL,
                fingerprint TEXT NOT NULL,
                result_json JSONB NOT NULL,
                promoted_at TIMESTAMPTZ NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS reality_reconciliation_barriers_v1 (
                barrier_id TEXT PRIMARY KEY,
                cluster_generation BIGINT NOT NULL,
                tenant_id TEXT NOT NULL,
                action_id TEXT NOT NULL,
                attempt_id TEXT NOT NULL,
                external_authority_domain_id TEXT NOT NULL,
                effect_id TEXT NOT NULL,
                prior_cluster_generation BIGINT NOT NULL,
                prior_dispatch_lease_epoch BIGINT NOT NULL,
                status TEXT NOT NULL,
                source_observation_hash TEXT NOT NULL DEFAULT '',
                resolution TEXT NOT NULL DEFAULT '',
                opened_at TIMESTAMPTZ NOT NULL,
                cleared_at TIMESTAMPTZ,
                cleared_by TEXT NOT NULL DEFAULT '',
                UNIQUE (
                    cluster_generation, external_authority_domain_id,
                    effect_id, attempt_id
                )
            )
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_reality_barriers_open_v1
                ON reality_reconciliation_barriers_v1 (
                    external_authority_domain_id, effect_id, status
                )
            """,
            """
            CREATE TABLE IF NOT EXISTS tenant_write_homes_v1 (
                tenant_id TEXT PRIMARY KEY,
                shard_id TEXT NOT NULL,
                home_region_id TEXT NOT NULL,
                home_generation BIGINT NOT NULL CHECK (home_generation > 0),
                claimed_by TEXT NOT NULL,
                claim_command_id TEXT NOT NULL,
                updated_at TIMESTAMPTZ NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS tenant_write_home_commands_v1 (
                command_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                fingerprint TEXT NOT NULL,
                result_json JSONB NOT NULL,
                created_at TIMESTAMPTZ NOT NULL
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS action_consequence_ownership_epochs_v2 (
                ownership_epoch BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                action_id TEXT NOT NULL,
                effect_id TEXT NOT NULL,
                created_at TIMESTAMPTZ NOT NULL,
                UNIQUE (tenant_id, action_id, effect_id)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS connector_dispatch_lease_epochs_v2 (
                lease_epoch BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                action_id TEXT NOT NULL,
                attempt_id TEXT NOT NULL,
                cluster_generation BIGINT NOT NULL,
                created_at TIMESTAMPTZ NOT NULL,
                UNIQUE (tenant_id, attempt_id)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS action_effect_reservations_v2 (
                tenant_id TEXT NOT NULL,
                effect_id TEXT NOT NULL,
                action_id TEXT NOT NULL,
                command_id TEXT NOT NULL,
                ownership_epoch BIGINT NOT NULL,
                created_at TIMESTAMPTZ NOT NULL,
                PRIMARY KEY (tenant_id, effect_id),
                UNIQUE (tenant_id, command_id),
                FOREIGN KEY (tenant_id, action_id)
                    REFERENCES action_records_v2(tenant_id, action_id)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS action_external_effect_reservations_v2 (
                external_authority_domain_id TEXT NOT NULL,
                effect_id TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                action_id TEXT NOT NULL,
                ownership_epoch BIGINT NOT NULL,
                command_id TEXT NOT NULL,
                created_at TIMESTAMPTZ NOT NULL,
                PRIMARY KEY (external_authority_domain_id, effect_id),
                UNIQUE (tenant_id, command_id)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS action_semantic_lock_reservations_v2 (
                tenant_id TEXT NOT NULL,
                semantic_lock_id TEXT NOT NULL,
                action_id TEXT NOT NULL,
                command_id TEXT NOT NULL,
                created_at TIMESTAMPTZ NOT NULL,
                PRIMARY KEY (tenant_id, semantic_lock_id),
                UNIQUE (tenant_id, command_id),
                FOREIGN KEY (tenant_id, action_id)
                    REFERENCES action_records_v2(tenant_id, action_id)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS action_mandate_use_reservations_v2 (
                tenant_id TEXT NOT NULL,
                mandate_use_id TEXT NOT NULL,
                action_id TEXT NOT NULL,
                command_id TEXT NOT NULL,
                created_at TIMESTAMPTZ NOT NULL,
                PRIMARY KEY (tenant_id, mandate_use_id),
                UNIQUE (tenant_id, command_id),
                FOREIGN KEY (tenant_id, action_id)
                    REFERENCES action_records_v2(tenant_id, action_id)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS action_exposure_reservations_v1 (
                tenant_id TEXT NOT NULL,
                dimension_id TEXT NOT NULL,
                window_start_epoch BIGINT NOT NULL,
                window_seconds INTEGER NOT NULL CHECK (window_seconds > 0),
                action_id TEXT NOT NULL,
                command_id TEXT NOT NULL,
                amount_minor BIGINT NOT NULL CHECK (amount_minor > 0),
                limit_amount_minor BIGINT NOT NULL CHECK (limit_amount_minor > 0),
                currency TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at TIMESTAMPTZ NOT NULL,
                updated_at TIMESTAMPTZ NOT NULL,
                PRIMARY KEY (
                    tenant_id, dimension_id, window_start_epoch,
                    action_id, command_id
                ),
                FOREIGN KEY (tenant_id, action_id)
                    REFERENCES action_records_v2(tenant_id, action_id)
            )
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_action_exposure_window_v1
                ON action_exposure_reservations_v1 (
                    tenant_id, dimension_id, window_start_epoch, status
                )
            """,
            """
            CREATE TABLE IF NOT EXISTS connector_attempts_v2 (
                tenant_id TEXT NOT NULL,
                attempt_id TEXT NOT NULL,
                action_id TEXT NOT NULL,
                action_state_version BIGINT NOT NULL CHECK (action_state_version > 0),
                connector_id TEXT NOT NULL,
                operation_id TEXT NOT NULL,
                effect_id TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                request_hash TEXT NOT NULL,
                readback_plan_id TEXT NOT NULL,
                source_system TEXT NOT NULL,
                dispatch_status TEXT NOT NULL,
                consequence_ownership_epoch BIGINT NOT NULL DEFAULT 0,
                cluster_generation BIGINT NOT NULL DEFAULT 0,
                dispatch_lease_epoch BIGINT NOT NULL DEFAULT 0,
                observation_json JSONB NOT NULL DEFAULT '{}'::jsonb,
                created_at TIMESTAMPTZ NOT NULL,
                updated_at TIMESTAMPTZ NOT NULL,
                PRIMARY KEY (tenant_id, attempt_id),
                UNIQUE (tenant_id, action_id, action_state_version),
                FOREIGN KEY (tenant_id, action_id)
                    REFERENCES action_records_v2(tenant_id, action_id)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS action_obligations_v2 (
                tenant_id TEXT NOT NULL,
                obligation_id TEXT NOT NULL,
                action_id TEXT NOT NULL,
                effect_id TEXT NOT NULL,
                external_authority_domain_id TEXT NOT NULL DEFAULT '',
                readback_plan_id TEXT NOT NULL,
                status TEXT NOT NULL,
                watch_until TIMESTAMPTZ NOT NULL,
                lease_owner_id TEXT NOT NULL DEFAULT '',
                lease_id TEXT NOT NULL DEFAULT '',
                lease_epoch BIGINT NOT NULL DEFAULT 0,
                process_incarnation_id TEXT NOT NULL DEFAULT '',
                lease_expires_at TIMESTAMPTZ,
                heartbeat_at TIMESTAMPTZ,
                payload_json JSONB NOT NULL,
                created_at TIMESTAMPTZ NOT NULL,
                updated_at TIMESTAMPTZ NOT NULL,
                PRIMARY KEY (tenant_id, obligation_id),
                UNIQUE (tenant_id, action_id, effect_id),
                FOREIGN KEY (tenant_id, action_id)
                    REFERENCES action_records_v2(tenant_id, action_id)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS action_compensation_claims_v2 (
                tenant_id TEXT NOT NULL,
                compensation_key TEXT NOT NULL,
                parent_action_id TEXT NOT NULL,
                parent_effect_id TEXT NOT NULL,
                claim_owner_id TEXT NOT NULL,
                lease_id TEXT NOT NULL DEFAULT '',
                lease_epoch BIGINT NOT NULL DEFAULT 0,
                process_incarnation_id TEXT NOT NULL DEFAULT '',
                capability_mode TEXT NOT NULL,
                child_action_id TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL,
                lease_expires_at TIMESTAMPTZ,
                heartbeat_at TIMESTAMPTZ,
                payload_json JSONB NOT NULL,
                created_at TIMESTAMPTZ NOT NULL,
                updated_at TIMESTAMPTZ NOT NULL,
                PRIMARY KEY (tenant_id, compensation_key),
                UNIQUE (tenant_id, parent_action_id, parent_effect_id),
                FOREIGN KEY (tenant_id, parent_action_id)
                    REFERENCES action_records_v2(tenant_id, action_id)
            )
            """,
        )
        with self._transaction() as connection:
            for statement in statements:
                connection.execute(statement)
            connection.execute(
                """
                INSERT INTO action_cluster_generation_v1 (
                    singleton_id, cluster_generation, updated_at
                ) VALUES (1, 1, clock_timestamp())
                ON CONFLICT (singleton_id) DO NOTHING
                """
            )
            connection.execute(
                """
                INSERT INTO schema_migrations (component, schema_version)
                VALUES ('action_state_store_v2', %s)
                ON CONFLICT (component) DO UPDATE
                  SET schema_version = EXCLUDED.schema_version,
                      applied_at = clock_timestamp()
                """,
                (POSTGRES_ACTION_STATE_SCHEMA_VERSION,),
            )

    @staticmethod
    def _lock_keys(connection: Any, *keys: str) -> None:
        for key in sorted(set(str(item) for item in keys)):
            connection.execute(
                "SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
                (key,),
            )

    def _database_now(
        self,
        connection: Any,
        test_time_override: str = "",
    ) -> datetime:
        if self._allow_test_time_override and str(test_time_override or "").strip():
            return connection.execute(
                "SELECT %s::timestamptz AS now",
                (str(test_time_override).strip(),),
            ).fetchone()["now"]
        return connection.execute("SELECT clock_timestamp() AS now").fetchone()["now"]

    @staticmethod
    def _record_from_row(row: Mapping[str, Any]) -> StoredActionRecord:
        return StoredActionRecord(
            identity=ActionIdentity(**dict(row["identity_json"])),
            state=row["state"],
            state_version=int(row["state_version"]),
            last_transition_id=row["last_transition_id"],
            created_at=_iso(row["created_at"]),
            updated_at=_iso(row["updated_at"]),
            schema_version=row["schema_version"],
        )

    @staticmethod
    def _transition_from_row(row: Mapping[str, Any]) -> StoredActionTransition:
        return StoredActionTransition(
            tenant_id=row["tenant_id"],
            transition_id=row["transition_id"],
            action_id=row["action_id"],
            from_state=row["from_state"],
            to_state=row["to_state"],
            expected_state_version=int(row["expected_state_version"]),
            state_version=int(row["state_version"]),
            command_id=row["command_id"],
            command_actor_principal_id=row["command_actor_principal_id"],
            reason_code=row["reason_code"],
            evidence_refs=tuple(ArtifactRef(**item) for item in row["evidence_refs_json"]),
            created_at=_iso(row["created_at"]),
            schema_version=row["schema_version"],
        )

    @staticmethod
    def _attempt_from_row(row: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "tenant_id": row["tenant_id"],
            "action_id": row["action_id"],
            "action_state_version": int(row["action_state_version"]),
            "attempt_id": row["attempt_id"],
            "connector_id": row["connector_id"],
            "operation_id": row["operation_id"],
            "effect_id": row["effect_id"],
            "idempotency_key": row["idempotency_key"],
            "request_hash": row["request_hash"],
            "readback_plan_id": row["readback_plan_id"],
            "source_system": row["source_system"],
            "dispatch_status": row["dispatch_status"],
            "consequence_ownership_epoch": int(row["consequence_ownership_epoch"]),
            "cluster_generation": int(row["cluster_generation"]),
            "dispatch_lease_epoch": int(row["dispatch_lease_epoch"]),
            "observation": dict(row["observation_json"] or {}),
            "created_at": _iso(row["created_at"]),
            "updated_at": _iso(row["updated_at"]),
        }

    def schema_versions(self) -> dict[str, str]:
        with self._transaction() as connection:
            rows = connection.execute(
                "SELECT component, schema_version FROM schema_migrations ORDER BY component"
            ).fetchall()
        return {row["component"]: row["schema_version"] for row in rows}

    def assert_schema_ready(self) -> bool:
        if self.schema_versions().get("action_state_store_v2") != POSTGRES_ACTION_STATE_SCHEMA_VERSION:
            raise ValueError("PostgreSQL action state schema is not ready")
        return True

    def create_action_v2(
        self,
        command: CreateActionCommand,
        *,
        principal: Any,
        command_fingerprint: str,
        event_id: str,
        receipt_id: str,
    ) -> CreateActionResult:
        from psycopg.types.json import Jsonb

        tenant_id = command.identity.tenant_id
        action_id = command.identity.action_id
        with self._transaction() as connection:
            self._lock_keys(
                connection,
                f"command:{tenant_id}:{command.command_id}",
                f"action:{tenant_id}:{action_id}",
            )
            if connection.execute(
                """
                SELECT 1 FROM action_transition_commands_v2
                 WHERE tenant_id = %s AND command_id = %s
                """,
                (tenant_id, command.command_id),
            ).fetchone():
                raise ValueError(f"conflicting command_id reuse: {command.command_id}")
            command_row = connection.execute(
                """
                SELECT * FROM action_creation_commands_v2
                 WHERE tenant_id = %s AND command_id = %s
                """,
                (tenant_id, command.command_id),
            ).fetchone()
            if command_row is not None:
                if command_row["command_fingerprint"] != command_fingerprint:
                    raise ValueError(f"conflicting command_id reuse: {command.command_id}")
                record_row = connection.execute(
                    """
                    SELECT * FROM action_records_v2
                     WHERE tenant_id = %s AND action_id = %s
                    """,
                    (tenant_id, command_row["action_id"]),
                ).fetchone()
                return CreateActionResult(
                    record=self._record_from_row(record_row),
                    event_id=command_row["event_id"],
                    receipt_id=command_row["receipt_id"],
                    idempotent_replay=True,
                )
            existing = connection.execute(
                """
                SELECT * FROM action_records_v2
                 WHERE tenant_id = %s AND action_id = %s
                 FOR UPDATE
                """,
                (tenant_id, action_id),
            ).fetchone()
            now = self._database_now(connection)
            if existing is not None:
                record = self._record_from_row(existing)
                if record.identity != command.identity:
                    raise ValueError(
                        f"action identity mismatch for existing action_id: {action_id}"
                    )
                original = connection.execute(
                    """
                    SELECT * FROM action_creation_commands_v2
                     WHERE tenant_id = %s AND action_id = %s
                     ORDER BY created_at, command_id LIMIT 1
                    """,
                    (tenant_id, action_id),
                ).fetchone()
                stored_event_id = original["event_id"] if original else event_id
                stored_receipt_id = original["receipt_id"] if original else receipt_id
                connection.execute(
                    """
                    INSERT INTO action_creation_commands_v2 (
                        tenant_id, command_id, action_id, command_fingerprint,
                        event_id, receipt_id, created_at
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        tenant_id,
                        command.command_id,
                        action_id,
                        command_fingerprint,
                        stored_event_id,
                        stored_receipt_id,
                        now,
                    ),
                )
                return CreateActionResult(
                    record=record,
                    event_id=stored_event_id,
                    receipt_id=stored_receipt_id,
                    idempotent_replay=True,
                )
            connection.execute(
                """
                INSERT INTO action_records_v2 (
                    tenant_id, action_id, identity_json, state, state_version,
                    last_transition_id, created_at, updated_at, schema_version
                ) VALUES (%s, %s, %s, %s, 1, '', %s, %s, %s)
                """,
                (
                    tenant_id,
                    action_id,
                    Jsonb(command.identity.to_dict()),
                    ActionState.PROPOSED.value,
                    now,
                    now,
                    ACTION_LIFECYCLE_V2_SCHEMA_VERSION,
                ),
            )
            connection.execute(
                """
                INSERT INTO action_creation_commands_v2 (
                    tenant_id, command_id, action_id, command_fingerprint,
                    event_id, receipt_id, created_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    tenant_id,
                    command.command_id,
                    action_id,
                    command_fingerprint,
                    event_id,
                    receipt_id,
                    now,
                ),
            )
            record = StoredActionRecord(
                identity=command.identity,
                state=ActionState.PROPOSED,
                state_version=1,
                created_at=_iso(now),
                updated_at=_iso(now),
            )
            payload = {
                "event_type": "action_state_created",
                "event_id": event_id,
                "receipt_id": receipt_id,
                "record": record.to_dict(),
                "command_id": command.command_id,
                "command_actor_principal_id": str(principal.principal_id or ""),
            }
            connection.execute(
                """
                INSERT INTO action_outbox_v2 (
                    event_id, receipt_id, event_type, tenant_id, action_id,
                    transition_id, payload_json, created_at
                ) VALUES (%s, %s, 'action_state_created', %s, %s, '', %s, %s)
                """,
                (event_id, receipt_id, tenant_id, action_id, Jsonb(payload), now),
            )
            return CreateActionResult(
                record=record,
                event_id=event_id,
                receipt_id=receipt_id,
            )

    def get_action_v2(self, tenant_id: str, action_id: str) -> StoredActionRecord | None:
        with self._transaction() as connection:
            row = connection.execute(
                """
                SELECT * FROM action_records_v2
                 WHERE tenant_id = %s AND action_id = %s
                """,
                (str(tenant_id or "").strip(), str(action_id or "").strip()),
            ).fetchone()
        return self._record_from_row(row) if row else None

    def list_actions_v2(
        self,
        *,
        tenant_id: str,
        state_filter: Iterable[ActionState | str] = (),
        process_id: str = "",
        parent_action_id: str = "",
        limit: int = 100,
        cursor: str = "",
    ) -> Any:
        from yuvin.kernel.action_query_store import filter_and_page_records

        normalized_tenant = str(tenant_id or "").strip()
        with self._transaction() as connection:
            rows = connection.execute(
                """
                SELECT * FROM action_records_v2
                 WHERE tenant_id = %s
                 ORDER BY updated_at DESC, action_id DESC
                """,
                (normalized_tenant,),
            ).fetchall()
        return filter_and_page_records(
            tuple(self._record_from_row(row) for row in rows),
            tenant_id=normalized_tenant,
            state_filter=state_filter,
            process_id=process_id,
            parent_action_id=parent_action_id,
            limit=limit,
            cursor=cursor,
        )

    def _release_consequence_ownership_for_action_v2(
        self,
        connection: Any,
        tenant_id: str,
        action_id: str,
        *,
        now: Any,
    ) -> dict[str, list[str]]:
        effect_ids = [
            str(row["effect_id"])
            for row in connection.execute(
                """
                SELECT effect_id FROM action_effect_reservations_v2
                 WHERE tenant_id = %s AND action_id = %s
                 ORDER BY effect_id
                """,
                (tenant_id, action_id),
            ).fetchall()
        ]
        semantic_lock_ids = [
            str(row["semantic_lock_id"])
            for row in connection.execute(
                """
                SELECT semantic_lock_id
                  FROM action_semantic_lock_reservations_v2
                 WHERE tenant_id = %s AND action_id = %s
                 ORDER BY semantic_lock_id
                """,
                (tenant_id, action_id),
            ).fetchall()
        ]
        mandate_use_ids = [
            str(row["mandate_use_id"])
            for row in connection.execute(
                """
                SELECT mandate_use_id FROM action_mandate_use_reservations_v2
                 WHERE tenant_id = %s AND action_id = %s
                 ORDER BY mandate_use_id
                """,
                (tenant_id, action_id),
            ).fetchall()
        ]
        exposure_dimension_ids = [
            str(row["dimension_id"])
            for row in connection.execute(
                """
                SELECT dimension_id FROM action_exposure_reservations_v1
                 WHERE tenant_id = %s AND action_id = %s
                   AND status = 'reserved'
                 ORDER BY dimension_id
                """,
                (tenant_id, action_id),
            ).fetchall()
        ]
        connection.execute(
            """
            DELETE FROM action_external_effect_reservations_v2
             WHERE tenant_id = %s AND action_id = %s
            """,
            (tenant_id, action_id),
        )
        connection.execute(
            """
            DELETE FROM action_effect_reservations_v2
             WHERE tenant_id = %s AND action_id = %s
            """,
            (tenant_id, action_id),
        )
        connection.execute(
            """
            DELETE FROM action_semantic_lock_reservations_v2
             WHERE tenant_id = %s AND action_id = %s
            """,
            (tenant_id, action_id),
        )
        connection.execute(
            """
            DELETE FROM action_mandate_use_reservations_v2
             WHERE tenant_id = %s AND action_id = %s
            """,
            (tenant_id, action_id),
        )
        connection.execute(
            """
            UPDATE action_exposure_reservations_v1
               SET status = 'released', updated_at = %s
             WHERE tenant_id = %s AND action_id = %s
               AND status = 'reserved'
            """,
            (now, tenant_id, action_id),
        )
        return {
            "effect_ids": effect_ids,
            "semantic_lock_ids": semantic_lock_ids,
            "mandate_use_ids": mandate_use_ids,
            "exposure_dimension_ids": exposure_dimension_ids,
        }

    def _persist_transition_artifact_materializations_on_connection(
        self,
        connection: Any,
        *,
        command: TransitionActionCommand,
        artifact_materializations: tuple[tuple[ArtifactRef, Mapping[str, Any]], ...],
        artifact_registry: Any | None,
    ) -> None:
        if not artifact_materializations:
            return
        registry_domain = getattr(artifact_registry, "transaction_domain_id", None)
        register_artifact = getattr(
            artifact_registry,
            "register_artifact_on_connection",
            None,
        )
        if (
            registry_domain is None
            or str(registry_domain) != self.transaction_domain_id
            or not callable(register_artifact)
        ):
            raise ValueError("artifact registry does not share one transaction domain")
        evidence_refs = {
            (ref.kind, ref.artifact_id, ref.subject_action_id, ref.content_sha256): ref
            for ref in command.evidence.refs
        }
        seen: set[tuple[object, str, str, str]] = set()
        for item in artifact_materializations:
            if not isinstance(item, tuple) or len(item) != 2:
                raise ValueError("artifact materialization is invalid")
            ref, payload = item
            if not isinstance(ref, ArtifactRef) or not isinstance(payload, Mapping):
                raise TypeError("artifact materialization requires a typed ref and mapping")
            key = (ref.kind, ref.artifact_id, ref.subject_action_id, ref.content_sha256)
            if key in seen or evidence_refs.get(key) != ref:
                raise ValueError("artifact materialization does not match transition evidence")
            normalized_payload = dict(payload)
            if sha256_payload(normalized_payload) != ref.content_sha256:
                raise ValueError("artifact materialization hash mismatch")
            register_artifact(connection, ref, payload=normalized_payload)
            seen.add(key)

    def transition_action_v2(
        self,
        command: TransitionActionCommand,
        *,
        principal: Any,
        command_fingerprint: str,
        resolved_evidence: Any,
        transition_id: str,
        event_id: str,
        receipt_id: str,
        authority_bundle: Any | None = None,
        authority_store: Any | None = None,
        artifact_materializations: tuple[tuple[ArtifactRef, Mapping[str, Any]], ...] = (),
        artifact_registry: Any | None = None,
        attempt_resolution: Mapping[str, Any] | None = None,
    ) -> TransitionActionResult:
        from psycopg.types.json import Jsonb

        if authority_bundle is not None:
            persist = getattr(
                authority_store,
                "persist_authorization_bundle_on_postgresql_connection",
                None,
            )
            if not callable(persist):
                raise ValueError(
                    "PostgreSQL authority store cannot persist a staged authorization"
                )
        with self._transaction() as connection:
            self._lock_keys(
                connection,
                f"command:{command.tenant_id}:{command.command_id}",
                f"action:{command.tenant_id}:{command.action_id}",
            )
            if connection.execute(
                """
                SELECT 1 FROM action_creation_commands_v2
                 WHERE tenant_id = %s AND command_id = %s
                """,
                (command.tenant_id, command.command_id),
            ).fetchone():
                raise ValueError(f"conflicting command_id reuse: {command.command_id}")
            command_row = connection.execute(
                """
                SELECT * FROM action_transition_commands_v2
                 WHERE tenant_id = %s AND command_id = %s
                """,
                (command.tenant_id, command.command_id),
            ).fetchone()
            if command_row:
                if command_row["command_fingerprint"] != command_fingerprint:
                    raise ValueError(f"conflicting command_id reuse: {command.command_id}")
                transition_row = connection.execute(
                    """
                    SELECT * FROM action_transitions_v2
                     WHERE tenant_id = %s AND transition_id = %s
                    """,
                    (command.tenant_id, command_row["transition_id"]),
                ).fetchone()
                record_row = connection.execute(
                    """
                    SELECT * FROM action_records_v2
                     WHERE tenant_id = %s AND action_id = %s
                    """,
                    (command.tenant_id, command_row["action_id"]),
                ).fetchone()
                return TransitionActionResult(
                    record=self._record_from_transition_result(record_row, transition_row),
                    transition=self._transition_from_row(transition_row),
                    event_id=transition_row["event_id"],
                    receipt_id=transition_row["receipt_id"],
                    idempotent_replay=True,
                )
            record_row = connection.execute(
                """
                SELECT * FROM action_records_v2
                 WHERE tenant_id = %s AND action_id = %s
                 FOR UPDATE
                """,
                (command.tenant_id, command.action_id),
            ).fetchone()
            if record_row is None:
                raise ValueError(f"unknown action_id: {command.action_id}")
            record = self._record_from_row(record_row)
            if record.state != command.expected_state:
                raise ValueError(
                    f"stale action state: expected {command.expected_state.value}, "
                    f"got {record.state.value}"
                )
            if record.state_version != command.expected_state_version:
                raise ValueError(
                    "stale action state_version: "
                    f"expected {command.expected_state_version}, got {record.state_version}"
                )
            if authority_bundle is not None:
                persist(
                    connection,
                    schema=self.schema,
                    attestation=authority_bundle.attestation,
                    route_closure=authority_bundle.route_closure,
                    authorization_lease=authority_bundle.authorization_lease,
                )
            now = self._database_now(connection)
            released_reservations = {
                "effect_ids": [],
                "semantic_lock_ids": [],
                "mandate_use_ids": [],
                "exposure_dimension_ids": [],
            }
            if (
                record.state == ActionState.RESERVED
                and command.to_state == ActionState.REVOKED
            ):
                released_reservations = (
                    self._release_consequence_ownership_for_action_v2(
                        connection,
                        command.tenant_id,
                        command.action_id,
                        now=now,
                    )
                )
            next_version = record.state_version + 1
            transition = StoredActionTransition(
                tenant_id=command.tenant_id,
                transition_id=transition_id,
                action_id=command.action_id,
                from_state=record.state,
                to_state=command.to_state,
                expected_state_version=command.expected_state_version,
                state_version=next_version,
                command_id=command.command_id,
                command_actor_principal_id=str(principal.principal_id or ""),
                reason_code=command.reason_code,
                evidence_refs=tuple(resolved_evidence.refs),
                created_at=_iso(now),
            )
            updated_count = connection.execute(
                """
                UPDATE action_records_v2
                   SET state = %s, state_version = %s,
                       last_transition_id = %s, updated_at = %s
                 WHERE tenant_id = %s AND action_id = %s AND state_version = %s
                """,
                (
                    command.to_state.value,
                    next_version,
                    transition_id,
                    now,
                    command.tenant_id,
                    command.action_id,
                    record.state_version,
                ),
            ).rowcount
            if updated_count != 1:
                raise ValueError("action transition update was not applied")
            connection.execute(
                """
                INSERT INTO action_transitions_v2 (
                    tenant_id, transition_id, action_id, from_state, to_state,
                    expected_state_version, state_version, command_id,
                    command_actor_principal_id, reason_code, evidence_refs_json,
                    event_id, receipt_id, created_at, schema_version
                ) VALUES (
                    %s, %s, %s, %s, %s, %s, %s, %s,
                    %s, %s, %s, %s, %s, %s, %s
                )
                """,
                (
                    transition.tenant_id,
                    transition.transition_id,
                    transition.action_id,
                    transition.from_state.value,
                    transition.to_state.value,
                    transition.expected_state_version,
                    transition.state_version,
                    transition.command_id,
                    transition.command_actor_principal_id,
                    transition.reason_code,
                    Jsonb([ref.to_dict() for ref in transition.evidence_refs]),
                    event_id,
                    receipt_id,
                    now,
                    transition.schema_version,
                ),
            )
            connection.execute(
                """
                INSERT INTO action_transition_commands_v2 (
                    tenant_id, command_id, action_id, transition_id,
                    command_fingerprint
                ) VALUES (%s, %s, %s, %s, %s)
                """,
                (
                    command.tenant_id,
                    command.command_id,
                    command.action_id,
                    transition_id,
                    command_fingerprint,
                ),
            )
            updated = StoredActionRecord(
                identity=record.identity,
                state=command.to_state,
                state_version=next_version,
                last_transition_id=transition_id,
                created_at=record.created_at,
                updated_at=_iso(now),
            )
            payload = {
                "event_type": "action_state_transition",
                "event_id": event_id,
                "receipt_id": receipt_id,
                "record": updated.to_dict(),
                "transition": transition.to_dict(),
            }
            if any(released_reservations.values()):
                payload["released_reservations"] = released_reservations
            if attempt_resolution is not None:
                self._update_connector_attempt_status_on_connection(
                    connection,
                    tenant_id=command.tenant_id,
                    attempt_id=str(attempt_resolution["attempt_id"]),
                    expected_status=attempt_resolution["expected_status"],
                    to_status=attempt_resolution["to_status"],
                    observation=attempt_resolution.get("observation"),
                )
            self._persist_transition_artifact_materializations_on_connection(
                connection,
                command=command,
                artifact_materializations=artifact_materializations,
                artifact_registry=artifact_registry,
            )
            connection.execute(
                """
                INSERT INTO action_outbox_v2 (
                    event_id, receipt_id, event_type, tenant_id, action_id,
                    transition_id, payload_json, created_at
                ) VALUES (
                    %s, %s, 'action_state_transition', %s, %s, %s, %s, %s
                )
                """,
                (
                    event_id,
                    receipt_id,
                    command.tenant_id,
                    command.action_id,
                    transition_id,
                    Jsonb(payload),
                    now,
                ),
            )
            return TransitionActionResult(
                record=updated,
                transition=transition,
                event_id=event_id,
                receipt_id=receipt_id,
            )

    def _record_from_transition_result(
        self, record_row: Mapping[str, Any], transition_row: Mapping[str, Any]
    ) -> StoredActionRecord:
        current = self._record_from_row(record_row)
        return StoredActionRecord(
            identity=current.identity,
            state=transition_row["to_state"],
            state_version=int(transition_row["state_version"]),
            last_transition_id=transition_row["transition_id"],
            created_at=current.created_at,
            updated_at=_iso(transition_row["created_at"]),
        )

    def transitions_v2(
        self, tenant_id: str, action_id: str
    ) -> tuple[StoredActionTransition, ...]:
        with self._transaction() as connection:
            rows = connection.execute(
                """
                SELECT * FROM action_transitions_v2
                 WHERE tenant_id = %s AND action_id = %s
                 ORDER BY state_version
                """,
                (str(tenant_id or "").strip(), str(action_id or "").strip()),
            ).fetchall()
        return tuple(self._transition_from_row(row) for row in rows)

    def transition_result_for_command_v2(
        self, tenant_id: str, command_id: str
    ) -> TransitionActionResult | None:
        with self._transaction() as connection:
            command_row = connection.execute(
                """
                SELECT * FROM action_transition_commands_v2
                 WHERE tenant_id = %s AND command_id = %s
                """,
                (str(tenant_id or "").strip(), str(command_id or "").strip()),
            ).fetchone()
            if command_row is None:
                return None
            transition_row = connection.execute(
                """
                SELECT * FROM action_transitions_v2
                 WHERE tenant_id = %s AND transition_id = %s
                """,
                (tenant_id, command_row["transition_id"]),
            ).fetchone()
            record_row = connection.execute(
                """
                SELECT * FROM action_records_v2
                 WHERE tenant_id = %s AND action_id = %s
                """,
                (tenant_id, command_row["action_id"]),
            ).fetchone()
        return TransitionActionResult(
            record=self._record_from_transition_result(record_row, transition_row),
            transition=self._transition_from_row(transition_row),
            event_id=transition_row["event_id"],
            receipt_id=transition_row["receipt_id"],
            idempotent_replay=True,
        )

    def reconstruct_action_from_history_v2(
        self, tenant_id: str, action_id: str
    ) -> StoredActionRecord:
        current = self.get_action_v2(tenant_id, action_id)
        if current is None:
            raise ValueError(f"unknown action_id: {action_id}")
        transitions = self.transitions_v2(tenant_id, action_id)
        state = ActionState.PROPOSED
        version = 1
        last_transition_id = ""
        updated_at = current.created_at
        for transition in transitions:
            if transition.from_state != state or transition.expected_state_version != version:
                raise ValueError("non-contiguous transition history")
            state = transition.to_state
            version = transition.state_version
            last_transition_id = transition.transition_id
            updated_at = transition.created_at
        reconstructed = StoredActionRecord(
            identity=current.identity,
            state=state,
            state_version=version,
            last_transition_id=last_transition_id,
            created_at=current.created_at,
            updated_at=updated_at,
        )
        if (
            reconstructed.state != current.state
            or reconstructed.state_version != current.state_version
            or reconstructed.last_transition_id != current.last_transition_id
        ):
            raise ValueError("transition history does not reconstruct current record")
        return reconstructed

    def outbox_v2_rows(self) -> list[dict[str, Any]]:
        with self._transaction() as connection:
            rows = connection.execute(
                "SELECT * FROM action_outbox_v2 ORDER BY outbox_id"
            ).fetchall()
        return [
            {
                **dict(row),
                "created_at": _iso(row["created_at"]),
                "claim_until": _iso(row["claim_until"]) if row["claim_until"] else "",
                "next_attempt_at": (
                    _iso(row["next_attempt_at"]) if row["next_attempt_at"] else ""
                ),
                "published_at": _iso(row["published_at"]) if row["published_at"] else "",
                "payload_json": dict(row["payload_json"]),
            }
            for row in rows
        ]

    def reserve_consequence_ownership_v2(
        self,
        *,
        tenant_id: str,
        action_id: str,
        command_id: str,
        effect_id: str,
        external_authority_domain_id: str = "",
        semantic_lock_id: str = "",
        mandate_use_id: str = "",
    ) -> dict[str, Any]:
        values = {
            "tenant_id": str(tenant_id or "").strip(),
            "action_id": str(action_id or "").strip(),
            "command_id": str(command_id or "").strip(),
            "effect_id": str(effect_id or "").strip(),
            "external_authority_domain_id": str(
                external_authority_domain_id
                or f"tenant:{str(tenant_id or '').strip()}"
            ).strip(),
            "semantic_lock_id": str(semantic_lock_id or "").strip(),
            "mandate_use_id": str(mandate_use_id or "").strip(),
        }
        for field in (
            "tenant_id",
            "action_id",
            "command_id",
            "effect_id",
            "external_authority_domain_id",
        ):
            if not values[field]:
                raise ValueError(f"{field} is required")
        with self._transaction() as connection:
            self._lock_keys(
                connection,
                f"reserve-command:{values['tenant_id']}:{values['command_id']}",
                "external-effect:"
                f"{values['external_authority_domain_id']}:{values['effect_id']}",
                f"effect:{values['tenant_id']}:{values['effect_id']}",
                f"lock:{values['tenant_id']}:{values['semantic_lock_id']}",
                f"mandate:{values['tenant_id']}:{values['mandate_use_id']}",
            )
            record = connection.execute(
                """
                SELECT 1 FROM action_records_v2
                 WHERE tenant_id = %s AND action_id = %s
                 FOR UPDATE
                """,
                (values["tenant_id"], values["action_id"]),
            ).fetchone()
            if record is None:
                raise ValueError(f"unknown action_id: {action_id}")
            existing_command = connection.execute(
                """
                SELECT local.*, external.external_authority_domain_id
                  FROM action_effect_reservations_v2 local
                  JOIN action_external_effect_reservations_v2 external
                    ON external.tenant_id = local.tenant_id
                   AND external.action_id = local.action_id
                   AND external.effect_id = local.effect_id
                   AND external.ownership_epoch = local.ownership_epoch
                 WHERE local.tenant_id = %s AND local.command_id = %s
                """,
                (values["tenant_id"], values["command_id"]),
            ).fetchone()
            if existing_command:
                if (
                    existing_command["action_id"] != values["action_id"]
                    or existing_command["effect_id"] != values["effect_id"]
                    or existing_command["external_authority_domain_id"]
                    != values["external_authority_domain_id"]
                ):
                    raise ValueError(
                        f"conflicting reservation command_id: {values['command_id']}"
                    )
                return {
                    **values,
                    "ownership_epoch": int(existing_command["ownership_epoch"]),
                    "idempotent_replay": True,
                }
            external = connection.execute(
                """
                SELECT * FROM action_external_effect_reservations_v2
                 WHERE external_authority_domain_id = %s AND effect_id = %s
                """,
                (
                    values["external_authority_domain_id"],
                    values["effect_id"],
                ),
            ).fetchone()
            if external:
                raise ValueError(
                    f"duplicate external effect reservation: {values['effect_id']}"
                )
            local = connection.execute(
                """
                SELECT * FROM action_effect_reservations_v2
                 WHERE tenant_id = %s AND effect_id = %s
                """,
                (values["tenant_id"], values["effect_id"]),
            ).fetchone()
            if local:
                raise ValueError(f"duplicate effect reservation: {values['effect_id']}")
            if values["semantic_lock_id"] and connection.execute(
                """
                SELECT 1 FROM action_semantic_lock_reservations_v2
                 WHERE tenant_id = %s AND semantic_lock_id = %s
                """,
                (values["tenant_id"], values["semantic_lock_id"]),
            ).fetchone():
                raise ValueError(
                    f"duplicate semantic lock reservation: {values['semantic_lock_id']}"
                )
            if values["mandate_use_id"] and connection.execute(
                """
                SELECT 1 FROM action_mandate_use_reservations_v2
                 WHERE tenant_id = %s AND mandate_use_id = %s
                """,
                (values["tenant_id"], values["mandate_use_id"]),
            ).fetchone():
                raise ValueError(
                    f"duplicate mandate use reservation: {values['mandate_use_id']}"
                )
            now = self._database_now(connection)
            ownership_epoch = int(
                connection.execute(
                    """
                    INSERT INTO action_consequence_ownership_epochs_v2 (
                        tenant_id, action_id, effect_id, created_at
                    ) VALUES (%s, %s, %s, %s)
                    RETURNING ownership_epoch
                    """,
                    (
                        values["tenant_id"],
                        values["action_id"],
                        values["effect_id"],
                        now,
                    ),
                ).fetchone()["ownership_epoch"]
            )
            connection.execute(
                """
                INSERT INTO action_external_effect_reservations_v2 (
                    external_authority_domain_id, effect_id, tenant_id,
                    action_id, ownership_epoch, command_id, created_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    values["external_authority_domain_id"],
                    values["effect_id"],
                    values["tenant_id"],
                    values["action_id"],
                    ownership_epoch,
                    values["command_id"],
                    now,
                ),
            )
            connection.execute(
                """
                INSERT INTO action_effect_reservations_v2 (
                    tenant_id, effect_id, action_id, command_id,
                    ownership_epoch, created_at
                ) VALUES (%s, %s, %s, %s, %s, %s)
                """,
                (
                    values["tenant_id"],
                    values["effect_id"],
                    values["action_id"],
                    values["command_id"],
                    ownership_epoch,
                    now,
                ),
            )
            if values["semantic_lock_id"]:
                connection.execute(
                    """
                    INSERT INTO action_semantic_lock_reservations_v2 (
                        tenant_id, semantic_lock_id, action_id, command_id,
                        created_at
                    ) VALUES (%s, %s, %s, %s, %s)
                    """,
                    (
                        values["tenant_id"],
                        values["semantic_lock_id"],
                        values["action_id"],
                        values["command_id"],
                        now,
                    ),
                )
            if values["mandate_use_id"]:
                connection.execute(
                    """
                    INSERT INTO action_mandate_use_reservations_v2 (
                        tenant_id, mandate_use_id, action_id, command_id,
                        created_at
                    ) VALUES (%s, %s, %s, %s, %s)
                    """,
                    (
                        values["tenant_id"],
                        values["mandate_use_id"],
                        values["action_id"],
                        values["command_id"],
                        now,
                    ),
                )
            return {
                **values,
                "ownership_epoch": ownership_epoch,
                "idempotent_replay": False,
            }

    def reserve_consequence_and_transition_v2(
        self,
        command: TransitionActionCommand,
        *,
        principal: Any,
        command_fingerprint: str,
        resolved_evidence: Any,
        transition_id: str,
        event_id: str,
        receipt_id: str,
        effect_id: str,
        external_authority_domain_id: str,
        semantic_lock_id: str = "",
        mandate_use_id: str = "",
        exposure_requirements: tuple[Mapping[str, Any], ...] = (),
        artifact_materializations: tuple[tuple[ArtifactRef, Mapping[str, Any]], ...] = (),
        artifact_registry: Any | None = None,
    ) -> TransitionActionResult:
        from psycopg.types.json import Jsonb

        effect = str(effect_id or "").strip()
        external_domain = str(external_authority_domain_id or "").strip()
        semantic_lock = str(semantic_lock_id or "").strip()
        mandate = str(mandate_use_id or "").strip()
        exposures = [
            {
                "dimension_id": str(item.get("dimension_id") or "").strip().lower(),
                "amount_minor": int(item.get("amount_minor") or 0),
                "limit_amount_minor": int(item.get("limit_amount_minor") or 0),
                "currency": str(item.get("currency") or "").strip().lower(),
                "window_seconds": int(item.get("window_seconds") or 0),
            }
            for item in exposure_requirements or ()
        ]
        if not effect:
            raise ValueError("effect_id is required")
        if not external_domain:
            raise ValueError("external_authority_domain_id is required")
        if any(
            not item["dimension_id"]
            or not item["currency"]
            or item["amount_minor"] <= 0
            or item["limit_amount_minor"] <= 0
            or item["window_seconds"] <= 0
            for item in exposures
        ):
            raise ValueError("exposure reservation requirement is invalid")
        lock_keys = [
            f"command:{command.tenant_id}:{command.command_id}",
            f"action:{command.tenant_id}:{command.action_id}",
            f"effect:{command.tenant_id}:{effect}",
            f"external-effect:{external_domain}:{effect}",
        ]
        if semantic_lock:
            lock_keys.append(f"lock:{command.tenant_id}:{semantic_lock}")
        if mandate:
            lock_keys.append(f"mandate:{command.tenant_id}:{mandate}")
        lock_keys.extend(
            f"exposure:{command.tenant_id}:{item['dimension_id']}:"
            f"{item['currency']}:{item['window_seconds']}"
            for item in exposures
        )
        with self._transaction() as connection:
            self._lock_keys(connection, *lock_keys)
            if connection.execute(
                """
                SELECT 1 FROM action_creation_commands_v2
                 WHERE tenant_id = %s AND command_id = %s
                """,
                (command.tenant_id, command.command_id),
            ).fetchone():
                raise ValueError(f"conflicting command_id reuse: {command.command_id}")
            command_row = connection.execute(
                """
                SELECT * FROM action_transition_commands_v2
                 WHERE tenant_id = %s AND command_id = %s
                """,
                (command.tenant_id, command.command_id),
            ).fetchone()
            if command_row:
                if command_row["command_fingerprint"] != command_fingerprint:
                    raise ValueError(f"conflicting command_id reuse: {command.command_id}")
                transition_row = connection.execute(
                    """
                    SELECT * FROM action_transitions_v2
                     WHERE tenant_id = %s AND transition_id = %s
                    """,
                    (command.tenant_id, command_row["transition_id"]),
                ).fetchone()
                record_row = connection.execute(
                    """
                    SELECT * FROM action_records_v2
                     WHERE tenant_id = %s AND action_id = %s
                    """,
                    (command.tenant_id, command_row["action_id"]),
                ).fetchone()
                return TransitionActionResult(
                    record=self._record_from_transition_result(
                        record_row, transition_row
                    ),
                    transition=self._transition_from_row(transition_row),
                    event_id=transition_row["event_id"],
                    receipt_id=transition_row["receipt_id"],
                    idempotent_replay=True,
                )
            record_row = connection.execute(
                """
                SELECT * FROM action_records_v2
                 WHERE tenant_id = %s AND action_id = %s FOR UPDATE
                """,
                (command.tenant_id, command.action_id),
            ).fetchone()
            if record_row is None:
                raise ValueError(f"unknown action_id: {command.action_id}")
            record = self._record_from_row(record_row)
            if record.state != command.expected_state:
                raise ValueError(
                    f"stale action state: expected {command.expected_state.value}, "
                    f"got {record.state.value}"
                )
            if record.state_version != command.expected_state_version:
                raise ValueError(
                    "stale action state_version: "
                    f"expected {command.expected_state_version}, got {record.state_version}"
                )
            database_epoch = int(
                connection.execute(
                    "SELECT extract(epoch FROM clock_timestamp())::bigint AS epoch"
                ).fetchone()["epoch"]
            )
            for exposure in sorted(
                exposures, key=lambda item: (item["dimension_id"], item["currency"])
            ):
                window_start = (
                    database_epoch // exposure["window_seconds"]
                ) * exposure["window_seconds"]
                current = connection.execute(
                    """
                    SELECT COALESCE(SUM(amount_minor), 0) AS amount
                      FROM action_exposure_reservations_v1
                     WHERE tenant_id = %s AND dimension_id = %s
                       AND window_start_epoch = %s AND currency = %s
                       AND status IN ('reserved', 'committed', 'uncertain')
                    """,
                    (
                        command.tenant_id,
                        exposure["dimension_id"],
                        window_start,
                        exposure["currency"],
                    ),
                ).fetchone()
                if int(current["amount"]) + exposure["amount_minor"] > exposure[
                    "limit_amount_minor"
                ]:
                    raise ValueError(
                        f"exposure limit exceeded: {exposure['dimension_id']}"
                    )
                exposure["window_start_epoch"] = window_start
            if connection.execute(
                """
                SELECT 1 FROM action_external_effect_reservations_v2
                 WHERE external_authority_domain_id = %s AND effect_id = %s
                """,
                (external_domain, effect),
            ).fetchone():
                raise ValueError(f"duplicate effect reservation: {effect}")
            if connection.execute(
                """
                SELECT 1 FROM action_effect_reservations_v2
                 WHERE tenant_id = %s AND effect_id = %s
                """,
                (command.tenant_id, effect),
            ).fetchone():
                raise ValueError(f"duplicate effect reservation: {effect}")
            if semantic_lock and connection.execute(
                """
                SELECT 1 FROM action_semantic_lock_reservations_v2
                 WHERE tenant_id = %s AND semantic_lock_id = %s
                """,
                (command.tenant_id, semantic_lock),
            ).fetchone():
                raise ValueError(
                    f"duplicate semantic lock reservation: {semantic_lock}"
                )
            if mandate and connection.execute(
                """
                SELECT 1 FROM action_mandate_use_reservations_v2
                 WHERE tenant_id = %s AND mandate_use_id = %s
                """,
                (command.tenant_id, mandate),
            ).fetchone():
                raise ValueError(f"duplicate mandate use reservation: {mandate}")
            now = self._database_now(connection)
            ownership_epoch = int(
                connection.execute(
                    """
                    INSERT INTO action_consequence_ownership_epochs_v2 (
                        tenant_id, action_id, effect_id, created_at
                    ) VALUES (%s, %s, %s, %s)
                    RETURNING ownership_epoch
                    """,
                    (
                        command.tenant_id,
                        command.action_id,
                        effect,
                        now,
                    ),
                ).fetchone()["ownership_epoch"]
            )
            connection.execute(
                """
                INSERT INTO action_external_effect_reservations_v2 (
                    external_authority_domain_id, effect_id, tenant_id,
                    action_id, ownership_epoch, command_id, created_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    external_domain,
                    effect,
                    command.tenant_id,
                    command.action_id,
                    ownership_epoch,
                    command.command_id,
                    now,
                ),
            )
            connection.execute(
                """
                INSERT INTO action_effect_reservations_v2 (
                    tenant_id, effect_id, action_id, command_id,
                    ownership_epoch, created_at
                ) VALUES (%s, %s, %s, %s, %s, %s)
                """,
                (
                    command.tenant_id,
                    effect,
                    command.action_id,
                    command.command_id,
                    ownership_epoch,
                    now,
                ),
            )
            if semantic_lock:
                connection.execute(
                    """
                    INSERT INTO action_semantic_lock_reservations_v2 (
                        tenant_id, semantic_lock_id, action_id, command_id,
                        created_at
                    ) VALUES (%s, %s, %s, %s, %s)
                    """,
                    (
                        command.tenant_id,
                        semantic_lock,
                        command.action_id,
                        command.command_id,
                        now,
                    ),
                )
            if mandate:
                connection.execute(
                    """
                    INSERT INTO action_mandate_use_reservations_v2 (
                        tenant_id, mandate_use_id, action_id, command_id,
                        created_at
                    ) VALUES (%s, %s, %s, %s, %s)
                    """,
                    (
                        command.tenant_id,
                        mandate,
                        command.action_id,
                        command.command_id,
                        now,
                    ),
                )
            for exposure in exposures:
                connection.execute(
                    """
                    INSERT INTO action_exposure_reservations_v1 (
                        tenant_id, dimension_id, window_start_epoch,
                        window_seconds, action_id, command_id, amount_minor,
                        limit_amount_minor, currency, status, created_at,
                        updated_at
                    ) VALUES (
                        %s, %s, %s, %s, %s, %s, %s, %s, %s,
                        'reserved', %s, %s
                    )
                    """,
                    (
                        command.tenant_id,
                        exposure["dimension_id"],
                        exposure["window_start_epoch"],
                        exposure["window_seconds"],
                        command.action_id,
                        command.command_id,
                        exposure["amount_minor"],
                        exposure["limit_amount_minor"],
                        exposure["currency"],
                        now,
                        now,
                    ),
                )
            next_version = record.state_version + 1
            transition = StoredActionTransition(
                tenant_id=command.tenant_id,
                transition_id=transition_id,
                action_id=command.action_id,
                from_state=record.state,
                to_state=command.to_state,
                expected_state_version=command.expected_state_version,
                state_version=next_version,
                command_id=command.command_id,
                command_actor_principal_id=str(principal.principal_id or ""),
                reason_code=command.reason_code,
                evidence_refs=tuple(resolved_evidence.refs),
                created_at=_iso(now),
            )
            if connection.execute(
                """
                UPDATE action_records_v2
                   SET state = %s, state_version = %s,
                       last_transition_id = %s, updated_at = %s
                 WHERE tenant_id = %s AND action_id = %s AND state_version = %s
                """,
                (
                    command.to_state.value,
                    next_version,
                    transition_id,
                    now,
                    command.tenant_id,
                    command.action_id,
                    record.state_version,
                ),
            ).rowcount != 1:
                raise ValueError("action transition update was not applied")
            connection.execute(
                """
                INSERT INTO action_transitions_v2 (
                    tenant_id, transition_id, action_id, from_state, to_state,
                    expected_state_version, state_version, command_id,
                    command_actor_principal_id, reason_code, evidence_refs_json,
                    event_id, receipt_id, created_at, schema_version
                ) VALUES (
                    %s, %s, %s, %s, %s, %s, %s, %s,
                    %s, %s, %s, %s, %s, %s, %s
                )
                """,
                (
                    transition.tenant_id,
                    transition.transition_id,
                    transition.action_id,
                    transition.from_state.value,
                    transition.to_state.value,
                    transition.expected_state_version,
                    transition.state_version,
                    transition.command_id,
                    transition.command_actor_principal_id,
                    transition.reason_code,
                    Jsonb([ref.to_dict() for ref in transition.evidence_refs]),
                    event_id,
                    receipt_id,
                    now,
                    transition.schema_version,
                ),
            )
            connection.execute(
                """
                INSERT INTO action_transition_commands_v2 (
                    tenant_id, command_id, action_id, transition_id,
                    command_fingerprint
                ) VALUES (%s, %s, %s, %s, %s)
                """,
                (
                    command.tenant_id,
                    command.command_id,
                    command.action_id,
                    transition_id,
                    command_fingerprint,
                ),
            )
            updated = StoredActionRecord(
                identity=record.identity,
                state=command.to_state,
                state_version=next_version,
                last_transition_id=transition_id,
                created_at=record.created_at,
                updated_at=_iso(now),
            )
            payload = {
                "event_type": "action_state_transition",
                "event_id": event_id,
                "receipt_id": receipt_id,
                "record": updated.to_dict(),
                "transition": transition.to_dict(),
                "reservation": {
                    "tenant_id": command.tenant_id,
                    "action_id": command.action_id,
                    "effect_id": effect,
                    "external_authority_domain_id": external_domain,
                    "semantic_lock_id": semantic_lock,
                    "mandate_use_id": mandate,
                    "exposure_requirements": exposures,
                    "command_id": command.command_id,
                    "consequence_ownership_epoch": ownership_epoch,
                },
            }
            self._persist_transition_artifact_materializations_on_connection(
                connection,
                command=command,
                artifact_materializations=artifact_materializations,
                artifact_registry=artifact_registry,
            )
            connection.execute(
                """
                INSERT INTO action_outbox_v2 (
                    event_id, receipt_id, event_type, tenant_id, action_id,
                    transition_id, payload_json, created_at
                ) VALUES (
                    %s, %s, 'action_state_transition', %s, %s, %s, %s, %s
                )
                """,
                (
                    event_id,
                    receipt_id,
                    command.tenant_id,
                    command.action_id,
                    transition_id,
                    Jsonb(payload),
                    now,
                ),
            )
            return TransitionActionResult(
                record=updated,
                transition=transition,
                event_id=event_id,
                receipt_id=receipt_id,
            )

    def prepare_execution_attempt_and_transition_v2(
        self,
        command: TransitionActionCommand,
        *,
        principal: Any,
        command_fingerprint: str,
        resolved_evidence: Any,
        transition_id: str,
        event_id: str,
        receipt_id: str,
        attempt_payload: Mapping[str, Any],
        artifact_materializations: tuple[tuple[ArtifactRef, Mapping[str, Any]], ...] = (),
        artifact_registry: Any | None = None,
    ) -> dict[str, Any]:
        from psycopg.types.json import Jsonb

        payload = {
            "tenant_id": str(
                attempt_payload.get("tenant_id") or command.tenant_id or ""
            ).strip(),
            "action_id": str(
                attempt_payload.get("action_id") or command.action_id or ""
            ).strip(),
            "action_state_version": int(
                attempt_payload.get("action_state_version")
                or command.expected_state_version + 1
            ),
            "attempt_id": str(attempt_payload.get("attempt_id") or "").strip(),
            "connector_id": str(attempt_payload.get("connector_id") or "").strip(),
            "operation_id": str(attempt_payload.get("operation_id") or "").strip(),
            "effect_id": str(attempt_payload.get("effect_id") or "").strip(),
            "idempotency_key": str(
                attempt_payload.get("idempotency_key") or ""
            ).strip(),
            "request_hash": str(attempt_payload.get("request_hash") or "").strip(),
            "readback_plan_id": str(
                attempt_payload.get("readback_plan_id")
                or f"readback-plan:{attempt_payload.get('attempt_id') or ''}"
            ).strip(),
            "source_system": str(
                attempt_payload.get("source_system") or "execution_membrane"
            ).strip(),
            "dispatch_status": normalize_connector_attempt_status(
                attempt_payload.get("dispatch_status")
                or ConnectorAttemptStatus.PREPARED
            ).value,
        }
        if (
            payload["tenant_id"] != command.tenant_id
            or payload["action_id"] != command.action_id
        ):
            raise ValueError("connector attempt identity does not match transition")
        if payload["dispatch_status"] != ConnectorAttemptStatus.PREPARED.value:
            raise ValueError("execution attempt must be prepared first")
        if payload["action_state_version"] < 1 or any(
            not value
            for key, value in payload.items()
            if key != "action_state_version"
        ):
            raise ValueError("connector attempt identity is incomplete")
        with self._transaction() as connection:
            self._lock_keys(
                connection,
                f"command:{command.tenant_id}:{command.command_id}",
                f"action:{command.tenant_id}:{command.action_id}",
                f"attempt:{command.tenant_id}:{payload['attempt_id']}",
            )
            command_row = connection.execute(
                """
                SELECT * FROM action_transition_commands_v2
                 WHERE tenant_id = %s AND command_id = %s
                """,
                (command.tenant_id, command.command_id),
            ).fetchone()
            if command_row:
                if command_row["command_fingerprint"] != command_fingerprint:
                    raise ValueError(f"conflicting command_id reuse: {command.command_id}")
                transition_row = connection.execute(
                    """
                    SELECT * FROM action_transitions_v2
                     WHERE tenant_id = %s AND transition_id = %s
                    """,
                    (command.tenant_id, command_row["transition_id"]),
                ).fetchone()
                record_row = connection.execute(
                    """
                    SELECT * FROM action_records_v2
                     WHERE tenant_id = %s AND action_id = %s
                    """,
                    (command.tenant_id, command_row["action_id"]),
                ).fetchone()
                attempt_row = connection.execute(
                    """
                    SELECT * FROM connector_attempts_v2
                     WHERE tenant_id = %s AND attempt_id = %s
                    """,
                    (command.tenant_id, payload["attempt_id"]),
                ).fetchone()
                if attempt_row is None:
                    raise ValueError(
                        f"missing connector attempt for replay: {payload['attempt_id']}"
                    )
                return {
                    "transition_result": TransitionActionResult(
                        record=self._record_from_transition_result(
                            record_row, transition_row
                        ),
                        transition=self._transition_from_row(transition_row),
                        event_id=transition_row["event_id"],
                        receipt_id=transition_row["receipt_id"],
                        idempotent_replay=True,
                    ),
                    "attempt": self._attempt_from_row(attempt_row),
                    "idempotent_replay": True,
                }
            record_row = connection.execute(
                """
                SELECT * FROM action_records_v2
                 WHERE tenant_id = %s AND action_id = %s FOR UPDATE
                """,
                (command.tenant_id, command.action_id),
            ).fetchone()
            if record_row is None:
                raise ValueError(f"unknown action_id: {command.action_id}")
            record = self._record_from_row(record_row)
            if (
                record.state != command.expected_state
                or record.state_version != command.expected_state_version
            ):
                raise ValueError("stale action state or state_version")
            ownership = connection.execute(
                """
                SELECT action_id, ownership_epoch
                  FROM action_effect_reservations_v2
                 WHERE tenant_id = %s AND effect_id = %s
                """,
                (command.tenant_id, payload["effect_id"]),
            ).fetchone()
            if (
                ownership is None
                or ownership["action_id"] != command.action_id
                or int(ownership["ownership_epoch"]) < 1
            ):
                raise ValueError(
                    "current consequence ownership is required before execution"
                )
            cluster_generation = int(
                connection.execute(
                    """
                    SELECT cluster_generation FROM action_cluster_generation_v1
                     WHERE singleton_id = 1
                    """
                ).fetchone()["cluster_generation"]
            )
            next_version = record.state_version + 1
            if payload["action_state_version"] != next_version:
                raise ValueError(
                    "connector attempt version must match executing state_version"
                )
            if connection.execute(
                """
                SELECT 1 FROM connector_attempts_v2
                 WHERE tenant_id = %s AND (
                     attempt_id = %s OR (
                         action_id = %s AND action_state_version = %s
                     )
                 )
                """,
                (
                    command.tenant_id,
                    payload["attempt_id"],
                    command.action_id,
                    next_version,
                ),
            ).fetchone():
                raise ValueError("connector attempt already exists")
            payload["consequence_ownership_epoch"] = int(
                ownership["ownership_epoch"]
            )
            payload["cluster_generation"] = cluster_generation
            payload["dispatch_lease_epoch"] = 0
            now = self._database_now(connection)
            transition = StoredActionTransition(
                tenant_id=command.tenant_id,
                transition_id=transition_id,
                action_id=command.action_id,
                from_state=record.state,
                to_state=command.to_state,
                expected_state_version=record.state_version,
                state_version=next_version,
                command_id=command.command_id,
                command_actor_principal_id=str(principal.principal_id or ""),
                reason_code=command.reason_code,
                evidence_refs=tuple(resolved_evidence.refs),
                created_at=_iso(now),
            )
            if connection.execute(
                """
                UPDATE action_records_v2
                   SET state = %s, state_version = %s,
                       last_transition_id = %s, updated_at = %s
                 WHERE tenant_id = %s AND action_id = %s AND state_version = %s
                """,
                (
                    command.to_state.value,
                    next_version,
                    transition_id,
                    now,
                    command.tenant_id,
                    command.action_id,
                    record.state_version,
                ),
            ).rowcount != 1:
                raise ValueError("action transition update was not applied")
            connection.execute(
                """
                INSERT INTO action_transitions_v2 (
                    tenant_id, transition_id, action_id, from_state, to_state,
                    expected_state_version, state_version, command_id,
                    command_actor_principal_id, reason_code, evidence_refs_json,
                    event_id, receipt_id, created_at, schema_version
                ) VALUES (
                    %s, %s, %s, %s, %s, %s, %s, %s,
                    %s, %s, %s, %s, %s, %s, %s
                )
                """,
                (
                    transition.tenant_id,
                    transition.transition_id,
                    transition.action_id,
                    transition.from_state.value,
                    transition.to_state.value,
                    transition.expected_state_version,
                    transition.state_version,
                    transition.command_id,
                    transition.command_actor_principal_id,
                    transition.reason_code,
                    Jsonb([ref.to_dict() for ref in transition.evidence_refs]),
                    event_id,
                    receipt_id,
                    now,
                    transition.schema_version,
                ),
            )
            connection.execute(
                """
                INSERT INTO action_transition_commands_v2 (
                    tenant_id, command_id, action_id, transition_id,
                    command_fingerprint
                ) VALUES (%s, %s, %s, %s, %s)
                """,
                (
                    command.tenant_id,
                    command.command_id,
                    command.action_id,
                    transition_id,
                    command_fingerprint,
                ),
            )
            connection.execute(
                """
                INSERT INTO connector_attempts_v2 (
                    tenant_id, attempt_id, action_id, action_state_version,
                    connector_id, operation_id, effect_id, idempotency_key,
                    request_hash, readback_plan_id, source_system,
                    dispatch_status, consequence_ownership_epoch,
                    cluster_generation, dispatch_lease_epoch,
                    observation_json, created_at, updated_at
                ) VALUES (
                    %s, %s, %s, %s, %s, %s, %s, %s, %s,
                    %s, %s, %s, %s, %s, 0, %s, %s, %s
                )
                """,
                (
                    payload["tenant_id"],
                    payload["attempt_id"],
                    payload["action_id"],
                    payload["action_state_version"],
                    payload["connector_id"],
                    payload["operation_id"],
                    payload["effect_id"],
                    payload["idempotency_key"],
                    payload["request_hash"],
                    payload["readback_plan_id"],
                    payload["source_system"],
                    payload["dispatch_status"],
                    payload["consequence_ownership_epoch"],
                    payload["cluster_generation"],
                    Jsonb({}),
                    now,
                    now,
                ),
            )
            updated = StoredActionRecord(
                identity=record.identity,
                state=command.to_state,
                state_version=next_version,
                last_transition_id=transition_id,
                created_at=record.created_at,
                updated_at=_iso(now),
            )
            result = TransitionActionResult(
                record=updated,
                transition=transition,
                event_id=event_id,
                receipt_id=receipt_id,
            )
            self._persist_transition_artifact_materializations_on_connection(
                connection,
                command=command,
                artifact_materializations=artifact_materializations,
                artifact_registry=artifact_registry,
            )
            connection.execute(
                """
                INSERT INTO action_outbox_v2 (
                    event_id, receipt_id, event_type, tenant_id, action_id,
                    transition_id, payload_json, created_at
                ) VALUES (
                    %s, %s, 'action_state_transition', %s, %s, %s, %s, %s
                )
                """,
                (
                    event_id,
                    receipt_id,
                    command.tenant_id,
                    command.action_id,
                    transition_id,
                    Jsonb(
                        {
                            "event_type": "action_state_transition",
                            "event_id": event_id,
                            "receipt_id": receipt_id,
                            "record": updated.to_dict(),
                            "transition": transition.to_dict(),
                            "connector_attempt": payload,
                        }
                    ),
                    now,
                ),
            )
            return {
                "transition_result": result,
                "attempt": {
                    **payload,
                    "observation": {},
                    "idempotent_replay": False,
                },
                "idempotent_replay": False,
            }

    def prepare_connector_attempt_v2(
        self,
        *,
        tenant_id: str,
        action_id: str,
        action_state_version: int,
        attempt_id: str,
        connector_id: str,
        operation_id: str,
        effect_id: str,
        idempotency_key: str,
        request_hash: str,
        readback_plan_id: str = "",
        source_system: str = "",
    ) -> dict[str, Any]:
        from psycopg.types.json import Jsonb

        payload = {
            "tenant_id": str(tenant_id or "").strip(),
            "action_id": str(action_id or "").strip(),
            "action_state_version": int(action_state_version),
            "attempt_id": str(attempt_id or "").strip(),
            "connector_id": str(connector_id or "").strip(),
            "operation_id": str(operation_id or "").strip(),
            "effect_id": str(effect_id or "").strip(),
            "idempotency_key": str(idempotency_key or "").strip(),
            "request_hash": str(request_hash or "").strip(),
            "readback_plan_id": str(
                readback_plan_id or f"readback-plan:{attempt_id}"
            ).strip(),
            "source_system": str(source_system or "execution_membrane").strip(),
            "dispatch_status": ConnectorAttemptStatus.PREPARED.value,
        }
        for field, value in payload.items():
            if field == "action_state_version":
                if value < 1:
                    raise ValueError("action_state_version must be positive")
            elif not value:
                raise ValueError(f"{field} is required")
        with self._transaction() as connection:
            self._lock_keys(
                connection,
                f"attempt:{payload['tenant_id']}:{payload['attempt_id']}",
                "action-version:"
                f"{payload['tenant_id']}:{payload['action_id']}:"
                f"{payload['action_state_version']}",
            )
            record = connection.execute(
                """
                SELECT * FROM action_records_v2
                 WHERE tenant_id = %s AND action_id = %s
                 FOR UPDATE
                """,
                (payload["tenant_id"], payload["action_id"]),
            ).fetchone()
            if record is None:
                raise ValueError(f"unknown action_id: {action_id}")
            if int(record["state_version"]) != payload["action_state_version"]:
                raise ValueError(
                    "stale action state_version: "
                    f"expected {payload['action_state_version']}, "
                    f"got {record['state_version']}"
                )
            existing = connection.execute(
                """
                SELECT * FROM connector_attempts_v2
                 WHERE tenant_id = %s AND attempt_id = %s
                """,
                (payload["tenant_id"], payload["attempt_id"]),
            ).fetchone()
            if existing:
                comparable = {
                    key: self._attempt_from_row(existing)[key]
                    for key in payload
                }
                if comparable != payload:
                    raise ValueError(
                        f"connector attempt mismatch: {payload['attempt_id']}"
                    )
                return {**comparable, "idempotent_replay": True}
            if connection.execute(
                """
                SELECT 1 FROM connector_attempts_v2
                 WHERE tenant_id = %s AND action_id = %s
                   AND action_state_version = %s
                """,
                (
                    payload["tenant_id"],
                    payload["action_id"],
                    payload["action_state_version"],
                ),
            ).fetchone():
                raise ValueError(
                    "connector attempt already exists for action state version"
                )
            now = self._database_now(connection)
            connection.execute(
                """
                INSERT INTO connector_attempts_v2 (
                    tenant_id, attempt_id, action_id, action_state_version,
                    connector_id, operation_id, effect_id, idempotency_key,
                    request_hash, readback_plan_id, source_system,
                    dispatch_status, observation_json, created_at, updated_at
                ) VALUES (
                    %s, %s, %s, %s, %s, %s, %s, %s,
                    %s, %s, %s, %s, %s, %s, %s
                )
                """,
                (
                    payload["tenant_id"],
                    payload["attempt_id"],
                    payload["action_id"],
                    payload["action_state_version"],
                    payload["connector_id"],
                    payload["operation_id"],
                    payload["effect_id"],
                    payload["idempotency_key"],
                    payload["request_hash"],
                    payload["readback_plan_id"],
                    payload["source_system"],
                    payload["dispatch_status"],
                    Jsonb({}),
                    now,
                    now,
                ),
            )
            return {**payload, "idempotent_replay": False}

    def connector_attempt_v2(
        self, tenant_id: str, attempt_id: str
    ) -> dict[str, Any] | None:
        with self._transaction() as connection:
            row = connection.execute(
                """
                SELECT * FROM connector_attempts_v2
                 WHERE tenant_id = %s AND attempt_id = %s
                """,
                (str(tenant_id or "").strip(), str(attempt_id or "").strip()),
            ).fetchone()
        return self._attempt_from_row(row) if row else None

    def latest_connector_attempt_for_action_v2(
        self, tenant_id: str, action_id: str
    ) -> dict[str, Any] | None:
        with self._transaction() as connection:
            row = connection.execute(
                """
                SELECT * FROM connector_attempts_v2
                 WHERE tenant_id = %s AND action_id = %s
                 ORDER BY action_state_version DESC, created_at DESC,
                          attempt_id DESC
                 LIMIT 1
                """,
                (str(tenant_id or "").strip(), str(action_id or "").strip()),
            ).fetchone()
        return self._attempt_from_row(row) if row else None

    def _update_connector_attempt_status_on_connection(
        self,
        connection: Any,
        *,
        tenant_id: str,
        attempt_id: str,
        expected_status: ConnectorAttemptStatus | str,
        to_status: ConnectorAttemptStatus | str,
        observation: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        from psycopg.types.json import Jsonb

        source = normalize_connector_attempt_status(expected_status)
        target = normalize_connector_attempt_status(to_status)
        if not allowed_connector_attempt_transition(source, target):
            raise ValueError(
                f"illegal connector attempt transition: {source.value} -> {target.value}"
            )
        normalized_tenant = str(tenant_id or "").strip()
        normalized_attempt = str(attempt_id or "").strip()
        row = connection.execute(
            """
            SELECT * FROM connector_attempts_v2
             WHERE tenant_id = %s AND attempt_id = %s
             FOR UPDATE
            """,
            (normalized_tenant, normalized_attempt),
        ).fetchone()
        if row is None:
            raise ValueError(f"unknown connector attempt: {attempt_id}")
        current = normalize_connector_attempt_status(row["dispatch_status"])
        if current != source:
            raise ValueError(
                "stale connector attempt status: "
                f"expected {source.value}, got {current.value}"
            )
        dispatch_epoch = int(row["dispatch_lease_epoch"])
        cluster_generation = int(row["cluster_generation"])
        if target == ConnectorAttemptStatus.DISPATCH_STARTED:
            if dispatch_epoch:
                raise ValueError("connector dispatch lease already allocated")
            cluster_generation = int(
                connection.execute(
                    """
                    SELECT cluster_generation
                      FROM action_cluster_generation_v1
                     WHERE singleton_id = 1
                    """
                ).fetchone()["cluster_generation"]
            )
            dispatch_epoch = int(
                connection.execute(
                    """
                    INSERT INTO connector_dispatch_lease_epochs_v2 (
                        tenant_id, action_id, attempt_id,
                        cluster_generation, created_at
                    ) VALUES (%s, %s, %s, %s, clock_timestamp())
                    RETURNING lease_epoch
                    """,
                    (
                        normalized_tenant,
                        row["action_id"],
                        normalized_attempt,
                        cluster_generation,
                    ),
                ).fetchone()["lease_epoch"]
            )
        now = self._database_now(connection)
        connection.execute(
            """
            UPDATE connector_attempts_v2
               SET dispatch_status = %s,
                   observation_json = %s,
                   cluster_generation = %s,
                   dispatch_lease_epoch = %s,
                   updated_at = %s
             WHERE tenant_id = %s AND attempt_id = %s
            """,
            (
                target.value,
                Jsonb(dict(observation or {})),
                cluster_generation,
                dispatch_epoch,
                now,
                normalized_tenant,
                normalized_attempt,
            ),
        )
        updated = connection.execute(
            """
            SELECT * FROM connector_attempts_v2
             WHERE tenant_id = %s AND attempt_id = %s
            """,
            (normalized_tenant, normalized_attempt),
        ).fetchone()
        return self._attempt_from_row(updated)

    def update_connector_attempt_status_v2(
        self,
        *,
        tenant_id: str,
        attempt_id: str,
        expected_status: ConnectorAttemptStatus | str,
        to_status: ConnectorAttemptStatus | str,
        observation: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        with self._transaction() as connection:
            return self._update_connector_attempt_status_on_connection(
                connection,
                tenant_id=tenant_id,
                attempt_id=attempt_id,
                expected_status=expected_status,
                to_status=to_status,
                observation=observation,
            )

    def current_cluster_generation_v1(self) -> int:
        with self._transaction() as connection:
            row = connection.execute(
                """
                SELECT cluster_generation FROM action_cluster_generation_v1
                 WHERE singleton_id = 1
                """
            ).fetchone()
        return int(row["cluster_generation"])

    def promote_cluster_generation_v1(
        self,
        *,
        command_id: str,
        expected_cluster_generation: int,
        promoted_by: str,
        reason_code: str,
    ) -> dict[str, Any]:
        """Promote one canonical generation and quarantine uncertain effects."""

        from psycopg.types.json import Jsonb

        command = str(command_id or "").strip()
        actor = str(promoted_by or "").strip()
        reason = str(reason_code or "").strip()
        if not command or not actor or not reason:
            raise ValueError("cluster promotion identity is incomplete")
        expected = int(expected_cluster_generation)
        fingerprint = stable_id(
            "cluster_promotion_fingerprint",
            {
                "command_id": command,
                "expected_cluster_generation": expected,
                "promoted_by": actor,
                "reason_code": reason,
            },
            n=48,
        )
        with self._transaction() as connection:
            self._lock_keys(connection, "yuvin:cluster-generation")
            replay = connection.execute(
                """
                SELECT fingerprint, result_json
                  FROM action_cluster_promotion_commands_v1
                 WHERE command_id = %s
                 FOR UPDATE
                """,
                (command,),
            ).fetchone()
            if replay:
                if str(replay["fingerprint"]) != fingerprint:
                    raise ValueError("cluster promotion command conflict")
                return dict(dict(replay["result_json"]), idempotent_replay=True)
            current_row = connection.execute(
                """
                SELECT cluster_generation FROM action_cluster_generation_v1
                 WHERE singleton_id = 1
                 FOR UPDATE
                """
            ).fetchone()
            current = int(current_row["cluster_generation"])
            if current != expected:
                raise ValueError(
                    "stale cluster generation: "
                    f"expected {expected}, current {current}"
                )
            promoted = current + 1
            now = self._database_now(connection)
            uncertain_attempts = connection.execute(
                """
                SELECT a.tenant_id, a.action_id, a.attempt_id, a.effect_id,
                       a.cluster_generation, a.dispatch_lease_epoch,
                       e.external_authority_domain_id
                  FROM connector_attempts_v2 a
                  JOIN action_external_effect_reservations_v2 e
                    ON e.tenant_id = a.tenant_id
                   AND e.action_id = a.action_id
                   AND e.effect_id = a.effect_id
                 WHERE a.dispatch_status IN (
                    'DISPATCH_STARTED',
                    'DISPATCH_ACKNOWLEDGED',
                    'RESPONSE_OBSERVED',
                    'READBACK_REQUIRED'
                 )
                """
            ).fetchall()
            for attempt in uncertain_attempts:
                barrier_id = stable_id(
                    "reality_reconciliation_barrier",
                    {
                        "cluster_generation": promoted,
                        "external_authority_domain_id": attempt[
                            "external_authority_domain_id"
                        ],
                        "effect_id": attempt["effect_id"],
                        "attempt_id": attempt["attempt_id"],
                    },
                    n=40,
                )
                connection.execute(
                    """
                    INSERT INTO reality_reconciliation_barriers_v1 (
                        barrier_id, cluster_generation, tenant_id, action_id,
                        attempt_id, external_authority_domain_id, effect_id,
                        prior_cluster_generation, prior_dispatch_lease_epoch,
                        status, opened_at
                    ) VALUES (
                        %s, %s, %s, %s, %s, %s, %s, %s, %s, 'OPEN', %s
                    )
                    ON CONFLICT (
                        cluster_generation, external_authority_domain_id,
                        effect_id, attempt_id
                    ) DO NOTHING
                    """,
                    (
                        barrier_id,
                        promoted,
                        attempt["tenant_id"],
                        attempt["action_id"],
                        attempt["attempt_id"],
                        attempt["external_authority_domain_id"],
                        attempt["effect_id"],
                        int(attempt["cluster_generation"]),
                        int(attempt["dispatch_lease_epoch"]),
                        now,
                    ),
                )
            connection.execute(
                """
                UPDATE action_cluster_generation_v1
                   SET cluster_generation = %s, updated_at = %s
                 WHERE singleton_id = 1
                """,
                (promoted, now),
            )
            result = {
                "schema_version": "yuvin.cluster_promotion.v1",
                "command_id": command,
                "previous_cluster_generation": current,
                "cluster_generation": promoted,
                "promoted_by": actor,
                "reason_code": reason,
                "promoted_at": _iso(now),
                "opened_reconciliation_barrier_count": len(
                    uncertain_attempts
                ),
                "idempotent_replay": False,
            }
            connection.execute(
                """
                INSERT INTO action_cluster_promotion_commands_v1 (
                    command_id, expected_cluster_generation,
                    cluster_generation, fingerprint, result_json, promoted_at
                ) VALUES (%s, %s, %s, %s, %s, %s)
                """,
                (
                    command,
                    expected,
                    promoted,
                    fingerprint,
                    Jsonb(result),
                    now,
                ),
            )
        return result

    def clear_reality_reconciliation_barrier_v1(
        self,
        *,
        barrier_id: str,
        expected_cluster_generation: int,
        source_observation_hash: str,
        cleared_by: str,
        resolution: str,
    ) -> dict[str, Any]:
        barrier = str(barrier_id or "").strip()
        observation = str(source_observation_hash or "").strip().lower()
        actor = str(cleared_by or "").strip()
        normalized_resolution = str(resolution or "").strip().upper()
        allowed = {
            "NO_EFFECT_PROVEN",
            "EFFECT_CONFIRMED",
            "EFFECT_DIVERGED",
        }
        if (
            not barrier
            or not actor
            or not observation.startswith("sha256:")
            or len(observation) != 71
            or normalized_resolution not in allowed
        ):
            raise ValueError("reconciliation barrier clearance is incomplete")
        with self._transaction() as connection:
            row = connection.execute(
                """
                SELECT * FROM reality_reconciliation_barriers_v1
                 WHERE barrier_id = %s
                 FOR UPDATE
                """,
                (barrier,),
            ).fetchone()
            if not row:
                raise ValueError("reconciliation barrier not found")
            if int(row["cluster_generation"]) != int(
                expected_cluster_generation
            ):
                raise ValueError("stale reconciliation barrier generation")
            if str(row["status"]) == "CLEARED":
                if (
                    str(row["source_observation_hash"]) != observation
                    or str(row["resolution"]) != normalized_resolution
                    or str(row["cleared_by"]) != actor
                ):
                    raise ValueError("reconciliation barrier clearance conflict")
                return self._reconciliation_barrier_from_row(row)
            current = int(
                connection.execute(
                    """
                    SELECT cluster_generation FROM action_cluster_generation_v1
                     WHERE singleton_id = 1
                    """
                ).fetchone()["cluster_generation"]
            )
            if current != int(expected_cluster_generation):
                raise ValueError("stale cluster generation for barrier clearance")
            now = self._database_now(connection)
            connection.execute(
                """
                UPDATE reality_reconciliation_barriers_v1
                   SET status = 'CLEARED', source_observation_hash = %s,
                       resolution = %s, cleared_at = %s, cleared_by = %s
                 WHERE barrier_id = %s
                """,
                (observation, normalized_resolution, now, actor, barrier),
            )
            row = connection.execute(
                """
                SELECT * FROM reality_reconciliation_barriers_v1
                 WHERE barrier_id = %s
                """,
                (barrier,),
            ).fetchone()
        return self._reconciliation_barrier_from_row(row)

    def assert_dispatch_permitted_v1(
        self,
        *,
        tenant_id: str,
        action_id: str,
        attempt_id: str,
        effect_id: str,
        expected_cluster_generation: int,
    ) -> dict[str, Any]:
        values = tuple(
            str(value or "").strip()
            for value in (tenant_id, action_id, attempt_id, effect_id)
        )
        if any(not value for value in values):
            raise ValueError("dispatch permission identity is incomplete")
        tenant, action, attempt, effect = values
        with self._transaction() as connection:
            current = int(
                connection.execute(
                    """
                    SELECT cluster_generation FROM action_cluster_generation_v1
                     WHERE singleton_id = 1
                    """
                ).fetchone()["cluster_generation"]
            )
            if current != int(expected_cluster_generation):
                raise ValueError("stale cluster generation for dispatch")
            row = connection.execute(
                """
                SELECT a.action_id, a.effect_id,
                       e.external_authority_domain_id
                  FROM connector_attempts_v2 a
                  JOIN action_external_effect_reservations_v2 e
                    ON e.tenant_id = a.tenant_id
                   AND e.action_id = a.action_id
                   AND e.effect_id = a.effect_id
                 WHERE a.tenant_id = %s AND a.action_id = %s
                   AND a.attempt_id = %s AND a.effect_id = %s
                """,
                (tenant, action, attempt, effect),
            ).fetchone()
            if not row:
                raise ValueError("dispatch permission attempt is not owned")
            open_barrier = connection.execute(
                """
                SELECT barrier_id FROM reality_reconciliation_barriers_v1
                 WHERE external_authority_domain_id = %s AND effect_id = %s
                   AND status = 'OPEN'
                 ORDER BY cluster_generation DESC
                 LIMIT 1
                """,
                (row["external_authority_domain_id"], effect),
            ).fetchone()
            now = self._database_now(connection)
        if open_barrier:
            raise ValueError(
                "reality reconciliation barrier blocks related dispatch"
            )
        return {
            "schema_version": "yuvin.dispatch_permission.v1",
            "tenant_id": tenant,
            "action_id": action,
            "attempt_id": attempt,
            "effect_id": effect,
            "cluster_generation": current,
            "permitted": True,
            "database_now": _iso(now),
        }

    def claim_tenant_write_home_v1(
        self,
        *,
        tenant_id: str,
        shard_id: str,
        home_region_id: str,
        command_id: str,
        expected_home_generation: int,
        claimed_by: str,
    ) -> dict[str, Any]:
        from psycopg.types.json import Jsonb

        values = tuple(
            str(value or "").strip()
            for value in (
                tenant_id,
                shard_id,
                home_region_id,
                command_id,
                claimed_by,
            )
        )
        if any(not value for value in values):
            raise ValueError("tenant write home claim identity is incomplete")
        tenant, shard, region, command, actor = values
        expected = int(expected_home_generation)
        fingerprint = stable_id(
            "tenant_write_home_claim",
            {
                "tenant_id": tenant,
                "shard_id": shard,
                "home_region_id": region,
                "command_id": command,
                "expected_home_generation": expected,
                "claimed_by": actor,
            },
            n=48,
        )
        with self._transaction() as connection:
            self._lock_keys(connection, f"tenant-write-home:{tenant}")
            replay = connection.execute(
                """
                SELECT fingerprint, result_json
                  FROM tenant_write_home_commands_v1
                 WHERE command_id = %s
                 FOR UPDATE
                """,
                (command,),
            ).fetchone()
            if replay:
                if str(replay["fingerprint"]) != fingerprint:
                    raise ValueError("tenant write home command conflict")
                return dict(dict(replay["result_json"]), idempotent_replay=True)
            current_row = connection.execute(
                """
                SELECT * FROM tenant_write_homes_v1
                 WHERE tenant_id = %s
                 FOR UPDATE
                """,
                (tenant,),
            ).fetchone()
            current_generation = (
                int(current_row["home_generation"]) if current_row else 0
            )
            if current_generation != expected:
                raise ValueError(
                    "stale tenant write home generation: "
                    f"expected {expected}, current {current_generation}"
                )
            generation = current_generation + 1
            now = self._database_now(connection)
            connection.execute(
                """
                INSERT INTO tenant_write_homes_v1 (
                    tenant_id, shard_id, home_region_id, home_generation,
                    claimed_by, claim_command_id, updated_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (tenant_id) DO UPDATE SET
                    shard_id = EXCLUDED.shard_id,
                    home_region_id = EXCLUDED.home_region_id,
                    home_generation = EXCLUDED.home_generation,
                    claimed_by = EXCLUDED.claimed_by,
                    claim_command_id = EXCLUDED.claim_command_id,
                    updated_at = EXCLUDED.updated_at
                """,
                (tenant, shard, region, generation, actor, command, now),
            )
            result = {
                "schema_version": "yuvin.tenant_write_home.v1",
                "tenant_id": tenant,
                "shard_id": shard,
                "home_region_id": region,
                "home_generation": generation,
                "claimed_by": actor,
                "claim_command_id": command,
                "updated_at": _iso(now),
                "idempotent_replay": False,
            }
            connection.execute(
                """
                INSERT INTO tenant_write_home_commands_v1 (
                    command_id, tenant_id, fingerprint, result_json, created_at
                ) VALUES (%s, %s, %s, %s, %s)
                """,
                (command, tenant, fingerprint, Jsonb(result), now),
            )
        return result

    def assert_tenant_write_home_v1(
        self,
        *,
        tenant_id: str,
        shard_id: str,
        home_region_id: str,
        expected_home_generation: int,
    ) -> dict[str, Any]:
        tenant = str(tenant_id or "").strip()
        shard = str(shard_id or "").strip()
        region = str(home_region_id or "").strip()
        with self._transaction() as connection:
            row = connection.execute(
                """
                SELECT * FROM tenant_write_homes_v1
                 WHERE tenant_id = %s
                """,
                (tenant,),
            ).fetchone()
        if not row:
            raise ValueError("tenant write home is not claimed")
        if int(row["home_generation"]) != int(expected_home_generation):
            raise ValueError("stale tenant write home generation")
        if str(row["shard_id"]) != shard or str(row["home_region_id"]) != region:
            raise ValueError("tenant write home region mismatch")
        return {
            "schema_version": "yuvin.tenant_write_home.v1",
            "tenant_id": tenant,
            "shard_id": shard,
            "home_region_id": region,
            "home_generation": int(row["home_generation"]),
            "claimed_by": str(row["claimed_by"]),
            "claim_command_id": str(row["claim_command_id"]),
            "updated_at": _iso(row["updated_at"]),
        }

    @staticmethod
    def _reconciliation_barrier_from_row(
        row: Mapping[str, Any],
    ) -> dict[str, Any]:
        return {
            "schema_version": "yuvin.reality_reconciliation_barrier.v1",
            "barrier_id": str(row["barrier_id"]),
            "cluster_generation": int(row["cluster_generation"]),
            "tenant_id": str(row["tenant_id"]),
            "action_id": str(row["action_id"]),
            "attempt_id": str(row["attempt_id"]),
            "external_authority_domain_id": str(
                row["external_authority_domain_id"]
            ),
            "effect_id": str(row["effect_id"]),
            "prior_cluster_generation": int(row["prior_cluster_generation"]),
            "prior_dispatch_lease_epoch": int(
                row["prior_dispatch_lease_epoch"]
            ),
            "status": str(row["status"]),
            "source_observation_hash": str(row["source_observation_hash"]),
            "resolution": str(row["resolution"]),
            "opened_at": _iso(row["opened_at"]),
            "cleared_at": _iso(row["cleared_at"]) if row["cleared_at"] else "",
            "cleared_by": str(row["cleared_by"]),
        }

    def current_dispatch_snapshot_v2(
        self,
        *,
        tenant_id: str,
        action_id: str,
        attempt_id: str,
        effect_id: str,
    ) -> dict[str, Any]:
        values = tuple(
            str(value or "").strip()
            for value in (tenant_id, action_id, attempt_id, effect_id)
        )
        if any(not value for value in values):
            raise ValueError("dispatch snapshot identity is incomplete")
        tenant, action, attempt, effect = values
        with self._transaction() as connection:
            record = connection.execute(
                """
                SELECT * FROM action_records_v2
                 WHERE tenant_id = %s AND action_id = %s
                """,
                (tenant, action),
            ).fetchone()
            attempt_row = connection.execute(
                """
                SELECT * FROM connector_attempts_v2
                 WHERE tenant_id = %s AND attempt_id = %s
                """,
                (tenant, attempt),
            ).fetchone()
            ownership = connection.execute(
                """
                SELECT local.action_id, local.command_id,
                       local.ownership_epoch, local.created_at,
                       external.external_authority_domain_id
                  FROM action_effect_reservations_v2 local
                  JOIN action_external_effect_reservations_v2 external
                    ON external.tenant_id = local.tenant_id
                   AND external.action_id = local.action_id
                   AND external.effect_id = local.effect_id
                   AND external.ownership_epoch = local.ownership_epoch
                 WHERE local.tenant_id = %s AND local.effect_id = %s
                """,
                (tenant, effect),
            ).fetchone()
            cluster = connection.execute(
                """
                SELECT cluster_generation FROM action_cluster_generation_v1
                 WHERE singleton_id = 1
                """
            ).fetchone()
            barrier = (
                connection.execute(
                    """
                    SELECT * FROM reality_reconciliation_barriers_v1
                     WHERE external_authority_domain_id = %s
                       AND effect_id = %s AND status = 'OPEN'
                     ORDER BY cluster_generation DESC
                     LIMIT 1
                    """,
                    (
                        ownership["external_authority_domain_id"],
                        effect,
                    ),
                ).fetchone()
                if ownership is not None
                else None
            )
            now = self._database_now(connection)
        if record is None:
            raise ValueError("connector_worker.action_not_found")
        if attempt_row is None:
            raise ValueError("connector_worker.attempt_not_found")
        if ownership is None:
            raise ValueError("connector_worker.consequence_ownership_not_found")
        return {
            "record": self._record_from_row(record).to_dict(),
            "attempt": self._attempt_from_row(attempt_row),
            "ownership": {
                "tenant_id": tenant,
                "action_id": ownership["action_id"],
                "effect_id": effect,
                "external_authority_domain_id": ownership[
                    "external_authority_domain_id"
                ],
                "command_id": ownership["command_id"],
                "consequence_ownership_epoch": int(ownership["ownership_epoch"]),
                "created_at": _iso(ownership["created_at"]),
            },
            "cluster_generation": int(cluster["cluster_generation"]),
            "reconciliation_barrier": (
                self._reconciliation_barrier_from_row(barrier)
                if barrier is not None
                else {}
            ),
            "database_now": _iso(now),
        }

    @staticmethod
    def _obligation_from_row(row: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "tenant_id": row["tenant_id"],
            "obligation_id": row["obligation_id"],
            "action_id": row["action_id"],
            "effect_id": row["effect_id"],
            "external_authority_domain_id": row[
                "external_authority_domain_id"
            ],
            "readback_plan_id": row["readback_plan_id"],
            "status": row["status"],
            "watch_until": _iso(row["watch_until"]),
            "lease_owner_id": row["lease_owner_id"],
            "lease_id": row["lease_id"],
            "lease_epoch": int(row["lease_epoch"]),
            "process_incarnation_id": row["process_incarnation_id"],
            "lease_expires_at": (
                _iso(row["lease_expires_at"]) if row["lease_expires_at"] else ""
            ),
            "heartbeat_at": _iso(row["heartbeat_at"]) if row["heartbeat_at"] else "",
            "payload": dict(row["payload_json"] or {}),
            "created_at": _iso(row["created_at"]),
            "updated_at": _iso(row["updated_at"]),
        }

    @staticmethod
    def _compensation_from_row(row: Mapping[str, Any]) -> dict[str, Any]:
        payload = dict(row["payload_json"] or {})
        return {
            "tenant_id": row["tenant_id"],
            "compensation_key": row["compensation_key"],
            "parent_action_id": row["parent_action_id"],
            "parent_effect_id": row["parent_effect_id"],
            "claim_owner_id": row["claim_owner_id"],
            "lease_id": row["lease_id"],
            "lease_epoch": int(row["lease_epoch"]),
            "process_incarnation_id": row["process_incarnation_id"],
            "capability_mode": row["capability_mode"],
            "autonomous_capability_available": bool(
                payload.get("autonomous_capability_available")
            ),
            "child_action_id": row["child_action_id"],
            "status": row["status"],
            "lease_expires_at": (
                _iso(row["lease_expires_at"]) if row["lease_expires_at"] else ""
            ),
            "heartbeat_at": _iso(row["heartbeat_at"]) if row["heartbeat_at"] else "",
            "payload": payload,
            "created_at": _iso(row["created_at"]),
            "updated_at": _iso(row["updated_at"]),
        }

    def _lease_window(
        self,
        connection: Any,
        *,
        now: str,
        ttl_seconds: int,
    ) -> tuple[Any, Any]:
        if int(ttl_seconds) <= 0:
            raise ValueError("lease ttl must be positive")
        current_time = self._database_now(connection, now)
        expires_at = connection.execute(
            """
            SELECT %s::timestamptz + make_interval(secs => %s) AS expires_at
            """,
            (current_time, int(ttl_seconds)),
        ).fetchone()["expires_at"]
        return current_time, expires_at

    def upsert_action_obligation_v2(
        self,
        *,
        tenant_id: str,
        obligation_id: str,
        action_id: str,
        effect_id: str,
        external_authority_domain_id: str = "",
        readback_plan_id: str,
        watch_until: str,
        status: str,
        payload: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        from psycopg.types.json import Jsonb

        values = {
            "tenant_id": str(tenant_id or "").strip(),
            "obligation_id": str(obligation_id or "").strip(),
            "action_id": str(action_id or "").strip(),
            "effect_id": str(effect_id or "").strip(),
            "external_authority_domain_id": str(
                external_authority_domain_id or ""
            ).strip(),
            "readback_plan_id": str(readback_plan_id or "").strip(),
            "status": str(status or "").strip(),
        }
        if any(not values[key] for key in (
            "tenant_id",
            "obligation_id",
            "action_id",
            "effect_id",
            "readback_plan_id",
            "status",
        )):
            raise ValueError("obligation identity is incomplete")
        with self._transaction() as connection:
            self._lock_keys(
                connection,
                f"obligation:{values['tenant_id']}:{values['obligation_id']}",
            )
            row = connection.execute(
                """
                SELECT * FROM action_obligations_v2
                 WHERE tenant_id = %s AND obligation_id = %s
                 FOR UPDATE
                """,
                (values["tenant_id"], values["obligation_id"]),
            ).fetchone()
            now = self._database_now(connection)
            if row:
                existing = self._obligation_from_row(row)
                if any(
                    existing[key] != values[key]
                    for key in (
                        "action_id",
                        "effect_id",
                        "external_authority_domain_id",
                        "readback_plan_id",
                    )
                ):
                    raise ValueError("obligation identity drift")
                updated = connection.execute(
                    """
                    UPDATE action_obligations_v2
                       SET status = %s, watch_until = %s,
                           payload_json = %s, updated_at = %s
                     WHERE tenant_id = %s AND obligation_id = %s
                     RETURNING *
                    """,
                    (
                        values["status"],
                        watch_until,
                        Jsonb(dict(payload or {})),
                        now,
                        values["tenant_id"],
                        values["obligation_id"],
                    ),
                ).fetchone()
                return self._obligation_from_row(updated)
            row = connection.execute(
                """
                INSERT INTO action_obligations_v2 (
                    tenant_id, obligation_id, action_id, effect_id,
                    external_authority_domain_id, readback_plan_id, status,
                    watch_until, payload_json, created_at, updated_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING *
                """,
                (
                    values["tenant_id"],
                    values["obligation_id"],
                    values["action_id"],
                    values["effect_id"],
                    values["external_authority_domain_id"],
                    values["readback_plan_id"],
                    values["status"],
                    watch_until,
                    Jsonb(dict(payload or {})),
                    now,
                    now,
                ),
            ).fetchone()
            return self._obligation_from_row(row)

    def action_obligation_v2(
        self, tenant_id: str, obligation_id: str
    ) -> dict[str, Any] | None:
        with self._transaction() as connection:
            row = connection.execute(
                """
                SELECT * FROM action_obligations_v2
                 WHERE tenant_id = %s AND obligation_id = %s
                """,
                (str(tenant_id or "").strip(), str(obligation_id or "").strip()),
            ).fetchone()
        return self._obligation_from_row(row) if row else None

    def action_obligations_for_action_v2(
        self, tenant_id: str, action_id: str
    ) -> tuple[dict[str, Any], ...]:
        with self._transaction() as connection:
            rows = connection.execute(
                """
                SELECT * FROM action_obligations_v2
                 WHERE tenant_id = %s AND action_id = %s
                 ORDER BY created_at, obligation_id
                """,
                (
                    str(tenant_id or "").strip(),
                    str(action_id or "").strip(),
                ),
            ).fetchall()
        return tuple(self._obligation_from_row(row) for row in rows)

    def claim_action_obligation_lease_v2(
        self,
        *,
        tenant_id: str,
        obligation_id: str,
        owner_id: str,
        process_incarnation_id: str = "",
        ttl_seconds: int = 60,
        now: str = "",
    ) -> dict[str, Any]:
        tenant = str(tenant_id or "").strip()
        obligation = str(obligation_id or "").strip()
        owner = str(owner_id or "").strip()
        process = str(process_incarnation_id or "").strip() or owner
        if not owner:
            raise ValueError("owner_id is required")
        with self._transaction() as connection:
            lease_now, expires_at = self._lease_window(
                connection, now=now, ttl_seconds=ttl_seconds
            )
            row = connection.execute(
                """
                SELECT * FROM action_obligations_v2
                 WHERE tenant_id = %s AND obligation_id = %s FOR UPDATE
                """,
                (tenant, obligation),
            ).fetchone()
            if row is None:
                raise ValueError(f"unknown obligation_id: {obligation_id}")
            current = self._obligation_from_row(row)
            if row["lease_expires_at"] and row["lease_expires_at"] > lease_now:
                if (
                    current["lease_owner_id"] == owner
                    and current["process_incarnation_id"] == process
                ):
                    return current
                raise ValueError("active obligation lease")
            epoch = current["lease_epoch"] + 1
            lease_id = stable_id(
                "action_obligation_lease",
                {
                    "tenant_id": tenant,
                    "obligation_id": obligation,
                    "owner_id": owner,
                    "process_incarnation_id": process,
                    "lease_epoch": epoch,
                    "claimed_at": _iso(lease_now),
                },
                n=24,
            )
            updated = connection.execute(
                """
                UPDATE action_obligations_v2
                   SET lease_owner_id = %s, lease_id = %s, lease_epoch = %s,
                       process_incarnation_id = %s, lease_expires_at = %s,
                       heartbeat_at = %s, updated_at = %s
                 WHERE tenant_id = %s AND obligation_id = %s
                 RETURNING *
                """,
                (
                    owner,
                    lease_id,
                    epoch,
                    process,
                    expires_at,
                    lease_now,
                    lease_now,
                    tenant,
                    obligation,
                ),
            ).fetchone()
            return self._obligation_from_row(updated)

    def update_action_obligation_status_v2(
        self,
        *,
        tenant_id: str,
        obligation_id: str,
        status: str,
        observation: Mapping[str, Any] | None = None,
        expected_lease_id: str = "",
        expected_lease_epoch: int = 0,
    ) -> dict[str, Any]:
        from psycopg.types.json import Jsonb

        with self._transaction() as connection:
            row = connection.execute(
                """
                SELECT * FROM action_obligations_v2
                 WHERE tenant_id = %s AND obligation_id = %s FOR UPDATE
                """,
                (tenant_id, obligation_id),
            ).fetchone()
            if row is None:
                raise ValueError(f"unknown obligation_id: {obligation_id}")
            current = self._obligation_from_row(row)
            if expected_lease_id or int(expected_lease_epoch):
                if (
                    current["lease_id"] != str(expected_lease_id or "").strip()
                    or current["lease_epoch"] != int(expected_lease_epoch)
                ):
                    raise ValueError("stale obligation lease")
            payload = dict(current["payload"])
            if observation is not None:
                payload["observation"] = dict(observation)
            updated = connection.execute(
                """
                UPDATE action_obligations_v2
                   SET status = %s, payload_json = %s,
                       updated_at = clock_timestamp()
                 WHERE tenant_id = %s AND obligation_id = %s
                 RETURNING *
                """,
                (status, Jsonb(payload), tenant_id, obligation_id),
            ).fetchone()
            return self._obligation_from_row(updated)

    def claim_compensation_v2(
        self,
        *,
        tenant_id: str,
        compensation_key: str,
        parent_action_id: str,
        parent_effect_id: str,
        claim_owner_id: str,
        process_incarnation_id: str = "",
        capability_mode: str,
        ttl_seconds: int = 60,
        now: str = "",
        payload: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        from psycopg.types.json import Jsonb

        tenant = str(tenant_id or "").strip()
        key = str(compensation_key or "").strip()
        owner = str(claim_owner_id or "").strip()
        process = str(process_incarnation_id or "").strip() or owner
        with self._transaction() as connection:
            lease_now, expires_at = self._lease_window(
                connection, now=now, ttl_seconds=ttl_seconds
            )
            self._lock_keys(connection, f"compensation:{tenant}:{key}")
            row = connection.execute(
                """
                SELECT * FROM action_compensation_claims_v2
                 WHERE tenant_id = %s AND compensation_key = %s FOR UPDATE
                """,
                (tenant, key),
            ).fetchone()
            if row:
                current = self._compensation_from_row(row)
                if (
                    current["parent_action_id"] != parent_action_id
                    or current["parent_effect_id"] != parent_effect_id
                    or current["capability_mode"] != capability_mode
                ):
                    raise ValueError("compensation claim identity drift")
                if row["lease_expires_at"] and row["lease_expires_at"] > lease_now:
                    if (
                        current["claim_owner_id"] == owner
                        and current["process_incarnation_id"] == process
                    ):
                        return current
                    raise ValueError("active compensation lease")
                epoch = current["lease_epoch"] + 1
                lease_id = stable_id(
                    "action_compensation_lease",
                    {
                        "tenant_id": tenant,
                        "compensation_key": key,
                        "owner_id": owner,
                        "process_incarnation_id": process,
                        "lease_epoch": epoch,
                        "claimed_at": _iso(lease_now),
                    },
                    n=24,
                )
                updated = connection.execute(
                    """
                    UPDATE action_compensation_claims_v2
                       SET claim_owner_id = %s, lease_id = %s,
                           lease_epoch = %s, process_incarnation_id = %s,
                           lease_expires_at = %s, heartbeat_at = %s,
                           payload_json = %s, updated_at = %s
                     WHERE tenant_id = %s AND compensation_key = %s
                     RETURNING *
                    """,
                    (
                        owner,
                        lease_id,
                        epoch,
                        process,
                        expires_at,
                        lease_now,
                        Jsonb(dict(payload or current["payload"])),
                        lease_now,
                        tenant,
                        key,
                    ),
                ).fetchone()
                return self._compensation_from_row(updated)
            epoch = 1
            lease_id = stable_id(
                "action_compensation_lease",
                {
                    "tenant_id": tenant,
                    "compensation_key": key,
                    "owner_id": owner,
                    "process_incarnation_id": process,
                    "lease_epoch": epoch,
                    "claimed_at": _iso(lease_now),
                },
                n=24,
            )
            row = connection.execute(
                """
                INSERT INTO action_compensation_claims_v2 (
                    tenant_id, compensation_key, parent_action_id,
                    parent_effect_id, claim_owner_id, lease_id, lease_epoch,
                    process_incarnation_id, capability_mode, child_action_id,
                    status, lease_expires_at, heartbeat_at, payload_json,
                    created_at, updated_at
                ) VALUES (
                    %s, %s, %s, %s, %s, %s, %s, %s, %s, '',
                    'claimed', %s, %s, %s, %s, %s
                )
                RETURNING *
                """,
                (
                    tenant,
                    key,
                    parent_action_id,
                    parent_effect_id,
                    owner,
                    lease_id,
                    epoch,
                    process,
                    capability_mode,
                    expires_at,
                    lease_now,
                    Jsonb(dict(payload or {})),
                    lease_now,
                    lease_now,
                ),
            ).fetchone()
            return self._compensation_from_row(row)

    def compensation_claim_v2(
        self, tenant_id: str, compensation_key: str
    ) -> dict[str, Any] | None:
        with self._transaction() as connection:
            row = connection.execute(
                """
                SELECT * FROM action_compensation_claims_v2
                 WHERE tenant_id = %s AND compensation_key = %s
                """,
                (tenant_id, compensation_key),
            ).fetchone()
        return self._compensation_from_row(row) if row else None

    def compensation_claims_for_action_v2(
        self, tenant_id: str, parent_action_id: str
    ) -> tuple[dict[str, Any], ...]:
        with self._transaction() as connection:
            rows = connection.execute(
                """
                SELECT * FROM action_compensation_claims_v2
                 WHERE tenant_id = %s AND parent_action_id = %s
                 ORDER BY created_at, compensation_key
                """,
                (
                    str(tenant_id or "").strip(),
                    str(parent_action_id or "").strip(),
                ),
            ).fetchall()
        return tuple(self._compensation_from_row(row) for row in rows)

    def link_compensation_child_v2(
        self,
        *,
        tenant_id: str,
        compensation_key: str,
        parent_action_id: str,
        parent_effect_id: str,
        child_action_id: str,
        expected_lease_id: str = "",
        expected_lease_epoch: int = 0,
    ) -> dict[str, Any]:
        with self._transaction() as connection:
            row = connection.execute(
                """
                SELECT * FROM action_compensation_claims_v2
                 WHERE tenant_id = %s AND compensation_key = %s FOR UPDATE
                """,
                (tenant_id, compensation_key),
            ).fetchone()
            if row is None:
                raise ValueError("unknown compensation claim")
            current = self._compensation_from_row(row)
            if (
                current["parent_action_id"] != parent_action_id
                or current["parent_effect_id"] != parent_effect_id
            ):
                raise ValueError("compensation claim identity drift")
            if expected_lease_id or int(expected_lease_epoch):
                if (
                    current["lease_id"] != str(expected_lease_id or "").strip()
                    or current["lease_epoch"] != int(expected_lease_epoch)
                ):
                    raise ValueError("stale compensation lease")
            if current["child_action_id"] and current["child_action_id"] != child_action_id:
                raise ValueError("compensation child identity drift")
            updated = connection.execute(
                """
                UPDATE action_compensation_claims_v2
                   SET child_action_id = %s, status = 'child_linked',
                       updated_at = clock_timestamp()
                 WHERE tenant_id = %s AND compensation_key = %s
                 RETURNING *
                """,
                (child_action_id, tenant_id, compensation_key),
            ).fetchone()
            return self._compensation_from_row(updated)


__all__ = [
    "POSTGRES_ACTION_STATE_SCHEMA_VERSION",
    "PostgreSQLActionStateStore",
]
