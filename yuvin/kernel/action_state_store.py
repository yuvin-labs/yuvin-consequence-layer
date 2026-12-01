"""Isolated persistent action-state storage contract for Phase 2 tests.

The store is not wired into action execution. It exists to prove the Phase 3
transactional schema and idempotency contract against temporary databases.
"""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from collections.abc import Iterable, Mapping
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from yuvin.kernel.action_lifecycle import (
    ACTION_LIFECYCLE_SCHEMA_VERSION,
    ACTION_LIFECYCLE_V2_SCHEMA_VERSION,
    ActionIdentity,
    ActionRecord,
    ActionState,
    ActionTransition,
    ActionTransitionResult,
    ArtifactRef,
    ConnectorAttemptStatus,
    allowed_connector_attempt_transition,
    action_state_transition_receipt_payload,
    normalize_action_state,
    normalize_connector_attempt_status,
    validate_action_transition,
)
from yuvin.kernel.action_transition_service import (
    CreateActionCommand,
    CreateActionResult,
    StoredActionRecord,
    StoredActionTransition,
    TransitionActionCommand,
    TransitionActionResult,
)
from yuvin.kernel.action_proposal_intake_contracts import sha256_payload
from yuvin.kernel.stable_identity import stable_id


ACTION_STATE_STORE_SCHEMA_VERSION = "yuvin.action_state_store.v1"
ACTION_STATE_STORE_V2_SCHEMA_VERSION = "yuvin.action_state_store.v2"
ACTION_STATE_STORE_MIGRATION_COMPONENT_V2 = "action_state_store_v2"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def _json_loads(value: str | None, default: Any) -> Any:
    if not value:
        return default
    return json.loads(value)


def _parse_time(value: Any) -> datetime | None:
    text = str(value or "").strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = f"{text[:-1]}+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _lease_deadline(*, now: str = "", ttl_seconds: int = 60) -> tuple[str, str]:
    base = _parse_time(now) or datetime.now(timezone.utc)
    now_iso = base.isoformat().replace("+00:00", "Z")
    until = (base + timedelta(seconds=max(1, int(ttl_seconds or 1)))).isoformat().replace("+00:00", "Z")
    return now_iso, until


class SQLiteActionStateStore:
    """SQLite implementation of the future canonical action-state store."""

    supports_attempt_resolution_v2 = True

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
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    component TEXT PRIMARY KEY,
                    schema_version TEXT NOT NULL,
                    applied_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS action_records (
                    action_id TEXT PRIMARY KEY,
                    state TEXT NOT NULL,
                    state_version INTEGER NOT NULL CHECK (state_version >= 0),
                    actor_principal_id TEXT NOT NULL,
                    target_hash TEXT NOT NULL DEFAULT '',
                    parameters_hash TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    metadata_json TEXT NOT NULL,
                    schema_version TEXT NOT NULL,
                    UNIQUE(action_id, state_version)
                );

                CREATE TABLE IF NOT EXISTS action_transitions (
                    transition_id TEXT PRIMARY KEY,
                    action_id TEXT NOT NULL REFERENCES action_records(action_id),
                    from_state TEXT NOT NULL,
                    to_state TEXT NOT NULL,
                    state_version INTEGER NOT NULL CHECK (state_version > 0),
                    command_id TEXT NOT NULL UNIQUE,
                    actor_principal_id TEXT NOT NULL,
                    reason_code TEXT NOT NULL,
                    artifact_refs_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    schema_version TEXT NOT NULL,
                    UNIQUE(action_id, state_version)
                );

                CREATE TABLE IF NOT EXISTS action_transition_commands (
                    command_id TEXT PRIMARY KEY,
                    action_id TEXT NOT NULL,
                    transition_id TEXT NOT NULL REFERENCES action_transitions(transition_id),
                    command_fingerprint TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS action_transition_outbox (
                    outbox_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    transition_id TEXT UNIQUE REFERENCES action_transitions(transition_id),
                    action_id TEXT NOT NULL,
                    receipt_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS action_records_v2 (
                    tenant_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    identity_json TEXT NOT NULL,
                    state TEXT NOT NULL,
                    state_version INTEGER NOT NULL CHECK (state_version > 0),
                    last_transition_id TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    schema_version TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, action_id),
                    UNIQUE (tenant_id, action_id, state_version)
                );

                CREATE TABLE IF NOT EXISTS action_creation_commands_v2 (
                    tenant_id TEXT NOT NULL,
                    command_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    command_fingerprint TEXT NOT NULL,
                    event_id TEXT NOT NULL,
                    receipt_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, command_id),
                    FOREIGN KEY (tenant_id, action_id)
                        REFERENCES action_records_v2(tenant_id, action_id)
                );

                CREATE TABLE IF NOT EXISTS action_transitions_v2 (
                    tenant_id TEXT NOT NULL,
                    transition_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    from_state TEXT NOT NULL,
                    to_state TEXT NOT NULL,
                    expected_state_version INTEGER NOT NULL CHECK (expected_state_version > 0),
                    state_version INTEGER NOT NULL CHECK (state_version > 1),
                    command_id TEXT NOT NULL,
                    command_actor_principal_id TEXT NOT NULL,
                    reason_code TEXT NOT NULL,
                    evidence_refs_json TEXT NOT NULL,
                    event_id TEXT NOT NULL,
                    receipt_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    schema_version TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, transition_id),
                    UNIQUE (tenant_id, action_id, state_version),
                    UNIQUE (tenant_id, command_id),
                    FOREIGN KEY (tenant_id, action_id)
                        REFERENCES action_records_v2(tenant_id, action_id)
                );

                CREATE TABLE IF NOT EXISTS action_transition_commands_v2 (
                    tenant_id TEXT NOT NULL,
                    command_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    transition_id TEXT NOT NULL,
                    command_fingerprint TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, command_id),
                    FOREIGN KEY (tenant_id, transition_id)
                        REFERENCES action_transitions_v2(tenant_id, transition_id)
                );

                CREATE TABLE IF NOT EXISTS action_outbox_v2 (
                    outbox_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    receipt_id TEXT NOT NULL UNIQUE,
                    event_type TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    transition_id TEXT NOT NULL DEFAULT '',
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    claim_owner TEXT NOT NULL DEFAULT '',
                    claim_until TEXT NOT NULL DEFAULT '',
                    attempt_count INTEGER NOT NULL DEFAULT 0,
                    next_attempt_at TEXT NOT NULL DEFAULT '',
                    published_at TEXT NOT NULL DEFAULT '',
                    last_error_code TEXT NOT NULL DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS action_cluster_generation_v1 (
                    singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
                    cluster_generation INTEGER NOT NULL CHECK (cluster_generation > 0),
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS action_consequence_ownership_epochs_v2 (
                    ownership_epoch INTEGER PRIMARY KEY AUTOINCREMENT,
                    tenant_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    effect_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    UNIQUE (tenant_id, action_id, effect_id)
                );

                CREATE TABLE IF NOT EXISTS connector_dispatch_lease_epochs_v2 (
                    lease_epoch INTEGER PRIMARY KEY AUTOINCREMENT,
                    tenant_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    attempt_id TEXT NOT NULL,
                    cluster_generation INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    UNIQUE (tenant_id, attempt_id)
                );

                CREATE TABLE IF NOT EXISTS action_effect_reservations_v2 (
                    tenant_id TEXT NOT NULL,
                    effect_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    command_id TEXT NOT NULL,
                    ownership_epoch INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, effect_id),
                    UNIQUE (tenant_id, command_id),
                    FOREIGN KEY (tenant_id, action_id)
                        REFERENCES action_records_v2(tenant_id, action_id)
                );

                CREATE TABLE IF NOT EXISTS action_external_effect_reservations_v2 (
                    external_authority_domain_id TEXT NOT NULL,
                    effect_id TEXT NOT NULL,
                    tenant_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    ownership_epoch INTEGER NOT NULL,
                    command_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (external_authority_domain_id, effect_id),
                    UNIQUE (tenant_id, command_id)
                );

                CREATE TABLE IF NOT EXISTS action_semantic_lock_reservations_v2 (
                    tenant_id TEXT NOT NULL,
                    semantic_lock_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    command_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, semantic_lock_id),
                    UNIQUE (tenant_id, command_id),
                    FOREIGN KEY (tenant_id, action_id)
                        REFERENCES action_records_v2(tenant_id, action_id)
                );

                CREATE TABLE IF NOT EXISTS action_mandate_use_reservations_v2 (
                    tenant_id TEXT NOT NULL,
                    mandate_use_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    command_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, mandate_use_id),
                    UNIQUE (tenant_id, command_id),
                    FOREIGN KEY (tenant_id, action_id)
                        REFERENCES action_records_v2(tenant_id, action_id)
                );

                CREATE TABLE IF NOT EXISTS action_exposure_reservations_v1 (
                    tenant_id TEXT NOT NULL,
                    dimension_id TEXT NOT NULL,
                    window_start_epoch INTEGER NOT NULL,
                    window_seconds INTEGER NOT NULL CHECK (window_seconds > 0),
                    action_id TEXT NOT NULL,
                    command_id TEXT NOT NULL,
                    amount_minor INTEGER NOT NULL CHECK (amount_minor > 0),
                    limit_amount_minor INTEGER NOT NULL CHECK (limit_amount_minor > 0),
                    currency TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (
                        tenant_id, dimension_id, window_start_epoch,
                        action_id, command_id
                    ),
                    FOREIGN KEY (tenant_id, action_id)
                        REFERENCES action_records_v2(tenant_id, action_id)
                );
                CREATE INDEX IF NOT EXISTS idx_action_exposure_window_v1
                    ON action_exposure_reservations_v1 (
                        tenant_id, dimension_id, window_start_epoch, status
                    );

                CREATE TABLE IF NOT EXISTS connector_attempts_v2 (
                    tenant_id TEXT NOT NULL,
                    attempt_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    action_state_version INTEGER NOT NULL CHECK (action_state_version > 0),
                    connector_id TEXT NOT NULL,
                    operation_id TEXT NOT NULL,
                    effect_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    request_hash TEXT NOT NULL,
                    readback_plan_id TEXT NOT NULL DEFAULT '',
                    source_system TEXT NOT NULL DEFAULT '',
                    dispatch_status TEXT NOT NULL,
                    consequence_ownership_epoch INTEGER NOT NULL DEFAULT 0,
                    cluster_generation INTEGER NOT NULL DEFAULT 0,
                    dispatch_lease_epoch INTEGER NOT NULL DEFAULT 0,
                    observation_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, attempt_id),
                    UNIQUE (tenant_id, action_id, action_state_version),
                    FOREIGN KEY (tenant_id, action_id)
                        REFERENCES action_records_v2(tenant_id, action_id)
                );

                CREATE TABLE IF NOT EXISTS action_obligations_v2 (
                    tenant_id TEXT NOT NULL,
                    obligation_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    effect_id TEXT NOT NULL,
                    readback_plan_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    watch_until TEXT NOT NULL,
                    lease_owner_id TEXT NOT NULL DEFAULT '',
                    lease_id TEXT NOT NULL DEFAULT '',
                    lease_epoch INTEGER NOT NULL DEFAULT 0,
                    process_incarnation_id TEXT NOT NULL DEFAULT '',
                    lease_expires_at TEXT NOT NULL DEFAULT '',
                    heartbeat_at TEXT NOT NULL DEFAULT '',
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, obligation_id),
                    UNIQUE (tenant_id, action_id, effect_id),
                    FOREIGN KEY (tenant_id, action_id)
                        REFERENCES action_records_v2(tenant_id, action_id)
                );

                CREATE TABLE IF NOT EXISTS action_compensation_claims_v2 (
                    tenant_id TEXT NOT NULL,
                    compensation_key TEXT NOT NULL,
                    parent_action_id TEXT NOT NULL,
                    parent_effect_id TEXT NOT NULL,
                    claim_owner_id TEXT NOT NULL,
                    lease_id TEXT NOT NULL DEFAULT '',
                    lease_epoch INTEGER NOT NULL DEFAULT 0,
                    process_incarnation_id TEXT NOT NULL DEFAULT '',
                    capability_mode TEXT NOT NULL,
                    child_action_id TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL,
                    lease_expires_at TEXT NOT NULL DEFAULT '',
                    heartbeat_at TEXT NOT NULL DEFAULT '',
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, compensation_key),
                    UNIQUE (tenant_id, parent_action_id, parent_effect_id),
                    FOREIGN KEY (tenant_id, parent_action_id)
                        REFERENCES action_records_v2(tenant_id, action_id)
                );
                """
            )
            self._ensure_column(connection, "action_outbox_v2", "claim_owner", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(connection, "action_outbox_v2", "claim_until", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(connection, "action_outbox_v2", "attempt_count", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(connection, "action_outbox_v2", "next_attempt_at", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(connection, "action_outbox_v2", "published_at", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(connection, "action_outbox_v2", "last_error_code", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(connection, "connector_attempts_v2", "observation_json", "TEXT NOT NULL DEFAULT '{}'")
            self._ensure_column(connection, "connector_attempts_v2", "readback_plan_id", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(connection, "connector_attempts_v2", "source_system", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column(
                connection,
                "action_effect_reservations_v2",
                "ownership_epoch",
                "INTEGER NOT NULL DEFAULT 0",
            )
            self._ensure_column(
                connection,
                "connector_attempts_v2",
                "consequence_ownership_epoch",
                "INTEGER NOT NULL DEFAULT 0",
            )
            self._ensure_column(
                connection,
                "connector_attempts_v2",
                "cluster_generation",
                "INTEGER NOT NULL DEFAULT 0",
            )
            self._ensure_column(
                connection,
                "connector_attempts_v2",
                "dispatch_lease_epoch",
                "INTEGER NOT NULL DEFAULT 0",
            )
            connection.execute(
                """
                INSERT OR IGNORE INTO action_cluster_generation_v1 (
                    singleton_id, cluster_generation, updated_at
                ) VALUES (1, 1, ?)
                """,
                (_now_iso(),),
            )
            for table_name in (
                "action_obligations_v2",
                "action_compensation_claims_v2",
            ):
                self._ensure_column(
                    connection,
                    table_name,
                    "lease_id",
                    "TEXT NOT NULL DEFAULT ''",
                )
                self._ensure_column(
                    connection,
                    table_name,
                    "lease_epoch",
                    "INTEGER NOT NULL DEFAULT 0",
                )
                self._ensure_column(
                    connection,
                    table_name,
                    "process_incarnation_id",
                    "TEXT NOT NULL DEFAULT ''",
                )
                self._ensure_column(
                    connection,
                    table_name,
                    "heartbeat_at",
                    "TEXT NOT NULL DEFAULT ''",
                )
            connection.execute(
                """
                INSERT OR REPLACE INTO schema_migrations (component, schema_version, applied_at)
                VALUES (?, ?, ?)
                """,
                (ACTION_STATE_STORE_MIGRATION_COMPONENT_V2, ACTION_STATE_STORE_V2_SCHEMA_VERSION, _now_iso()),
            )

    def _ensure_column(
        self,
        connection: sqlite3.Connection,
        table: str,
        column: str,
        definition: str,
    ) -> None:
        rows = connection.execute(f"PRAGMA table_info({table})").fetchall()
        if any(row["name"] == column for row in rows):
            return
        connection.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")

    def schema_versions(self) -> dict[str, str]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT component, schema_version FROM schema_migrations ORDER BY component"
            ).fetchall()
        return {row["component"]: row["schema_version"] for row in rows}

    def assert_schema_ready(self) -> bool:
        versions = self.schema_versions()
        if versions.get(ACTION_STATE_STORE_MIGRATION_COMPONENT_V2) != ACTION_STATE_STORE_V2_SCHEMA_VERSION:
            raise ValueError("action state store v2 schema is not ready")
        return True

    def connection_pragmas(self) -> dict[str, Any]:
        with self._connect() as connection:
            foreign_keys = connection.execute("PRAGMA foreign_keys").fetchone()[0]
            busy_timeout = connection.execute("PRAGMA busy_timeout").fetchone()[0]
            journal_mode = connection.execute("PRAGMA journal_mode").fetchone()[0]
        return {
            "foreign_keys": int(foreign_keys),
            "busy_timeout_ms": int(busy_timeout),
            "journal_mode": str(journal_mode or "").lower(),
        }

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
        values = {
            "tenant_id": str(tenant_id or "").strip(),
            "obligation_id": str(obligation_id or "").strip(),
            "action_id": str(action_id or "").strip(),
            "effect_id": str(effect_id or "").strip(),
            "readback_plan_id": str(readback_plan_id or "").strip(),
            "watch_until": str(watch_until or "").strip(),
            "status": str(status or "pending_settlement").strip(),
            "payload": dict(payload or {}),
        }
        for field_name in (
            "tenant_id",
            "obligation_id",
            "action_id",
            "effect_id",
            "readback_plan_id",
            "watch_until",
            "status",
        ):
            if not values[field_name]:
                raise ValueError(f"{field_name} is required")
        now = _now_iso()
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if self._v2_record_row(connection, values["tenant_id"], values["action_id"]) is None:
                raise ValueError(f"unknown action_id: {values['action_id']}")
            existing_owner = connection.execute(
                """
                SELECT obligation_id FROM action_obligations_v2
                 WHERE tenant_id = ? AND action_id = ? AND effect_id = ?
                """,
                (values["tenant_id"], values["action_id"], values["effect_id"]),
            ).fetchone()
            if existing_owner is not None and existing_owner["obligation_id"] != values["obligation_id"]:
                raise ValueError("action/effect obligation already exists")
            existing = connection.execute(
                """
                SELECT * FROM action_obligations_v2
                 WHERE tenant_id = ? AND obligation_id = ?
                """,
                (values["tenant_id"], values["obligation_id"]),
            ).fetchone()
            if existing is None:
                connection.execute(
                    """
                    INSERT INTO action_obligations_v2 (
                        tenant_id, obligation_id, action_id, effect_id,
                        readback_plan_id, status, watch_until, lease_owner_id,
                        lease_expires_at, payload_json, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, '', '', ?, ?, ?)
                    """,
                    (
                        values["tenant_id"],
                        values["obligation_id"],
                        values["action_id"],
                        values["effect_id"],
                        values["readback_plan_id"],
                        values["status"],
                        values["watch_until"],
                        _canonical_json(values["payload"]),
                        now,
                        now,
                    ),
                )
            else:
                payload_json = _json_loads(existing["payload_json"], {})
                merged_payload = {**dict(payload_json or {}), **values["payload"]}
                connection.execute(
                    """
                    UPDATE action_obligations_v2
                       SET readback_plan_id = ?,
                           status = ?,
                           watch_until = ?,
                           payload_json = ?,
                           updated_at = ?
                     WHERE tenant_id = ? AND obligation_id = ?
                    """,
                    (
                        values["readback_plan_id"],
                        values["status"],
                        values["watch_until"],
                        _canonical_json(merged_payload),
                        now,
                        values["tenant_id"],
                        values["obligation_id"],
                    ),
                )
            row = connection.execute(
                "SELECT * FROM action_obligations_v2 WHERE tenant_id = ? AND obligation_id = ?",
                (values["tenant_id"], values["obligation_id"]),
            ).fetchone()
        return self._action_obligation_from_row(row)

    def action_obligation_v2(self, tenant_id: str, obligation_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM action_obligations_v2 WHERE tenant_id = ? AND obligation_id = ?",
                (str(tenant_id or "").strip(), str(obligation_id or "").strip()),
            ).fetchone()
        return self._action_obligation_from_row(row) if row is not None else None

    def action_obligations_for_action_v2(
        self,
        tenant_id: str,
        action_id: str,
    ) -> tuple[dict[str, Any], ...]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT * FROM action_obligations_v2
                 WHERE tenant_id = ? AND action_id = ?
                 ORDER BY created_at, obligation_id
                """,
                (
                    str(tenant_id or "").strip(),
                    str(action_id or "").strip(),
                ),
            ).fetchall()
        return tuple(self._action_obligation_from_row(row) for row in rows)

    def claim_action_obligation_lease_v2(
        self,
        *,
        tenant_id: str,
        obligation_id: str,
        owner_id: str,
        process_incarnation_id: str = "",
        ttl_seconds: int = 60,
        now: str = "",
    ) -> dict[str, Any] | None:
        normalized_tenant = str(tenant_id or "").strip()
        normalized_obligation = str(obligation_id or "").strip()
        normalized_owner = str(owner_id or "").strip()
        normalized_process = (
            str(process_incarnation_id or "").strip() or normalized_owner
        )
        if not normalized_tenant:
            raise ValueError("tenant_id is required")
        if not normalized_obligation:
            raise ValueError("obligation_id is required")
        if not normalized_owner:
            raise ValueError("owner_id is required")
        now_iso, lease_until = _lease_deadline(now=now, ttl_seconds=ttl_seconds)
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM action_obligations_v2 WHERE tenant_id = ? AND obligation_id = ?",
                (normalized_tenant, normalized_obligation),
            ).fetchone()
            if row is None:
                raise ValueError(f"unknown obligation_id: {obligation_id}")
            if str(row["status"] or "").lower() in {"settled", "compensated", "closed", "failed", "cancelled"}:
                return None
            current_owner = str(row["lease_owner_id"] or "")
            current_process = str(row["process_incarnation_id"] or "")
            current_until = _parse_time(row["lease_expires_at"])
            current_now = _parse_time(now_iso) or datetime.now(timezone.utc)
            same_owner = (
                current_owner == normalized_owner
                and current_process == normalized_process
            )
            if same_owner and current_until and current_until > current_now:
                return self._action_obligation_from_row(row)
            if current_owner and current_until and current_until > current_now:
                return None
            next_epoch = int(row["lease_epoch"] or 0) + 1
            lease_id = stable_id(
                "action_obligation_lease",
                {
                    "tenant_id": normalized_tenant,
                    "obligation_id": normalized_obligation,
                    "owner_id": normalized_owner,
                    "process_incarnation_id": normalized_process,
                    "lease_epoch": next_epoch,
                    "claimed_at": now_iso,
                },
                n=24,
            )
            connection.execute(
                """
                UPDATE action_obligations_v2
                   SET lease_owner_id = ?,
                       lease_id = ?,
                       lease_epoch = ?,
                       process_incarnation_id = ?,
                       lease_expires_at = ?,
                       heartbeat_at = ?,
                       updated_at = ?
                 WHERE tenant_id = ? AND obligation_id = ?
                """,
                (
                    normalized_owner,
                    lease_id,
                    next_epoch,
                    normalized_process,
                    lease_until,
                    now_iso,
                    now_iso,
                    normalized_tenant,
                    normalized_obligation,
                ),
            )
            updated = connection.execute(
                "SELECT * FROM action_obligations_v2 WHERE tenant_id = ? AND obligation_id = ?",
                (normalized_tenant, normalized_obligation),
            ).fetchone()
        return self._action_obligation_from_row(updated)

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
        normalized_tenant = str(tenant_id or "").strip()
        normalized_obligation = str(obligation_id or "").strip()
        normalized_status = str(status or "").strip()
        if not normalized_tenant:
            raise ValueError("tenant_id is required")
        if not normalized_obligation:
            raise ValueError("obligation_id is required")
        if not normalized_status:
            raise ValueError("status is required")
        now = _now_iso()
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM action_obligations_v2 WHERE tenant_id = ? AND obligation_id = ?",
                (normalized_tenant, normalized_obligation),
            ).fetchone()
            if row is None:
                raise ValueError(f"unknown obligation_id: {obligation_id}")
            if str(expected_lease_id or "").strip() or int(expected_lease_epoch):
                if (
                    row["lease_id"] != str(expected_lease_id or "").strip()
                    or int(row["lease_epoch"] or 0) != int(expected_lease_epoch)
                ):
                    raise ValueError("stale obligation lease")
            payload = _json_loads(row["payload_json"], {})
            payload["last_observation"] = dict(observation or {})
            connection.execute(
                """
                UPDATE action_obligations_v2
                   SET status = ?, payload_json = ?, updated_at = ?
                 WHERE tenant_id = ? AND obligation_id = ?
                """,
                (
                    normalized_status,
                    _canonical_json(payload),
                    now,
                    normalized_tenant,
                    normalized_obligation,
                ),
            )
            updated = connection.execute(
                "SELECT * FROM action_obligations_v2 WHERE tenant_id = ? AND obligation_id = ?",
                (normalized_tenant, normalized_obligation),
            ).fetchone()
        return self._action_obligation_from_row(updated)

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
        values = {
            "tenant_id": str(tenant_id or "").strip(),
            "compensation_key": str(compensation_key or "").strip(),
            "parent_action_id": str(parent_action_id or "").strip(),
            "parent_effect_id": str(parent_effect_id or "").strip(),
            "claim_owner_id": str(claim_owner_id or "").strip(),
            "process_incarnation_id": (
                str(process_incarnation_id or "").strip()
                or str(claim_owner_id or "").strip()
            ),
            "capability_mode": str(capability_mode or "").strip(),
            "payload": dict(payload or {}),
        }
        for field_name in (
            "tenant_id",
            "compensation_key",
            "parent_action_id",
            "parent_effect_id",
            "claim_owner_id",
            "capability_mode",
        ):
            if not values[field_name]:
                raise ValueError(f"{field_name} is required")
        now_iso, lease_until = _lease_deadline(now=now, ttl_seconds=ttl_seconds)
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if self._v2_record_row(connection, values["tenant_id"], values["parent_action_id"]) is None:
                raise ValueError(f"unknown action_id: {values['parent_action_id']}")
            key_row = connection.execute(
                """
                SELECT * FROM action_compensation_claims_v2
                 WHERE tenant_id = ? AND compensation_key = ?
                """,
                (values["tenant_id"], values["compensation_key"]),
            ).fetchone()
            if key_row is not None:
                if (
                    key_row["parent_action_id"] != values["parent_action_id"]
                    or key_row["parent_effect_id"] != values["parent_effect_id"]
                    or key_row["capability_mode"] != values["capability_mode"]
                ):
                    raise ValueError("compensation key already owned by a different claim")
                current_now = _parse_time(now_iso) or datetime.now(timezone.utc)
                current_until = _parse_time(key_row["lease_expires_at"])
                same_owner = (
                    key_row["claim_owner_id"] == values["claim_owner_id"]
                    and key_row["process_incarnation_id"]
                    == values["process_incarnation_id"]
                )
                if same_owner and current_until and current_until > current_now:
                    return {
                        **self._compensation_claim_from_row(key_row),
                        "idempotent_replay": True,
                    }
                if current_until and current_until > current_now:
                    raise ValueError("active compensation lease")
                next_epoch = int(key_row["lease_epoch"] or 0) + 1
                lease_id = stable_id(
                    "action_compensation_lease",
                    {
                        "tenant_id": values["tenant_id"],
                        "compensation_key": values["compensation_key"],
                        "claim_owner_id": values["claim_owner_id"],
                        "process_incarnation_id": values[
                            "process_incarnation_id"
                        ],
                        "lease_epoch": next_epoch,
                        "claimed_at": now_iso,
                    },
                    n=24,
                )
                connection.execute(
                    """
                    UPDATE action_compensation_claims_v2
                       SET claim_owner_id = ?, lease_id = ?, lease_epoch = ?,
                           process_incarnation_id = ?, lease_expires_at = ?,
                           heartbeat_at = ?, updated_at = ?
                     WHERE tenant_id = ? AND compensation_key = ?
                    """,
                    (
                        values["claim_owner_id"],
                        lease_id,
                        next_epoch,
                        values["process_incarnation_id"],
                        lease_until,
                        now_iso,
                        now_iso,
                        values["tenant_id"],
                        values["compensation_key"],
                    ),
                )
                taken_over = connection.execute(
                    """
                    SELECT * FROM action_compensation_claims_v2
                     WHERE tenant_id = ? AND compensation_key = ?
                    """,
                    (values["tenant_id"], values["compensation_key"]),
                ).fetchone()
                return {
                    **self._compensation_claim_from_row(taken_over),
                    "idempotent_replay": False,
                    "lease_takeover": True,
                }

            existing_parent = connection.execute(
                """
                SELECT * FROM action_compensation_claims_v2
                 WHERE tenant_id = ? AND parent_action_id = ? AND parent_effect_id = ?
                """,
                (values["tenant_id"], values["parent_action_id"], values["parent_effect_id"]),
            ).fetchone()
            if existing_parent is not None:
                raise ValueError("compensation already claimed for parent effect")

            payload = {
                **values["payload"],
                "autonomous_capability_available": values["capability_mode"] == "adapter",
            }
            lease_id = stable_id(
                "action_compensation_lease",
                {
                    "tenant_id": values["tenant_id"],
                    "compensation_key": values["compensation_key"],
                    "claim_owner_id": values["claim_owner_id"],
                    "process_incarnation_id": values["process_incarnation_id"],
                    "lease_epoch": 1,
                    "claimed_at": now_iso,
                },
                n=24,
            )
            connection.execute(
                """
                INSERT INTO action_compensation_claims_v2 (
                    tenant_id, compensation_key, parent_action_id, parent_effect_id,
                    claim_owner_id, lease_id, lease_epoch,
                    process_incarnation_id, capability_mode, child_action_id,
                    status, lease_expires_at, heartbeat_at, payload_json,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, '', 'claimed', ?, ?, ?, ?, ?)
                """,
                (
                    values["tenant_id"],
                    values["compensation_key"],
                    values["parent_action_id"],
                    values["parent_effect_id"],
                    values["claim_owner_id"],
                    lease_id,
                    values["process_incarnation_id"],
                    values["capability_mode"],
                    lease_until,
                    now_iso,
                    _canonical_json(payload),
                    now_iso,
                    now_iso,
                ),
            )
            row = connection.execute(
                """
                SELECT * FROM action_compensation_claims_v2
                 WHERE tenant_id = ? AND compensation_key = ?
                """,
                (values["tenant_id"], values["compensation_key"]),
            ).fetchone()
        return {**self._compensation_claim_from_row(row), "idempotent_replay": False}

    def compensation_claim_v2(self, tenant_id: str, compensation_key: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT * FROM action_compensation_claims_v2
                 WHERE tenant_id = ? AND compensation_key = ?
                """,
                (str(tenant_id or "").strip(), str(compensation_key or "").strip()),
            ).fetchone()
        return self._compensation_claim_from_row(row) if row is not None else None

    def compensation_claims_for_action_v2(
        self,
        tenant_id: str,
        action_id: str,
    ) -> tuple[dict[str, Any], ...]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT * FROM action_compensation_claims_v2
                 WHERE tenant_id = ? AND parent_action_id = ?
                 ORDER BY created_at, compensation_key
                """,
                (
                    str(tenant_id or "").strip(),
                    str(action_id or "").strip(),
                ),
            ).fetchall()
        return tuple(self._compensation_claim_from_row(row) for row in rows)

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
        normalized_tenant = str(tenant_id or "").strip()
        normalized_key = str(compensation_key or "").strip()
        normalized_parent = str(parent_action_id or "").strip()
        normalized_effect = str(parent_effect_id or "").strip()
        normalized_child = str(child_action_id or "").strip()
        for field_name, value in (
            ("tenant_id", normalized_tenant),
            ("compensation_key", normalized_key),
            ("parent_action_id", normalized_parent),
            ("parent_effect_id", normalized_effect),
            ("child_action_id", normalized_child),
        ):
            if not value:
                raise ValueError(f"{field_name} is required")
        now = _now_iso()
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if self._v2_record_row(connection, normalized_tenant, normalized_child) is None:
                raise ValueError(f"unknown child action_id: {normalized_child}")
            row = connection.execute(
                """
                SELECT * FROM action_compensation_claims_v2
                 WHERE tenant_id = ? AND compensation_key = ?
                """,
                (normalized_tenant, normalized_key),
            ).fetchone()
            if row is None:
                raise ValueError(f"unknown compensation_key: {normalized_key}")
            if row["parent_action_id"] != normalized_parent or row["parent_effect_id"] != normalized_effect:
                raise ValueError("compensation claim is not bound to parent action/effect")
            if str(expected_lease_id or "").strip() or int(expected_lease_epoch):
                if (
                    row["lease_id"] != str(expected_lease_id or "").strip()
                    or int(row["lease_epoch"] or 0) != int(expected_lease_epoch)
                ):
                    raise ValueError("stale compensation lease")
            existing_child = str(row["child_action_id"] or "")
            if existing_child and existing_child != normalized_child:
                raise ValueError("compensation claim is linked to a different child action")
            if existing_child == normalized_child:
                return {**self._compensation_claim_from_row(row), "idempotent_replay": True}
            connection.execute(
                """
                UPDATE action_compensation_claims_v2
                   SET child_action_id = ?,
                       status = 'child_created',
                       updated_at = ?
                 WHERE tenant_id = ? AND compensation_key = ?
                """,
                (normalized_child, now, normalized_tenant, normalized_key),
            )
            updated = connection.execute(
                """
                SELECT * FROM action_compensation_claims_v2
                 WHERE tenant_id = ? AND compensation_key = ?
                """,
                (normalized_tenant, normalized_key),
            ).fetchone()
        return {**self._compensation_claim_from_row(updated), "idempotent_replay": False}

    def reconstruct_action_from_history_v2(self, tenant_id: str, action_id: str) -> StoredActionRecord:
        normalized_tenant = str(tenant_id or "").strip()
        normalized_action = str(action_id or "").strip()
        with self._connect() as connection:
            record_row = self._v2_record_row(connection, normalized_tenant, normalized_action)
            if record_row is None:
                raise ValueError(f"unknown action_id: {action_id}")
            base = self._record_v2_from_row(record_row)
            rows = connection.execute(
                """
                SELECT * FROM action_transitions_v2
                 WHERE tenant_id = ? AND action_id = ?
                 ORDER BY state_version
                """,
                (normalized_tenant, normalized_action),
            ).fetchall()
        expected_version = 1
        state = ActionState.PROPOSED
        last_transition_id = ""
        updated_at = base.created_at
        for row in rows:
            transition = self._transition_v2_from_row(row)
            if transition.expected_state_version != expected_version:
                raise ValueError("transition history is not contiguous")
            if transition.from_state != state:
                raise ValueError("transition history does not reconstruct current state")
            expected_version = transition.state_version
            state = transition.to_state
            last_transition_id = transition.transition_id
            updated_at = transition.created_at
        reconstructed = StoredActionRecord(
            identity=base.identity,
            state=state,
            state_version=expected_version,
            last_transition_id=last_transition_id,
            created_at=base.created_at,
            updated_at=updated_at,
            schema_version=ACTION_LIFECYCLE_V2_SCHEMA_VERSION,
        )
        current = self.get_action_v2(normalized_tenant, normalized_action)
        if current is None or (
            current.state != reconstructed.state
            or current.state_version != reconstructed.state_version
            or current.last_transition_id != reconstructed.last_transition_id
        ):
            raise ValueError("transition history does not reconstruct current record")
        return reconstructed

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
        normalized_tenant = str(tenant_id or "").strip()
        normalized_action = str(action_id or "").strip()
        normalized_command = str(command_id or "").strip()
        normalized_effect = str(effect_id or "").strip()
        normalized_external_domain = str(
            external_authority_domain_id or f"tenant:{normalized_tenant}"
        ).strip()
        normalized_lock = str(semantic_lock_id or "").strip()
        normalized_mandate = str(mandate_use_id or "").strip()
        if not normalized_tenant:
            raise ValueError("tenant_id is required")
        if not normalized_action:
            raise ValueError("action_id is required")
        if not normalized_command:
            raise ValueError("command_id is required")
        if not normalized_effect:
            raise ValueError("effect_id is required")
        if not normalized_external_domain:
            raise ValueError("external_authority_domain_id is required")
        now = _now_iso()
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if self._v2_record_row(connection, normalized_tenant, normalized_action) is None:
                raise ValueError(f"unknown action_id: {action_id}")
            existing_effect = connection.execute(
                "SELECT * FROM action_effect_reservations_v2 WHERE tenant_id = ? AND effect_id = ?",
                (normalized_tenant, normalized_effect),
            ).fetchone()
            if existing_effect is not None:
                if (
                    existing_effect["action_id"] == normalized_action
                    and existing_effect["command_id"] == normalized_command
                ):
                    return {
                        "tenant_id": normalized_tenant,
                        "action_id": normalized_action,
                        "command_id": normalized_command,
                        "effect_id": normalized_effect,
                        "semantic_lock_id": normalized_lock,
                        "mandate_use_id": normalized_mandate,
                        "idempotent_replay": True,
                    }
                raise ValueError(f"duplicate effect reservation: {normalized_effect}")
            if normalized_lock:
                existing_lock = connection.execute(
                    """
                    SELECT * FROM action_semantic_lock_reservations_v2
                     WHERE tenant_id = ? AND semantic_lock_id = ?
                    """,
                    (normalized_tenant, normalized_lock),
                ).fetchone()
                if existing_lock is not None and (
                    existing_lock["action_id"] != normalized_action
                    or existing_lock["command_id"] != normalized_command
                ):
                    raise ValueError(f"duplicate semantic lock reservation: {normalized_lock}")
            if normalized_mandate:
                existing_mandate = connection.execute(
                    """
                    SELECT * FROM action_mandate_use_reservations_v2
                     WHERE tenant_id = ? AND mandate_use_id = ?
                    """,
                    (normalized_tenant, normalized_mandate),
                ).fetchone()
                if existing_mandate is not None and (
                    existing_mandate["action_id"] != normalized_action
                    or existing_mandate["command_id"] != normalized_command
                ):
                    raise ValueError(f"duplicate mandate use reservation: {normalized_mandate}")
            ownership_cursor = connection.execute(
                """
                INSERT INTO action_consequence_ownership_epochs_v2 (
                    tenant_id, action_id, effect_id, created_at
                ) VALUES (?, ?, ?, ?)
                """,
                (
                    normalized_tenant,
                    normalized_action,
                    normalized_effect,
                    now,
                ),
            )
            ownership_epoch = int(ownership_cursor.lastrowid)
            connection.execute(
                """
                INSERT INTO action_external_effect_reservations_v2 (
                    external_authority_domain_id, effect_id, tenant_id,
                    action_id, ownership_epoch, command_id, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    normalized_external_domain,
                    normalized_effect,
                    normalized_tenant,
                    normalized_action,
                    ownership_epoch,
                    normalized_command,
                    now,
                ),
            )
            connection.execute(
                """
                INSERT INTO action_effect_reservations_v2 (
                    tenant_id, effect_id, action_id, command_id,
                    ownership_epoch, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    normalized_tenant,
                    normalized_effect,
                    normalized_action,
                    normalized_command,
                    ownership_epoch,
                    now,
                ),
            )
            if normalized_lock:
                connection.execute(
                    """
                    INSERT INTO action_semantic_lock_reservations_v2 (
                        tenant_id, semantic_lock_id, action_id, command_id, created_at
                    ) VALUES (?, ?, ?, ?, ?)
                    """,
                    (normalized_tenant, normalized_lock, normalized_action, normalized_command, now),
                )
            if normalized_mandate:
                connection.execute(
                    """
                    INSERT INTO action_mandate_use_reservations_v2 (
                        tenant_id, mandate_use_id, action_id, command_id, created_at
                    ) VALUES (?, ?, ?, ?, ?)
                    """,
                    (normalized_tenant, normalized_mandate, normalized_action, normalized_command, now),
                )
            return {
                "tenant_id": normalized_tenant,
                "action_id": normalized_action,
                "command_id": normalized_command,
                "effect_id": normalized_effect,
                "external_authority_domain_id": normalized_external_domain,
                "ownership_epoch": ownership_epoch,
                "semantic_lock_id": normalized_lock,
                "mandate_use_id": normalized_mandate,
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
        normalized_effect = str(effect_id or "").strip()
        normalized_external_domain = str(
            external_authority_domain_id or ""
        ).strip()
        normalized_lock = str(semantic_lock_id or "").strip()
        normalized_mandate = str(mandate_use_id or "").strip()
        normalized_exposures = tuple(
            {
                "dimension_id": str(item.get("dimension_id") or "").strip().lower(),
                "amount_minor": int(item.get("amount_minor") or 0),
                "limit_amount_minor": int(item.get("limit_amount_minor") or 0),
                "currency": str(item.get("currency") or "").strip().lower(),
                "window_seconds": int(item.get("window_seconds") or 0),
            }
            for item in exposure_requirements or ()
        )
        if not normalized_effect:
            raise ValueError("effect_id is required")
        if not normalized_external_domain:
            raise ValueError("external_authority_domain_id is required")
        if any(
            not item["dimension_id"]
            or not item["currency"]
            or item["amount_minor"] <= 0
            or item["limit_amount_minor"] <= 0
            or item["window_seconds"] <= 0
            for item in normalized_exposures
        ):
            raise ValueError("exposure reservation requirement is invalid")
        now = _now_iso()
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if self._v2_creation_command_row(connection, command.tenant_id, command.command_id) is not None:
                raise ValueError(f"conflicting command_id reuse: {command.command_id}")
            command_row = self._v2_transition_command_row(connection, command.tenant_id, command.command_id)
            if command_row is not None:
                if command_row["command_fingerprint"] != command_fingerprint:
                    raise ValueError(f"conflicting command_id reuse: {command.command_id}")
                transition_row = self._v2_transition_row(
                    connection,
                    command.tenant_id,
                    command_row["transition_id"],
                )
                record_row = self._v2_record_row(connection, command.tenant_id, command_row["action_id"])
                return TransitionActionResult(
                    record=self._record_v2_from_transition_result(record_row, transition_row),
                    transition=self._transition_v2_from_row(transition_row),
                    event_id=transition_row["event_id"],
                    receipt_id=transition_row["receipt_id"],
                    idempotent_replay=True,
                )

            record_row = self._v2_record_row(connection, command.tenant_id, command.action_id)
            if record_row is None:
                raise ValueError(f"unknown action_id: {command.action_id}")
            record = self._record_v2_from_row(record_row)
            if record.state != command.expected_state:
                raise ValueError(
                    f"stale action state: expected {command.expected_state.value}, got {record.state.value}"
                )
            if record.state_version != command.expected_state_version:
                raise ValueError(
                    "stale action state_version: "
                    f"expected {command.expected_state_version}, got {record.state_version}"
                )

            self._persist_transition_artifact_materializations_on_connection(
                connection,
                command=command,
                artifact_materializations=artifact_materializations,
                artifact_registry=artifact_registry,
            )

            database_epoch = int(
                connection.execute("SELECT unixepoch('now')").fetchone()[0]
            )
            for exposure in sorted(
                normalized_exposures,
                key=lambda item: (item["dimension_id"], item["currency"]),
            ):
                window_start = (
                    database_epoch // exposure["window_seconds"]
                ) * exposure["window_seconds"]
                row = connection.execute(
                    """
                    SELECT COALESCE(SUM(amount_minor), 0) AS current_amount
                      FROM action_exposure_reservations_v1
                     WHERE tenant_id = ? AND dimension_id = ?
                       AND window_start_epoch = ?
                       AND currency = ?
                       AND status IN ('reserved', 'committed', 'uncertain')
                    """,
                    (
                        command.tenant_id,
                        exposure["dimension_id"],
                        window_start,
                        exposure["currency"],
                    ),
                ).fetchone()
                current_amount = int(row["current_amount"])
                if current_amount + exposure["amount_minor"] > exposure["limit_amount_minor"]:
                    raise ValueError(
                        "exposure limit exceeded: " + exposure["dimension_id"]
                    )
                exposure["window_start_epoch"] = window_start

            existing_effect = connection.execute(
                "SELECT * FROM action_effect_reservations_v2 WHERE tenant_id = ? AND effect_id = ?",
                (command.tenant_id, normalized_effect),
            ).fetchone()
            if existing_effect is not None:
                raise ValueError(f"duplicate effect reservation: {normalized_effect}")

            try:
                ownership_cursor = connection.execute(
                    """
                    INSERT INTO action_consequence_ownership_epochs_v2 (
                        tenant_id, action_id, effect_id, created_at
                    ) VALUES (?, ?, ?, ?)
                    """,
                    (
                        command.tenant_id,
                        command.action_id,
                        normalized_effect,
                        now,
                    ),
                )
                ownership_epoch = int(ownership_cursor.lastrowid)
                connection.execute(
                    """
                    INSERT INTO action_external_effect_reservations_v2 (
                        external_authority_domain_id, effect_id, tenant_id,
                        action_id, ownership_epoch, command_id, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        normalized_external_domain,
                        normalized_effect,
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
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        command.tenant_id,
                        normalized_effect,
                        command.action_id,
                        command.command_id,
                        ownership_epoch,
                        now,
                    ),
                )
                if normalized_lock:
                    connection.execute(
                        """
                        INSERT INTO action_semantic_lock_reservations_v2 (
                            tenant_id, semantic_lock_id, action_id, command_id, created_at
                        ) VALUES (?, ?, ?, ?, ?)
                        """,
                        (command.tenant_id, normalized_lock, command.action_id, command.command_id, now),
                    )
                if normalized_mandate:
                    connection.execute(
                        """
                        INSERT INTO action_mandate_use_reservations_v2 (
                            tenant_id, mandate_use_id, action_id, command_id, created_at
                        ) VALUES (?, ?, ?, ?, ?)
                        """,
                        (command.tenant_id, normalized_mandate, command.action_id, command.command_id, now),
                    )
                for exposure in normalized_exposures:
                    connection.execute(
                        """
                        INSERT INTO action_exposure_reservations_v1 (
                            tenant_id, dimension_id, window_start_epoch,
                            window_seconds, action_id, command_id, amount_minor,
                            limit_amount_minor, currency, status, created_at,
                            updated_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'reserved', ?, ?)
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
            except sqlite3.IntegrityError as exc:
                message = str(exc).lower()
                if "action_semantic_lock_reservations" in message:
                    raise ValueError(f"duplicate semantic lock reservation: {normalized_lock}") from exc
                if "action_mandate_use_reservations" in message:
                    raise ValueError(f"duplicate mandate use reservation: {normalized_mandate}") from exc
                if (
                    "action_effect_reservations" in message
                    or "action_external_effect_reservations" in message
                ):
                    raise ValueError(f"duplicate effect reservation: {normalized_effect}") from exc
                raise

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
                created_at=now,
            )
            cursor = connection.execute(
                """
                UPDATE action_records_v2
                   SET state = ?,
                       state_version = ?,
                       last_transition_id = ?,
                       updated_at = ?
                 WHERE tenant_id = ? AND action_id = ? AND state_version = ?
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
            )
            if cursor.rowcount != 1:
                raise ValueError("action transition update was not applied")
            connection.execute(
                """
                INSERT INTO action_transitions_v2 (
                    tenant_id, transition_id, action_id, from_state, to_state,
                    expected_state_version, state_version, command_id,
                    command_actor_principal_id, reason_code, evidence_refs_json,
                    event_id, receipt_id, created_at, schema_version
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    _canonical_json([ref.to_dict() for ref in transition.evidence_refs]),
                    event_id,
                    receipt_id,
                    transition.created_at,
                    transition.schema_version,
                ),
            )
            connection.execute(
                """
                INSERT INTO action_transition_commands_v2 (
                    tenant_id, command_id, action_id, transition_id, command_fingerprint
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    command.tenant_id,
                    command.command_id,
                    command.action_id,
                    transition.transition_id,
                    command_fingerprint,
                ),
            )
            updated = StoredActionRecord(
                identity=record.identity,
                state=command.to_state,
                state_version=next_version,
                last_transition_id=transition_id,
                created_at=record.created_at,
                updated_at=now,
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
                    "effect_id": normalized_effect,
                    "external_authority_domain_id": (
                        normalized_external_domain
                    ),
                    "semantic_lock_id": normalized_lock,
                    "mandate_use_id": normalized_mandate,
                    "exposure_requirements": list(normalized_exposures),
                    "command_id": command.command_id,
                    "consequence_ownership_epoch": ownership_epoch,
                },
            }
            connection.execute(
                """
                INSERT INTO action_outbox_v2 (
                    event_id, receipt_id, event_type, tenant_id, action_id,
                    transition_id, payload_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    receipt_id,
                    "action_state_transition",
                    command.tenant_id,
                    command.action_id,
                    transition_id,
                    _canonical_json(payload),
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
        payload = {
            "tenant_id": str(attempt_payload.get("tenant_id") or command.tenant_id or "").strip(),
            "action_id": str(attempt_payload.get("action_id") or command.action_id or "").strip(),
            "action_state_version": int(
                attempt_payload.get("action_state_version") or command.expected_state_version + 1
            ),
            "attempt_id": str(attempt_payload.get("attempt_id") or "").strip(),
            "connector_id": str(attempt_payload.get("connector_id") or "").strip(),
            "operation_id": str(attempt_payload.get("operation_id") or "").strip(),
            "effect_id": str(attempt_payload.get("effect_id") or "").strip(),
            "idempotency_key": str(attempt_payload.get("idempotency_key") or "").strip(),
            "request_hash": str(attempt_payload.get("request_hash") or "").strip(),
            "readback_plan_id": str(
                attempt_payload.get("readback_plan_id")
                or f"readback-plan:{str(attempt_payload.get('attempt_id') or '').strip()}"
            ).strip(),
            "source_system": str(attempt_payload.get("source_system") or "execution_membrane").strip(),
            "dispatch_status": normalize_connector_attempt_status(
                attempt_payload.get("dispatch_status") or ConnectorAttemptStatus.PREPARED
            ).value,
        }
        if payload["tenant_id"] != command.tenant_id or payload["action_id"] != command.action_id:
            raise ValueError("connector attempt identity does not match transition")
        if payload["dispatch_status"] != ConnectorAttemptStatus.PREPARED.value:
            raise ValueError("execution attempt must be prepared first")
        for field_name, value in payload.items():
            if field_name == "action_state_version":
                if int(value) < 1:
                    raise ValueError("action_state_version must be positive")
                continue
            if not value:
                raise ValueError(f"{field_name} is required")

        now = _now_iso()
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if self._v2_creation_command_row(connection, command.tenant_id, command.command_id) is not None:
                raise ValueError(f"conflicting command_id reuse: {command.command_id}")
            command_row = self._v2_transition_command_row(connection, command.tenant_id, command.command_id)
            if command_row is not None:
                if command_row["command_fingerprint"] != command_fingerprint:
                    raise ValueError(f"conflicting command_id reuse: {command.command_id}")
                transition_row = self._v2_transition_row(
                    connection,
                    command.tenant_id,
                    command_row["transition_id"],
                )
                record_row = self._v2_record_row(connection, command.tenant_id, command_row["action_id"])
                attempt_row = self._connector_attempt_row(connection, command.tenant_id, payload["attempt_id"])
                if attempt_row is None:
                    raise ValueError(f"missing connector attempt for replay: {payload['attempt_id']}")
                return {
                    "transition_result": TransitionActionResult(
                        record=self._record_v2_from_transition_result(record_row, transition_row),
                        transition=self._transition_v2_from_row(transition_row),
                        event_id=transition_row["event_id"],
                        receipt_id=transition_row["receipt_id"],
                        idempotent_replay=True,
                    ),
                    "attempt": self._connector_attempt_from_row(attempt_row),
                    "idempotent_replay": True,
                }

            record_row = self._v2_record_row(connection, command.tenant_id, command.action_id)
            if record_row is None:
                raise ValueError(f"unknown action_id: {command.action_id}")
            record = self._record_v2_from_row(record_row)
            if record.state != command.expected_state:
                raise ValueError(
                    f"stale action state: expected {command.expected_state.value}, got {record.state.value}"
                )
            if record.state_version != command.expected_state_version:
                raise ValueError(
                    "stale action state_version: "
                    f"expected {command.expected_state_version}, got {record.state_version}"
                )
            self._persist_transition_artifact_materializations_on_connection(
                connection,
                command=command,
                artifact_materializations=artifact_materializations,
                artifact_registry=artifact_registry,
            )
            ownership_row = connection.execute(
                """
                SELECT action_id, ownership_epoch
                  FROM action_effect_reservations_v2
                 WHERE tenant_id = ? AND effect_id = ?
                """,
                (command.tenant_id, payload["effect_id"]),
            ).fetchone()
            if (
                ownership_row is None
                or str(ownership_row["action_id"]) != command.action_id
                or int(ownership_row["ownership_epoch"] or 0) < 1
            ):
                raise ValueError(
                    "current consequence ownership is required before execution"
                )
            cluster_row = connection.execute(
                """
                SELECT cluster_generation
                  FROM action_cluster_generation_v1
                 WHERE singleton_id = 1
                """
            ).fetchone()
            cluster_generation = int(cluster_row["cluster_generation"] or 0)
            if cluster_generation < 1:
                raise ValueError("current cluster generation is invalid")
            payload["consequence_ownership_epoch"] = int(
                ownership_row["ownership_epoch"]
            )
            payload["cluster_generation"] = cluster_generation
            payload["dispatch_lease_epoch"] = 0

            next_version = record.state_version + 1
            if payload["action_state_version"] != next_version:
                raise ValueError("connector attempt version must match executing state_version")
            existing_attempt = self._connector_attempt_row(connection, command.tenant_id, payload["attempt_id"])
            if existing_attempt is not None:
                raise ValueError(f"connector attempt already exists: {payload['attempt_id']}")
            existing_for_version = connection.execute(
                """
                SELECT * FROM connector_attempts_v2
                 WHERE tenant_id = ? AND action_id = ? AND action_state_version = ?
                """,
                (command.tenant_id, command.action_id, next_version),
            ).fetchone()
            if existing_for_version is not None:
                raise ValueError("connector attempt already exists for action state version")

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
                created_at=now,
            )
            cursor = connection.execute(
                """
                UPDATE action_records_v2
                   SET state = ?,
                       state_version = ?,
                       last_transition_id = ?,
                       updated_at = ?
                 WHERE tenant_id = ? AND action_id = ? AND state_version = ?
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
            )
            if cursor.rowcount != 1:
                raise ValueError("action transition update was not applied")
            connection.execute(
                """
                INSERT INTO action_transitions_v2 (
                    tenant_id, transition_id, action_id, from_state, to_state,
                    expected_state_version, state_version, command_id,
                    command_actor_principal_id, reason_code, evidence_refs_json,
                    event_id, receipt_id, created_at, schema_version
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    _canonical_json([ref.to_dict() for ref in transition.evidence_refs]),
                    event_id,
                    receipt_id,
                    transition.created_at,
                    transition.schema_version,
                ),
            )
            connection.execute(
                """
                INSERT INTO action_transition_commands_v2 (
                    tenant_id, command_id, action_id, transition_id, command_fingerprint
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    command.tenant_id,
                    command.command_id,
                    command.action_id,
                    transition.transition_id,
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
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    payload["dispatch_lease_epoch"],
                    "{}",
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
                updated_at=now,
            )
            result = TransitionActionResult(
                record=updated,
                transition=transition,
                event_id=event_id,
                receipt_id=receipt_id,
            )
            outbox_payload = {
                "event_type": "action_state_transition",
                "event_id": event_id,
                "receipt_id": receipt_id,
                "record": updated.to_dict(),
                "transition": transition.to_dict(),
                "connector_attempt": payload,
            }
            connection.execute(
                """
                INSERT INTO action_outbox_v2 (
                    event_id, receipt_id, event_type, tenant_id, action_id,
                    transition_id, payload_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    receipt_id,
                    "action_state_transition",
                    command.tenant_id,
                    command.action_id,
                    transition_id,
                    _canonical_json(outbox_payload),
                    now,
                ),
            )
            return {
                "transition_result": result,
                "attempt": {**payload, "observation": {}, "idempotent_replay": False},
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
            "readback_plan_id": str(readback_plan_id or f"readback-plan:{str(attempt_id or '').strip()}").strip(),
            "source_system": str(source_system or "execution_membrane").strip(),
            "dispatch_status": ConnectorAttemptStatus.PREPARED.value,
        }
        for field_name, value in payload.items():
            if field_name == "action_state_version":
                if value < 1:
                    raise ValueError("action_state_version must be positive")
                continue
            if not value:
                raise ValueError(f"{field_name} is required")
        now = _now_iso()
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            record = self._v2_record_row(connection, payload["tenant_id"], payload["action_id"])
            if record is None:
                raise ValueError(f"unknown action_id: {action_id}")
            if int(record["state_version"]) != payload["action_state_version"]:
                raise ValueError(
                    "stale action state_version: "
                    f"expected {payload['action_state_version']}, got {record['state_version']}"
                )
            existing = connection.execute(
                "SELECT * FROM connector_attempts_v2 WHERE tenant_id = ? AND attempt_id = ?",
                (payload["tenant_id"], payload["attempt_id"]),
            ).fetchone()
            if existing is not None:
                comparable = {
                    "tenant_id": existing["tenant_id"],
                    "action_id": existing["action_id"],
                    "action_state_version": int(existing["action_state_version"]),
                    "attempt_id": existing["attempt_id"],
                    "connector_id": existing["connector_id"],
                    "operation_id": existing["operation_id"],
                    "effect_id": existing["effect_id"],
                    "idempotency_key": existing["idempotency_key"],
                    "request_hash": existing["request_hash"],
                    "readback_plan_id": existing["readback_plan_id"],
                    "source_system": existing["source_system"],
                    "dispatch_status": existing["dispatch_status"],
                }
                if comparable != payload:
                    raise ValueError(f"connector attempt mismatch: {payload['attempt_id']}")
                return {**comparable, "idempotent_replay": True}
            existing_for_version = connection.execute(
                """
                SELECT * FROM connector_attempts_v2
                 WHERE tenant_id = ? AND action_id = ? AND action_state_version = ?
                """,
                (payload["tenant_id"], payload["action_id"], payload["action_state_version"]),
            ).fetchone()
            if existing_for_version is not None:
                raise ValueError("connector attempt already exists for action state version")
            connection.execute(
                """
                INSERT INTO connector_attempts_v2 (
                    tenant_id, attempt_id, action_id, action_state_version,
                    connector_id, operation_id, effect_id, idempotency_key,
                    request_hash, readback_plan_id, source_system,
                    dispatch_status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    now,
                    now,
                ),
            )
            return {**payload, "idempotent_replay": False}

    def connector_attempt_v2(self, tenant_id: str, attempt_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = self._connector_attempt_row(
                connection,
                str(tenant_id or "").strip(),
                str(attempt_id or "").strip(),
            )
        return self._connector_attempt_from_row(row) if row is not None else None

    def current_dispatch_snapshot_v2(
        self,
        *,
        tenant_id: str,
        action_id: str,
        attempt_id: str,
        effect_id: str,
    ) -> dict[str, Any]:
        """Resolve all local canonical dispatch fences in one database read."""

        normalized = {
            "tenant_id": str(tenant_id or "").strip(),
            "action_id": str(action_id or "").strip(),
            "attempt_id": str(attempt_id or "").strip(),
            "effect_id": str(effect_id or "").strip(),
        }
        if any(not value for value in normalized.values()):
            raise ValueError("dispatch snapshot identity is incomplete")
        with self._connect() as connection:
            connection.execute("BEGIN")
            record_row = self._v2_record_row(
                connection,
                normalized["tenant_id"],
                normalized["action_id"],
            )
            attempt_row = self._connector_attempt_row(
                connection,
                normalized["tenant_id"],
                normalized["attempt_id"],
            )
            ownership_row = connection.execute(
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
                 WHERE local.tenant_id = ? AND local.effect_id = ?
                """,
                (normalized["tenant_id"], normalized["effect_id"]),
            ).fetchone()
            cluster_row = connection.execute(
                """
                SELECT cluster_generation
                  FROM action_cluster_generation_v1
                 WHERE singleton_id = 1
                """
            ).fetchone()
            database_now = str(
                connection.execute(
                    "SELECT strftime('%Y-%m-%dT%H:%M:%fZ','now')"
                ).fetchone()[0]
            )
        if record_row is None:
            raise ValueError("connector_worker.action_not_found")
        if attempt_row is None:
            raise ValueError("connector_worker.attempt_not_found")
        if ownership_row is None:
            raise ValueError("connector_worker.consequence_ownership_not_found")
        return {
            "record": self._record_v2_from_row(record_row).to_dict(),
            "attempt": self._connector_attempt_from_row(attempt_row),
            "ownership": {
                "tenant_id": normalized["tenant_id"],
                "action_id": ownership_row["action_id"],
                "effect_id": normalized["effect_id"],
                "external_authority_domain_id": ownership_row[
                    "external_authority_domain_id"
                ],
                "command_id": ownership_row["command_id"],
                "consequence_ownership_epoch": int(
                    ownership_row["ownership_epoch"] or 0
                ),
                "created_at": ownership_row["created_at"],
            },
            "cluster_generation": int(cluster_row["cluster_generation"] or 0),
            "database_now": database_now,
        }

    def latest_connector_attempt_for_action_v2(
        self,
        tenant_id: str,
        action_id: str,
    ) -> dict[str, Any] | None:
        normalized_tenant = str(tenant_id or "").strip()
        normalized_action = str(action_id or "").strip()
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT *
                  FROM connector_attempts_v2
                 WHERE tenant_id = ? AND action_id = ?
                 ORDER BY action_state_version DESC, created_at DESC, attempt_id DESC
                 LIMIT 1
                """,
                (normalized_tenant, normalized_action),
            ).fetchone()
        return self._connector_attempt_from_row(row) if row is not None else None

    def _update_connector_attempt_status_on_connection(
        self,
        connection: sqlite3.Connection,
        *,
        tenant_id: str,
        attempt_id: str,
        expected_status: ConnectorAttemptStatus | str,
        to_status: ConnectorAttemptStatus | str,
        observation: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        normalized_tenant = str(tenant_id or "").strip()
        normalized_attempt = str(attempt_id or "").strip()
        source_status = normalize_connector_attempt_status(expected_status)
        target_status = normalize_connector_attempt_status(to_status)
        if not allowed_connector_attempt_transition(source_status, target_status):
            raise ValueError(
                "illegal connector attempt transition: "
                f"{source_status.value} -> {target_status.value}"
            )
        now = _now_iso()
        row = self._connector_attempt_row(connection, normalized_tenant, normalized_attempt)
        if row is None:
            raise ValueError(f"unknown connector attempt: {attempt_id}")
        current_status = normalize_connector_attempt_status(row["dispatch_status"])
        if current_status != source_status:
            raise ValueError(
                "stale connector attempt status: "
                f"expected {source_status.value}, got {current_status.value}"
            )
        observation_payload = dict(observation or {})
        dispatch_lease_epoch = int(row["dispatch_lease_epoch"] or 0)
        if target_status == ConnectorAttemptStatus.DISPATCH_STARTED:
            if dispatch_lease_epoch:
                raise ValueError("connector dispatch lease already allocated")
            cluster_row = connection.execute(
                """
                SELECT cluster_generation
                  FROM action_cluster_generation_v1
                 WHERE singleton_id = 1
                """
            ).fetchone()
            cluster_generation = int(cluster_row["cluster_generation"] or 0)
            if (
                cluster_generation < 1
                or cluster_generation != int(row["cluster_generation"] or 0)
            ):
                raise ValueError("connector attempt cluster generation is stale")
            lease_cursor = connection.execute(
                """
                INSERT INTO connector_dispatch_lease_epochs_v2 (
                    tenant_id, action_id, attempt_id, cluster_generation,
                    created_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    normalized_tenant,
                    row["action_id"],
                    normalized_attempt,
                    cluster_generation,
                    now,
                ),
            )
            dispatch_lease_epoch = int(lease_cursor.lastrowid)
        connection.execute(
            """
            UPDATE connector_attempts_v2
               SET dispatch_status = ?,
                   dispatch_lease_epoch = ?,
                   observation_json = ?,
                   updated_at = ?
             WHERE tenant_id = ? AND attempt_id = ? AND dispatch_status = ?
            """,
            (
                target_status.value,
                dispatch_lease_epoch,
                _canonical_json(observation_payload),
                now,
                normalized_tenant,
                normalized_attempt,
                source_status.value,
            ),
        )
        updated = self._connector_attempt_row(connection, normalized_tenant, normalized_attempt)
        return self._connector_attempt_from_row(updated)

    def update_connector_attempt_status_v2(
        self,
        *,
        tenant_id: str,
        attempt_id: str,
        expected_status: ConnectorAttemptStatus | str,
        to_status: ConnectorAttemptStatus | str,
        observation: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            return self._update_connector_attempt_status_on_connection(
                connection,
                tenant_id=tenant_id,
                attempt_id=attempt_id,
                expected_status=expected_status,
                to_status=to_status,
                observation=observation,
            )

    def create_action(
        self,
        *,
        action_id: str,
        actor_principal_id: str,
        target_hash: str = "",
        parameters_hash: str = "",
        metadata: Mapping[str, Any] | None = None,
    ) -> ActionRecord:
        normalized_id = str(action_id or "").strip()
        if not normalized_id:
            raise ValueError("action_id is required")
        now = _now_iso()
        metadata_dict = {
            **dict(metadata or {}),
            "created_by": str(actor_principal_id or ""),
            "target_hash": str(target_hash or ""),
            "parameters_hash": str(parameters_hash or ""),
        }
        with self._connect() as connection:
            existing = connection.execute(
                "SELECT * FROM action_records WHERE action_id = ?",
                (normalized_id,),
            ).fetchone()
            if existing is not None:
                if (
                    existing["actor_principal_id"] != str(actor_principal_id or "")
                    or existing["target_hash"] != str(target_hash or "")
                    or existing["parameters_hash"] != str(parameters_hash or "")
                ):
                    raise ValueError(f"action identity mismatch for existing action_id: {normalized_id}")
                return self._record_from_row(existing)
            connection.execute(
                """
                INSERT INTO action_records (
                    action_id, state, state_version, actor_principal_id, target_hash,
                    parameters_hash, created_at, updated_at, metadata_json, schema_version
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    normalized_id,
                    ActionState.PROPOSED.value,
                    1,
                    str(actor_principal_id or ""),
                    str(target_hash or ""),
                    str(parameters_hash or ""),
                    now,
                    now,
                    _canonical_json(metadata_dict),
                    ACTION_LIFECYCLE_SCHEMA_VERSION,
                ),
            )
            creation_receipt = {
                "receipt_type": "action_state_created",
                "payload": {
                    "action_id": normalized_id,
                    "state": ActionState.PROPOSED.value,
                    "state_version": 1,
                    "actor_principal_id": str(actor_principal_id or ""),
                    "target_hash": str(target_hash or ""),
                    "parameters_hash": str(parameters_hash or ""),
                },
            }
            connection.execute(
                """
                INSERT INTO action_transition_outbox (
                    transition_id, action_id, receipt_json, created_at
                ) VALUES (?, ?, ?, ?)
                """,
                (None, normalized_id, _canonical_json(creation_receipt), now),
            )
            return ActionRecord(
                action_id=normalized_id,
                state=ActionState.PROPOSED,
                state_version=1,
                created_at=now,
                updated_at=now,
                metadata=metadata_dict,
            )

    def get_action(self, action_id: str) -> ActionRecord | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM action_records WHERE action_id = ?",
                (str(action_id or ""),),
            ).fetchone()
        return self._record_from_row(row) if row is not None else None

    def transitions(self, action_id: str = "") -> tuple[ActionTransition, ...]:
        with self._connect() as connection:
            if action_id:
                rows = connection.execute(
                    "SELECT * FROM action_transitions WHERE action_id = ? ORDER BY state_version",
                    (str(action_id or ""),),
                ).fetchall()
            else:
                rows = connection.execute(
                    "SELECT * FROM action_transitions ORDER BY action_id, state_version"
                ).fetchall()
        return tuple(self._transition_from_row(row) for row in rows)

    def transition_action(
        self,
        *,
        action_id: str,
        expected_state: ActionState | str,
        expected_state_version: int | None = None,
        to_state: ActionState | str,
        command_id: str,
        actor_principal_id: str,
        reason_code: str,
        artifact_refs: Iterable[str] = (),
    ) -> ActionTransitionResult:
        normalized_command = str(command_id or "").strip()
        if not normalized_command:
            raise ValueError("command_id is required")
        normalized_action = str(action_id or "").strip()
        artifact_tuple = tuple(str(item) for item in artifact_refs or ())
        expected = normalize_action_state(expected_state)
        target = normalize_action_state(to_state)
        fingerprint = self._command_fingerprint(
            action_id=normalized_action,
            expected_state=expected,
            expected_state_version=expected_state_version,
            to_state=target,
            actor_principal_id=actor_principal_id,
            reason_code=reason_code,
            artifact_refs=artifact_tuple,
        )

        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            command_row = connection.execute(
                "SELECT * FROM action_transition_commands WHERE command_id = ?",
                (normalized_command,),
            ).fetchone()
            if command_row is not None:
                if command_row["command_fingerprint"] != fingerprint:
                    raise ValueError(f"conflicting command_id reuse: {normalized_command}")
                transition_row = connection.execute(
                    "SELECT * FROM action_transitions WHERE transition_id = ?",
                    (command_row["transition_id"],),
                ).fetchone()
                record_row = connection.execute(
                    "SELECT * FROM action_records WHERE action_id = ?",
                    (command_row["action_id"],),
                ).fetchone()
                return ActionTransitionResult(
                    record=self._record_from_transition_result(record_row, transition_row),
                    transition=self._transition_from_row(transition_row),
                    idempotent_replay=True,
                )

            record_row = connection.execute(
                "SELECT * FROM action_records WHERE action_id = ?",
                (normalized_action,),
            ).fetchone()
            if record_row is None:
                raise ValueError(f"unknown action_id: {action_id}")
            record = self._record_from_row(record_row)
            if record.state != expected:
                raise ValueError(f"stale action state: expected {expected.value}, got {record.state.value}")
            if expected_state_version is not None and record.state_version != int(expected_state_version):
                raise ValueError(
                    f"stale action state_version: expected {int(expected_state_version)}, got {record.state_version}"
                )
            validate_action_transition(record.state, target, artifact_refs=artifact_tuple)

            next_version = record.state_version + 1
            now = _now_iso()
            transition = ActionTransition(
                transition_id=stable_id(
                    "action_state_transition",
                    {
                        "action_id": normalized_action,
                        "from_state": record.state.value,
                        "to_state": target.value,
                        "state_version": next_version,
                        "command_id": normalized_command,
                    },
                    n=18,
                ),
                action_id=normalized_action,
                from_state=record.state,
                to_state=target,
                state_version=next_version,
                command_id=normalized_command,
                actor_principal_id=str(actor_principal_id or ""),
                reason_code=str(reason_code or ""),
                artifact_refs=artifact_tuple,
                created_at=now,
            )
            receipt = action_state_transition_receipt_payload(
                action_id=normalized_action,
                from_state=record.state,
                to_state=target,
                state_version=next_version,
                command_id=normalized_command,
                actor_principal_id=str(actor_principal_id or ""),
                reason_code=str(reason_code or ""),
                artifact_refs=artifact_tuple,
            )

            connection.execute(
                """
                UPDATE action_records
                   SET state = ?, state_version = ?, updated_at = ?
                 WHERE action_id = ? AND state_version = ?
                """,
                (target.value, next_version, now, normalized_action, record.state_version),
            )
            if connection.total_changes < 1:
                raise ValueError("action transition update was not applied")
            connection.execute(
                """
                INSERT INTO action_transitions (
                    transition_id, action_id, from_state, to_state, state_version,
                    command_id, actor_principal_id, reason_code, artifact_refs_json,
                    created_at, schema_version
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    transition.transition_id,
                    transition.action_id,
                    transition.from_state.value,
                    transition.to_state.value,
                    transition.state_version,
                    transition.command_id,
                    transition.actor_principal_id,
                    transition.reason_code,
                    _canonical_json(list(artifact_tuple)),
                    transition.created_at,
                    transition.schema_version,
                ),
            )
            connection.execute(
                """
                INSERT INTO action_transition_commands (
                    command_id, action_id, transition_id, command_fingerprint
                ) VALUES (?, ?, ?, ?)
                """,
                (normalized_command, normalized_action, transition.transition_id, fingerprint),
            )
            connection.execute(
                """
                INSERT INTO action_transition_outbox (
                    transition_id, action_id, receipt_json, created_at
                ) VALUES (?, ?, ?, ?)
                """,
                (transition.transition_id, normalized_action, _canonical_json(receipt), now),
            )

            updated_record = ActionRecord(
                action_id=record.action_id,
                state=target,
                state_version=next_version,
                created_at=record.created_at,
                updated_at=now,
                metadata=dict(record.metadata),
            )
            return ActionTransitionResult(record=updated_record, transition=transition)

    def create_action_v2(
        self,
        command: CreateActionCommand,
        *,
        principal: Any,
        command_fingerprint: str,
        event_id: str,
        receipt_id: str,
    ) -> CreateActionResult:
        tenant_id = command.identity.tenant_id
        action_id = command.identity.action_id
        now = _now_iso()
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if self._v2_transition_command_row(connection, tenant_id, command.command_id) is not None:
                raise ValueError(f"conflicting command_id reuse: {command.command_id}")
            command_row = self._v2_creation_command_row(connection, tenant_id, command.command_id)
            if command_row is not None:
                if command_row["command_fingerprint"] != command_fingerprint:
                    raise ValueError(f"conflicting command_id reuse: {command.command_id}")
                record_row = self._v2_record_row(connection, tenant_id, command_row["action_id"])
                return CreateActionResult(
                    record=self._record_v2_from_row(record_row),
                    event_id=command_row["event_id"],
                    receipt_id=command_row["receipt_id"],
                    idempotent_replay=True,
                )

            existing_record_row = self._v2_record_row(connection, tenant_id, action_id)
            if existing_record_row is not None:
                existing_record = self._record_v2_from_row(existing_record_row)
                if existing_record.identity != command.identity:
                    raise ValueError(f"action identity mismatch for existing action_id: {action_id}")
                original = connection.execute(
                    """
                    SELECT * FROM action_creation_commands_v2
                     WHERE tenant_id = ? AND action_id = ?
                     ORDER BY created_at, command_id
                     LIMIT 1
                    """,
                    (tenant_id, action_id),
                ).fetchone()
                stored_event_id = original["event_id"] if original is not None else event_id
                stored_receipt_id = original["receipt_id"] if original is not None else receipt_id
                connection.execute(
                    """
                    INSERT INTO action_creation_commands_v2 (
                        tenant_id, command_id, action_id, command_fingerprint,
                        event_id, receipt_id, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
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
                    record=existing_record,
                    event_id=stored_event_id,
                    receipt_id=stored_receipt_id,
                    idempotent_replay=True,
                )

            connection.execute(
                """
                INSERT INTO action_records_v2 (
                    tenant_id, action_id, identity_json, state, state_version,
                    last_transition_id, created_at, updated_at, schema_version
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    tenant_id,
                    action_id,
                    _canonical_json(command.identity.to_dict()),
                    ActionState.PROPOSED.value,
                    1,
                    "",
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
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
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
                created_at=now,
                updated_at=now,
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
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    receipt_id,
                    "action_state_created",
                    tenant_id,
                    action_id,
                    "",
                    _canonical_json(payload),
                    now,
                ),
            )
            return CreateActionResult(record=record, event_id=event_id, receipt_id=receipt_id)

    def get_action_v2(self, tenant_id: str, action_id: str) -> StoredActionRecord | None:
        with self._connect() as connection:
            row = self._v2_record_row(connection, str(tenant_id or "").strip(), str(action_id or "").strip())
        return self._record_v2_from_row(row) if row is not None else None

    def list_actions_v2(
        self,
        *,
        tenant_id: str,
        state_filter: Iterable[ActionState | str] = (),
        process_id: str = "",
        parent_action_id: str = "",
        limit: int = 100,
        cursor: str = "",
    ):
        from yuvin.kernel.action_query_store import filter_and_page_records

        normalized_tenant = str(tenant_id or "").strip()
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT * FROM action_records_v2
                 WHERE tenant_id = ?
                 ORDER BY updated_at DESC, action_id DESC
                """,
                (normalized_tenant,),
            ).fetchall()
        records = tuple(self._record_v2_from_row(row) for row in rows)
        return filter_and_page_records(
            records,
            tenant_id=normalized_tenant,
            state_filter=state_filter,
            process_id=process_id,
            parent_action_id=parent_action_id,
            limit=limit,
            cursor=cursor,
        )

    def _release_consequence_ownership_for_action_v2(
        self,
        connection: sqlite3.Connection,
        tenant_id: str,
        action_id: str,
    ) -> dict[str, list[str]]:
        effect_ids = [
            str(row["effect_id"])
            for row in connection.execute(
                """
                SELECT effect_id FROM action_effect_reservations_v2
                 WHERE tenant_id = ? AND action_id = ?
                 ORDER BY effect_id
                """,
                (tenant_id, action_id),
            ).fetchall()
        ]
        semantic_lock_ids = [
            str(row["semantic_lock_id"])
            for row in connection.execute(
                """
                SELECT semantic_lock_id FROM action_semantic_lock_reservations_v2
                 WHERE tenant_id = ? AND action_id = ?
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
                 WHERE tenant_id = ? AND action_id = ?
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
                 WHERE tenant_id = ? AND action_id = ? AND status = 'reserved'
                 ORDER BY dimension_id
                """,
                (tenant_id, action_id),
            ).fetchall()
        ]
        connection.execute(
            """
            DELETE FROM action_external_effect_reservations_v2
             WHERE tenant_id = ? AND action_id = ?
            """,
            (tenant_id, action_id),
        )
        connection.execute(
            "DELETE FROM action_effect_reservations_v2 WHERE tenant_id = ? AND action_id = ?",
            (tenant_id, action_id),
        )
        connection.execute(
            "DELETE FROM action_semantic_lock_reservations_v2 WHERE tenant_id = ? AND action_id = ?",
            (tenant_id, action_id),
        )
        connection.execute(
            "DELETE FROM action_mandate_use_reservations_v2 WHERE tenant_id = ? AND action_id = ?",
            (tenant_id, action_id),
        )
        connection.execute(
            """
            UPDATE action_exposure_reservations_v1
               SET status = 'released', updated_at = ?
             WHERE tenant_id = ? AND action_id = ? AND status = 'reserved'
            """,
            (_now_iso(), tenant_id, action_id),
        )
        return {
            "effect_ids": effect_ids,
            "semantic_lock_ids": semantic_lock_ids,
            "mandate_use_ids": mandate_use_ids,
            "exposure_dimension_ids": exposure_dimension_ids,
        }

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
        now = _now_iso()
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if self._v2_creation_command_row(connection, command.tenant_id, command.command_id) is not None:
                raise ValueError(f"conflicting command_id reuse: {command.command_id}")
            command_row = self._v2_transition_command_row(connection, command.tenant_id, command.command_id)
            if command_row is not None:
                if command_row["command_fingerprint"] != command_fingerprint:
                    raise ValueError(f"conflicting command_id reuse: {command.command_id}")
                transition_row = self._v2_transition_row(
                    connection,
                    command.tenant_id,
                    command_row["transition_id"],
                )
                record_row = self._v2_record_row(connection, command.tenant_id, command_row["action_id"])
                return TransitionActionResult(
                    record=self._record_v2_from_transition_result(record_row, transition_row),
                    transition=self._transition_v2_from_row(transition_row),
                    event_id=transition_row["event_id"],
                    receipt_id=transition_row["receipt_id"],
                    idempotent_replay=True,
                )

            record_row = self._v2_record_row(connection, command.tenant_id, command.action_id)
            if record_row is None:
                raise ValueError(f"unknown action_id: {command.action_id}")
            record = self._record_v2_from_row(record_row)
            if record.state != command.expected_state:
                raise ValueError(
                    f"stale action state: expected {command.expected_state.value}, got {record.state.value}"
                )
            if record.state_version != command.expected_state_version:
                raise ValueError(
                    "stale action state_version: "
                    f"expected {command.expected_state_version}, got {record.state_version}"
                )

            if authority_bundle is not None:
                if authority_store is None:
                    raise ValueError("authority store is required for staged authorization")
                authority_path = getattr(authority_store, "path", None)
                if authority_path is None or Path(authority_path).resolve() != self.path.resolve():
                    raise ValueError("authority and action stores do not share one transaction domain")
                persist_bundle = getattr(
                    authority_store,
                    "persist_authorization_bundle_on_connection",
                    None,
                )
                if not callable(persist_bundle):
                    raise ValueError("authority store cannot persist a staged authorization")
                persist_bundle(
                    connection,
                    attestation=authority_bundle.attestation,
                    route_closure=authority_bundle.route_closure,
                    authorization_lease=authority_bundle.authorization_lease,
                )

            self._persist_transition_artifact_materializations_on_connection(
                connection,
                command=command,
                artifact_materializations=artifact_materializations,
                artifact_registry=artifact_registry,
            )

            released_reservations = {"effect_ids": [], "semantic_lock_ids": [], "mandate_use_ids": []}
            if record.state == ActionState.RESERVED and command.to_state == ActionState.REVOKED:
                released_reservations = self._release_consequence_ownership_for_action_v2(
                    connection,
                    command.tenant_id,
                    command.action_id,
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
                created_at=now,
            )
            cursor = connection.execute(
                """
                UPDATE action_records_v2
                   SET state = ?,
                       state_version = ?,
                       last_transition_id = ?,
                       updated_at = ?
                 WHERE tenant_id = ? AND action_id = ? AND state_version = ?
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
            )
            if cursor.rowcount != 1:
                raise ValueError("action transition update was not applied")
            connection.execute(
                """
                INSERT INTO action_transitions_v2 (
                    tenant_id, transition_id, action_id, from_state, to_state,
                    expected_state_version, state_version, command_id,
                    command_actor_principal_id, reason_code, evidence_refs_json,
                    event_id, receipt_id, created_at, schema_version
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    _canonical_json([ref.to_dict() for ref in transition.evidence_refs]),
                    event_id,
                    receipt_id,
                    transition.created_at,
                    transition.schema_version,
                ),
            )
            connection.execute(
                """
                INSERT INTO action_transition_commands_v2 (
                    tenant_id, command_id, action_id, transition_id, command_fingerprint
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    command.tenant_id,
                    command.command_id,
                    command.action_id,
                    transition.transition_id,
                    command_fingerprint,
                ),
            )
            updated = StoredActionRecord(
                identity=record.identity,
                state=command.to_state,
                state_version=next_version,
                last_transition_id=transition_id,
                created_at=record.created_at,
                updated_at=now,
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
            connection.execute(
                """
                INSERT INTO action_outbox_v2 (
                    event_id, receipt_id, event_type, tenant_id, action_id,
                    transition_id, payload_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    receipt_id,
                    "action_state_transition",
                    command.tenant_id,
                    command.action_id,
                    transition_id,
                    _canonical_json(payload),
                    now,
                ),
            )
            return TransitionActionResult(
                record=updated,
                transition=transition,
                event_id=event_id,
                receipt_id=receipt_id,
            )

    def _persist_transition_artifact_materializations_on_connection(
        self,
        connection: sqlite3.Connection,
        *,
        command: TransitionActionCommand,
        artifact_materializations: tuple[tuple[ArtifactRef, Mapping[str, Any]], ...],
        artifact_registry: Any | None,
    ) -> None:
        """Persist only exact evidence preimages on this transition transaction."""

        if not artifact_materializations:
            return
        registry_path = getattr(artifact_registry, "path", None)
        register_artifact = getattr(
            artifact_registry,
            "register_artifact_on_connection",
            None,
        )
        if (
            registry_path is None
            or Path(registry_path).resolve() != self.path.resolve()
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

    def transitions_v2(self, tenant_id: str, action_id: str) -> tuple[StoredActionTransition, ...]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT * FROM action_transitions_v2
                 WHERE tenant_id = ? AND action_id = ?
                 ORDER BY state_version
                """,
                (str(tenant_id or "").strip(), str(action_id or "").strip()),
            ).fetchall()
        return tuple(self._transition_v2_from_row(row) for row in rows)

    def transition_result_for_command_v2(self, tenant_id: str, command_id: str) -> TransitionActionResult | None:
        normalized_tenant = str(tenant_id or "").strip()
        normalized_command = str(command_id or "").strip()
        with self._connect() as connection:
            command_row = self._v2_transition_command_row(connection, normalized_tenant, normalized_command)
            if command_row is None:
                return None
            transition_row = self._v2_transition_row(
                connection,
                normalized_tenant,
                command_row["transition_id"],
            )
            record_row = self._v2_record_row(connection, normalized_tenant, command_row["action_id"])
        return TransitionActionResult(
            record=self._record_v2_from_transition_result(record_row, transition_row),
            transition=self._transition_v2_from_row(transition_row),
            event_id=transition_row["event_id"],
            receipt_id=transition_row["receipt_id"],
            idempotent_replay=True,
        )

    def outbox_rows(self) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM action_transition_outbox ORDER BY outbox_id"
            ).fetchall()
        return [
            {
                "outbox_id": row["outbox_id"],
                "transition_id": row["transition_id"],
                "action_id": row["action_id"],
                "receipt": json.loads(row["receipt_json"]),
                "created_at": row["created_at"],
            }
            for row in rows
        ]

    def outbox_v2_rows(self) -> list[dict[str, Any]]:
        """Return the canonical V2 outbox in backend-conformance shape."""
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM action_outbox_v2 ORDER BY outbox_id"
            ).fetchall()
        return [dict(row) for row in rows]

    def insert_raw_action_for_test(self, *, action_id: str, state: str, state_version: int) -> None:
        normalized_state = normalize_action_state(state)
        if int(state_version) < 0:
            raise ValueError("state_version must be non-negative")
        now = _now_iso()
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO action_records (
                    action_id, state, state_version, actor_principal_id, target_hash,
                    parameters_hash, created_at, updated_at, metadata_json, schema_version
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(action_id or ""),
                    normalized_state.value,
                    int(state_version),
                    "test",
                    "",
                    "",
                    now,
                    now,
                    "{}",
                    ACTION_LIFECYCLE_SCHEMA_VERSION,
                ),
            )

    def _v2_creation_command_row(
        self,
        connection: sqlite3.Connection,
        tenant_id: str,
        command_id: str,
    ) -> sqlite3.Row | None:
        return connection.execute(
            "SELECT * FROM action_creation_commands_v2 WHERE tenant_id = ? AND command_id = ?",
            (tenant_id, command_id),
        ).fetchone()

    def _v2_transition_command_row(
        self,
        connection: sqlite3.Connection,
        tenant_id: str,
        command_id: str,
    ) -> sqlite3.Row | None:
        return connection.execute(
            "SELECT * FROM action_transition_commands_v2 WHERE tenant_id = ? AND command_id = ?",
            (tenant_id, command_id),
        ).fetchone()

    def _v2_record_row(
        self,
        connection: sqlite3.Connection,
        tenant_id: str,
        action_id: str,
    ) -> sqlite3.Row | None:
        return connection.execute(
            "SELECT * FROM action_records_v2 WHERE tenant_id = ? AND action_id = ?",
            (tenant_id, action_id),
        ).fetchone()

    def _v2_transition_row(
        self,
        connection: sqlite3.Connection,
        tenant_id: str,
        transition_id: str,
    ) -> sqlite3.Row:
        row = connection.execute(
            "SELECT * FROM action_transitions_v2 WHERE tenant_id = ? AND transition_id = ?",
            (tenant_id, transition_id),
        ).fetchone()
        if row is None:
            raise ValueError(f"unknown transition_id: {transition_id}")
        return row

    def _connector_attempt_row(
        self,
        connection: sqlite3.Connection,
        tenant_id: str,
        attempt_id: str,
    ) -> sqlite3.Row | None:
        return connection.execute(
            "SELECT * FROM connector_attempts_v2 WHERE tenant_id = ? AND attempt_id = ?",
            (tenant_id, attempt_id),
        ).fetchone()

    def _connector_attempt_from_row(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "tenant_id": row["tenant_id"],
            "attempt_id": row["attempt_id"],
            "action_id": row["action_id"],
            "action_state_version": int(row["action_state_version"]),
            "connector_id": row["connector_id"],
            "operation_id": row["operation_id"],
            "effect_id": row["effect_id"],
            "idempotency_key": row["idempotency_key"],
            "request_hash": row["request_hash"],
            "readback_plan_id": row["readback_plan_id"],
            "source_system": row["source_system"],
            "dispatch_status": row["dispatch_status"],
            "consequence_ownership_epoch": int(
                row["consequence_ownership_epoch"] or 0
            ),
            "cluster_generation": int(row["cluster_generation"] or 0),
            "dispatch_lease_epoch": int(row["dispatch_lease_epoch"] or 0),
            "observation": _json_loads(row["observation_json"], {}),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def _action_obligation_from_row(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "tenant_id": row["tenant_id"],
            "obligation_id": row["obligation_id"],
            "action_id": row["action_id"],
            "effect_id": row["effect_id"],
            "readback_plan_id": row["readback_plan_id"],
            "status": row["status"],
            "watch_until": row["watch_until"],
            "lease_owner_id": row["lease_owner_id"],
            "lease_id": row["lease_id"],
            "lease_epoch": int(row["lease_epoch"]),
            "process_incarnation_id": row["process_incarnation_id"],
            "lease_expires_at": row["lease_expires_at"],
            "heartbeat_at": row["heartbeat_at"],
            "payload": _json_loads(row["payload_json"], {}),
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def _compensation_claim_from_row(self, row: sqlite3.Row) -> dict[str, Any]:
        payload = _json_loads(row["payload_json"], {})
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
            "autonomous_capability_available": bool(payload.get("autonomous_capability_available")),
            "child_action_id": row["child_action_id"],
            "status": row["status"],
            "lease_expires_at": row["lease_expires_at"],
            "heartbeat_at": row["heartbeat_at"],
            "payload": payload,
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def _record_v2_from_row(self, row: sqlite3.Row) -> StoredActionRecord:
        identity_data = _json_loads(row["identity_json"], {})
        return StoredActionRecord(
            identity=ActionIdentity(**identity_data),
            state=row["state"],
            state_version=int(row["state_version"]),
            last_transition_id=row["last_transition_id"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            schema_version=row["schema_version"],
        )

    def _record_v2_from_transition_result(
        self,
        record_row: sqlite3.Row,
        transition_row: sqlite3.Row,
    ) -> StoredActionRecord:
        current = self._record_v2_from_row(record_row)
        return StoredActionRecord(
            identity=current.identity,
            state=transition_row["to_state"],
            state_version=int(transition_row["state_version"]),
            last_transition_id=transition_row["transition_id"],
            created_at=current.created_at,
            updated_at=transition_row["created_at"],
            schema_version=ACTION_LIFECYCLE_V2_SCHEMA_VERSION,
        )

    def _transition_v2_from_row(self, row: sqlite3.Row) -> StoredActionTransition:
        evidence_refs = tuple(ArtifactRef(**item) for item in _json_loads(row["evidence_refs_json"], []))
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
            evidence_refs=evidence_refs,
            created_at=row["created_at"],
            schema_version=row["schema_version"],
        )

    def _command_fingerprint(
        self,
        *,
        action_id: str,
        expected_state: ActionState,
        expected_state_version: int | None,
        to_state: ActionState,
        actor_principal_id: str,
        reason_code: str,
        artifact_refs: tuple[str, ...],
    ) -> str:
        return stable_id(
            "action_transition_command",
            {
                "action_id": action_id,
                "expected_state": expected_state.value,
                "expected_state_version": int(expected_state_version) if expected_state_version is not None else None,
                "to_state": to_state.value,
                "actor_principal_id": str(actor_principal_id or ""),
                "reason_code": str(reason_code or ""),
                "artifact_refs": list(artifact_refs),
            },
            n=32,
        )

    def _record_from_row(self, row: sqlite3.Row) -> ActionRecord:
        metadata = _json_loads(row["metadata_json"], {})
        metadata.setdefault("target_hash", row["target_hash"])
        metadata.setdefault("parameters_hash", row["parameters_hash"])
        metadata.setdefault("created_by", row["actor_principal_id"])
        return ActionRecord(
            action_id=row["action_id"],
            state=row["state"],
            state_version=int(row["state_version"]),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            metadata=metadata,
            schema_version=row["schema_version"],
        )

    def _record_from_transition_result(self, record_row: sqlite3.Row, transition_row: sqlite3.Row) -> ActionRecord:
        current = self._record_from_row(record_row)
        return ActionRecord(
            action_id=current.action_id,
            state=transition_row["to_state"],
            state_version=int(transition_row["state_version"]),
            created_at=current.created_at,
            updated_at=transition_row["created_at"],
            metadata=dict(current.metadata),
        )

    def _transition_from_row(self, row: sqlite3.Row) -> ActionTransition:
        return ActionTransition(
            transition_id=row["transition_id"],
            action_id=row["action_id"],
            from_state=row["from_state"],
            to_state=row["to_state"],
            state_version=int(row["state_version"]),
            command_id=row["command_id"],
            actor_principal_id=row["actor_principal_id"],
            reason_code=row["reason_code"],
            artifact_refs=tuple(_json_loads(row["artifact_refs_json"], [])),
            created_at=row["created_at"],
            schema_version=row["schema_version"],
        )


__all__ = [
    "ACTION_STATE_STORE_SCHEMA_VERSION",
    "ACTION_STATE_STORE_V2_SCHEMA_VERSION",
    "ACTION_STATE_STORE_MIGRATION_COMPONENT_V2",
    "SQLiteActionStateStore",
]
