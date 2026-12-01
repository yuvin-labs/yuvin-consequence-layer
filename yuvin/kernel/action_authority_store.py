"""Durable trusted store for proof-carrying action authority."""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator, Mapping

from yuvin.kernel.action_authority_contracts import (
    ApprovalAttestationV2,
    ApprovalRouteClosureReceiptV2,
    AuthorizationLeaseV2,
    GovernanceContextSnapshotV2,
    PolicyDecisionReceiptV2,
)
from yuvin.kernel.action_read_models import canonical_payload_hash


def _json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


class SQLiteActionAuthorityStore:
    """Immutable authority records with one current revocation watermark."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path) if str(path) != ":memory:" else None
        self._memory_connection: sqlite3.Connection | None = None
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        else:
            self._memory_connection = self._new_connection(":memory:")
        self._init_schema()

    @staticmethod
    def _new_connection(path: str | Path) -> sqlite3.Connection:
        connection = sqlite3.connect(path, timeout=30.0, check_same_thread=False)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 5000")
        return connection

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        connection = self._memory_connection or self._new_connection(self.path)
        try:
            if self.path is not None:
                try:
                    connection.execute("PRAGMA journal_mode = WAL")
                except sqlite3.OperationalError as exc:
                    if "locked" not in str(exc).lower():
                        raise
            yield connection
        except Exception:
            connection.rollback()
            raise
        else:
            connection.commit()
        finally:
            if self._memory_connection is None:
                connection.close()

    def _init_schema(self) -> None:
        with self._connect() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS action_authority_contexts_v2 (
                    tenant_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    content_hash TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, action_id)
                );
                CREATE TABLE IF NOT EXISTS action_authority_policy_decisions_v2 (
                    tenant_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    content_hash TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, action_id)
                );
                CREATE TABLE IF NOT EXISTS action_authority_routes_v2 (
                    tenant_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    route_hash TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, action_id)
                );
                CREATE TABLE IF NOT EXISTS action_authority_attestations_v2 (
                    tenant_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    attestation_id TEXT NOT NULL,
                    attestation_hash TEXT NOT NULL,
                    step_id TEXT NOT NULL,
                    principal_id TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    issued_at TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, attestation_id)
                );
                CREATE INDEX IF NOT EXISTS idx_action_authority_attestations_action_v2
                    ON action_authority_attestations_v2 (tenant_id, action_id, step_id, issued_at);
                CREATE TABLE IF NOT EXISTS action_authority_closures_v2 (
                    tenant_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    closure_hash TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, action_id),
                    UNIQUE (tenant_id, closure_hash)
                );
                CREATE TABLE IF NOT EXISTS action_authorization_leases_v2 (
                    tenant_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    authorization_generation INTEGER NOT NULL,
                    lease_id TEXT NOT NULL,
                    lease_hash TEXT NOT NULL,
                    route_closure_hash TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, action_id, authorization_generation),
                    UNIQUE (tenant_id, lease_id),
                    UNIQUE (tenant_id, action_id, route_closure_hash)
                );
                CREATE TABLE IF NOT EXISTS action_authority_revocations_v2 (
                    tenant_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    revocation_watermark INTEGER NOT NULL,
                    principal_id TEXT NOT NULL,
                    reason_code TEXT NOT NULL,
                    revoked_at TEXT NOT NULL,
                    record_hash TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, action_id, revocation_watermark)
                );
                """
            )

    def _put_singleton(
        self,
        *,
        table: str,
        tenant_id: str,
        action_id: str,
        hash_column: str,
        content_hash: str,
        payload: Mapping[str, Any],
    ) -> None:
        allowed = {
            "action_authority_contexts_v2",
            "action_authority_policy_decisions_v2",
            "action_authority_routes_v2",
            "action_authority_closures_v2",
        }
        if table not in allowed:
            raise ValueError("unsupported authority table")
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                f"SELECT {hash_column} FROM {table} WHERE tenant_id = ? AND action_id = ?",
                (tenant_id, action_id),
            ).fetchone()
            if existing is not None:
                if str(existing[hash_column]) != content_hash:
                    raise ValueError(f"{table} identity drift")
                return
            connection.execute(
                f"INSERT INTO {table} (tenant_id, action_id, {hash_column}, payload_json) VALUES (?, ?, ?, ?)",
                (tenant_id, action_id, content_hash, _json(payload)),
            )

    def put_governance_snapshot(self, record: GovernanceContextSnapshotV2) -> GovernanceContextSnapshotV2:
        self._put_singleton(
            table="action_authority_contexts_v2",
            tenant_id=record.tenant_id,
            action_id=record.action_id,
            hash_column="content_hash",
            content_hash=record.snapshot_hash,
            payload=record.to_dict(),
        )
        return record

    def governance_snapshot(self, tenant_id: str, action_id: str) -> GovernanceContextSnapshotV2 | None:
        payload = self._singleton_payload("action_authority_contexts_v2", tenant_id, action_id)
        return GovernanceContextSnapshotV2.from_mapping(payload) if payload else None

    def put_policy_decision(self, record: PolicyDecisionReceiptV2) -> PolicyDecisionReceiptV2:
        context = self.governance_snapshot(record.tenant_id, record.action_id)
        if context is None or context.snapshot_hash != record.governance_snapshot_hash:
            raise ValueError("policy decision governance context is unavailable or mismatched")
        self._put_singleton(
            table="action_authority_policy_decisions_v2",
            tenant_id=record.tenant_id,
            action_id=record.action_id,
            hash_column="content_hash",
            content_hash=record.decision_hash,
            payload=record.to_dict(),
        )
        return record

    def policy_decision(self, tenant_id: str, action_id: str) -> PolicyDecisionReceiptV2 | None:
        payload = self._singleton_payload("action_authority_policy_decisions_v2", tenant_id, action_id)
        return PolicyDecisionReceiptV2(**payload) if payload else None

    def put_route(self, *, tenant_id: str, action_id: str, route_hash: str, payload: Mapping[str, Any]) -> None:
        self._put_singleton(
            table="action_authority_routes_v2",
            tenant_id=tenant_id,
            action_id=action_id,
            hash_column="route_hash",
            content_hash=route_hash,
            payload=payload,
        )

    def route(self, tenant_id: str, action_id: str) -> dict[str, Any] | None:
        return self._singleton_payload("action_authority_routes_v2", tenant_id, action_id)

    def put_attestation(self, record: ApprovalAttestationV2) -> ApprovalAttestationV2:
        context = self.governance_snapshot(record.tenant_id, record.action_id)
        policy = self.policy_decision(record.tenant_id, record.action_id)
        if context is None or policy is None:
            raise ValueError("trusted authority context is incomplete")
        if record.governance_snapshot_hash != context.snapshot_hash:
            raise ValueError("attestation governance context mismatch")
        if record.policy_decision_hash != policy.decision_hash:
            raise ValueError("attestation policy decision mismatch")
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                """
                SELECT attestation_hash FROM action_authority_attestations_v2
                 WHERE tenant_id = ? AND attestation_id = ?
                """,
                (record.tenant_id, record.attestation_id),
            ).fetchone()
            if existing is not None:
                if str(existing["attestation_hash"]) != record.attestation_hash:
                    raise ValueError("attestation identity drift")
                return record
            connection.execute(
                """
                INSERT INTO action_authority_attestations_v2 (
                    tenant_id, action_id, attestation_id, attestation_hash,
                    step_id, principal_id, decision, issued_at, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.tenant_id,
                    record.action_id,
                    record.attestation_id,
                    record.attestation_hash,
                    record.step_id,
                    record.principal_id,
                    record.decision,
                    record.issued_at,
                    _json(record.to_dict()),
                ),
            )
        return record

    def list_attestations(self, tenant_id: str, action_id: str) -> tuple[ApprovalAttestationV2, ...]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT payload_json FROM action_authority_attestations_v2
                 WHERE tenant_id = ? AND action_id = ?
                 ORDER BY issued_at, attestation_id
                """,
                (tenant_id, action_id),
            ).fetchall()
        return tuple(ApprovalAttestationV2(**json.loads(str(row["payload_json"]))) for row in rows)

    def put_route_closure(self, record: ApprovalRouteClosureReceiptV2) -> ApprovalRouteClosureReceiptV2:
        self._put_singleton(
            table="action_authority_closures_v2",
            tenant_id=record.tenant_id,
            action_id=record.action_id,
            hash_column="closure_hash",
            content_hash=record.closure_hash,
            payload=record.to_dict(),
        )
        return record

    def route_closure(self, tenant_id: str, action_id: str) -> ApprovalRouteClosureReceiptV2 | None:
        payload = self._singleton_payload("action_authority_closures_v2", tenant_id, action_id)
        return ApprovalRouteClosureReceiptV2(**payload) if payload else None

    def next_authorization_generation(self, tenant_id: str, action_id: str) -> int:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT COALESCE(MAX(authorization_generation), 0) AS current_generation
                  FROM action_authorization_leases_v2
                 WHERE tenant_id = ? AND action_id = ?
                """,
                (tenant_id, action_id),
            ).fetchone()
        return int(row["current_generation"]) + 1

    def put_authorization_lease(self, record: AuthorizationLeaseV2) -> AuthorizationLeaseV2:
        context = self.governance_snapshot(record.tenant_id, record.action_id)
        closure = self.route_closure(record.tenant_id, record.action_id)
        if context is None or closure is None:
            raise ValueError("authorization lease authority chain is incomplete")
        if record.governance_snapshot_hash != context.snapshot_hash:
            raise ValueError("authorization lease context mismatch")
        if record.route_closure_hash != closure.closure_hash:
            raise ValueError("authorization lease route closure mismatch")
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                """
                SELECT payload_json, lease_hash FROM action_authorization_leases_v2
                 WHERE tenant_id = ? AND action_id = ? AND route_closure_hash = ?
                """,
                (record.tenant_id, record.action_id, record.route_closure_hash),
            ).fetchone()
            if existing is not None:
                if str(existing["lease_hash"]) != record.lease_hash:
                    raise ValueError("authorization lease identity drift")
                return AuthorizationLeaseV2(**json.loads(str(existing["payload_json"])))
            latest = connection.execute(
                """
                SELECT COALESCE(MAX(authorization_generation), 0) AS current_generation
                  FROM action_authorization_leases_v2
                 WHERE tenant_id = ? AND action_id = ?
                """,
                (record.tenant_id, record.action_id),
            ).fetchone()
            if record.authorization_generation != int(latest["current_generation"]) + 1:
                raise ValueError("authorization generation is stale")
            connection.execute(
                """
                INSERT INTO action_authorization_leases_v2 (
                    tenant_id, action_id, authorization_generation, lease_id,
                    lease_hash, route_closure_hash, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.tenant_id,
                    record.action_id,
                    record.authorization_generation,
                    record.lease_id,
                    record.lease_hash,
                    record.route_closure_hash,
                    _json(record.to_dict()),
                ),
            )
        return record

    def persist_authorization_bundle_on_connection(
        self,
        connection: sqlite3.Connection,
        *,
        attestation: ApprovalAttestationV2,
        route_closure: ApprovalRouteClosureReceiptV2,
        authorization_lease: AuthorizationLeaseV2,
    ) -> None:
        """Persist a final vote and its closed lease in a caller transaction.

        The caller must use the same SQLite database as this store.  This is
        intentionally an internal semantic operation used by the canonical
        state store so authority and the PENDING_APPROVAL -> AUTHORIZED
        transition cannot commit independently.
        """
        context_row = connection.execute(
            """
            SELECT payload_json FROM action_authority_contexts_v2
             WHERE tenant_id = ? AND action_id = ?
            """,
            (attestation.tenant_id, attestation.action_id),
        ).fetchone()
        policy_row = connection.execute(
            """
            SELECT payload_json FROM action_authority_policy_decisions_v2
             WHERE tenant_id = ? AND action_id = ?
            """,
            (attestation.tenant_id, attestation.action_id),
        ).fetchone()
        route_row = connection.execute(
            """
            SELECT payload_json FROM action_authority_routes_v2
             WHERE tenant_id = ? AND action_id = ?
            """,
            (attestation.tenant_id, attestation.action_id),
        ).fetchone()
        if context_row is None or policy_row is None or route_row is None:
            raise ValueError("trusted authority context is incomplete")
        context = GovernanceContextSnapshotV2.from_mapping(
            json.loads(str(context_row["payload_json"]))
        )
        policy = PolicyDecisionReceiptV2(
            **json.loads(str(policy_row["payload_json"]))
        )
        route = json.loads(str(route_row["payload_json"]))
        if (
            attestation.governance_snapshot_hash != context.snapshot_hash
            or attestation.policy_decision_hash != policy.decision_hash
            or attestation.route_hash != str(route.get("route_hash") or "")
        ):
            raise ValueError("staged attestation authority binding mismatch")
        if (
            route_closure.governance_snapshot_hash != context.snapshot_hash
            or route_closure.policy_decision_hash != policy.decision_hash
            or route_closure.route_hash != str(route.get("route_hash") or "")
        ):
            raise ValueError("staged route closure authority binding mismatch")
        if (
            authorization_lease.governance_snapshot_hash != context.snapshot_hash
            or authorization_lease.policy_decision_hash != policy.decision_hash
            or authorization_lease.route_closure_hash != route_closure.closure_hash
        ):
            raise ValueError("staged authorization lease binding mismatch")
        accepted = set(route_closure.accepted_attestation_ids)
        if attestation.attestation_id not in accepted:
            raise ValueError("final attestation is not counted by route closure")

        existing_attestation = connection.execute(
            """
            SELECT attestation_hash FROM action_authority_attestations_v2
             WHERE tenant_id = ? AND attestation_id = ?
            """,
            (attestation.tenant_id, attestation.attestation_id),
        ).fetchone()
        if existing_attestation is not None:
            if str(existing_attestation["attestation_hash"]) != attestation.attestation_hash:
                raise ValueError("attestation identity drift")
        else:
            connection.execute(
                """
                INSERT INTO action_authority_attestations_v2 (
                    tenant_id, action_id, attestation_id, attestation_hash,
                    step_id, principal_id, decision, issued_at, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    attestation.tenant_id,
                    attestation.action_id,
                    attestation.attestation_id,
                    attestation.attestation_hash,
                    attestation.step_id,
                    attestation.principal_id,
                    attestation.decision,
                    attestation.issued_at,
                    _json(attestation.to_dict()),
                ),
            )

        existing_closure = connection.execute(
            """
            SELECT closure_hash FROM action_authority_closures_v2
             WHERE tenant_id = ? AND action_id = ?
            """,
            (route_closure.tenant_id, route_closure.action_id),
        ).fetchone()
        if existing_closure is not None:
            if str(existing_closure["closure_hash"]) != route_closure.closure_hash:
                raise ValueError("route closure identity drift")
        else:
            connection.execute(
                """
                INSERT INTO action_authority_closures_v2 (
                    tenant_id, action_id, closure_hash, payload_json
                ) VALUES (?, ?, ?, ?)
                """,
                (
                    route_closure.tenant_id,
                    route_closure.action_id,
                    route_closure.closure_hash,
                    _json(route_closure.to_dict()),
                ),
            )

        current_generation = connection.execute(
            """
            SELECT COALESCE(MAX(authorization_generation), 0) AS generation
              FROM action_authorization_leases_v2
             WHERE tenant_id = ? AND action_id = ?
            """,
            (authorization_lease.tenant_id, authorization_lease.action_id),
        ).fetchone()
        expected_generation = int(current_generation["generation"]) + 1
        existing_lease = connection.execute(
            """
            SELECT lease_hash FROM action_authorization_leases_v2
             WHERE tenant_id = ? AND action_id = ? AND route_closure_hash = ?
            """,
            (
                authorization_lease.tenant_id,
                authorization_lease.action_id,
                authorization_lease.route_closure_hash,
            ),
        ).fetchone()
        if existing_lease is not None:
            if str(existing_lease["lease_hash"]) != authorization_lease.lease_hash:
                raise ValueError("authorization lease identity drift")
            return
        if authorization_lease.authorization_generation != expected_generation:
            raise ValueError("authorization generation is stale")
        connection.execute(
            """
            INSERT INTO action_authorization_leases_v2 (
                tenant_id, action_id, authorization_generation, lease_id,
                lease_hash, route_closure_hash, payload_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                authorization_lease.tenant_id,
                authorization_lease.action_id,
                authorization_lease.authorization_generation,
                authorization_lease.lease_id,
                authorization_lease.lease_hash,
                authorization_lease.route_closure_hash,
                _json(authorization_lease.to_dict()),
            ),
        )

    def current_authorization_lease(self, tenant_id: str, action_id: str) -> AuthorizationLeaseV2 | None:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT payload_json FROM action_authorization_leases_v2
                 WHERE tenant_id = ? AND action_id = ?
                 ORDER BY authorization_generation DESC LIMIT 1
                """,
                (tenant_id, action_id),
            ).fetchone()
        return AuthorizationLeaseV2(**json.loads(str(row["payload_json"]))) if row else None

    def list_authorization_leases(self, tenant_id: str, action_id: str) -> tuple[AuthorizationLeaseV2, ...]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT payload_json FROM action_authorization_leases_v2
                 WHERE tenant_id = ? AND action_id = ?
                 ORDER BY authorization_generation
                """,
                (tenant_id, action_id),
            ).fetchall()
        return tuple(AuthorizationLeaseV2(**json.loads(str(row["payload_json"]))) for row in rows)

    def revocation_watermark(self, tenant_id: str, action_id: str) -> int:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT COALESCE(MAX(revocation_watermark), 0) AS watermark
                  FROM action_authority_revocations_v2
                 WHERE tenant_id = ? AND action_id = ?
                """,
                (tenant_id, action_id),
            ).fetchone()
        return int(row["watermark"])

    def append_revocation(
        self,
        *,
        tenant_id: str,
        action_id: str,
        principal_id: str,
        reason_code: str,
        revoked_at: str,
    ) -> int:
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """
                SELECT COALESCE(MAX(revocation_watermark), 0) AS watermark
                  FROM action_authority_revocations_v2
                 WHERE tenant_id = ? AND action_id = ?
                """,
                (tenant_id, action_id),
            ).fetchone()
            watermark = int(row["watermark"]) + 1
            payload = {
                "schema_version": "yuvin.authority_revocation.v2",
                "tenant_id": tenant_id,
                "action_id": action_id,
                "revocation_watermark": watermark,
                "principal_id": principal_id,
                "reason_code": reason_code,
                "revoked_at": revoked_at,
            }
            record_hash = canonical_payload_hash(payload)
            connection.execute(
                """
                INSERT INTO action_authority_revocations_v2 (
                    tenant_id, action_id, revocation_watermark, principal_id,
                    reason_code, revoked_at, record_hash, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    tenant_id,
                    action_id,
                    watermark,
                    principal_id,
                    reason_code,
                    revoked_at,
                    record_hash,
                    _json({**payload, "record_hash": record_hash}),
                ),
            )
        return watermark

    def _singleton_payload(self, table: str, tenant_id: str, action_id: str) -> dict[str, Any] | None:
        allowed = {
            "action_authority_contexts_v2",
            "action_authority_policy_decisions_v2",
            "action_authority_routes_v2",
            "action_authority_closures_v2",
        }
        if table not in allowed:
            raise ValueError("unsupported authority table")
        with self._connect() as connection:
            row = connection.execute(
                f"SELECT payload_json FROM {table} WHERE tenant_id = ? AND action_id = ?",
                (str(tenant_id), str(action_id)),
            ).fetchone()
        return json.loads(str(row["payload_json"])) if row else None


__all__ = ["SQLiteActionAuthorityStore"]
