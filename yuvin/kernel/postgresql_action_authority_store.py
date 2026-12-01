"""PostgreSQL trusted authority repository sharing the canonical transaction domain."""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from yuvin.kernel.action_authority_contracts import (
    ApprovalAttestationV2,
    ApprovalRouteClosureReceiptV2,
    AuthorizationLeaseV2,
    GovernanceContextSnapshotV2,
    PolicyDecisionReceiptV2,
)
from yuvin.kernel.action_read_models import canonical_payload_hash
from yuvin.kernel.postgresql_action_state_store import (
    PostgreSQLActionStateStore,
)


class PostgreSQLActionAuthorityStore:
    """Immutable proof records co-located with the PostgreSQL action writer."""

    _SINGLETONS = {
        "action_authority_contexts_v2": "content_hash",
        "action_authority_policy_decisions_v2": "content_hash",
        "action_authority_routes_v2": "route_hash",
        "action_authority_closures_v2": "closure_hash",
    }

    def __init__(self, state_store: PostgreSQLActionStateStore) -> None:
        if not isinstance(state_store, PostgreSQLActionStateStore):
            raise TypeError("state_store must be PostgreSQLActionStateStore")
        self.state_store = state_store
        self.schema = state_store.schema
        self._init_schema()

    def _init_schema(self) -> None:
        statements = (
            """
            CREATE TABLE IF NOT EXISTS action_authority_contexts_v2 (
                tenant_id TEXT NOT NULL,
                action_id TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                payload_json JSONB NOT NULL,
                PRIMARY KEY (tenant_id, action_id)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS action_authority_policy_decisions_v2 (
                tenant_id TEXT NOT NULL,
                action_id TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                payload_json JSONB NOT NULL,
                PRIMARY KEY (tenant_id, action_id)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS action_authority_routes_v2 (
                tenant_id TEXT NOT NULL,
                action_id TEXT NOT NULL,
                route_hash TEXT NOT NULL,
                payload_json JSONB NOT NULL,
                PRIMARY KEY (tenant_id, action_id)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS action_authority_attestations_v2 (
                tenant_id TEXT NOT NULL,
                action_id TEXT NOT NULL,
                attestation_id TEXT NOT NULL,
                attestation_hash TEXT NOT NULL,
                step_id TEXT NOT NULL,
                principal_id TEXT NOT NULL,
                decision TEXT NOT NULL,
                issued_at TIMESTAMPTZ NOT NULL,
                payload_json JSONB NOT NULL,
                PRIMARY KEY (tenant_id, attestation_id)
            )
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_action_authority_attestations_action_v2
                ON action_authority_attestations_v2 (
                    tenant_id, action_id, step_id, issued_at
                )
            """,
            """
            CREATE TABLE IF NOT EXISTS action_authority_closures_v2 (
                tenant_id TEXT NOT NULL,
                action_id TEXT NOT NULL,
                closure_hash TEXT NOT NULL,
                payload_json JSONB NOT NULL,
                PRIMARY KEY (tenant_id, action_id),
                UNIQUE (tenant_id, closure_hash)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS action_authorization_leases_v2 (
                tenant_id TEXT NOT NULL,
                action_id TEXT NOT NULL,
                authorization_generation BIGINT NOT NULL,
                lease_id TEXT NOT NULL,
                lease_hash TEXT NOT NULL,
                route_closure_hash TEXT NOT NULL,
                payload_json JSONB NOT NULL,
                PRIMARY KEY (tenant_id, action_id, authorization_generation),
                UNIQUE (tenant_id, lease_id),
                UNIQUE (tenant_id, action_id, route_closure_hash)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS action_authority_revocations_v2 (
                tenant_id TEXT NOT NULL,
                action_id TEXT NOT NULL,
                revocation_watermark BIGINT NOT NULL,
                principal_id TEXT NOT NULL,
                reason_code TEXT NOT NULL,
                revoked_at TIMESTAMPTZ NOT NULL,
                record_hash TEXT NOT NULL,
                payload_json JSONB NOT NULL,
                PRIMARY KEY (tenant_id, action_id, revocation_watermark)
            )
            """,
        )
        with self.state_store._transaction() as connection:
            for statement in statements:
                connection.execute(statement)

    def _singleton_payload(
        self, table: str, tenant_id: str, action_id: str
    ) -> dict[str, Any] | None:
        if table not in self._SINGLETONS:
            raise ValueError("unsupported authority table")
        with self.state_store._transaction() as connection:
            row = connection.execute(
                self.state_store._sql.SQL(
                    "SELECT payload_json FROM {} "
                    "WHERE tenant_id = %s AND action_id = %s"
                ).format(self.state_store._sql.Identifier(table)),
                (str(tenant_id), str(action_id)),
            ).fetchone()
        return dict(row["payload_json"]) if row else None

    def _put_singleton(
        self,
        *,
        table: str,
        tenant_id: str,
        action_id: str,
        content_hash: str,
        payload: Mapping[str, Any],
    ) -> None:
        from psycopg.types.json import Jsonb

        hash_column = self._SINGLETONS.get(table)
        if not hash_column:
            raise ValueError("unsupported authority table")
        with self.state_store._transaction() as connection:
            self.state_store._lock_keys(
                connection, f"authority:{tenant_id}:{action_id}:{table}"
            )
            query = self.state_store._sql.SQL(
                "SELECT {} FROM {} WHERE tenant_id = %s AND action_id = %s"
            ).format(
                self.state_store._sql.Identifier(hash_column),
                self.state_store._sql.Identifier(table),
            )
            existing = connection.execute(query, (tenant_id, action_id)).fetchone()
            if existing:
                if existing[hash_column] != content_hash:
                    raise ValueError(f"{table} identity drift")
                return
            insert = self.state_store._sql.SQL(
                "INSERT INTO {} (tenant_id, action_id, {}, payload_json) "
                "VALUES (%s, %s, %s, %s)"
            ).format(
                self.state_store._sql.Identifier(table),
                self.state_store._sql.Identifier(hash_column),
            )
            connection.execute(
                insert, (tenant_id, action_id, content_hash, Jsonb(dict(payload)))
            )

    def put_governance_snapshot(
        self, record: GovernanceContextSnapshotV2
    ) -> GovernanceContextSnapshotV2:
        self._put_singleton(
            table="action_authority_contexts_v2",
            tenant_id=record.tenant_id,
            action_id=record.action_id,
            content_hash=record.snapshot_hash,
            payload=record.to_dict(),
        )
        return record

    def governance_snapshot(
        self, tenant_id: str, action_id: str
    ) -> GovernanceContextSnapshotV2 | None:
        payload = self._singleton_payload(
            "action_authority_contexts_v2", tenant_id, action_id
        )
        return GovernanceContextSnapshotV2.from_mapping(payload) if payload else None

    def put_policy_decision(
        self, record: PolicyDecisionReceiptV2
    ) -> PolicyDecisionReceiptV2:
        context = self.governance_snapshot(record.tenant_id, record.action_id)
        if context is None or context.snapshot_hash != record.governance_snapshot_hash:
            raise ValueError(
                "policy decision governance context is unavailable or mismatched"
            )
        self._put_singleton(
            table="action_authority_policy_decisions_v2",
            tenant_id=record.tenant_id,
            action_id=record.action_id,
            content_hash=record.decision_hash,
            payload=record.to_dict(),
        )
        return record

    def policy_decision(
        self, tenant_id: str, action_id: str
    ) -> PolicyDecisionReceiptV2 | None:
        payload = self._singleton_payload(
            "action_authority_policy_decisions_v2", tenant_id, action_id
        )
        return PolicyDecisionReceiptV2(**payload) if payload else None

    def put_route(
        self,
        *,
        tenant_id: str,
        action_id: str,
        route_hash: str,
        payload: Mapping[str, Any],
    ) -> None:
        self._put_singleton(
            table="action_authority_routes_v2",
            tenant_id=tenant_id,
            action_id=action_id,
            content_hash=route_hash,
            payload=payload,
        )

    def route(self, tenant_id: str, action_id: str) -> dict[str, Any] | None:
        return self._singleton_payload(
            "action_authority_routes_v2", tenant_id, action_id
        )

    def put_attestation(
        self, record: ApprovalAttestationV2
    ) -> ApprovalAttestationV2:
        from psycopg.types.json import Jsonb

        context = self.governance_snapshot(record.tenant_id, record.action_id)
        policy = self.policy_decision(record.tenant_id, record.action_id)
        if context is None or policy is None:
            raise ValueError("trusted authority context is incomplete")
        if (
            record.governance_snapshot_hash != context.snapshot_hash
            or record.policy_decision_hash != policy.decision_hash
        ):
            raise ValueError("attestation authority binding mismatch")
        with self.state_store._transaction() as connection:
            self.state_store._lock_keys(
                connection,
                f"attestation:{record.tenant_id}:{record.attestation_id}",
            )
            existing = connection.execute(
                """
                SELECT attestation_hash FROM action_authority_attestations_v2
                 WHERE tenant_id = %s AND attestation_id = %s
                """,
                (record.tenant_id, record.attestation_id),
            ).fetchone()
            if existing:
                if existing["attestation_hash"] != record.attestation_hash:
                    raise ValueError("attestation identity drift")
                return record
            connection.execute(
                """
                INSERT INTO action_authority_attestations_v2 (
                    tenant_id, action_id, attestation_id, attestation_hash,
                    step_id, principal_id, decision, issued_at, payload_json
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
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
                    Jsonb(record.to_dict()),
                ),
            )
        return record

    def list_attestations(
        self, tenant_id: str, action_id: str
    ) -> tuple[ApprovalAttestationV2, ...]:
        with self.state_store._transaction() as connection:
            rows = connection.execute(
                """
                SELECT payload_json FROM action_authority_attestations_v2
                 WHERE tenant_id = %s AND action_id = %s
                 ORDER BY issued_at, attestation_id
                """,
                (tenant_id, action_id),
            ).fetchall()
        return tuple(ApprovalAttestationV2(**dict(row["payload_json"])) for row in rows)

    def put_route_closure(
        self, record: ApprovalRouteClosureReceiptV2
    ) -> ApprovalRouteClosureReceiptV2:
        self._put_singleton(
            table="action_authority_closures_v2",
            tenant_id=record.tenant_id,
            action_id=record.action_id,
            content_hash=record.closure_hash,
            payload=record.to_dict(),
        )
        return record

    def route_closure(
        self, tenant_id: str, action_id: str
    ) -> ApprovalRouteClosureReceiptV2 | None:
        payload = self._singleton_payload(
            "action_authority_closures_v2", tenant_id, action_id
        )
        return ApprovalRouteClosureReceiptV2(**payload) if payload else None

    def next_authorization_generation(self, tenant_id: str, action_id: str) -> int:
        with self.state_store._transaction() as connection:
            self.state_store._lock_keys(
                connection, f"authorization:{tenant_id}:{action_id}"
            )
            row = connection.execute(
                """
                SELECT COALESCE(MAX(authorization_generation), 0) AS generation
                  FROM action_authorization_leases_v2
                 WHERE tenant_id = %s AND action_id = %s
                """,
                (tenant_id, action_id),
            ).fetchone()
        return int(row["generation"]) + 1

    def put_authorization_lease(
        self, record: AuthorizationLeaseV2
    ) -> AuthorizationLeaseV2:
        from psycopg.types.json import Jsonb

        context = self.governance_snapshot(record.tenant_id, record.action_id)
        closure = self.route_closure(record.tenant_id, record.action_id)
        if context is None or closure is None:
            raise ValueError("authorization lease authority chain is incomplete")
        if (
            record.governance_snapshot_hash != context.snapshot_hash
            or record.route_closure_hash != closure.closure_hash
        ):
            raise ValueError("authorization lease authority binding mismatch")
        with self.state_store._transaction() as connection:
            self.state_store._lock_keys(
                connection, f"authorization:{record.tenant_id}:{record.action_id}"
            )
            existing = connection.execute(
                """
                SELECT lease_hash, payload_json
                  FROM action_authorization_leases_v2
                 WHERE tenant_id = %s AND action_id = %s
                   AND route_closure_hash = %s
                """,
                (
                    record.tenant_id,
                    record.action_id,
                    record.route_closure_hash,
                ),
            ).fetchone()
            if existing:
                if existing["lease_hash"] != record.lease_hash:
                    raise ValueError("authorization lease identity drift")
                return AuthorizationLeaseV2(**dict(existing["payload_json"]))
            current = connection.execute(
                """
                SELECT COALESCE(MAX(authorization_generation), 0) AS generation
                  FROM action_authorization_leases_v2
                 WHERE tenant_id = %s AND action_id = %s
                """,
                (record.tenant_id, record.action_id),
            ).fetchone()
            if record.authorization_generation != int(current["generation"]) + 1:
                raise ValueError("authorization generation is stale")
            connection.execute(
                """
                INSERT INTO action_authorization_leases_v2 (
                    tenant_id, action_id, authorization_generation, lease_id,
                    lease_hash, route_closure_hash, payload_json
                ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    record.tenant_id,
                    record.action_id,
                    record.authorization_generation,
                    record.lease_id,
                    record.lease_hash,
                    record.route_closure_hash,
                    Jsonb(record.to_dict()),
                ),
            )
        return record

    def persist_authorization_bundle_on_postgresql_connection(
        self,
        connection: Any,
        *,
        schema: str,
        attestation: ApprovalAttestationV2,
        route_closure: ApprovalRouteClosureReceiptV2,
        authorization_lease: AuthorizationLeaseV2,
    ) -> None:
        """Persist final quorum proof inside the action transition transaction."""
        from psycopg.types.json import Jsonb

        if schema != self.schema:
            raise ValueError("authority and action stores do not share one schema")
        context_row = connection.execute(
            """
            SELECT payload_json FROM action_authority_contexts_v2
             WHERE tenant_id = %s AND action_id = %s
            """,
            (attestation.tenant_id, attestation.action_id),
        ).fetchone()
        policy_row = connection.execute(
            """
            SELECT payload_json FROM action_authority_policy_decisions_v2
             WHERE tenant_id = %s AND action_id = %s
            """,
            (attestation.tenant_id, attestation.action_id),
        ).fetchone()
        route_row = connection.execute(
            """
            SELECT payload_json FROM action_authority_routes_v2
             WHERE tenant_id = %s AND action_id = %s
            """,
            (attestation.tenant_id, attestation.action_id),
        ).fetchone()
        if not context_row or not policy_row or not route_row:
            raise ValueError("trusted authority context is incomplete")
        context = GovernanceContextSnapshotV2.from_mapping(
            dict(context_row["payload_json"])
        )
        policy = PolicyDecisionReceiptV2(**dict(policy_row["payload_json"]))
        route = dict(route_row["payload_json"])
        if (
            attestation.governance_snapshot_hash != context.snapshot_hash
            or attestation.policy_decision_hash != policy.decision_hash
            or attestation.route_hash != str(route.get("route_hash") or "")
            or route_closure.governance_snapshot_hash != context.snapshot_hash
            or route_closure.policy_decision_hash != policy.decision_hash
            or route_closure.route_hash != str(route.get("route_hash") or "")
            or authorization_lease.governance_snapshot_hash != context.snapshot_hash
            or authorization_lease.policy_decision_hash != policy.decision_hash
            or authorization_lease.route_closure_hash != route_closure.closure_hash
        ):
            raise ValueError("staged authorization bundle binding mismatch")
        if attestation.attestation_id not in set(
            route_closure.accepted_attestation_ids
        ):
            raise ValueError("final attestation is not counted by route closure")

        existing_attestation = connection.execute(
            """
            SELECT attestation_hash FROM action_authority_attestations_v2
             WHERE tenant_id = %s AND attestation_id = %s
            """,
            (attestation.tenant_id, attestation.attestation_id),
        ).fetchone()
        if existing_attestation:
            if existing_attestation["attestation_hash"] != attestation.attestation_hash:
                raise ValueError("attestation identity drift")
        else:
            connection.execute(
                """
                INSERT INTO action_authority_attestations_v2 (
                    tenant_id, action_id, attestation_id, attestation_hash,
                    step_id, principal_id, decision, issued_at, payload_json
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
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
                    Jsonb(attestation.to_dict()),
                ),
            )
        existing_closure = connection.execute(
            """
            SELECT closure_hash FROM action_authority_closures_v2
             WHERE tenant_id = %s AND action_id = %s
            """,
            (route_closure.tenant_id, route_closure.action_id),
        ).fetchone()
        if existing_closure:
            if existing_closure["closure_hash"] != route_closure.closure_hash:
                raise ValueError("route closure identity drift")
        else:
            connection.execute(
                """
                INSERT INTO action_authority_closures_v2 (
                    tenant_id, action_id, closure_hash, payload_json
                ) VALUES (%s, %s, %s, %s)
                """,
                (
                    route_closure.tenant_id,
                    route_closure.action_id,
                    route_closure.closure_hash,
                    Jsonb(route_closure.to_dict()),
                ),
            )
        existing_lease = connection.execute(
            """
            SELECT lease_hash FROM action_authorization_leases_v2
             WHERE tenant_id = %s AND action_id = %s
               AND route_closure_hash = %s
            """,
            (
                authorization_lease.tenant_id,
                authorization_lease.action_id,
                authorization_lease.route_closure_hash,
            ),
        ).fetchone()
        if existing_lease:
            if existing_lease["lease_hash"] != authorization_lease.lease_hash:
                raise ValueError("authorization lease identity drift")
            return
        current = connection.execute(
            """
            SELECT COALESCE(MAX(authorization_generation), 0) AS generation
              FROM action_authorization_leases_v2
             WHERE tenant_id = %s AND action_id = %s
            """,
            (authorization_lease.tenant_id, authorization_lease.action_id),
        ).fetchone()
        if authorization_lease.authorization_generation != int(
            current["generation"]
        ) + 1:
            raise ValueError("authorization generation is stale")
        connection.execute(
            """
            INSERT INTO action_authorization_leases_v2 (
                tenant_id, action_id, authorization_generation, lease_id,
                lease_hash, route_closure_hash, payload_json
            ) VALUES (%s, %s, %s, %s, %s, %s, %s)
            """,
            (
                authorization_lease.tenant_id,
                authorization_lease.action_id,
                authorization_lease.authorization_generation,
                authorization_lease.lease_id,
                authorization_lease.lease_hash,
                authorization_lease.route_closure_hash,
                Jsonb(authorization_lease.to_dict()),
            ),
        )

    def current_authorization_lease(
        self, tenant_id: str, action_id: str
    ) -> AuthorizationLeaseV2 | None:
        with self.state_store._transaction() as connection:
            row = connection.execute(
                """
                SELECT payload_json FROM action_authorization_leases_v2
                 WHERE tenant_id = %s AND action_id = %s
                 ORDER BY authorization_generation DESC LIMIT 1
                """,
                (tenant_id, action_id),
            ).fetchone()
        return AuthorizationLeaseV2(**dict(row["payload_json"])) if row else None

    def list_authorization_leases(
        self, tenant_id: str, action_id: str
    ) -> tuple[AuthorizationLeaseV2, ...]:
        with self.state_store._transaction() as connection:
            rows = connection.execute(
                """
                SELECT payload_json FROM action_authorization_leases_v2
                 WHERE tenant_id = %s AND action_id = %s
                 ORDER BY authorization_generation
                """,
                (tenant_id, action_id),
            ).fetchall()
        return tuple(AuthorizationLeaseV2(**dict(row["payload_json"])) for row in rows)

    def revocation_watermark(self, tenant_id: str, action_id: str) -> int:
        with self.state_store._transaction() as connection:
            row = connection.execute(
                """
                SELECT COALESCE(MAX(revocation_watermark), 0) AS watermark
                  FROM action_authority_revocations_v2
                 WHERE tenant_id = %s AND action_id = %s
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
        from psycopg.types.json import Jsonb

        with self.state_store._transaction() as connection:
            self.state_store._lock_keys(
                connection, f"revocation:{tenant_id}:{action_id}"
            )
            row = connection.execute(
                """
                SELECT COALESCE(MAX(revocation_watermark), 0) AS watermark
                  FROM action_authority_revocations_v2
                 WHERE tenant_id = %s AND action_id = %s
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
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (
                    tenant_id,
                    action_id,
                    watermark,
                    principal_id,
                    reason_code,
                    revoked_at,
                    record_hash,
                    Jsonb({**payload, "record_hash": record_hash}),
                ),
            )
        return watermark


__all__ = ["PostgreSQLActionAuthorityStore"]
