"""PostgreSQL immutable product-trust registry."""
from __future__ import annotations

from typing import Any

from yuvin.kernel.action_proposal_intake_contracts import sha256_payload
from yuvin.kernel.postgresql_action_state_store import (
    PostgreSQLActionStateStore,
    _iso,
)
from yuvin.kernel.product_trust_contracts import (
    PRODUCT_TRUST_ACTIVATION_RECEIPT_SCHEMA_VERSION,
    ProductTrustActivationReceiptV1,
    ProductTrustContractError,
    StoredProductTrustContractV1,
    _CONTRACT_KINDS,
)


class PostgreSQLProductTrustRegistry:
    def __init__(
        self,
        state_store: PostgreSQLActionStateStore,
        *,
        allow_direct_activation: bool = True,
    ) -> None:
        self.state_store = state_store
        self.allow_direct_activation = bool(allow_direct_activation)
        with state_store._transaction() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS product_trust_contract_revisions_v1 (
                    tenant_id TEXT NOT NULL,
                    environment TEXT NOT NULL,
                    workflow_id TEXT NOT NULL,
                    contract_kind TEXT NOT NULL,
                    contract_id TEXT NOT NULL,
                    revision_id TEXT NOT NULL,
                    content_hash TEXT NOT NULL,
                    payload_json JSONB NOT NULL,
                    created_at TIMESTAMPTZ NOT NULL,
                    created_by TEXT NOT NULL,
                    PRIMARY KEY (
                        tenant_id, environment, workflow_id, contract_kind,
                        contract_id, revision_id
                    )
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS product_trust_contract_active_v1 (
                    tenant_id TEXT NOT NULL,
                    environment TEXT NOT NULL,
                    workflow_id TEXT NOT NULL,
                    contract_kind TEXT NOT NULL,
                    contract_id TEXT NOT NULL,
                    revision_id TEXT NOT NULL,
                    content_hash TEXT NOT NULL,
                    activated_at TIMESTAMPTZ NOT NULL,
                    activated_by TEXT NOT NULL,
                    receipt_json JSONB NOT NULL,
                    PRIMARY KEY (
                        tenant_id, environment, workflow_id, contract_kind,
                        contract_id
                    )
                )
                """
            )

    def activate(
        self, contract: Any, *, actor_id: str
    ) -> ProductTrustActivationReceiptV1:
        from psycopg.types.json import Jsonb

        if not self.allow_direct_activation:
            raise ProductTrustContractError(
                "direct_product_trust_activation_retired",
                "Production product-trust changes require a canonical governed configuration meta-action.",
            )
        payload = contract.to_dict()
        contract_kind = _CONTRACT_KINDS.get(str(payload.get("schema_version") or ""))
        if not contract_kind:
            raise ProductTrustContractError(
                "contract_kind_unknown", "Unsupported product trust contract."
            )
        actor = str(actor_id or "").strip()
        if not actor:
            raise ProductTrustContractError("actor_required", "actor_id is required")
        tenant_id = str(payload["tenant_id"])
        environment = str(payload["environment"])
        workflow_id = str(
            payload.get("workflow_id") or payload.get("provider_id") or ""
        )
        contract_id = str(
            payload.get("policy_id")
            or payload.get("route_id")
            or payload.get("provider_id")
            or payload.get("source_id")
            or payload.get("verification_id")
            or ""
        )
        revision_id = str(payload["revision_id"])
        content_hash = str(payload["content_hash"])
        lock_key = (
            f"product-trust:{tenant_id}:{environment}:{workflow_id}:"
            f"{contract_kind}:{contract_id}"
        )
        with self.state_store._transaction() as connection:
            self.state_store._lock_keys(connection, lock_key)
            existing = connection.execute(
                """
                SELECT content_hash FROM product_trust_contract_revisions_v1
                 WHERE tenant_id = %s AND environment = %s AND workflow_id = %s
                   AND contract_kind = %s AND contract_id = %s
                   AND revision_id = %s
                """,
                (
                    tenant_id,
                    environment,
                    workflow_id,
                    contract_kind,
                    contract_id,
                    revision_id,
                ),
            ).fetchone()
            if existing and existing["content_hash"] != content_hash:
                raise ProductTrustContractError(
                    "revision_identity_drift",
                    "Immutable contract revision changed content.",
                )
            active = connection.execute(
                """
                SELECT content_hash FROM product_trust_contract_active_v1
                 WHERE tenant_id = %s AND environment = %s AND workflow_id = %s
                   AND contract_kind = %s AND contract_id = %s
                """,
                (
                    tenant_id,
                    environment,
                    workflow_id,
                    contract_kind,
                    contract_id,
                ),
            ).fetchone()
            previous_hash = active["content_hash"] if active else ""
            if previous_hash == content_hash:
                raise ProductTrustContractError(
                    "duplicate_active_contract",
                    "This contract revision is already active.",
                )
            now = self.state_store._database_now(connection)
            if existing is None:
                connection.execute(
                    """
                    INSERT INTO product_trust_contract_revisions_v1 (
                        tenant_id, environment, workflow_id, contract_kind,
                        contract_id, revision_id, content_hash, payload_json,
                        created_at, created_by
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        tenant_id,
                        environment,
                        workflow_id,
                        contract_kind,
                        contract_id,
                        revision_id,
                        content_hash,
                        Jsonb(payload),
                        now,
                        actor,
                    ),
                )
            receipt_base = {
                "schema_version": PRODUCT_TRUST_ACTIVATION_RECEIPT_SCHEMA_VERSION,
                "tenant_id": tenant_id,
                "environment": environment,
                "workflow_id": workflow_id,
                "contract_kind": contract_kind,
                "contract_id": contract_id,
                "revision_id": revision_id,
                "content_hash": content_hash,
                "activated_by": actor,
                "activated_at": _iso(now),
                "previous_active_content_hash": previous_hash,
                "canonical_action_state_mutated": False,
            }
            receipt = ProductTrustActivationReceiptV1(
                tenant_id=tenant_id,
                environment=environment,
                workflow_id=workflow_id,
                contract_kind=contract_kind,
                contract_id=contract_id,
                revision_id=revision_id,
                content_hash=content_hash,
                activated_by=actor,
                activated_at=_iso(now),
                previous_active_content_hash=previous_hash,
                receipt_hash=sha256_payload(receipt_base),
            )
            connection.execute(
                """
                INSERT INTO product_trust_contract_active_v1 (
                    tenant_id, environment, workflow_id, contract_kind,
                    contract_id, revision_id, content_hash, activated_at,
                    activated_by, receipt_json
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (
                    tenant_id, environment, workflow_id, contract_kind,
                    contract_id
                ) DO UPDATE SET
                    revision_id = EXCLUDED.revision_id,
                    content_hash = EXCLUDED.content_hash,
                    activated_at = EXCLUDED.activated_at,
                    activated_by = EXCLUDED.activated_by,
                    receipt_json = EXCLUDED.receipt_json
                """,
                (
                    tenant_id,
                    environment,
                    workflow_id,
                    contract_kind,
                    contract_id,
                    revision_id,
                    content_hash,
                    now,
                    actor,
                    Jsonb(receipt.to_dict()),
                ),
            )
        return receipt

    @staticmethod
    def _stored(row: Any) -> StoredProductTrustContractV1:
        return StoredProductTrustContractV1(
            tenant_id=row["tenant_id"],
            environment=row["environment"],
            workflow_id=row["workflow_id"],
            contract_kind=row["contract_kind"],
            contract_id=row["contract_id"],
            revision_id=row["revision_id"],
            content_hash=row["content_hash"],
            payload=dict(row["payload_json"]),
            activation_receipt=dict(row["receipt_json"]),
        )

    def list_active(
        self,
        *,
        tenant_id: str,
        environment: str,
        contract_kind: str = "",
    ) -> list[StoredProductTrustContractV1]:
        params: list[Any] = [
            str(tenant_id or "").strip(),
            str(environment or "").strip(),
        ]
        where = "a.tenant_id = %s AND a.environment = %s"
        if contract_kind:
            where += " AND a.contract_kind = %s"
            params.append(str(contract_kind))
        with self.state_store._transaction() as connection:
            rows = connection.execute(
                f"""
                SELECT r.payload_json, a.receipt_json, a.*
                  FROM product_trust_contract_active_v1 a
                  JOIN product_trust_contract_revisions_v1 r
                    ON a.tenant_id = r.tenant_id
                   AND a.environment = r.environment
                   AND a.workflow_id = r.workflow_id
                   AND a.contract_kind = r.contract_kind
                   AND a.contract_id = r.contract_id
                   AND a.revision_id = r.revision_id
                 WHERE {where}
                 ORDER BY a.contract_kind, a.contract_id
                """,
                tuple(params),
            ).fetchall()
        return [self._stored(row) for row in rows]

    def get_active(
        self,
        *,
        tenant_id: str,
        environment: str,
        workflow_id: str,
        contract_kind: str,
        contract_id: str,
    ) -> StoredProductTrustContractV1 | None:
        with self.state_store._transaction() as connection:
            row = connection.execute(
                """
                SELECT r.payload_json, a.receipt_json, a.*
                  FROM product_trust_contract_active_v1 a
                  JOIN product_trust_contract_revisions_v1 r
                    ON a.tenant_id = r.tenant_id
                   AND a.environment = r.environment
                   AND a.workflow_id = r.workflow_id
                   AND a.contract_kind = r.contract_kind
                   AND a.contract_id = r.contract_id
                   AND a.revision_id = r.revision_id
                 WHERE a.tenant_id = %s AND a.environment = %s
                   AND a.workflow_id = %s AND a.contract_kind = %s
                   AND a.contract_id = %s
                """,
                (
                    str(tenant_id or "").strip(),
                    str(environment or "").strip(),
                    str(workflow_id or "").strip(),
                    str(contract_kind or "").strip(),
                    str(contract_id or "").strip(),
                ),
            ).fetchone()
        return self._stored(row) if row else None


__all__ = ["PostgreSQLProductTrustRegistry"]
