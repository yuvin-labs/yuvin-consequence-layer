"""Atomic canonical trust activation with read-only product-control projection.

The product-trust registry is the authority consumed by runtime authorization.
The product-control registry remains the operator/read-model projection.  This
coordinator is the only bridge allowed to advance both active pointers for a
governed configuration meta-action.
"""
from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Mapping

from yuvin.kernel.product_control_plane import (
    CompiledProductRecordV1,
    PRODUCT_CONTROL_COMMAND_JOURNAL_SCHEMA_VERSION,
    ProductControlCommandJournalEntry,
    ProductControlPlaneError,
    SQLiteProductControlPlaneStore,
    canonical_json,
    sha256_payload,
)
from yuvin.kernel.product_trust_contracts import (
    ProductTrustActivationReceiptV1,
    SQLiteProductTrustRegistry,
    StoredProductTrustContractV1,
)


CANONICAL_TRUST_RECORD_TYPES = frozenset(
    {
        "policy",
        "approval_route",
        "identity_provider",
        "evidence_source",
        "outcome_verification",
    }
)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class ProductTrustReconciliationReportV1:
    tenant_id: str
    environment: str
    workflow_id: str
    record_type: str
    record_id: str
    canonical_content_hash: str
    projection_content_hash: str
    status: str
    authorization_blocked: bool
    schema_version: str = "yuvin.product_trust_reconciliation.v1"

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "schema_version": self.schema_version,
            "tenant_id": self.tenant_id,
            "environment": self.environment,
            "workflow_id": self.workflow_id,
            "record_type": self.record_type,
            "record_id": self.record_id,
            "canonical_content_hash": self.canonical_content_hash,
            "projection_content_hash": self.projection_content_hash,
            "status": self.status,
            "authorization_blocked": self.authorization_blocked,
        }
        payload["report_hash"] = sha256_payload(payload)
        return payload


class SQLiteGovernedConfigurationRegistryCoordinator:
    """Own the atomic trust-authority plus operator-projection commit."""

    def __init__(
        self,
        *,
        product_control_store: SQLiteProductControlPlaneStore,
        product_trust_registry: SQLiteProductTrustRegistry,
    ) -> None:
        if product_control_store.path.resolve() != product_trust_registry.path.resolve():
            raise ValueError("configuration_registry_database_mismatch")
        self.product_control_store = product_control_store
        self.product_trust_registry = product_trust_registry

    def reconcile(
        self,
        *,
        tenant_id: str,
        environment: str,
        workflow_id: str,
        record_type: str,
        record_id: str,
    ) -> ProductTrustReconciliationReportV1:
        canonical = self.product_trust_registry.get_active(
            tenant_id=tenant_id,
            environment=environment,
            workflow_id=workflow_id,
            contract_kind=record_type,
            contract_id=record_id,
        )
        projection = self.product_control_store.get_active(
            tenant_id=tenant_id,
            environment=environment,
            record_type=record_type,
            record_id=record_id,
        )
        canonical_hash = canonical.content_hash if canonical is not None else ""
        projection_hash = projection.content_hash if projection is not None else ""
        if canonical_hash and projection_hash:
            status = "aligned" if canonical_hash == projection_hash else "conflict"
        elif canonical_hash:
            status = "canonical_only"
        elif projection_hash:
            status = "projection_only"
        else:
            status = "absent"
        return ProductTrustReconciliationReportV1(
            tenant_id=tenant_id,
            environment=environment,
            workflow_id=workflow_id,
            record_type=record_type,
            record_id=record_id,
            canonical_content_hash=canonical_hash,
            projection_content_hash=projection_hash,
            status=status,
            authorization_blocked=status
            in {"conflict", "canonical_only", "projection_only"},
        )

    def activate_and_project(
        self,
        *,
        record: CompiledProductRecordV1,
        canonical_contract: Mapping[str, Any],
        workflow_id: str,
        actor_id: str,
        command_id: str,
        fingerprint: str,
        authorization_lease_hash: str,
        result_metadata: Mapping[str, Any],
    ) -> ProductControlCommandJournalEntry:
        if record.record_type not in CANONICAL_TRUST_RECORD_TYPES:
            raise ValueError("configuration_record_not_canonical_trust")
        if str(canonical_contract.get("content_hash") or "") != record.content_hash:
            raise ValueError("configuration_trust_content_hash_mismatch")
        if str(canonical_contract.get("tenant_id") or "") != record.tenant_id:
            raise ValueError("configuration_trust_tenant_mismatch")
        if str(canonical_contract.get("environment") or "") != record.environment:
            raise ValueError("configuration_trust_environment_mismatch")
        contract_workflow_id = str(
            canonical_contract.get("workflow_id")
            or canonical_contract.get("provider_id")
            or ""
        )
        if contract_workflow_id != workflow_id:
            raise ValueError("configuration_trust_workflow_mismatch")
        if not authorization_lease_hash.startswith("sha256:"):
            raise ValueError("configuration_authorization_lease_hash_invalid")

        activated_at = _now_iso()
        with self.product_control_store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            journal_row = connection.execute(
                """
                SELECT * FROM product_control_command_journal_v1
                 WHERE tenant_id = ? AND environment = ? AND command_id = ?
                """,
                (record.tenant_id, record.environment, command_id),
            ).fetchone()
            if journal_row is not None:
                if str(journal_row["fingerprint"]) != fingerprint:
                    raise ProductControlPlaneError(
                        "product_control_command_id_conflict",
                        "Conflicting product-control command id reuse.",
                    )
                return self._journal_row(journal_row)

            canonical_active = connection.execute(
                """
                SELECT revision_id, content_hash
                  FROM product_trust_contract_active_v1
                 WHERE tenant_id = ? AND environment = ? AND workflow_id = ?
                   AND contract_kind = ? AND contract_id = ?
                """,
                (
                    record.tenant_id,
                    record.environment,
                    workflow_id,
                    record.record_type,
                    record.record_id,
                ),
            ).fetchone()
            projection_active = connection.execute(
                """
                SELECT revision_id, content_hash
                  FROM product_control_active_v1
                 WHERE tenant_id = ? AND environment = ?
                   AND record_type = ? AND record_id = ?
                """,
                (
                    record.tenant_id,
                    record.environment,
                    record.record_type,
                    record.record_id,
                ),
            ).fetchone()
            if (
                canonical_active is not None
                and projection_active is not None
                and str(canonical_active["content_hash"])
                != str(projection_active["content_hash"])
            ):
                raise ProductControlPlaneError(
                    "configuration_registry_conflict",
                    "Canonical product trust and product-control projection disagree.",
                )
            if (
                canonical_active is not None
                and projection_active is not None
                and str(canonical_active["content_hash"]) == record.content_hash
                and str(projection_active["content_hash"]) == record.content_hash
            ):
                raise ProductControlPlaneError(
                    "duplicate_active_revision",
                    "This canonical configuration revision is already active.",
                )

            trust_revision = connection.execute(
                """
                SELECT content_hash
                  FROM product_trust_contract_revisions_v1
                 WHERE tenant_id = ? AND environment = ? AND workflow_id = ?
                   AND contract_kind = ? AND contract_id = ? AND revision_id = ?
                """,
                (
                    record.tenant_id,
                    record.environment,
                    workflow_id,
                    record.record_type,
                    record.record_id,
                    record.revision_id,
                ),
            ).fetchone()
            projection_revision = connection.execute(
                """
                SELECT content_hash
                  FROM product_control_records_v1
                 WHERE tenant_id = ? AND environment = ?
                   AND record_type = ? AND record_id = ? AND revision_id = ?
                """,
                (
                    record.tenant_id,
                    record.environment,
                    record.record_type,
                    record.record_id,
                    record.revision_id,
                ),
            ).fetchone()
            for revision in (trust_revision, projection_revision):
                if revision is not None and str(revision["content_hash"]) != record.content_hash:
                    raise ProductControlPlaneError(
                        "revision_identity_drift",
                        "Immutable canonical configuration revision changed content.",
                    )

            previous_hash = (
                str(canonical_active["content_hash"])
                if canonical_active is not None
                else ""
            )
            trust_receipt_base = {
                "schema_version": "yuvin.product_trust.activation_receipt.v1",
                "tenant_id": record.tenant_id,
                "environment": record.environment,
                "workflow_id": workflow_id,
                "contract_kind": record.record_type,
                "contract_id": record.record_id,
                "revision_id": record.revision_id,
                "content_hash": record.content_hash,
                "activated_by": actor_id,
                "activated_at": activated_at,
                "previous_active_content_hash": previous_hash,
                "canonical_action_state_mutated": False,
            }
            trust_receipt = ProductTrustActivationReceiptV1(
                tenant_id=record.tenant_id,
                environment=record.environment,
                workflow_id=workflow_id,
                contract_kind=record.record_type,
                contract_id=record.record_id,
                revision_id=record.revision_id,
                content_hash=record.content_hash,
                activated_by=actor_id,
                activated_at=activated_at,
                previous_active_content_hash=previous_hash,
                receipt_hash=sha256_payload(trust_receipt_base),
            )
            trust_payload = dict(canonical_contract)
            if trust_revision is None:
                connection.execute(
                    """
                    INSERT INTO product_trust_contract_revisions_v1 (
                        tenant_id, environment, workflow_id, contract_kind,
                        contract_id, revision_id, content_hash, payload_json,
                        created_at, created_by
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record.tenant_id,
                        record.environment,
                        workflow_id,
                        record.record_type,
                        record.record_id,
                        record.revision_id,
                        record.content_hash,
                        canonical_json(trust_payload),
                        activated_at,
                        actor_id,
                    ),
                )
            connection.execute(
                """
                INSERT INTO product_trust_contract_active_v1 (
                    tenant_id, environment, workflow_id, contract_kind,
                    contract_id, revision_id, content_hash, activated_at,
                    activated_by, receipt_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(
                    tenant_id, environment, workflow_id, contract_kind, contract_id
                ) DO UPDATE SET
                    revision_id = excluded.revision_id,
                    content_hash = excluded.content_hash,
                    activated_at = excluded.activated_at,
                    activated_by = excluded.activated_by,
                    receipt_json = excluded.receipt_json
                """,
                (
                    record.tenant_id,
                    record.environment,
                    workflow_id,
                    record.record_type,
                    record.record_id,
                    record.revision_id,
                    record.content_hash,
                    activated_at,
                    actor_id,
                    canonical_json(trust_receipt.to_dict()),
                ),
            )

            projection_receipt_base = {
                "schema_version": f"{record.schema_version}.projection_receipt",
                "tenant_id": record.tenant_id,
                "environment": record.environment,
                "record_type": record.record_type,
                "record_id": record.record_id,
                "revision_id": record.revision_id,
                "content_hash": record.content_hash,
                "actor_id": actor_id,
                "activated_at": activated_at,
                "authorization_lease_hash": authorization_lease_hash,
                "canonical_trust_receipt_hash": trust_receipt.receipt_hash,
                "canonical_action_state_mutated": False,
                "mutation_target": "product_trust_registry",
                "projection_only": True,
            }
            projection_receipt = dict(
                projection_receipt_base,
                receipt_hash=sha256_payload(projection_receipt_base),
            )
            if projection_revision is None:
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
                        actor_id,
                        projection_receipt["receipt_hash"],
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
                    actor_id,
                    projection_receipt["receipt_hash"],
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
                    projection_receipt["receipt_hash"],
                    record.tenant_id,
                    record.environment,
                    record.record_type,
                    record.record_id,
                    record.revision_id,
                    canonical_json(projection_receipt),
                ),
            )
            result = {
                **dict(result_metadata),
                "status": "applied_readback_pending",
                "compiled_content_hash": record.content_hash,
                "canonical_trust_receipt": trust_receipt.to_dict(),
                "projection_receipt": projection_receipt,
                "canonical_registry_authority": True,
            }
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
                    command_id,
                    fingerprint,
                    canonical_json(result),
                    activated_at,
                    PRODUCT_CONTROL_COMMAND_JOURNAL_SCHEMA_VERSION,
                ),
            )
        return ProductControlCommandJournalEntry(
            tenant_id=record.tenant_id,
            environment=record.environment,
            command_id=command_id,
            fingerprint=fingerprint,
            result=result,
            created_at=activated_at,
        )

    @staticmethod
    def _journal_row(row: sqlite3.Row) -> ProductControlCommandJournalEntry:
        return ProductControlCommandJournalEntry(
            tenant_id=str(row["tenant_id"]),
            environment=str(row["environment"]),
            command_id=str(row["command_id"]),
            fingerprint=str(row["fingerprint"]),
            result=json.loads(str(row["result_json"])),
            created_at=str(row["created_at"]),
            schema_version=str(row["schema_version"]),
        )


class PostgreSQLGovernedConfigurationRegistryCoordinator:
    """Atomic canonical trust plus projection commit on PostgreSQL."""

    def __init__(
        self,
        *,
        product_control_store: Any,
        product_trust_registry: Any,
    ) -> None:
        control_state_store = getattr(product_control_store, "state_store", None)
        trust_state_store = getattr(product_trust_registry, "state_store", None)
        if control_state_store is None or control_state_store is not trust_state_store:
            raise ValueError("configuration_registry_database_mismatch")
        self.state_store = control_state_store
        self.product_control_store = product_control_store
        self.product_trust_registry = product_trust_registry

    def reconcile(
        self,
        *,
        tenant_id: str,
        environment: str,
        workflow_id: str,
        record_type: str,
        record_id: str,
    ) -> ProductTrustReconciliationReportV1:
        canonical = self.product_trust_registry.get_active(
            tenant_id=tenant_id,
            environment=environment,
            workflow_id=workflow_id,
            contract_kind=record_type,
            contract_id=record_id,
        )
        projection = self.product_control_store.get_active(
            tenant_id=tenant_id,
            environment=environment,
            record_type=record_type,
            record_id=record_id,
        )
        canonical_hash = canonical.content_hash if canonical is not None else ""
        projection_hash = projection.content_hash if projection is not None else ""
        if canonical_hash and projection_hash:
            status = "aligned" if canonical_hash == projection_hash else "conflict"
        elif canonical_hash:
            status = "canonical_only"
        elif projection_hash:
            status = "projection_only"
        else:
            status = "absent"
        return ProductTrustReconciliationReportV1(
            tenant_id=tenant_id,
            environment=environment,
            workflow_id=workflow_id,
            record_type=record_type,
            record_id=record_id,
            canonical_content_hash=canonical_hash,
            projection_content_hash=projection_hash,
            status=status,
            authorization_blocked=status
            in {"conflict", "canonical_only", "projection_only"},
        )

    def activate_and_project(
        self,
        *,
        record: CompiledProductRecordV1,
        canonical_contract: Mapping[str, Any],
        workflow_id: str,
        actor_id: str,
        command_id: str,
        fingerprint: str,
        authorization_lease_hash: str,
        result_metadata: Mapping[str, Any],
    ) -> ProductControlCommandJournalEntry:
        from psycopg.types.json import Jsonb

        if record.record_type not in CANONICAL_TRUST_RECORD_TYPES:
            raise ValueError("configuration_record_not_canonical_trust")
        if str(canonical_contract.get("content_hash") or "") != record.content_hash:
            raise ValueError("configuration_trust_content_hash_mismatch")
        if str(canonical_contract.get("tenant_id") or "") != record.tenant_id:
            raise ValueError("configuration_trust_tenant_mismatch")
        if str(canonical_contract.get("environment") or "") != record.environment:
            raise ValueError("configuration_trust_environment_mismatch")
        contract_workflow_id = str(
            canonical_contract.get("workflow_id")
            or canonical_contract.get("provider_id")
            or ""
        )
        if contract_workflow_id != workflow_id:
            raise ValueError("configuration_trust_workflow_mismatch")
        if not authorization_lease_hash.startswith("sha256:"):
            raise ValueError("configuration_authorization_lease_hash_invalid")

        lock_key = (
            f"governed-configuration:{record.tenant_id}:{record.environment}:"
            f"{workflow_id}:{record.record_type}:{record.record_id}"
        )
        command_lock_key = (
            f"governed-configuration-command:{record.tenant_id}:"
            f"{record.environment}:{command_id}"
        )
        with self.state_store._transaction() as connection:
            self.state_store._lock_keys(connection, lock_key, command_lock_key)
            journal_row = connection.execute(
                """
                SELECT * FROM product_control_command_journal_v1
                 WHERE tenant_id = %s AND environment = %s AND command_id = %s
                 FOR UPDATE
                """,
                (record.tenant_id, record.environment, command_id),
            ).fetchone()
            if journal_row is not None:
                if str(journal_row["fingerprint"]) != fingerprint:
                    raise ProductControlPlaneError(
                        "product_control_command_id_conflict",
                        "Conflicting product-control command id reuse.",
                    )
                return self.product_control_store._journal(journal_row)

            canonical_active = connection.execute(
                """
                SELECT revision_id, content_hash
                  FROM product_trust_contract_active_v1
                 WHERE tenant_id = %s AND environment = %s AND workflow_id = %s
                   AND contract_kind = %s AND contract_id = %s
                 FOR UPDATE
                """,
                (
                    record.tenant_id,
                    record.environment,
                    workflow_id,
                    record.record_type,
                    record.record_id,
                ),
            ).fetchone()
            projection_active = connection.execute(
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
            if (
                canonical_active is not None
                and projection_active is not None
                and str(canonical_active["content_hash"])
                != str(projection_active["content_hash"])
            ):
                raise ProductControlPlaneError(
                    "configuration_registry_conflict",
                    "Canonical product trust and product-control projection disagree.",
                )
            if (
                canonical_active is not None
                and projection_active is not None
                and str(canonical_active["content_hash"]) == record.content_hash
                and str(projection_active["content_hash"]) == record.content_hash
            ):
                raise ProductControlPlaneError(
                    "duplicate_active_revision",
                    "This canonical configuration revision is already active.",
                )
            trust_revision = connection.execute(
                """
                SELECT content_hash
                  FROM product_trust_contract_revisions_v1
                 WHERE tenant_id = %s AND environment = %s AND workflow_id = %s
                   AND contract_kind = %s AND contract_id = %s
                   AND revision_id = %s
                """,
                (
                    record.tenant_id,
                    record.environment,
                    workflow_id,
                    record.record_type,
                    record.record_id,
                    record.revision_id,
                ),
            ).fetchone()
            projection_revision = connection.execute(
                """
                SELECT content_hash
                  FROM product_control_records_v1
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
            for revision in (trust_revision, projection_revision):
                if (
                    revision is not None
                    and str(revision["content_hash"]) != record.content_hash
                ):
                    raise ProductControlPlaneError(
                        "revision_identity_drift",
                        "Immutable canonical configuration revision changed content.",
                    )

            now = self.state_store._database_now(connection)
            activated_at = now.astimezone(timezone.utc).isoformat().replace(
                "+00:00", "Z"
            )
            previous_hash = (
                str(canonical_active["content_hash"])
                if canonical_active is not None
                else ""
            )
            trust_receipt_base = {
                "schema_version": "yuvin.product_trust.activation_receipt.v1",
                "tenant_id": record.tenant_id,
                "environment": record.environment,
                "workflow_id": workflow_id,
                "contract_kind": record.record_type,
                "contract_id": record.record_id,
                "revision_id": record.revision_id,
                "content_hash": record.content_hash,
                "activated_by": actor_id,
                "activated_at": activated_at,
                "previous_active_content_hash": previous_hash,
                "canonical_action_state_mutated": False,
            }
            trust_receipt = ProductTrustActivationReceiptV1(
                tenant_id=record.tenant_id,
                environment=record.environment,
                workflow_id=workflow_id,
                contract_kind=record.record_type,
                contract_id=record.record_id,
                revision_id=record.revision_id,
                content_hash=record.content_hash,
                activated_by=actor_id,
                activated_at=activated_at,
                previous_active_content_hash=previous_hash,
                receipt_hash=sha256_payload(trust_receipt_base),
            )
            if trust_revision is None:
                connection.execute(
                    """
                    INSERT INTO product_trust_contract_revisions_v1 (
                        tenant_id, environment, workflow_id, contract_kind,
                        contract_id, revision_id, content_hash, payload_json,
                        created_at, created_by
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        record.tenant_id,
                        record.environment,
                        workflow_id,
                        record.record_type,
                        record.record_id,
                        record.revision_id,
                        record.content_hash,
                        Jsonb(dict(canonical_contract)),
                        now,
                        actor_id,
                    ),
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
                    record.tenant_id,
                    record.environment,
                    workflow_id,
                    record.record_type,
                    record.record_id,
                    record.revision_id,
                    record.content_hash,
                    now,
                    actor_id,
                    Jsonb(trust_receipt.to_dict()),
                ),
            )
            projection_receipt_base = {
                "schema_version": f"{record.schema_version}.projection_receipt",
                "tenant_id": record.tenant_id,
                "environment": record.environment,
                "record_type": record.record_type,
                "record_id": record.record_id,
                "revision_id": record.revision_id,
                "content_hash": record.content_hash,
                "actor_id": actor_id,
                "activated_at": activated_at,
                "authorization_lease_hash": authorization_lease_hash,
                "canonical_trust_receipt_hash": trust_receipt.receipt_hash,
                "canonical_action_state_mutated": False,
                "mutation_target": "product_trust_registry",
                "projection_only": True,
            }
            projection_receipt = dict(
                projection_receipt_base,
                receipt_hash=sha256_payload(projection_receipt_base),
            )
            if projection_revision is None:
                connection.execute(
                    """
                    INSERT INTO product_control_records_v1 (
                        tenant_id, environment, record_type, record_id,
                        revision_id, schema_version, content_hash, payload_json,
                        activated, activated_at, activated_by, receipt_hash
                    ) VALUES (
                        %s, %s, %s, %s, %s, %s, %s, %s, TRUE, %s, %s, %s
                    )
                    """,
                    (
                        record.tenant_id,
                        record.environment,
                        record.record_type,
                        record.record_id,
                        record.revision_id,
                        record.schema_version,
                        record.content_hash,
                        Jsonb(record.payload),
                        now,
                        actor_id,
                        projection_receipt["receipt_hash"],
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
                    now,
                    actor_id,
                    projection_receipt["receipt_hash"],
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
                    projection_receipt["receipt_hash"],
                    record.tenant_id,
                    record.environment,
                    record.record_type,
                    record.record_id,
                    record.revision_id,
                    Jsonb(projection_receipt),
                ),
            )
            result = {
                **dict(result_metadata),
                "status": "applied_readback_pending",
                "compiled_content_hash": record.content_hash,
                "canonical_trust_receipt": trust_receipt.to_dict(),
                "projection_receipt": projection_receipt,
                "canonical_registry_authority": True,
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
                    command_id,
                    fingerprint,
                    Jsonb(result),
                    now,
                    PRODUCT_CONTROL_COMMAND_JOURNAL_SCHEMA_VERSION,
                ),
            )
        return ProductControlCommandJournalEntry(
            tenant_id=record.tenant_id,
            environment=record.environment,
            command_id=command_id,
            fingerprint=fingerprint,
            result=result,
            created_at=activated_at,
        )


__all__ = [
    "CANONICAL_TRUST_RECORD_TYPES",
    "PostgreSQLGovernedConfigurationRegistryCoordinator",
    "ProductTrustReconciliationReportV1",
    "SQLiteGovernedConfigurationRegistryCoordinator",
]
