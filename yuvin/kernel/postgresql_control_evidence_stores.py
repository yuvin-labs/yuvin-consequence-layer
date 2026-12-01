"""PostgreSQL repositories for proposal-control and consequence-proof records.

These stores deliberately share the canonical ``PostgreSQLActionStateStore``
pool and schema.  A multi-instance deployment must not strand trusted
proposal, proof-hold, source-observation, or recovery records in a node-local
SQLite side database.
"""
from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from yuvin.kernel.action_closure_runtime import (
    RECOVERY_CLASSES,
    ClosureDimensionSnapshotV1,
    OutcomeObservationV2,
)
from yuvin.kernel.action_descriptor_store import DescriptorBindingResult
from yuvin.kernel.action_governance_context import (
    GovernanceActionBindingV1,
)
from yuvin.kernel.action_lifecycle import ActionIdentity
from yuvin.kernel.action_proof_holds import ProofHoldRecord
from yuvin.kernel.action_proposal_intake_contracts import (
    CanonicalProposalEnvelopeV1,
    ConnectorActionContractSnapshotV2,
)
from yuvin.kernel.action_read_models import (
    ActionDescriptor,
    canonical_payload_hash,
)
from yuvin.kernel.action_transition_service import StoredActionRecord
from yuvin.kernel.action_trusted_evidence_sources import (
    ConnectorEvidenceIngestionCapabilityV1,
    SourceReadReceiptV1,
    TrustedEvidenceSourceSnapshotV1,
    TrustedResolvedEvidenceRecordV1,
    _assert_snapshot_has_trust_bindings,
    _validate_capability_against_contract,
    _validate_receipt_against_capability,
)
from yuvin.kernel.postgresql_action_state_store import (
    PostgreSQLActionStateStore,
    _iso,
)
from yuvin.kernel.stable_identity import stable_id


class PostgreSQLActionDescriptorStore:
    def __init__(self, state_store: PostgreSQLActionStateStore) -> None:
        self.state_store = state_store
        with state_store._transaction() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS action_descriptors_v1 (
                    tenant_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    descriptor_hash TEXT NOT NULL,
                    descriptor_json JSONB NOT NULL,
                    created_at TIMESTAMPTZ NOT NULL,
                    PRIMARY KEY (tenant_id, action_id)
                )
                """
            )

    @staticmethod
    def _descriptor(row: Any) -> ActionDescriptor:
        payload = dict(row["descriptor_json"])
        return ActionDescriptor(
            tenant_id=payload["tenant_id"],
            action_id=payload["action_id"],
            target=payload.get("target"),
            parameters=dict(payload.get("parameters") or {}),
            descriptor_id=str(payload.get("descriptor_id") or ""),
            target_hash=str(payload.get("target_hash") or ""),
            parameters_hash=str(payload.get("parameters_hash") or ""),
            descriptor_hash=str(payload.get("descriptor_hash") or ""),
            created_at=str(payload.get("created_at") or _iso(row["created_at"])),
            schema_version=str(
                payload.get("schema_version") or "yuvin.action_read_model.v1"
            ),
        )

    def bind_descriptor(
        self,
        identity: ActionIdentity,
        *,
        target: Any,
        parameters: dict[str, Any] | None = None,
        descriptor_id: str = "",
    ) -> DescriptorBindingResult:
        from psycopg.types.json import Jsonb

        descriptor = ActionDescriptor(
            tenant_id=identity.tenant_id,
            action_id=identity.action_id,
            target=target,
            parameters=dict(parameters or {}),
            descriptor_id=descriptor_id,
            target_hash=canonical_payload_hash(target),
            parameters_hash=canonical_payload_hash(dict(parameters or {})),
        )
        if not descriptor.matches_identity(identity):
            raise ValueError("action descriptor hashes do not match canonical identity")
        with self.state_store._transaction() as connection:
            self.state_store._lock_keys(
                connection, f"descriptor:{identity.tenant_id}:{identity.action_id}"
            )
            row = connection.execute(
                """
                SELECT * FROM action_descriptors_v1
                 WHERE tenant_id = %s AND action_id = %s
                """,
                (identity.tenant_id, identity.action_id),
            ).fetchone()
            if row:
                existing = self._descriptor(row)
                if existing.descriptor_hash != descriptor.descriptor_hash:
                    raise ValueError("action descriptor drift detected")
                return DescriptorBindingResult(existing, idempotent_replay=True)
            connection.execute(
                """
                INSERT INTO action_descriptors_v1 (
                    tenant_id, action_id, descriptor_hash, descriptor_json,
                    created_at
                ) VALUES (%s, %s, %s, %s, %s::timestamptz)
                """,
                (
                    descriptor.tenant_id,
                    descriptor.action_id,
                    descriptor.descriptor_hash,
                    Jsonb(descriptor.to_dict()),
                    descriptor.created_at,
                ),
            )
        return DescriptorBindingResult(descriptor)

    def get_descriptor(
        self, tenant_id: str, action_id: str
    ) -> ActionDescriptor | None:
        with self.state_store._transaction() as connection:
            row = connection.execute(
                """
                SELECT * FROM action_descriptors_v1
                 WHERE tenant_id = %s AND action_id = %s
                """,
                (str(tenant_id or "").strip(), str(action_id or "").strip()),
            ).fetchone()
        return self._descriptor(row) if row else None

    def require_descriptor(self, identity: ActionIdentity) -> ActionDescriptor:
        descriptor = self.get_descriptor(identity.tenant_id, identity.action_id)
        if descriptor is None:
            raise ValueError("action descriptor is missing")
        if not descriptor.matches_identity(identity):
            raise ValueError("action descriptor hashes do not match canonical identity")
        return descriptor


class PostgreSQLGovernanceActionBindingStore:
    def __init__(self, state_store: PostgreSQLActionStateStore) -> None:
        self.state_store = state_store
        with state_store._transaction() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS governance_action_binding_revisions_v1 (
                    tenant_id TEXT NOT NULL,
                    environment TEXT NOT NULL,
                    scope_id TEXT NOT NULL,
                    connector_id TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    binding_hash TEXT NOT NULL,
                    payload_json JSONB NOT NULL,
                    PRIMARY KEY (
                        tenant_id, environment, scope_id, connector_id,
                        action_type, binding_hash
                    )
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS governance_action_binding_active_v1 (
                    tenant_id TEXT NOT NULL,
                    environment TEXT NOT NULL,
                    scope_id TEXT NOT NULL,
                    connector_id TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    binding_hash TEXT NOT NULL,
                    PRIMARY KEY (
                        tenant_id, environment, scope_id, connector_id,
                        action_type
                    )
                )
                """
            )

    def activate(
        self, binding: GovernanceActionBindingV1
    ) -> GovernanceActionBindingV1:
        from psycopg.types.json import Jsonb

        selector = (
            binding.tenant_id,
            binding.environment,
            binding.scope_id,
            binding.connector_id,
            binding.action_type,
        )
        with self.state_store._transaction() as connection:
            self.state_store._lock_keys(
                connection, "governance-binding:" + ":".join(selector)
            )
            row = connection.execute(
                """
                SELECT payload_json
                  FROM governance_action_binding_revisions_v1
                 WHERE tenant_id = %s AND environment = %s AND scope_id = %s
                   AND connector_id = %s AND action_type = %s
                   AND binding_hash = %s
                """,
                (*selector, binding.binding_hash),
            ).fetchone()
            if row:
                if GovernanceActionBindingV1(**dict(row["payload_json"])) != binding:
                    raise ValueError("governance_binding_identity_drift")
            else:
                connection.execute(
                    """
                    INSERT INTO governance_action_binding_revisions_v1 (
                        tenant_id, environment, scope_id, connector_id,
                        action_type, binding_hash, payload_json
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s)
                    """,
                    (*selector, binding.binding_hash, Jsonb(binding.to_dict())),
                )
            connection.execute(
                """
                INSERT INTO governance_action_binding_active_v1 (
                    tenant_id, environment, scope_id, connector_id,
                    action_type, binding_hash
                ) VALUES (%s, %s, %s, %s, %s, %s)
                ON CONFLICT (
                    tenant_id, environment, scope_id, connector_id, action_type
                ) DO UPDATE SET binding_hash = EXCLUDED.binding_hash
                """,
                (*selector, binding.binding_hash),
            )
        return binding

    def resolve(
        self,
        *,
        tenant_id: str,
        environment: str,
        scope_id: str,
        connector_id: str,
        action_type: str,
    ) -> GovernanceActionBindingV1:
        with self.state_store._transaction() as connection:
            row = connection.execute(
                """
                SELECT revision.payload_json
                  FROM governance_action_binding_active_v1 active
                  JOIN governance_action_binding_revisions_v1 revision
                    ON revision.tenant_id = active.tenant_id
                   AND revision.environment = active.environment
                   AND revision.scope_id = active.scope_id
                   AND revision.connector_id = active.connector_id
                   AND revision.action_type = active.action_type
                   AND revision.binding_hash = active.binding_hash
                 WHERE active.tenant_id = %s AND active.environment = %s
                   AND active.scope_id = %s AND active.connector_id = %s
                   AND active.action_type = %s
                """,
                (
                    str(tenant_id or "").strip(),
                    str(environment or "").strip(),
                    str(scope_id or "").strip(),
                    str(connector_id or "").strip(),
                    str(action_type or "").strip(),
                ),
            ).fetchone()
        if not row:
            raise ValueError("governance_binding_missing")
        return GovernanceActionBindingV1(**dict(row["payload_json"]))

    def active_count(self) -> int:
        with self.state_store._transaction() as connection:
            row = connection.execute(
                "SELECT COUNT(*) AS count FROM governance_action_binding_active_v1"
            ).fetchone()
        return int(row["count"])


class _PostgreSQLTrustedEvidenceSourceStore:
    def __init__(self, state_store: PostgreSQLActionStateStore) -> None:
        self.state_store = state_store
        with state_store._transaction() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS trusted_evidence_sources_v1 (
                    tenant_id TEXT NOT NULL,
                    scope_id TEXT NOT NULL,
                    handle TEXT NOT NULL,
                    connector_id TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    subject_id TEXT NOT NULL,
                    source_snapshot_hash TEXT NOT NULL,
                    snapshot_json JSONB NOT NULL,
                    created_at TIMESTAMPTZ NOT NULL,
                    schema_version TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, scope_id, handle)
                )
                """
            )

    def _store_snapshot(
        self, snapshot: TrustedEvidenceSourceSnapshotV1
    ) -> TrustedEvidenceSourceSnapshotV1:
        from psycopg.types.json import Jsonb

        _assert_snapshot_has_trust_bindings(snapshot)
        with self.state_store._transaction() as connection:
            self.state_store._lock_keys(
                connection,
                f"trusted-evidence:{snapshot.tenant_id}:{snapshot.scope_id}:{snapshot.handle}",
            )
            row = connection.execute(
                """
                SELECT source_snapshot_hash FROM trusted_evidence_sources_v1
                 WHERE tenant_id = %s AND scope_id = %s AND handle = %s
                """,
                (snapshot.tenant_id, snapshot.scope_id, snapshot.handle),
            ).fetchone()
            if row and row["source_snapshot_hash"] != snapshot.snapshot_hash:
                raise ValueError("trusted_evidence_source.handle_drift")
            connection.execute(
                """
                INSERT INTO trusted_evidence_sources_v1 (
                    tenant_id, scope_id, handle, connector_id, action_type,
                    subject_id, source_snapshot_hash, snapshot_json, created_at,
                    schema_version
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s,
                          clock_timestamp(), %s)
                ON CONFLICT (tenant_id, scope_id, handle) DO NOTHING
                """,
                (
                    snapshot.tenant_id,
                    snapshot.scope_id,
                    snapshot.handle,
                    snapshot.connector_id,
                    snapshot.action_type,
                    snapshot.subject_id,
                    snapshot.snapshot_hash,
                    Jsonb(snapshot.to_dict()),
                    "yuvin.trusted_evidence_source_store.v1",
                ),
            )
        return snapshot


class PostgreSQLConnectorEvidenceIngestionWriter(
    _PostgreSQLTrustedEvidenceSourceStore
):
    def __init__(
        self,
        state_store: PostgreSQLActionStateStore,
        *,
        capability: ConnectorEvidenceIngestionCapabilityV1,
    ) -> None:
        self.capability = capability
        super().__init__(state_store)

    def ingest_source_snapshot(
        self,
        snapshot: TrustedEvidenceSourceSnapshotV1,
        *,
        connector_snapshot: ConnectorActionContractSnapshotV2,
        source_read_receipt: SourceReadReceiptV1,
    ) -> TrustedEvidenceSourceSnapshotV1:
        _validate_capability_against_contract(self.capability, connector_snapshot)
        _validate_receipt_against_capability(source_read_receipt, self.capability)
        checks = {
            "tenant": (snapshot.tenant_id, self.capability.tenant_id),
            "connector": (snapshot.connector_id, self.capability.connector_id),
            "action_type": (snapshot.action_type, self.capability.action_type),
            "source_system": (
                snapshot.source_system,
                self.capability.source_system,
            ),
            "handle": (snapshot.handle, source_read_receipt.handle),
            "subject": (snapshot.subject_id, source_read_receipt.subject_id),
            "source_identity": (
                snapshot.exact_source_identity,
                source_read_receipt.exact_source_identity,
            ),
            "observed_at": (snapshot.observed_at, source_read_receipt.observed_at),
            "expires_at": (snapshot.expires_at, source_read_receipt.expires_at),
        }
        for name, (actual, expected) in checks.items():
            if actual != expected:
                raise ValueError(f"trusted_evidence_source.{name}_mismatch")
        return self._store_snapshot(
            snapshot.with_updates(
                connector_release_id=self.capability.connector_release_id,
                connector_spec_hash=self.capability.connector_spec_hash,
                connector_contract_hash=self.capability.connector_contract_hash,
                adapter_build_id=self.capability.adapter_build_id,
                source_response_hash=source_read_receipt.source_response_hash,
                retrieval_command_id=source_read_receipt.retrieval_command_id,
                source_read_receipt_hash=source_read_receipt.receipt_hash,
            )
        )


class PostgreSQLTrustedEvidenceSourceResolver(
    _PostgreSQLTrustedEvidenceSourceStore
):
    def resolve_handles(
        self,
        handles: Iterable[str],
        *,
        action_record: StoredActionRecord,
        envelope: CanonicalProposalEnvelopeV1,
        contract_snapshot: ConnectorActionContractSnapshotV2,
    ) -> tuple[TrustedResolvedEvidenceRecordV1, ...]:
        claimed = tuple(
            value
            for value in (str(item or "").strip() for item in handles or ())
            if value
        )
        if not claimed:
            return ()
        resolved: list[TrustedResolvedEvidenceRecordV1] = []
        with self.state_store._transaction() as connection:
            for handle in claimed:
                row = connection.execute(
                    """
                    SELECT snapshot_json FROM trusted_evidence_sources_v1
                     WHERE tenant_id = %s AND scope_id = %s AND handle = %s
                    """,
                    (
                        action_record.identity.tenant_id,
                        action_record.identity.scope_id,
                        handle,
                    ),
                ).fetchone()
                if not row:
                    continue
                payload = dict(row["snapshot_json"])
                payload.pop("content_hash", None)
                snapshot = TrustedEvidenceSourceSnapshotV1(**payload)
                if (
                    snapshot.connector_id != contract_snapshot.connector_id
                    or snapshot.connector_release_id
                    != contract_snapshot.connector_release_id
                    or snapshot.connector_spec_hash
                    != contract_snapshot.connector_spec_hash
                    or snapshot.connector_contract_hash
                    != contract_snapshot.contract_hash
                    or snapshot.action_type != contract_snapshot.action_type
                    or snapshot.category
                    not in set(
                        contract_snapshot.evidence_requirements
                        or (snapshot.category,)
                    )
                    or handle not in set(envelope.claimed_evidence_handles)
                    or not snapshot.adapter_build_id
                    or not snapshot.source_response_hash
                    or not snapshot.retrieval_command_id
                    or not snapshot.source_read_receipt_hash
                ):
                    continue
                resolved.append(
                    TrustedResolvedEvidenceRecordV1(
                        handle=handle,
                        record=snapshot.to_record(),
                        source_snapshot_hash=snapshot.snapshot_hash,
                    )
                )
        return tuple(resolved)


class PostgreSQLProofHoldStore:
    def __init__(self, state_store: PostgreSQLActionStateStore) -> None:
        self.state_store = state_store
        with state_store._transaction() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS action_proof_holds_v1 (
                    tenant_id TEXT NOT NULL,
                    hold_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    state_version BIGINT NOT NULL,
                    command_id TEXT NOT NULL,
                    actor_principal_id TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TIMESTAMPTZ NOT NULL,
                    closed_at TIMESTAMPTZ,
                    schema_version TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, hold_id),
                    UNIQUE (tenant_id, command_id)
                )
                """
            )

    @staticmethod
    def _record(row: Any) -> ProofHoldRecord:
        return ProofHoldRecord(
            tenant_id=row["tenant_id"],
            action_id=row["action_id"],
            state_version=int(row["state_version"]),
            command_id=row["command_id"],
            actor_principal_id=row["actor_principal_id"],
            reason=row["reason"],
            status=row["status"],
            hold_id=row["hold_id"],
            created_at=_iso(row["created_at"]),
            closed_at=_iso(row["closed_at"]) if row["closed_at"] else "",
            schema_version=row["schema_version"],
        )

    def open_hold(
        self,
        *,
        tenant_id: str,
        action_id: str,
        state_version: int,
        command_id: str,
        actor_principal_id: str,
        reason: str = "",
    ) -> ProofHoldRecord:
        record = ProofHoldRecord(
            tenant_id=tenant_id,
            action_id=action_id,
            state_version=state_version,
            command_id=command_id,
            actor_principal_id=actor_principal_id,
            reason=reason,
        )
        with self.state_store._transaction() as connection:
            self.state_store._lock_keys(
                connection, f"proof-hold:{record.tenant_id}:{record.command_id}"
            )
            row = connection.execute(
                """
                SELECT * FROM action_proof_holds_v1
                 WHERE tenant_id = %s AND command_id = %s
                """,
                (record.tenant_id, record.command_id),
            ).fetchone()
            if row:
                return self._record(row)
            row = connection.execute(
                """
                INSERT INTO action_proof_holds_v1 (
                    tenant_id, hold_id, action_id, state_version, command_id,
                    actor_principal_id, reason, status, created_at, closed_at,
                    schema_version
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, 'open',
                          clock_timestamp(), NULL, %s)
                RETURNING *
                """,
                (
                    record.tenant_id,
                    record.hold_id,
                    record.action_id,
                    record.state_version,
                    record.command_id,
                    record.actor_principal_id,
                    record.reason,
                    record.schema_version,
                ),
            ).fetchone()
        return self._record(row)

    def open_hold_for_action(
        self, tenant_id: str, action_id: str
    ) -> ProofHoldRecord | None:
        with self.state_store._transaction() as connection:
            row = connection.execute(
                """
                SELECT * FROM action_proof_holds_v1
                 WHERE tenant_id = %s AND action_id = %s AND status = 'open'
                 ORDER BY created_at, hold_id LIMIT 1
                """,
                (str(tenant_id or "").strip(), str(action_id or "").strip()),
            ).fetchone()
        return self._record(row) if row else None

    def get_by_command(
        self, tenant_id: str, command_id: str
    ) -> ProofHoldRecord | None:
        with self.state_store._transaction() as connection:
            row = connection.execute(
                """
                SELECT * FROM action_proof_holds_v1
                 WHERE tenant_id = %s AND command_id = %s
                """,
                (str(tenant_id or "").strip(), str(command_id or "").strip()),
            ).fetchone()
        return self._record(row) if row else None

    def close_holds_for_action(
        self, tenant_id: str, action_id: str
    ) -> tuple[ProofHoldRecord, ...]:
        tenant = str(tenant_id or "").strip()
        action = str(action_id or "").strip()
        with self.state_store._transaction() as connection:
            rows = connection.execute(
                """
                UPDATE action_proof_holds_v1
                   SET status = 'closed', closed_at = clock_timestamp()
                 WHERE tenant_id = %s AND action_id = %s AND status = 'open'
                RETURNING *
                """,
                (tenant, action),
            ).fetchall()
        return tuple(self._record(row) for row in rows)


class PostgreSQLClosureEvidenceStore:
    def __init__(self, state_store: PostgreSQLActionStateStore) -> None:
        self.state_store = state_store
        with state_store._transaction() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS action_outcome_observations_v2 (
                    tenant_id TEXT NOT NULL,
                    observation_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    action_state_version BIGINT NOT NULL,
                    observation_hash TEXT NOT NULL,
                    payload_json JSONB NOT NULL,
                    observed_at TIMESTAMPTZ NOT NULL,
                    PRIMARY KEY (tenant_id, observation_id)
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_outcome_observation_action_v2
                    ON action_outcome_observations_v2 (
                        tenant_id, action_id, observed_at, observation_id
                    )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS action_closure_dimensions_v1 (
                    tenant_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    action_state_version BIGINT NOT NULL,
                    snapshot_hash TEXT NOT NULL,
                    payload_json JSONB NOT NULL,
                    updated_at TIMESTAMPTZ NOT NULL,
                    PRIMARY KEY (
                        tenant_id, action_id, action_state_version, snapshot_hash
                    )
                )
                """
            )

    def record_observation(
        self, observation: OutcomeObservationV2
    ) -> dict[str, Any]:
        from psycopg.types.json import Jsonb

        if not isinstance(observation, OutcomeObservationV2):
            raise TypeError("observation must be OutcomeObservationV2")
        with self.state_store._transaction() as connection:
            self.state_store._lock_keys(
                connection,
                f"observation:{observation.tenant_id}:{observation.observation_id}",
            )
            row = connection.execute(
                """
                SELECT action_id, observation_hash
                  FROM action_outcome_observations_v2
                 WHERE tenant_id = %s AND observation_id = %s
                """,
                (observation.tenant_id, observation.observation_id),
            ).fetchone()
            if row:
                if (
                    row["action_id"] != observation.action_id
                    or row["observation_hash"] != observation.observation_hash
                ):
                    raise ValueError("outcome observation identity drift")
                return {**observation.to_dict(), "idempotent_replay": True}
            connection.execute(
                """
                INSERT INTO action_outcome_observations_v2 (
                    tenant_id, observation_id, action_id, action_state_version,
                    observation_hash, payload_json, observed_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s::timestamptz)
                """,
                (
                    observation.tenant_id,
                    observation.observation_id,
                    observation.action_id,
                    observation.action_state_version,
                    observation.observation_hash,
                    Jsonb(observation.to_dict()),
                    observation.observed_at,
                ),
            )
        return {**observation.to_dict(), "idempotent_replay": False}

    def latest_observation(
        self, tenant_id: str, action_id: str
    ) -> OutcomeObservationV2 | None:
        with self.state_store._transaction() as connection:
            row = connection.execute(
                """
                SELECT payload_json FROM action_outcome_observations_v2
                 WHERE tenant_id = %s AND action_id = %s
                 ORDER BY observed_at DESC, observation_id DESC LIMIT 1
                """,
                (str(tenant_id or "").strip(), str(action_id or "").strip()),
            ).fetchone()
        return OutcomeObservationV2(**dict(row["payload_json"])) if row else None

    def record_dimensions(
        self, snapshot: ClosureDimensionSnapshotV1
    ) -> ClosureDimensionSnapshotV1:
        from psycopg.types.json import Jsonb

        if not isinstance(snapshot, ClosureDimensionSnapshotV1):
            raise TypeError("snapshot must be ClosureDimensionSnapshotV1")
        with self.state_store._transaction() as connection:
            connection.execute(
                """
                INSERT INTO action_closure_dimensions_v1 (
                    tenant_id, action_id, action_state_version, snapshot_hash,
                    payload_json, updated_at
                ) VALUES (%s, %s, %s, %s, %s, %s::timestamptz)
                ON CONFLICT DO NOTHING
                """,
                (
                    snapshot.tenant_id,
                    snapshot.action_id,
                    snapshot.action_state_version,
                    snapshot.snapshot_hash,
                    Jsonb(snapshot.to_dict()),
                    snapshot.updated_at,
                ),
            )
        return snapshot

    def latest_dimensions(
        self, tenant_id: str, action_id: str
    ) -> ClosureDimensionSnapshotV1 | None:
        with self.state_store._transaction() as connection:
            row = connection.execute(
                """
                SELECT payload_json FROM action_closure_dimensions_v1
                 WHERE tenant_id = %s AND action_id = %s
                 ORDER BY action_state_version DESC, updated_at DESC,
                          snapshot_hash DESC
                 LIMIT 1
                """,
                (str(tenant_id or "").strip(), str(action_id or "").strip()),
            ).fetchone()
        return (
            ClosureDimensionSnapshotV1(**dict(row["payload_json"])) if row else None
        )


class PostgreSQLRecoveryCaseStore:
    def __init__(self, state_store: PostgreSQLActionStateStore) -> None:
        self.state_store = state_store
        with state_store._transaction() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS action_recovery_cases_v1 (
                    tenant_id TEXT NOT NULL,
                    recovery_case_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    effect_id TEXT NOT NULL,
                    attempt_id TEXT NOT NULL,
                    state_version BIGINT NOT NULL,
                    recovery_class TEXT NOT NULL,
                    reason_code TEXT NOT NULL,
                    next_safe_step TEXT NOT NULL,
                    automatic_retry_permitted BOOLEAN NOT NULL,
                    status TEXT NOT NULL,
                    details_hash TEXT NOT NULL,
                    created_at TIMESTAMPTZ NOT NULL,
                    updated_at TIMESTAMPTZ NOT NULL,
                    PRIMARY KEY (tenant_id, recovery_case_id)
                )
                """
            )

    @staticmethod
    def _row(row: Any) -> dict[str, Any]:
        return {
            "tenant_id": row["tenant_id"],
            "recovery_case_id": row["recovery_case_id"],
            "action_id": row["action_id"],
            "effect_id": row["effect_id"],
            "attempt_id": row["attempt_id"],
            "state_version": int(row["state_version"]),
            "recovery_class": row["recovery_class"],
            "reason_code": row["reason_code"],
            "next_safe_step": row["next_safe_step"],
            "automatic_retry_permitted": bool(
                row["automatic_retry_permitted"]
            ),
            "status": row["status"],
            "details_hash": row["details_hash"],
            "created_at": _iso(row["created_at"]),
            "updated_at": _iso(row["updated_at"]),
        }

    def open(
        self,
        *,
        tenant_id: str,
        action_id: str,
        effect_id: str,
        attempt_id: str,
        state_version: int,
        recovery_class: str,
        reason_code: str,
        next_safe_step: str,
        automatic_retry_permitted: bool = False,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        normalized_class = str(recovery_class or "").strip().upper()
        if normalized_class not in RECOVERY_CLASSES:
            raise ValueError("unknown recovery_class")
        values = {
            "tenant_id": str(tenant_id or "").strip(),
            "action_id": str(action_id or "").strip(),
            "effect_id": str(effect_id or "").strip(),
            "attempt_id": str(attempt_id or "").strip(),
            "state_version": int(state_version),
            "recovery_class": normalized_class,
            "reason_code": str(reason_code or "").strip(),
            "next_safe_step": str(next_safe_step or "").strip(),
        }
        if any(not str(value) for value in values.values()) or values[
            "state_version"
        ] < 1:
            raise ValueError("recovery case identity is incomplete")
        case_id = stable_id(
            "action_recovery_case",
            {
                "tenant_id": values["tenant_id"],
                "action_id": values["action_id"],
                "effect_id": values["effect_id"],
                "attempt_id": values["attempt_id"],
                "recovery_class": normalized_class,
            },
            n=24,
        )
        details_hash = canonical_payload_hash(dict(details or {}))
        with self.state_store._transaction() as connection:
            self.state_store._lock_keys(
                connection, f"recovery:{values['tenant_id']}:{case_id}"
            )
            row = connection.execute(
                """
                SELECT * FROM action_recovery_cases_v1
                 WHERE tenant_id = %s AND recovery_case_id = %s
                """,
                (values["tenant_id"], case_id),
            ).fetchone()
            if row:
                if (
                    row["action_id"] != values["action_id"]
                    or row["effect_id"] != values["effect_id"]
                    or row["attempt_id"] != values["attempt_id"]
                    or row["recovery_class"] != normalized_class
                ):
                    raise ValueError("recovery case identity drift")
                return self._row(row)
            row = connection.execute(
                """
                INSERT INTO action_recovery_cases_v1 (
                    tenant_id, recovery_case_id, action_id, effect_id,
                    attempt_id, state_version, recovery_class, reason_code,
                    next_safe_step, automatic_retry_permitted, status,
                    details_hash, created_at, updated_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                          'open', %s, clock_timestamp(), clock_timestamp())
                RETURNING *
                """,
                (
                    values["tenant_id"],
                    case_id,
                    values["action_id"],
                    values["effect_id"],
                    values["attempt_id"],
                    values["state_version"],
                    normalized_class,
                    values["reason_code"],
                    values["next_safe_step"],
                    bool(automatic_retry_permitted),
                    details_hash,
                ),
            ).fetchone()
        return self._row(row)

    def get(
        self, tenant_id: str, recovery_case_id: str
    ) -> dict[str, Any] | None:
        with self.state_store._transaction() as connection:
            row = connection.execute(
                """
                SELECT * FROM action_recovery_cases_v1
                 WHERE tenant_id = %s AND recovery_case_id = %s
                """,
                (
                    str(tenant_id or "").strip(),
                    str(recovery_case_id or "").strip(),
                ),
            ).fetchone()
        return self._row(row) if row else None

    def list_for_action(
        self, tenant_id: str, action_id: str
    ) -> tuple[dict[str, Any], ...]:
        with self.state_store._transaction() as connection:
            rows = connection.execute(
                """
                SELECT * FROM action_recovery_cases_v1
                 WHERE tenant_id = %s AND action_id = %s
                 ORDER BY created_at, recovery_case_id
                """,
                (str(tenant_id or "").strip(), str(action_id or "").strip()),
            ).fetchall()
        return tuple(self._row(row) for row in rows)


__all__ = [
    "PostgreSQLActionDescriptorStore",
    "PostgreSQLClosureEvidenceStore",
    "PostgreSQLConnectorEvidenceIngestionWriter",
    "PostgreSQLGovernanceActionBindingStore",
    "PostgreSQLProofHoldStore",
    "PostgreSQLRecoveryCaseStore",
    "PostgreSQLTrustedEvidenceSourceResolver",
]
