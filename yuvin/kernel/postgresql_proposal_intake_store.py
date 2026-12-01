"""Atomic PostgreSQL proposal-intake persistence.

The proposal envelope, descriptor, canonical action, creation receipt, outbox
row, connector snapshot, and idempotency binding are one transaction.  This is
the distributed equivalent of ``SQLiteProposalIntakeStore`` and prevents a
node-local intake database from becoming a second truth domain.
"""
from __future__ import annotations

from typing import Any

from yuvin.kernel.action_lifecycle import (
    ActionState,
    ArtifactRef,
    ComponentPrincipalContext,
)
from yuvin.kernel.action_proposal_intake import (
    ACTION_PROPOSAL_INTAKE_STORE_SCHEMA_VERSION,
)
from yuvin.kernel.action_proposal_intake_contracts import (
    CanonicalProposalEnvelopeV1,
    ConnectorActionContractSnapshotV2,
)
from yuvin.kernel.action_read_models import ActionDescriptor
from yuvin.kernel.action_transition_service import (
    CreateActionCommand,
    CreateActionResult,
    StoredActionRecord,
    create_command_fingerprint,
)
from yuvin.kernel.postgresql_action_state_store import (
    PostgreSQLActionStateStore,
    _iso,
)
from yuvin.kernel.stable_identity import stable_id


class PostgreSQLProposalIntakeStore:
    def __init__(self, state_store: PostgreSQLActionStateStore) -> None:
        self.state_store = state_store
        statements = (
            """
            CREATE TABLE IF NOT EXISTS action_proposal_idempotency_v1 (
                tenant_id TEXT NOT NULL,
                provider_id TEXT NOT NULL,
                idempotency_key_hash TEXT NOT NULL,
                intent_fingerprint TEXT NOT NULL,
                canonical_proposal_id TEXT NOT NULL,
                canonical_action_id TEXT NOT NULL,
                envelope_hash TEXT NOT NULL,
                created_at TIMESTAMPTZ NOT NULL,
                PRIMARY KEY (tenant_id, provider_id, idempotency_key_hash)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS action_proposal_envelopes_v1 (
                tenant_id TEXT NOT NULL,
                canonical_proposal_id TEXT NOT NULL,
                canonical_action_id TEXT NOT NULL,
                provider_id TEXT NOT NULL,
                provider_proposal_id TEXT NOT NULL,
                envelope_hash TEXT NOT NULL,
                envelope_json JSONB NOT NULL,
                created_at TIMESTAMPTZ NOT NULL,
                schema_version TEXT NOT NULL,
                PRIMARY KEY (tenant_id, canonical_proposal_id),
                UNIQUE (tenant_id, canonical_action_id),
                UNIQUE (tenant_id, provider_id, provider_proposal_id)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS connector_contract_snapshots_v2 (
                tenant_id TEXT NOT NULL,
                connector_id TEXT NOT NULL,
                action_type TEXT NOT NULL,
                contract_hash TEXT NOT NULL,
                snapshot_json JSONB NOT NULL,
                created_at TIMESTAMPTZ NOT NULL,
                schema_version TEXT NOT NULL,
                PRIMARY KEY (tenant_id, contract_hash)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS action_intake_receipts_v1 (
                tenant_id TEXT NOT NULL,
                receipt_id TEXT NOT NULL,
                canonical_proposal_id TEXT NOT NULL,
                canonical_action_id TEXT NOT NULL,
                receipt_type TEXT NOT NULL,
                payload_json JSONB NOT NULL,
                created_at TIMESTAMPTZ NOT NULL,
                schema_version TEXT NOT NULL,
                PRIMARY KEY (tenant_id, receipt_id)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS action_evidence_admission_commands_v1 (
                tenant_id TEXT NOT NULL,
                canonical_action_id TEXT NOT NULL,
                canonical_proposal_id TEXT NOT NULL,
                artifact_id TEXT NOT NULL,
                artifact_ref_json JSONB NOT NULL,
                decision_payload_json JSONB NOT NULL,
                command_status TEXT NOT NULL,
                created_at TIMESTAMPTZ NOT NULL,
                updated_at TIMESTAMPTZ NOT NULL,
                schema_version TEXT NOT NULL,
                PRIMARY KEY (tenant_id, canonical_action_id, artifact_id)
            )
            """,
        )
        with state_store._transaction() as connection:
            for statement in statements:
                connection.execute(statement)

    @staticmethod
    def _binding(row: Any) -> dict[str, Any]:
        return {
            "tenant_id": row["tenant_id"],
            "provider_id": row["provider_id"],
            "idempotency_key_hash": row["idempotency_key_hash"],
            "intent_fingerprint": row["intent_fingerprint"],
            "canonical_proposal_id": row["canonical_proposal_id"],
            "canonical_action_id": row["canonical_action_id"],
            "envelope_hash": row["envelope_hash"],
            "created_at": _iso(row["created_at"]),
        }

    def binding_for(
        self,
        *,
        tenant_id: str,
        provider_id: str,
        idempotency_key_hash: str,
    ) -> dict[str, Any] | None:
        with self.state_store._transaction() as connection:
            row = connection.execute(
                """
                SELECT * FROM action_proposal_idempotency_v1
                 WHERE tenant_id = %s AND provider_id = %s
                   AND idempotency_key_hash = %s
                """,
                (
                    str(tenant_id or "").strip(),
                    str(provider_id or "").strip(),
                    str(idempotency_key_hash or "").strip(),
                ),
            ).fetchone()
        return self._binding(row) if row else None

    def persist(
        self,
        *,
        envelope: CanonicalProposalEnvelopeV1,
        snapshot: ConnectorActionContractSnapshotV2,
        receipt_id: str,
        receipt_payload: dict[str, Any],
    ) -> None:
        from psycopg.types.json import Jsonb

        with self.state_store._transaction() as connection:
            self.state_store._lock_keys(
                connection,
                (
                    f"proposal:{envelope.tenant_id}:{envelope.provider_id}:"
                    f"{envelope.idempotency_key_hash}"
                ),
            )
            existing = connection.execute(
                """
                SELECT * FROM action_proposal_idempotency_v1
                 WHERE tenant_id = %s AND provider_id = %s
                   AND idempotency_key_hash = %s
                """,
                (
                    envelope.tenant_id,
                    envelope.provider_id,
                    envelope.idempotency_key_hash,
                ),
            ).fetchone()
            if existing:
                if existing["intent_fingerprint"] != envelope.intent_fingerprint:
                    raise ValueError("proposal.idempotency_conflict")
                return
            self._insert_intake_rows(
                connection,
                envelope=envelope,
                snapshot=snapshot,
                receipt_id=receipt_id,
                receipt_payload=receipt_payload,
                receipt_type="canonical_proposal_persisted",
            )

    @staticmethod
    def _insert_intake_rows(
        connection: Any,
        *,
        envelope: CanonicalProposalEnvelopeV1,
        snapshot: ConnectorActionContractSnapshotV2,
        receipt_id: str,
        receipt_payload: dict[str, Any],
        receipt_type: str,
    ) -> None:
        from psycopg.types.json import Jsonb

        connection.execute(
            """
            INSERT INTO action_proposal_envelopes_v1 (
                tenant_id, canonical_proposal_id, canonical_action_id,
                provider_id, provider_proposal_id, envelope_hash,
                envelope_json, created_at, schema_version
            ) VALUES (%s, %s, %s, %s, %s, %s, %s,
                      clock_timestamp(), %s)
            """,
            (
                envelope.tenant_id,
                envelope.canonical_proposal_id,
                envelope.canonical_action_id,
                envelope.provider_id,
                envelope.provider_proposal_id,
                envelope.envelope_hash,
                Jsonb(envelope.to_dict()),
                ACTION_PROPOSAL_INTAKE_STORE_SCHEMA_VERSION,
            ),
        )
        connection.execute(
            """
            INSERT INTO connector_contract_snapshots_v2 (
                tenant_id, connector_id, action_type, contract_hash,
                snapshot_json, created_at, schema_version
            ) VALUES (%s, %s, %s, %s, %s, clock_timestamp(), %s)
            ON CONFLICT (tenant_id, contract_hash) DO NOTHING
            """,
            (
                envelope.tenant_id,
                snapshot.connector_id,
                snapshot.action_type,
                snapshot.contract_hash,
                Jsonb(snapshot.to_dict()),
                ACTION_PROPOSAL_INTAKE_STORE_SCHEMA_VERSION,
            ),
        )
        connection.execute(
            """
            INSERT INTO action_proposal_idempotency_v1 (
                tenant_id, provider_id, idempotency_key_hash,
                intent_fingerprint, canonical_proposal_id,
                canonical_action_id, envelope_hash, created_at
            ) VALUES (%s, %s, %s, %s, %s, %s, %s, clock_timestamp())
            """,
            (
                envelope.tenant_id,
                envelope.provider_id,
                envelope.idempotency_key_hash,
                envelope.intent_fingerprint,
                envelope.canonical_proposal_id,
                envelope.canonical_action_id,
                envelope.envelope_hash,
            ),
        )
        connection.execute(
            """
            INSERT INTO action_intake_receipts_v1 (
                tenant_id, receipt_id, canonical_proposal_id,
                canonical_action_id, receipt_type, payload_json,
                created_at, schema_version
            ) VALUES (%s, %s, %s, %s, %s, %s, clock_timestamp(), %s)
            """,
            (
                envelope.tenant_id,
                receipt_id,
                envelope.canonical_proposal_id,
                envelope.canonical_action_id,
                receipt_type,
                Jsonb(dict(receipt_payload)),
                ACTION_PROPOSAL_INTAKE_STORE_SCHEMA_VERSION,
            ),
        )

    def persist_creation_bundle(
        self,
        *,
        envelope: CanonicalProposalEnvelopeV1,
        snapshot: ConnectorActionContractSnapshotV2,
        create_command: CreateActionCommand,
        principal: ComponentPrincipalContext,
        receipt_id: str,
        receipt_payload: dict[str, Any],
    ) -> CreateActionResult:
        from psycopg.types.json import Jsonb

        event_id = stable_id(
            "action_state_created_event",
            {
                "tenant_id": create_command.identity.tenant_id,
                "action_id": create_command.identity.action_id,
                "command_id": create_command.command_id,
            },
            n=24,
        )
        state_receipt_id = stable_id(
            "action_state_created_receipt",
            {
                "tenant_id": create_command.identity.tenant_id,
                "action_id": create_command.identity.action_id,
                "event_id": event_id,
            },
            n=24,
        )
        command_fingerprint = create_command_fingerprint(
            create_command, principal=principal
        )
        descriptor = ActionDescriptor(
            tenant_id=create_command.identity.tenant_id,
            action_id=create_command.identity.action_id,
            target=dict(envelope.target_claim),
            parameters=dict(envelope.parameters_claim),
            descriptor_id=envelope.canonical_proposal_id,
            target_hash=envelope.target_hash,
            parameters_hash=envelope.parameters_hash,
        )
        if not descriptor.matches_identity(create_command.identity):
            raise ValueError(
                "action descriptor hashes do not match canonical identity"
            )
        lock_key = (
            f"proposal:{envelope.tenant_id}:{envelope.provider_id}:"
            f"{envelope.idempotency_key_hash}"
        )
        with self.state_store._transaction() as connection:
            self.state_store._lock_keys(
                connection,
                lock_key,
                f"action:{envelope.tenant_id}:{envelope.canonical_action_id}",
            )
            existing = connection.execute(
                """
                SELECT * FROM action_proposal_idempotency_v1
                 WHERE tenant_id = %s AND provider_id = %s
                   AND idempotency_key_hash = %s
                """,
                (
                    envelope.tenant_id,
                    envelope.provider_id,
                    envelope.idempotency_key_hash,
                ),
            ).fetchone()
            if existing:
                if existing["intent_fingerprint"] != envelope.intent_fingerprint:
                    raise ValueError("proposal.idempotency_conflict")
                raise ValueError("proposal.bundle_replay_expected")
            partial = connection.execute(
                """
                SELECT
                  EXISTS(
                    SELECT 1 FROM action_records_v2
                     WHERE tenant_id = %s AND action_id = %s
                  ) OR EXISTS(
                    SELECT 1 FROM action_descriptors_v1
                     WHERE tenant_id = %s AND action_id = %s
                  ) OR EXISTS(
                    SELECT 1 FROM action_proposal_envelopes_v1
                     WHERE tenant_id = %s AND canonical_proposal_id = %s
                  ) AS found
                """,
                (
                    envelope.tenant_id,
                    envelope.canonical_action_id,
                    envelope.tenant_id,
                    envelope.canonical_action_id,
                    envelope.tenant_id,
                    envelope.canonical_proposal_id,
                ),
            ).fetchone()
            if bool(partial["found"]):
                raise ValueError("proposal.partial_creation_detected")
            now = connection.execute(
                "SELECT clock_timestamp() AS now"
            ).fetchone()["now"]
            record = StoredActionRecord(
                identity=create_command.identity,
                state=ActionState.PROPOSED,
                state_version=1,
                created_at=_iso(now),
                updated_at=_iso(now),
            )
            state_payload = {
                "event_type": "action_state_created",
                "event_id": event_id,
                "receipt_id": state_receipt_id,
                "record": record.to_dict(),
                "command_id": create_command.command_id,
                "command_actor_principal_id": str(
                    principal.principal_id or ""
                ),
            }
            connection.execute(
                """
                INSERT INTO action_records_v2 (
                    tenant_id, action_id, identity_json, state, state_version,
                    last_transition_id, created_at, updated_at, schema_version
                ) VALUES (%s, %s, %s, %s, 1, '', %s, %s, %s)
                """,
                (
                    envelope.tenant_id,
                    envelope.canonical_action_id,
                    Jsonb(create_command.identity.to_dict()),
                    ActionState.PROPOSED.value,
                    now,
                    now,
                    record.schema_version,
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
                    envelope.tenant_id,
                    create_command.command_id,
                    envelope.canonical_action_id,
                    command_fingerprint,
                    event_id,
                    state_receipt_id,
                    now,
                ),
            )
            connection.execute(
                """
                INSERT INTO action_outbox_v2 (
                    event_id, receipt_id, event_type, tenant_id, action_id,
                    transition_id, payload_json, created_at
                ) VALUES (%s, %s, 'action_state_created', %s, %s, '',
                          %s, %s)
                """,
                (
                    event_id,
                    state_receipt_id,
                    envelope.tenant_id,
                    envelope.canonical_action_id,
                    Jsonb(state_payload),
                    now,
                ),
            )
            descriptor = ActionDescriptor(
                **{
                    **descriptor.to_dict(),
                    "created_at": _iso(now),
                }
            )
            connection.execute(
                """
                INSERT INTO action_descriptors_v1 (
                    tenant_id, action_id, descriptor_hash, descriptor_json,
                    created_at
                ) VALUES (%s, %s, %s, %s, %s)
                """,
                (
                    descriptor.tenant_id,
                    descriptor.action_id,
                    descriptor.descriptor_hash,
                    Jsonb(descriptor.to_dict()),
                    now,
                ),
            )
            self._insert_intake_rows(
                connection,
                envelope=envelope,
                snapshot=snapshot,
                receipt_id=receipt_id,
                receipt_payload=receipt_payload,
                receipt_type="canonical_action_creation_bundled",
            )
        return CreateActionResult(
            record=record,
            event_id=event_id,
            receipt_id=state_receipt_id,
        )

    def persist_evidence_admission_command(
        self,
        *,
        envelope: CanonicalProposalEnvelopeV1,
        artifact_ref: ArtifactRef,
        decision_payload: dict[str, Any],
    ) -> None:
        from psycopg.types.json import Jsonb

        with self.state_store._transaction() as connection:
            connection.execute(
                """
                INSERT INTO action_evidence_admission_commands_v1 (
                    tenant_id, canonical_action_id, canonical_proposal_id,
                    artifact_id, artifact_ref_json, decision_payload_json,
                    command_status, created_at, updated_at, schema_version
                ) VALUES (%s, %s, %s, %s, %s, %s, 'pending_transition',
                          clock_timestamp(), clock_timestamp(), %s)
                ON CONFLICT (
                    tenant_id, canonical_action_id, artifact_id
                ) DO UPDATE SET
                    artifact_ref_json = EXCLUDED.artifact_ref_json,
                    decision_payload_json = EXCLUDED.decision_payload_json,
                    updated_at = clock_timestamp()
                """,
                (
                    envelope.tenant_id,
                    envelope.canonical_action_id,
                    envelope.canonical_proposal_id,
                    artifact_ref.artifact_id,
                    Jsonb(artifact_ref.to_dict()),
                    Jsonb(dict(decision_payload)),
                    ACTION_PROPOSAL_INTAKE_STORE_SCHEMA_VERSION,
                ),
            )

    def pending_evidence_admission_command(
        self, *, tenant_id: str, canonical_action_id: str
    ) -> dict[str, Any] | None:
        with self.state_store._transaction() as connection:
            row = connection.execute(
                """
                SELECT artifact_ref_json, decision_payload_json
                  FROM action_evidence_admission_commands_v1
                 WHERE tenant_id = %s AND canonical_action_id = %s
                   AND command_status = 'pending_transition'
                 ORDER BY created_at, artifact_id LIMIT 1
                """,
                (
                    str(tenant_id or "").strip(),
                    str(canonical_action_id or "").strip(),
                ),
            ).fetchone()
        if not row:
            return None
        return {
            "artifact_ref": ArtifactRef(**dict(row["artifact_ref_json"])),
            "decision_payload": dict(row["decision_payload_json"]),
        }

    def mark_evidence_admission_transitioned(
        self,
        *,
        tenant_id: str,
        canonical_action_id: str,
        artifact_id: str,
    ) -> None:
        with self.state_store._transaction() as connection:
            connection.execute(
                """
                UPDATE action_evidence_admission_commands_v1
                   SET command_status = 'transitioned',
                       updated_at = clock_timestamp()
                 WHERE tenant_id = %s AND canonical_action_id = %s
                   AND artifact_id = %s
                """,
                (
                    str(tenant_id or "").strip(),
                    str(canonical_action_id or "").strip(),
                    str(artifact_id or "").strip(),
                ),
            )

    def get_envelope(
        self, *, tenant_id: str, canonical_proposal_id: str
    ) -> CanonicalProposalEnvelopeV1:
        tenant = str(tenant_id or "").strip()
        if not tenant:
            raise ValueError("proposal.tenant_required")
        with self.state_store._transaction() as connection:
            row = connection.execute(
                """
                SELECT envelope_json FROM action_proposal_envelopes_v1
                 WHERE tenant_id = %s AND canonical_proposal_id = %s
                """,
                (tenant, str(canonical_proposal_id or "").strip()),
            ).fetchone()
        if not row:
            raise ValueError("proposal.not_found")
        return CanonicalProposalEnvelopeV1(**dict(row["envelope_json"]))

    def get_envelope_for_action(
        self, *, tenant_id: str, canonical_action_id: str
    ) -> CanonicalProposalEnvelopeV1:
        tenant = str(tenant_id or "").strip()
        action = str(canonical_action_id or "").strip()
        if not tenant:
            raise ValueError("proposal.tenant_required")
        if not action:
            raise ValueError("proposal.action_required")
        with self.state_store._transaction() as connection:
            rows = connection.execute(
                """
                SELECT envelope_json FROM action_proposal_envelopes_v1
                 WHERE tenant_id = %s AND canonical_action_id = %s
                """,
                (tenant, action),
            ).fetchall()
        if not rows:
            raise ValueError("proposal.not_found")
        if len(rows) != 1:
            raise ValueError("proposal.action_binding_ambiguous")
        return CanonicalProposalEnvelopeV1(**dict(rows[0]["envelope_json"]))


__all__ = ["PostgreSQLProposalIntakeStore"]
