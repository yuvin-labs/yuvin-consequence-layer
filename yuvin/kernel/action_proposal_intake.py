"""Canonical live-provider proposal intake service for Phase 9."""
from __future__ import annotations

import json
import re
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from yuvin.kernel.action_artifact_store import SQLiteActionArtifactRegistry
from yuvin.kernel.action_command_contracts import TrustedActionPrincipal
from yuvin.kernel.consequence_assurance_profiles import (
    ActionAssuranceProfileBindingV1,
    ConsequenceAssuranceProfileV1,
    SQLiteConsequenceAssuranceProfileStore,
)
from yuvin.kernel.consequence_passport_claim_records import (
    ActionProposalGuardDecisionV1,
    SQLiteConsequencePassportClaimStore,
)
from yuvin.kernel.action_descriptor_store import SQLiteActionDescriptorStore
from yuvin.kernel.action_evidence_binding import ActionEvidenceBindingService, BoundEvidenceDecision
from yuvin.kernel.action_evidence_contracts import CanonicalEvidenceRecordV2
from yuvin.kernel.action_lifecycle import (
    ActionIdentity,
    ActionState,
    ArtifactRef,
    ComponentPrincipalContext,
    TransitionEvidence,
)
from yuvin.kernel.action_proposal_intake_contracts import (
    CanonicalProposalEnvelopeV1,
    ConnectorActionContractSnapshotV2,
    UntrustedActionProposalCandidateV1,
    canonical_json,
    sha256_payload,
)
from yuvin.kernel.action_read_models import ActionDescriptor, canonical_payload_hash
from yuvin.kernel.action_state_store import SQLiteActionStateStore
from yuvin.kernel.action_trusted_evidence_sources import (
    SQLiteTrustedEvidenceSourceResolver,
)
from yuvin.kernel.action_transition_service import (
    CanonicalActionTransitionService,
    CreateActionCommand,
    CreateActionResult,
    StoredActionRecord,
    TransitionActionCommand,
    create_command_fingerprint,
)
from yuvin.kernel.connector_contract_registry import InMemoryConnectorContractRegistry
from yuvin.kernel.stable_identity import stable_id


ACTION_PROPOSAL_INTAKE_STORE_SCHEMA_VERSION = "yuvin.action_proposal_intake_store.v1"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class CanonicalProposalIntakeResult:
    canonical_proposal_id: str
    canonical_action_id: str
    canonical_state: str
    state_version: int
    connector_contract_hash: str
    intake_receipt_id: str
    evidence_status: str
    proof_hold_status: str = ""
    idempotent_replay: bool = False
    evidence_reason_codes: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "yuvin.canonical_proposal_intake_result.v1",
            "canonical_proposal_id": self.canonical_proposal_id,
            "canonical_action_id": self.canonical_action_id,
            "canonical_state": self.canonical_state,
            "state_version": self.state_version,
            "connector_contract_hash": self.connector_contract_hash,
            "intake_receipt_id": self.intake_receipt_id,
            "evidence_status": self.evidence_status,
            "proof_hold_status": self.proof_hold_status,
            "idempotent_replay": self.idempotent_replay,
            "evidence_reason_codes": list(self.evidence_reason_codes),
        }


class SQLiteProposalIntakeStore:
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
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS action_proposal_idempotency_v1 (
                    tenant_id TEXT NOT NULL,
                    provider_id TEXT NOT NULL,
                    idempotency_key_hash TEXT NOT NULL,
                    intent_fingerprint TEXT NOT NULL,
                    canonical_proposal_id TEXT NOT NULL,
                    canonical_action_id TEXT NOT NULL,
                    envelope_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, provider_id, idempotency_key_hash)
                );

                CREATE TABLE IF NOT EXISTS action_proposal_envelopes_v1 (
                    tenant_id TEXT NOT NULL,
                    canonical_proposal_id TEXT NOT NULL,
                    canonical_action_id TEXT NOT NULL,
                    provider_id TEXT NOT NULL,
                    provider_proposal_id TEXT NOT NULL,
                    envelope_hash TEXT NOT NULL,
                    envelope_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    schema_version TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, canonical_proposal_id),
                    UNIQUE (tenant_id, canonical_action_id),
                    UNIQUE (tenant_id, provider_id, provider_proposal_id)
                );

                CREATE TABLE IF NOT EXISTS connector_contract_snapshots_v2 (
                    tenant_id TEXT NOT NULL,
                    connector_id TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    contract_hash TEXT NOT NULL,
                    snapshot_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    schema_version TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, contract_hash)
                );

                CREATE TABLE IF NOT EXISTS action_intake_receipts_v1 (
                    tenant_id TEXT NOT NULL,
                    receipt_id TEXT NOT NULL,
                    canonical_proposal_id TEXT NOT NULL,
                    canonical_action_id TEXT NOT NULL,
                    receipt_type TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    schema_version TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, receipt_id)
                );

                CREATE TABLE IF NOT EXISTS action_evidence_admission_commands_v1 (
                    tenant_id TEXT NOT NULL,
                    canonical_action_id TEXT NOT NULL,
                    canonical_proposal_id TEXT NOT NULL,
                    artifact_id TEXT NOT NULL,
                    artifact_ref_json TEXT NOT NULL,
                    decision_payload_json TEXT NOT NULL,
                    command_status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    schema_version TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, canonical_action_id, artifact_id)
                );
                """
            )

    def binding_for(
        self,
        *,
        tenant_id: str,
        provider_id: str,
        idempotency_key_hash: str,
    ) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT * FROM action_proposal_idempotency_v1
                 WHERE tenant_id = ? AND provider_id = ? AND idempotency_key_hash = ?
                """,
                (tenant_id, provider_id, idempotency_key_hash),
            ).fetchone()
        return dict(row) if row is not None else None

    def persist(
        self,
        *,
        envelope: CanonicalProposalEnvelopeV1,
        snapshot: ConnectorActionContractSnapshotV2,
        receipt_id: str,
        receipt_payload: dict[str, Any],
    ) -> None:
        now = _now_iso()
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                """
                SELECT * FROM action_proposal_idempotency_v1
                 WHERE tenant_id = ? AND provider_id = ? AND idempotency_key_hash = ?
                """,
                (envelope.tenant_id, envelope.provider_id, envelope.idempotency_key_hash),
            ).fetchone()
            if existing is not None:
                if existing["intent_fingerprint"] != envelope.intent_fingerprint:
                    raise ValueError("proposal.idempotency_conflict")
                return
            connection.execute(
                """
                INSERT INTO action_proposal_envelopes_v1 (
                    tenant_id, canonical_proposal_id, canonical_action_id, provider_id,
                    provider_proposal_id, envelope_hash, envelope_json, created_at, schema_version
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    envelope.tenant_id,
                    envelope.canonical_proposal_id,
                    envelope.canonical_action_id,
                    envelope.provider_id,
                    envelope.provider_proposal_id,
                    envelope.envelope_hash,
                    canonical_json(envelope.to_dict()),
                    now,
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
        assurance_profile_store: SQLiteConsequenceAssuranceProfileStore | None = None,
        assurance_profile_binding: ActionAssuranceProfileBindingV1 | None = None,
        proposal_guard_claim_store: SQLiteConsequencePassportClaimStore | None = None,
        proposal_guard_decision: ActionProposalGuardDecisionV1 | None = None,
        require_proposal_guard: bool = False,
    ) -> CreateActionResult:
        if (assurance_profile_store is None) != (assurance_profile_binding is None):
            raise ValueError("action_assurance_profile_binding.configuration_incomplete")
        if assurance_profile_store is not None:
            if assurance_profile_store.path.resolve() != self.path.resolve():
                raise ValueError("action_assurance_profile_binding.store_path_mismatch")
            if not isinstance(assurance_profile_binding, ActionAssuranceProfileBindingV1):
                raise TypeError("action_assurance_profile_binding.binding_required")
            if (
                assurance_profile_binding.tenant_id != envelope.tenant_id
                or assurance_profile_binding.action_id != envelope.canonical_action_id
            ):
                raise ValueError("action_assurance_profile_binding.action_identity_mismatch")
        if not isinstance(require_proposal_guard, bool):
            raise ValueError("proposal_guard.requirement_boolean_required")
        if proposal_guard_claim_store is not None:
            if proposal_guard_claim_store.path.resolve() != self.path.resolve():
                raise ValueError("proposal_guard.store_path_mismatch")
        if proposal_guard_decision is not None and proposal_guard_claim_store is None:
            raise ValueError("proposal_guard.claim_store_required")
        if require_proposal_guard:
            if assurance_profile_binding is None:
                raise ValueError("proposal_guard.profile_binding_required")
            if proposal_guard_claim_store is None or proposal_guard_decision is None:
                raise ValueError("proposal_guard.configuration_required")
        elif proposal_guard_decision is not None:
            raise ValueError("proposal_guard.unexpected_for_profile")
        if proposal_guard_decision is not None:
            self._assert_exact_authorized_proposal_guard(
                decision=proposal_guard_decision,
                envelope=envelope,
                assurance_profile_binding=assurance_profile_binding,
            )
        now = _now_iso()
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
        command_fingerprint = create_command_fingerprint(create_command, principal=principal)
        record = StoredActionRecord(
            identity=create_command.identity,
            state=ActionState.PROPOSED,
            state_version=1,
            created_at=now,
            updated_at=now,
        )
        descriptor = ActionDescriptor(
            tenant_id=create_command.identity.tenant_id,
            action_id=create_command.identity.action_id,
            target=dict(envelope.target_claim),
            parameters=dict(envelope.parameters_claim),
            descriptor_id=envelope.canonical_proposal_id,
            target_hash=envelope.target_hash,
            parameters_hash=envelope.parameters_hash,
            created_at=now,
        )
        if not descriptor.matches_identity(create_command.identity):
            raise ValueError("action descriptor hashes do not match canonical identity")
        state_payload = {
            "event_type": "action_state_created",
            "event_id": event_id,
            "receipt_id": state_receipt_id,
            "record": record.to_dict(),
            "command_id": create_command.command_id,
            "command_actor_principal_id": str(principal.principal_id or ""),
        }
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                """
                SELECT * FROM action_proposal_idempotency_v1
                 WHERE tenant_id = ? AND provider_id = ? AND idempotency_key_hash = ?
                """,
                (envelope.tenant_id, envelope.provider_id, envelope.idempotency_key_hash),
            ).fetchone()
            if existing is not None:
                if existing["intent_fingerprint"] != envelope.intent_fingerprint:
                    raise ValueError("proposal.idempotency_conflict")
                raise ValueError("proposal.bundle_replay_expected")
            if connection.execute(
                "SELECT 1 FROM action_records_v2 WHERE tenant_id = ? AND action_id = ?",
                (envelope.tenant_id, envelope.canonical_action_id),
            ).fetchone() is not None:
                raise ValueError("proposal.partial_creation_detected")
            if connection.execute(
                "SELECT 1 FROM action_descriptors_v1 WHERE tenant_id = ? AND action_id = ?",
                (envelope.tenant_id, envelope.canonical_action_id),
            ).fetchone() is not None:
                raise ValueError("proposal.partial_creation_detected")
            if connection.execute(
                "SELECT 1 FROM action_proposal_envelopes_v1 WHERE tenant_id = ? AND canonical_proposal_id = ?",
                (envelope.tenant_id, envelope.canonical_proposal_id),
            ).fetchone() is not None:
                raise ValueError("proposal.partial_creation_detected")
            if assurance_profile_store is not None:
                assurance_profile_store.bind_action_on_connection(
                    connection,
                    assurance_profile_binding,
                    contract=snapshot,
                )
            connection.execute(
                """
                INSERT INTO action_records_v2 (
                    tenant_id, action_id, identity_json, state, state_version,
                    last_transition_id, created_at, updated_at, schema_version
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    envelope.tenant_id,
                    envelope.canonical_action_id,
                    canonical_json(create_command.identity.to_dict()),
                    ActionState.PROPOSED.value,
                    1,
                    "",
                    now,
                    now,
                    record.schema_version,
                ),
            )
            if proposal_guard_decision is not None:
                assert proposal_guard_claim_store is not None
                proposal_guard_claim_store.record_guard_decision_on_connection(
                    connection,
                    proposal_guard_decision,
                )
            connection.execute(
                """
                INSERT INTO action_creation_commands_v2 (
                    tenant_id, command_id, action_id, command_fingerprint,
                    event_id, receipt_id, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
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
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    state_receipt_id,
                    "action_state_created",
                    envelope.tenant_id,
                    envelope.canonical_action_id,
                    "",
                    canonical_json(state_payload),
                    now,
                ),
            )
            connection.execute(
                """
                INSERT INTO action_descriptors_v1 (
                    tenant_id, action_id, descriptor_hash, descriptor_json, created_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    descriptor.tenant_id,
                    descriptor.action_id,
                    descriptor.descriptor_hash,
                    canonical_json(descriptor.to_dict()),
                    now,
                ),
            )
            connection.execute(
                """
                INSERT INTO action_proposal_envelopes_v1 (
                    tenant_id, canonical_proposal_id, canonical_action_id, provider_id,
                    provider_proposal_id, envelope_hash, envelope_json, created_at, schema_version
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    envelope.tenant_id,
                    envelope.canonical_proposal_id,
                    envelope.canonical_action_id,
                    envelope.provider_id,
                    envelope.provider_proposal_id,
                    envelope.envelope_hash,
                    canonical_json(envelope.to_dict()),
                    now,
                    ACTION_PROPOSAL_INTAKE_STORE_SCHEMA_VERSION,
                ),
            )
            connection.execute(
                """
                INSERT OR IGNORE INTO connector_contract_snapshots_v2 (
                    tenant_id, connector_id, action_type, contract_hash,
                    snapshot_json, created_at, schema_version
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    envelope.tenant_id,
                    snapshot.connector_id,
                    snapshot.action_type,
                    snapshot.contract_hash,
                    canonical_json(snapshot.to_dict()),
                    now,
                    ACTION_PROPOSAL_INTAKE_STORE_SCHEMA_VERSION,
                ),
            )
            connection.execute(
                """
                INSERT INTO action_proposal_idempotency_v1 (
                    tenant_id, provider_id, idempotency_key_hash, intent_fingerprint,
                    canonical_proposal_id, canonical_action_id, envelope_hash, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    envelope.tenant_id,
                    envelope.provider_id,
                    envelope.idempotency_key_hash,
                    envelope.intent_fingerprint,
                    envelope.canonical_proposal_id,
                    envelope.canonical_action_id,
                    envelope.envelope_hash,
                    now,
                ),
            )
            connection.execute(
                """
                INSERT INTO action_intake_receipts_v1 (
                    tenant_id, receipt_id, canonical_proposal_id, canonical_action_id,
                    receipt_type, payload_json, created_at, schema_version
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    envelope.tenant_id,
                    receipt_id,
                    envelope.canonical_proposal_id,
                    envelope.canonical_action_id,
                    "canonical_action_creation_bundled",
                    canonical_json(receipt_payload),
                    now,
                    ACTION_PROPOSAL_INTAKE_STORE_SCHEMA_VERSION,
                ),
            )
        return CreateActionResult(record=record, event_id=event_id, receipt_id=state_receipt_id)

    @staticmethod
    def _assert_exact_authorized_proposal_guard(
        *,
        decision: ActionProposalGuardDecisionV1,
        envelope: CanonicalProposalEnvelopeV1,
        assurance_profile_binding: ActionAssuranceProfileBindingV1 | None,
    ) -> None:
        """Reject a guard fact not bound to this exact creation bundle.

        This check is intentionally repeated at the transaction boundary.  A
        trusted factory is configured by the application, but it must not be
        able to turn a guard decision from another action, envelope, profile,
        or state version into a canonical proposal-time fact.
        """

        if not isinstance(decision, ActionProposalGuardDecisionV1):
            raise TypeError("proposal_guard.decision_required")
        if assurance_profile_binding is None:
            raise ValueError("proposal_guard.profile_binding_required")
        if decision.authorized is not True:
            raise ValueError("proposal_guard.authorization_required")
        if (
            decision.tenant_id != envelope.tenant_id
            or decision.action_id != envelope.canonical_action_id
        ):
            raise ValueError("proposal_guard.action_identity_mismatch")
        if decision.state_version != 1:
            raise ValueError("proposal_guard.state_version_mismatch")
        if decision.assurance_profile_hash != assurance_profile_binding.profile_hash:
            raise ValueError("proposal_guard.profile_hash_mismatch")
        if decision.proposal_snapshot_hash != envelope.envelope_hash:
            raise ValueError("proposal_guard.envelope_hash_mismatch")

    def persist_evidence_admission_command(
        self,
        *,
        envelope: CanonicalProposalEnvelopeV1,
        artifact_ref: ArtifactRef,
        decision_payload: dict[str, Any],
    ) -> None:
        now = _now_iso()
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                """
                INSERT INTO action_evidence_admission_commands_v1 (
                    tenant_id, canonical_action_id, canonical_proposal_id, artifact_id,
                    artifact_ref_json, decision_payload_json, command_status,
                    created_at, updated_at, schema_version
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(tenant_id, canonical_action_id, artifact_id) DO UPDATE SET
                    artifact_ref_json = excluded.artifact_ref_json,
                    decision_payload_json = excluded.decision_payload_json,
                    updated_at = excluded.updated_at
                """,
                (
                    envelope.tenant_id,
                    envelope.canonical_action_id,
                    envelope.canonical_proposal_id,
                    artifact_ref.artifact_id,
                    canonical_json(artifact_ref.to_dict()),
                    canonical_json(decision_payload),
                    "pending_transition",
                    now,
                    now,
                    ACTION_PROPOSAL_INTAKE_STORE_SCHEMA_VERSION,
                ),
            )

    def pending_evidence_admission_command(self, *, tenant_id: str, canonical_action_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT * FROM action_evidence_admission_commands_v1
                 WHERE tenant_id = ? AND canonical_action_id = ? AND command_status = 'pending_transition'
                 ORDER BY created_at ASC
                 LIMIT 1
                """,
                (tenant_id, canonical_action_id),
            ).fetchone()
        if row is None:
            return None
        return {
            "artifact_ref": ArtifactRef(**json.loads(row["artifact_ref_json"])),
            "decision_payload": json.loads(row["decision_payload_json"]),
        }

    def mark_evidence_admission_transitioned(
        self,
        *,
        tenant_id: str,
        canonical_action_id: str,
        artifact_id: str,
    ) -> None:
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                """
                UPDATE action_evidence_admission_commands_v1
                   SET command_status = 'transitioned', updated_at = ?
                 WHERE tenant_id = ? AND canonical_action_id = ? AND artifact_id = ?
                """,
                (_now_iso(), tenant_id, canonical_action_id, artifact_id),
            )

    def get_envelope(self, *, tenant_id: str, canonical_proposal_id: str) -> CanonicalProposalEnvelopeV1:
        normalized_tenant = str(tenant_id or "").strip()
        if not normalized_tenant:
            raise ValueError("proposal.tenant_required")
        sql = "SELECT * FROM action_proposal_envelopes_v1 WHERE tenant_id = ? AND canonical_proposal_id = ?"
        args: tuple[Any, ...] = (normalized_tenant, canonical_proposal_id)
        with self._connect() as connection:
            row = connection.execute(sql, args).fetchone()
        if row is None:
            raise ValueError("proposal.not_found")
        return CanonicalProposalEnvelopeV1(**json.loads(row["envelope_json"]))

    def get_envelope_for_action(
        self,
        *,
        tenant_id: str,
        canonical_action_id: str,
    ) -> CanonicalProposalEnvelopeV1:
        normalized_tenant = str(tenant_id or "").strip()
        normalized_action = str(canonical_action_id or "").strip()
        if not normalized_tenant:
            raise ValueError("proposal.tenant_required")
        if not normalized_action:
            raise ValueError("proposal.action_required")
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT envelope_json FROM action_proposal_envelopes_v1
                 WHERE tenant_id = ? AND canonical_action_id = ?
                """,
                (normalized_tenant, normalized_action),
            ).fetchall()
        if not rows:
            raise ValueError("proposal.not_found")
        if len(rows) != 1:
            raise ValueError("proposal.action_binding_ambiguous")
        return CanonicalProposalEnvelopeV1(**json.loads(str(rows[0]["envelope_json"])))

    def list_action_bindings(self, *, limit: int = 1000) -> tuple[dict[str, str], ...]:
        """Return bounded durable proposal/action selectors for worker recovery.

        The queue remains the normal delivery mechanism.  This small recovery
        scan is only the safety net for a process crash between committing a
        canonical proposal transition and enqueueing its next worker request.
        It returns identifiers and hashes only, never proposal payloads.
        """

        capped = max(1, min(int(limit or 1000), 10_000))
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT tenant_id, canonical_proposal_id, canonical_action_id,
                       envelope_hash
                  FROM action_proposal_envelopes_v1
                 ORDER BY created_at ASC, canonical_action_id ASC
                 LIMIT ?
                """,
                (capped,),
            ).fetchall()
        return tuple(
            {
                "tenant_id": str(row["tenant_id"]),
                "canonical_proposal_id": str(row["canonical_proposal_id"]),
                "canonical_action_id": str(row["canonical_action_id"]),
                "envelope_hash": str(row["envelope_hash"]),
            }
            for row in rows
        )


class CanonicalProposalIntakeService:
    def __init__(
        self,
        *,
        action_store: SQLiteActionStateStore,
        transition_service: CanonicalActionTransitionService,
        descriptor_store: SQLiteActionDescriptorStore,
        artifact_registry: SQLiteActionArtifactRegistry,
        contract_registry: InMemoryConnectorContractRegistry,
        intake_store: SQLiteProposalIntakeStore,
        evidence_source_resolver: SQLiteTrustedEvidenceSourceResolver | None = None,
        evidence_binding_service: ActionEvidenceBindingService | None = None,
        evidence_requirement_resolver: Any | None = None,
        assurance_profile_store: SQLiteConsequenceAssuranceProfileStore | None = None,
        assurance_profile_resolver: Any | None = None,
        proposal_guard_claim_store: SQLiteConsequencePassportClaimStore | None = None,
        proposal_guard_decision_factory: Any | None = None,
        auto_admit_evidence: bool = True,
        connector_qualification_preflight: Any | None = None,
        require_connector_qualification: bool = False,
    ) -> None:
        self._action_store = action_store
        self._transition_service = transition_service
        self._descriptor_store = descriptor_store
        self._artifact_registry = artifact_registry
        self._contract_registry = contract_registry
        self._intake_store = intake_store
        self._evidence_source_resolver = evidence_source_resolver or SQLiteTrustedEvidenceSourceResolver(action_store.path)
        self._evidence_binding_service = evidence_binding_service or ActionEvidenceBindingService.default()
        if evidence_requirement_resolver is not None and not callable(evidence_requirement_resolver):
            raise TypeError("evidence.requirement_resolver_callable_required")
        self._evidence_requirement_resolver = evidence_requirement_resolver
        if (assurance_profile_store is None) != (assurance_profile_resolver is None):
            raise ValueError("action_assurance_profile_binding.configuration_incomplete")
        if assurance_profile_resolver is not None and not callable(assurance_profile_resolver):
            raise TypeError("action_assurance_profile_binding.resolver_callable_required")
        if assurance_profile_store is not None:
            if assurance_profile_store.path.resolve() != intake_store.path.resolve():
                raise ValueError("action_assurance_profile_binding.store_path_mismatch")
        self._assurance_profile_store = assurance_profile_store
        self._assurance_profile_resolver = assurance_profile_resolver
        if (proposal_guard_claim_store is None) != (
            proposal_guard_decision_factory is None
        ):
            raise ValueError("proposal_guard.configuration_incomplete")
        if proposal_guard_decision_factory is not None and not callable(
            proposal_guard_decision_factory
        ):
            raise TypeError("proposal_guard.factory_callable_required")
        if proposal_guard_claim_store is not None:
            if proposal_guard_claim_store.path.resolve() != intake_store.path.resolve():
                raise ValueError("proposal_guard.store_path_mismatch")
        self._proposal_guard_claim_store = proposal_guard_claim_store
        self._proposal_guard_decision_factory = proposal_guard_decision_factory
        self._auto_admit_evidence = bool(auto_admit_evidence)
        self._connector_qualification_preflight = (
            connector_qualification_preflight
        )
        self._require_connector_qualification = bool(
            require_connector_qualification
        )

    def set_connector_qualification_preflight(
        self,
        preflight: Any,
        *,
        required: bool,
    ) -> None:
        if not callable(preflight):
            raise ValueError(
                "connector_qualification.preflight_not_callable"
            )
        self._connector_qualification_preflight = preflight
        self._require_connector_qualification = bool(required)

    @classmethod
    def build_for_tests(
        cls,
        *,
        action_store: SQLiteActionStateStore,
        contract_registry: InMemoryConnectorContractRegistry,
        auto_admit_evidence: bool = True,
        assurance_profile_store: SQLiteConsequenceAssuranceProfileStore | None = None,
        assurance_profile_resolver: Any | None = None,
        proposal_guard_claim_store: SQLiteConsequencePassportClaimStore | None = None,
        proposal_guard_decision_factory: Any | None = None,
    ) -> "CanonicalProposalIntakeService":
        artifact_registry = SQLiteActionArtifactRegistry(action_store.path)
        return cls(
            action_store=action_store,
            transition_service=CanonicalActionTransitionService(store=action_store, artifact_resolver=artifact_registry),
            descriptor_store=SQLiteActionDescriptorStore(action_store.path),
            artifact_registry=artifact_registry,
            contract_registry=contract_registry,
            intake_store=SQLiteProposalIntakeStore(action_store.path),
            evidence_source_resolver=SQLiteTrustedEvidenceSourceResolver(action_store.path),
            assurance_profile_store=assurance_profile_store,
            assurance_profile_resolver=assurance_profile_resolver,
            proposal_guard_claim_store=proposal_guard_claim_store,
            proposal_guard_decision_factory=proposal_guard_decision_factory,
            auto_admit_evidence=auto_admit_evidence,
        )

    def _resolve_assurance_profile_selection(
        self,
        *,
        tenant_id: str,
        scope_id: str,
        action_id: str,
        snapshot: ConnectorActionContractSnapshotV2,
    ) -> tuple[
        ConsequenceAssuranceProfileV1 | None,
        ActionAssuranceProfileBindingV1 | None,
    ]:
        """Resolve one exact profile before any canonical action record exists.

        The resolver owns environment/workflow selection but receives the exact
        tenant, scope, and frozen contract snapshot.  It may return only the
        typed persistent profile; this service creates the action-specific
        immutable binding itself, so a caller cannot choose an action ID or
        supply a pre-built binding from another action.
        """

        if self._assurance_profile_resolver is None:
            return None, None
        profile = self._assurance_profile_resolver(
            tenant_id=tenant_id,
            scope_id=scope_id,
            connector_contract=snapshot,
        )
        if not isinstance(profile, ConsequenceAssuranceProfileV1):
            raise TypeError("action_assurance_profile_binding.resolver_profile_required")
        if profile.tenant_id != tenant_id:
            raise ValueError("action_assurance_profile_binding.profile_tenant_mismatch")
        profile.assert_matches_contract(snapshot)
        binding = ActionAssuranceProfileBindingV1.issue(
            tenant_id=tenant_id,
            action_id=action_id,
            profile=profile,
            contract=snapshot,
        )
        return profile, binding

    def _assert_replay_assurance_profile_binding(
        self,
        *,
        tenant_id: str,
        action_id: str,
        snapshot: ConnectorActionContractSnapshotV2,
    ) -> tuple[
        ConsequenceAssuranceProfileV1 | None,
        ActionAssuranceProfileBindingV1 | None,
    ]:
        """Fail closed if an enabled profile boundary sees an old unbound action."""

        if self._assurance_profile_store is None:
            return None, None
        binding = self._assurance_profile_store.binding_for_action(
            tenant_id=tenant_id,
            action_id=action_id,
        )
        if (
            binding.connector_id != snapshot.connector_id
            or binding.action_type != snapshot.action_type
            or binding.action_contract_hash != snapshot.contract_hash
        ):
            raise ValueError("action_assurance_profile_binding.replay_binding_mismatch")
        profile = self._assurance_profile_store.profile_for_action(
            tenant_id=tenant_id,
            action_id=action_id,
        )
        return profile, binding

    def _proposal_guard_for_creation(
        self,
        *,
        envelope: CanonicalProposalEnvelopeV1,
        snapshot: ConnectorActionContractSnapshotV2,
        profile: ConsequenceAssuranceProfileV1 | None,
        binding: ActionAssuranceProfileBindingV1 | None,
        principal: TrustedActionPrincipal,
    ) -> ActionProposalGuardDecisionV1 | None:
        """Obtain and validate a trusted guard fact for one proposed action.

        Guard decisions are never parsed from an agent/MCP candidate.  The
        configured factory receives only the internally-built canonical
        envelope and exact selected assurance profile, then its output is
        validated again by the transaction owner before persistence.
        """

        if profile is None:
            return None
        if profile.guard_decision_required is not True:
            return None
        if (
            self._proposal_guard_claim_store is None
            or self._proposal_guard_decision_factory is None
            or binding is None
        ):
            raise ValueError("proposal_guard.configuration_required")
        decision = self._proposal_guard_decision_factory(
            envelope=envelope,
            assurance_profile=profile,
            assurance_profile_binding=binding,
            connector_contract=snapshot,
            state_version=1,
            principal=principal,
        )
        SQLiteProposalIntakeStore._assert_exact_authorized_proposal_guard(
            decision=decision,
            envelope=envelope,
            assurance_profile_binding=binding,
        )
        return decision

    def _assert_replay_proposal_guard(
        self,
        *,
        envelope: CanonicalProposalEnvelopeV1,
        profile: ConsequenceAssuranceProfileV1 | None,
        binding: ActionAssuranceProfileBindingV1 | None,
    ) -> None:
        if profile is None or profile.guard_decision_required is not True:
            return
        if self._proposal_guard_claim_store is None or binding is None:
            raise ValueError("proposal_guard.configuration_required")
        decision = self._proposal_guard_claim_store.guard_decision_for_action_state(
            tenant_id=envelope.tenant_id,
            action_id=envelope.canonical_action_id,
            state_version=1,
        )
        SQLiteProposalIntakeStore._assert_exact_authorized_proposal_guard(
            decision=decision,
            envelope=envelope,
            assurance_profile_binding=binding,
        )

    def submit(
        self,
        candidate: UntrustedActionProposalCandidateV1 | dict[str, Any],
        *,
        principal: TrustedActionPrincipal,
        scope_id: str = "workspace-1",
        evidence_handles: tuple[str, ...] | None = None,
        evidence_records: tuple[CanonicalEvidenceRecordV2, ...] = (),
    ) -> CanonicalProposalIntakeResult:
        if evidence_records:
            raise ValueError("evidence.direct_record_submission_blocked")
        parsed = (
            UntrustedActionProposalCandidateV1.from_mapping(candidate.to_dict())
            if isinstance(candidate, UntrustedActionProposalCandidateV1)
            else UntrustedActionProposalCandidateV1.from_mapping(candidate)
        )
        if not principal.has_role("proposal_submitter", "operator_command", "action_kernel"):
            raise ValueError("proposal.principal_not_allowed")
        resolved_scope_id = str(scope_id or "").strip()
        if not resolved_scope_id:
            raise ValueError("proposal.scope_id_required")
        snapshot = self._contract_registry.resolve(parsed.connector_id, parsed.action_type)
        _validate_agent_fields(parsed, snapshot)
        if callable(self._connector_qualification_preflight):
            self._connector_qualification_preflight(
                tenant_id=principal.tenant_id,
                scope_id=resolved_scope_id,
                connector_contract=snapshot,
                target=parsed.target_claim,
                parameters=parsed.parameters_claim,
            )
        elif self._require_connector_qualification:
            raise ValueError(
                "connector_qualification.preflight_required"
            )
        envelope = _build_envelope(
            parsed,
            principal=principal,
            snapshot=snapshot,
            scope_id=resolved_scope_id,
        )
        binding = self._intake_store.binding_for(
            tenant_id=envelope.tenant_id,
            provider_id=envelope.provider_id,
            idempotency_key_hash=envelope.idempotency_key_hash,
        )
        if binding is not None:
            if binding["intent_fingerprint"] != envelope.intent_fingerprint:
                raise ValueError("proposal.idempotency_conflict")
            replay_profile, replay_profile_binding = self._assert_replay_assurance_profile_binding(
                tenant_id=envelope.tenant_id,
                action_id=binding["canonical_action_id"],
                snapshot=snapshot,
            )
            persisted_envelope = self.query(
                binding["canonical_proposal_id"],
                tenant_id=envelope.tenant_id,
            )
            self._assert_replay_proposal_guard(
                envelope=persisted_envelope,
                profile=replay_profile,
                binding=replay_profile_binding,
            )
            record = self._transition_service.get_action(envelope.tenant_id, binding["canonical_action_id"])
            if record is None:
                raise ValueError("proposal.binding_without_action")
            if self._auto_admit_evidence and record.state is ActionState.PROPOSED:
                (
                    record,
                    replay_evidence_status,
                    replay_evidence_reason_codes,
                ) = self._resume_or_admit_evidence(
                    record=record,
                    envelope=persisted_envelope,
                    snapshot=snapshot,
                    principal=principal,
                    evidence_handles=evidence_handles,
                )
            else:
                replay_evidence_status = "idempotent_replay"
                replay_evidence_reason_codes = ()
            return CanonicalProposalIntakeResult(
                canonical_proposal_id=binding["canonical_proposal_id"],
                canonical_action_id=binding["canonical_action_id"],
                canonical_state=record.state.value,
                state_version=record.state_version,
                connector_contract_hash=snapshot.contract_hash,
                intake_receipt_id=stable_id("phase9_intake_receipt", binding["envelope_hash"], n=24),
                evidence_status=replay_evidence_status,
                idempotent_replay=True,
                evidence_reason_codes=replay_evidence_reason_codes,
            )
        create_command = CreateActionCommand(
            identity=_identity_from_envelope(envelope),
            command_id=envelope.creation_command_id,
            reason_code="proposal_admitted",
        )
        receipt_id = stable_id("phase9_intake_receipt", envelope.envelope_hash, n=24)
        creation_principal = _component_principal(principal, "create_action")
        envelope = envelope.with_updates(
            receipt_id=receipt_id,
            outbox_event_id=stable_id(
                "action_state_created_event",
                {
                    "tenant_id": create_command.identity.tenant_id,
                    "action_id": create_command.identity.action_id,
                    "command_id": create_command.command_id,
                },
                n=24,
            ),
        )
        assurance_profile, assurance_profile_binding = self._resolve_assurance_profile_selection(
            tenant_id=envelope.tenant_id,
            scope_id=resolved_scope_id,
            action_id=envelope.canonical_action_id,
            snapshot=snapshot,
        )
        proposal_guard_decision = self._proposal_guard_for_creation(
            envelope=envelope,
            snapshot=snapshot,
            profile=assurance_profile,
            binding=assurance_profile_binding,
            principal=principal,
        )
        created = self._intake_store.persist_creation_bundle(
            envelope=envelope,
            snapshot=snapshot,
            create_command=create_command,
            principal=creation_principal,
            receipt_id=receipt_id,
            receipt_payload={
                "schema_version": "yuvin.phase9.intake_receipt.v1",
                "canonical_proposal_id": envelope.canonical_proposal_id,
                "canonical_action_id": envelope.canonical_action_id,
                "connector_contract_hash": snapshot.contract_hash,
                "state": ActionState.PROPOSED.value,
            },
            assurance_profile_store=self._assurance_profile_store,
            assurance_profile_binding=assurance_profile_binding,
            proposal_guard_claim_store=self._proposal_guard_claim_store,
            proposal_guard_decision=proposal_guard_decision,
            require_proposal_guard=(
                assurance_profile is not None
                and assurance_profile.guard_decision_required is True
            ),
        )
        record = created.record
        evidence_status = "not_run"
        evidence_reason_codes: tuple[str, ...] = ()
        if self._auto_admit_evidence:
            record, evidence_status, evidence_reason_codes = self._resume_or_admit_evidence(
                record=record,
                envelope=envelope,
                snapshot=snapshot,
                principal=principal,
                evidence_handles=evidence_handles,
            )
        return CanonicalProposalIntakeResult(
            canonical_proposal_id=envelope.canonical_proposal_id,
            canonical_action_id=envelope.canonical_action_id,
            canonical_state=record.state.value,
            state_version=record.state_version,
            connector_contract_hash=snapshot.contract_hash,
            intake_receipt_id=receipt_id,
            evidence_status=evidence_status,
            proof_hold_status="" if evidence_status == "admitted" else "open",
            idempotent_replay=created.idempotent_replay,
            evidence_reason_codes=evidence_reason_codes,
        )

    def query(self, canonical_proposal_id: str, *, tenant_id: str) -> CanonicalProposalEnvelopeV1:
        return self._intake_store.get_envelope(tenant_id=tenant_id, canonical_proposal_id=canonical_proposal_id)

    def query_for_action(
        self,
        canonical_action_id: str,
        *,
        tenant_id: str,
    ) -> CanonicalProposalEnvelopeV1:
        """Return the one proposal envelope canonically bound to an action.

        This is intentionally a read-only lookup.  Runtime workers use it to
        reconstruct only the proposal that created an action; it cannot create
        a second action or attach an arbitrary proposal to an existing one.
        """

        return self._intake_store.get_envelope_for_action(
            tenant_id=tenant_id,
            canonical_action_id=canonical_action_id,
        )

    def admit_evidence(
        self,
        canonical_action_id: str,
        *,
        principal: TrustedActionPrincipal,
        evidence_handles: tuple[str, ...],
    ) -> CanonicalProposalIntakeResult:
        """Admit connector-acquired evidence for a previously proposed action.

        A proposal submitter cannot use this method as a second write path:
        only the trusted action kernel/evidence verifier roles may invoke it,
        and every supplied handle is resolved by the connector-owned trusted
        evidence resolver before the canonical transition is attempted.
        """

        if not principal.has_role("action_kernel", "evidence_verifier"):
            raise ValueError("evidence.kernel_principal_required")
        normalized_action = str(canonical_action_id or "").strip()
        if not normalized_action:
            raise ValueError("proposal.action_required")
        record = self._transition_service.get_action(principal.tenant_id, normalized_action)
        if record is None:
            raise ValueError("proposal.action_not_found")
        if record.identity.tenant_id != principal.tenant_id:
            raise ValueError("proposal.tenant_mismatch")
        envelope = self.query_for_action(
            normalized_action,
            tenant_id=principal.tenant_id,
        )
        snapshot = self._contract_registry.resolve(
            envelope.connector_id,
            envelope.action_type,
        )
        if (
            snapshot.contract_hash != envelope.connector_contract_hash
            or snapshot.connector_spec_hash != envelope.connector_spec_hash
        ):
            raise ValueError("proposal.connector_contract_snapshot_drift")
        evidence_reason_codes: tuple[str, ...] = ()
        if record.state is ActionState.PROPOSED:
            record, evidence_status, evidence_reason_codes = self._resume_or_admit_evidence(
                record=record,
                envelope=envelope,
                snapshot=snapshot,
                principal=principal,
                evidence_handles=tuple(evidence_handles or ()),
                kernel_acquired_handles=tuple(evidence_handles or ()),
            )
        elif record.state is ActionState.EVIDENCE_VERIFIED:
            evidence_status = "already_admitted"
        else:
            raise ValueError(
                "evidence.admission_not_allowed_in_state:"
                f"{record.state.value}"
            )
        return CanonicalProposalIntakeResult(
            canonical_proposal_id=envelope.canonical_proposal_id,
            canonical_action_id=envelope.canonical_action_id,
            canonical_state=record.state.value,
            state_version=record.state_version,
            connector_contract_hash=snapshot.contract_hash,
            intake_receipt_id=envelope.receipt_id,
            evidence_status=evidence_status,
            proof_hold_status="" if evidence_status in {"admitted", "already_admitted"} else "open",
            idempotent_replay=False,
            evidence_reason_codes=evidence_reason_codes,
        )

    def list_action_bindings(self, *, limit: int = 1000) -> tuple[dict[str, str], ...]:
        """List durable proposal/action bindings for worker recovery only."""

        return self._intake_store.list_action_bindings(limit=limit)

    def _resume_or_admit_evidence(
        self,
        *,
        record: StoredActionRecord,
        envelope: CanonicalProposalEnvelopeV1,
        snapshot: ConnectorActionContractSnapshotV2,
        principal: TrustedActionPrincipal,
        evidence_handles: tuple[str, ...] | None,
        kernel_acquired_handles: tuple[str, ...] = (),
    ) -> tuple[StoredActionRecord, str, tuple[str, ...]]:
        pending = self._intake_store.pending_evidence_admission_command(
            tenant_id=record.identity.tenant_id,
            canonical_action_id=record.identity.action_id,
        )
        if pending is not None:
            resumed = self._transition_admitted_evidence(
                record=record,
                envelope=envelope,
                artifact_ref=pending["artifact_ref"],
                decision_payload=pending["decision_payload"],
                principal=principal,
            )
            return resumed, "resumed_admitted", ()
        handles = tuple(evidence_handles) if evidence_handles is not None else envelope.claimed_evidence_handles
        requirement_set = (
            self._evidence_requirement_resolver(record, envelope, snapshot)
            if self._evidence_requirement_resolver is not None
            else None
        )
        resolved_records = self._evidence_source_resolver.resolve_handles(
            handles,
            action_record=record,
            envelope=envelope,
            contract_snapshot=snapshot,
            trusted_handles=kernel_acquired_handles,
            allowed_categories=(
                tuple(item.category for item in requirement_set.requirements)
                if requirement_set is not None
                else ()
            ),
        )
        decision = self._evidence_binding_service.admit(
            records=resolved_records,
            action_record=record,
            envelope=envelope,
            contract_snapshot=snapshot,
            requirement_set=requirement_set,
        )
        if decision.status != "admitted" or decision.artifact_ref is None:
            return record, decision.status, decision.reason_codes
        payload = decision.decision.to_dict() if decision.decision is not None else decision.to_dict()
        self._intake_store.persist_evidence_admission_command(
            envelope=envelope,
            artifact_ref=decision.artifact_ref,
            decision_payload=payload,
        )
        transitioned = self._transition_admitted_evidence(
            record=record,
            envelope=envelope,
            artifact_ref=decision.artifact_ref,
            decision_payload=payload,
            principal=principal,
        )
        return transitioned, decision.status, decision.reason_codes

    def _transition_admitted_evidence(
        self,
        *,
        record: StoredActionRecord,
        envelope: CanonicalProposalEnvelopeV1,
        artifact_ref: ArtifactRef,
        decision_payload: dict[str, Any],
        principal: TrustedActionPrincipal,
    ) -> StoredActionRecord:
        self._artifact_registry.register_artifact(artifact_ref, payload=decision_payload)
        transitioned = self._transition_service.transition(
            TransitionActionCommand(
                tenant_id=record.identity.tenant_id,
                action_id=record.identity.action_id,
                expected_state=ActionState.PROPOSED,
                expected_state_version=record.state_version,
                to_state=ActionState.EVIDENCE_VERIFIED,
                command_id=stable_id(
                    "phase9_evidence_transition",
                    {
                        "action_id": record.identity.action_id,
                        "artifact_id": artifact_ref.artifact_id,
                    },
                    n=24,
                ),
                reason_code="evidence_admitted",
                evidence=TransitionEvidence(refs=(artifact_ref,)),
            ),
            principal=_component_principal(principal, "evidence_verifier"),
        )
        self._intake_store.mark_evidence_admission_transitioned(
            tenant_id=envelope.tenant_id,
            canonical_action_id=envelope.canonical_action_id,
            artifact_id=artifact_ref.artifact_id,
        )
        return transitioned.record


def _build_envelope(
    candidate: UntrustedActionProposalCandidateV1,
    *,
    principal: TrustedActionPrincipal,
    snapshot: ConnectorActionContractSnapshotV2,
    scope_id: str = "workspace-1",
) -> CanonicalProposalEnvelopeV1:
    target_hash = canonical_payload_hash(dict(candidate.target_claim))
    parameters_hash = canonical_payload_hash(dict(candidate.parameters_claim))
    intent_fingerprint = sha256_payload(
        {
            "tenant_id": principal.tenant_id,
            "connector_id": snapshot.connector_id,
            "connector_contract_hash": snapshot.contract_hash,
            "action_type": snapshot.action_type,
            "target_hash": target_hash,
            "parameters_hash": parameters_hash,
            "expected_external_mutation": candidate.expected_external_mutation,
        }
    )
    idempotency_key_hash = sha256_payload(
        {
            "tenant_id": principal.tenant_id,
            "provider_id": candidate.provider_id,
            "idempotency_key": candidate.idempotency_key,
        }
    )
    canonical_proposal_id = stable_id(
        "canonical_proposal",
        {
            "tenant_id": principal.tenant_id,
            "provider_proposal_id": candidate.provider_proposal_id,
            "intent_fingerprint": intent_fingerprint,
        },
        n=24,
    )
    canonical_action_id = stable_id(
        "canonical_action",
        {
            "tenant_id": principal.tenant_id,
            "canonical_proposal_id": canonical_proposal_id,
            "intent_fingerprint": intent_fingerprint,
        },
        n=24,
    )
    return CanonicalProposalEnvelopeV1(
        tenant_id=principal.tenant_id,
        requesting_principal_id=principal.principal_id,
        scope_id=str(scope_id),
        process_id=candidate.parent_process_id or candidate.provider_request_id,
        canonical_proposal_id=canonical_proposal_id,
        canonical_action_id=canonical_action_id,
        provider_id=candidate.provider_id,
        provider_model_id=candidate.provider_model_id,
        provider_request_id=candidate.provider_request_id,
        provider_proposal_id=candidate.provider_proposal_id,
        provider_provenance_hash=sha256_payload(
            {
                "provider_payload_hash": candidate.provider_payload_hash,
                "provider_trace_hash": candidate.provider_trace_hash,
                "declared_rationale_hash": candidate.declared_rationale_hash,
            }
        ),
        connector_id=snapshot.connector_id,
        connector_spec_hash=snapshot.connector_spec_hash,
        connector_contract_hash=snapshot.contract_hash,
        action_type=snapshot.action_type,
        target_claim=dict(candidate.target_claim),
        parameters_claim=dict(candidate.parameters_claim),
        claimed_evidence_handles=candidate.claimed_evidence_handles,
        target_hash=target_hash,
        parameters_hash=parameters_hash,
        intent_fingerprint=intent_fingerprint,
        idempotency_key_hash=idempotency_key_hash,
        creation_command_id=stable_id("phase9_create_action", idempotency_key_hash, n=24),
        requesting_principal_roles=principal.roles,
        requester_identity_facts_hash=sha256_payload(
            {
                "principal_id": principal.principal_id,
                "roles": sorted(principal.roles),
                "identity_provider_id": principal.identity_provider_id,
                "identity_session_hash": principal.identity_session_hash,
                "identity_jti_hash": principal.identity_jti_hash,
                "acr": principal.acr,
                "amr": sorted(principal.amr),
                "auth_time": principal.auth_time,
                "trust_source": principal.trust_source,
            }
        ),
    )


def _identity_from_envelope(envelope: CanonicalProposalEnvelopeV1) -> ActionIdentity:
    return ActionIdentity(
        tenant_id=envelope.tenant_id,
        action_id=envelope.canonical_action_id,
        process_id=envelope.process_id,
        proposal_id=envelope.canonical_proposal_id,
        action_type=envelope.action_type,
        requested_by_principal_id=envelope.requesting_principal_id,
        scope_id=envelope.scope_id,
        target_hash=envelope.target_hash,
        parameters_hash=envelope.parameters_hash,
        intent_fingerprint=envelope.intent_fingerprint,
    )


def _component_principal(principal: TrustedActionPrincipal, role: str) -> ComponentPrincipalContext:
    return ComponentPrincipalContext(
        tenant_id=principal.tenant_id,
        principal_id=f"phase9:{principal.principal_id}",
        component_class="phase9_canonical_proposal_intake",
        allowed_transition_roles=(role,),
    )


def _validate_agent_fields(
    candidate: UntrustedActionProposalCandidateV1,
    snapshot: ConnectorActionContractSnapshotV2,
) -> None:
    supplied_parameters = set(str(key) for key in dict(candidate.parameters_claim))
    supplied_target = set(str(key) for key in dict(candidate.target_claim))
    allowed = set(snapshot.allowed_agent_supplied_fields)
    kernel = set(snapshot.kernel_generated_fields)
    if supplied_parameters & kernel or supplied_target & kernel:
        raise ValueError("parameter.kernel_field_supplied")
    disallowed = supplied_parameters - allowed
    if disallowed:
        raise ValueError("parameter.agent_field_not_allowed:" + ",".join(sorted(disallowed)))
    target_allowed = set(snapshot.target_schema.get("properties") or {}) | set(snapshot.target_schema.get("required") or ())
    target_allowed |= set(snapshot.idempotency_fields) | set(snapshot.readback_identity_fields)
    target_disallowed = supplied_target - target_allowed
    if target_disallowed:
        raise ValueError("parameter.target_field_not_allowed:" + ",".join(sorted(target_disallowed)))
    for key in snapshot.parameter_schema.get("required", ()):
        if key in allowed and candidate.parameters_claim.get(key) in (None, ""):
            raise ValueError("parameter.required_missing:" + str(key))
    for key in snapshot.target_schema.get("required", ()):
        if candidate.target_claim.get(key) in (None, ""):
            raise ValueError("parameter.target_required_missing:" + str(key))
    for key in set(snapshot.idempotency_fields) | set(snapshot.readback_identity_fields):
        if key in candidate.target_claim and key in candidate.parameters_claim and candidate.target_claim[key] != candidate.parameters_claim[key]:
            raise ValueError("parameter.identity_mismatch:" + str(key))
    _validate_schema_types(candidate.target_claim, snapshot.target_schema, prefix="target")
    _validate_schema_types(candidate.parameters_claim, snapshot.parameter_schema, prefix="parameter")


def _validate_schema_types(payload: Any, schema: dict[str, Any], *, prefix: str) -> None:
    if not isinstance(payload, dict):
        raise ValueError(f"parameter.{prefix}_schema_invalid")
    properties = dict(schema.get("properties") or {})
    for key, rules in properties.items():
        if key not in payload:
            continue
        _validate_schema_value(
            payload[key],
            dict(rules or {}),
            prefix=prefix,
            field_path=str(key),
        )


def _validate_schema_value(
    value: Any,
    rules: dict[str, Any],
    *,
    prefix: str,
    field_path: str,
) -> None:
    """Enforce the bounded JSON-Schema subset used by connector contracts."""

    expected = str(rules.get("type") or "").strip()
    valid_type = True
    if expected == "integer":
        valid_type = isinstance(value, int) and not isinstance(value, bool)
    elif expected == "number":
        valid_type = isinstance(value, (int, float)) and not isinstance(value, bool)
    elif expected == "string":
        valid_type = isinstance(value, str)
    elif expected == "boolean":
        valid_type = isinstance(value, bool)
    elif expected == "object":
        valid_type = isinstance(value, dict)
    elif expected == "array":
        valid_type = isinstance(value, list)
    elif expected == "null":
        valid_type = value is None
    if not valid_type:
        raise ValueError(f"parameter.{prefix}_type_invalid:{field_path}")

    if "enum" in rules and value not in tuple(rules.get("enum") or ()):
        raise ValueError(f"parameter.{prefix}_enum_invalid:{field_path}")
    if "const" in rules and value != rules.get("const"):
        raise ValueError(f"parameter.{prefix}_const_invalid:{field_path}")

    if isinstance(value, (int, float)) and not isinstance(value, bool):
        minimum = rules.get("minimum")
        maximum = rules.get("maximum")
        exclusive_minimum = rules.get("exclusiveMinimum")
        exclusive_maximum = rules.get("exclusiveMaximum")
        if minimum is not None and value < minimum:
            raise ValueError(f"parameter.{prefix}_below_minimum:{field_path}")
        if maximum is not None and value > maximum:
            raise ValueError(f"parameter.{prefix}_above_maximum:{field_path}")
        if exclusive_minimum is not None and value <= exclusive_minimum:
            raise ValueError(f"parameter.{prefix}_below_exclusive_minimum:{field_path}")
        if exclusive_maximum is not None and value >= exclusive_maximum:
            raise ValueError(f"parameter.{prefix}_above_exclusive_maximum:{field_path}")

    if isinstance(value, str):
        minimum = rules.get("minLength")
        maximum = rules.get("maxLength")
        if minimum is not None and len(value) < int(minimum):
            raise ValueError(f"parameter.{prefix}_below_min_length:{field_path}")
        if maximum is not None and len(value) > int(maximum):
            raise ValueError(f"parameter.{prefix}_above_max_length:{field_path}")
        pattern = rules.get("pattern")
        if pattern is not None:
            try:
                matched = re.search(str(pattern), value) is not None
            except re.error as exc:
                raise ValueError(f"parameter.{prefix}_schema_pattern_invalid:{field_path}") from exc
            if not matched:
                raise ValueError(f"parameter.{prefix}_pattern_invalid:{field_path}")

    if isinstance(value, list):
        minimum = rules.get("minItems")
        maximum = rules.get("maxItems")
        if minimum is not None and len(value) < int(minimum):
            raise ValueError(f"parameter.{prefix}_below_min_items:{field_path}")
        if maximum is not None and len(value) > int(maximum):
            raise ValueError(f"parameter.{prefix}_above_max_items:{field_path}")
        if rules.get("uniqueItems") is True:
            encoded = [canonical_json(item) for item in value]
            if len(encoded) != len(set(encoded)):
                raise ValueError(f"parameter.{prefix}_items_not_unique:{field_path}")
        item_rules = rules.get("items")
        if isinstance(item_rules, dict):
            for index, item in enumerate(value):
                _validate_schema_value(
                    item,
                    dict(item_rules),
                    prefix=prefix,
                    field_path=f"{field_path}.{index}",
                )

    if isinstance(value, dict):
        required = tuple(rules.get("required") or ())
        for required_key in required:
            if value.get(str(required_key)) in (None, ""):
                raise ValueError(
                    f"parameter.{prefix}_required_missing:{field_path}.{required_key}"
                )
        nested = dict(rules.get("properties") or {})
        if rules.get("additionalProperties") is False:
            extras = set(value) - set(nested)
            if extras:
                raise ValueError(
                    f"parameter.{prefix}_field_not_allowed:{field_path}.{sorted(extras)[0]}"
                )
        for nested_key, nested_rules in nested.items():
            if nested_key in value:
                _validate_schema_value(
                    value[nested_key],
                    dict(nested_rules or {}),
                    prefix=prefix,
                    field_path=f"{field_path}.{nested_key}",
                )


__all__ = [
    "ACTION_PROPOSAL_INTAKE_STORE_SCHEMA_VERSION",
    "CanonicalProposalIntakeResult",
    "CanonicalProposalIntakeService",
    "SQLiteProposalIntakeStore",
]
