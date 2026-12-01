"""Read-only canonical SQLite snapshots for Consequence Passport v2.

This module is intentionally *not* an issuer.  It opens one SQLite read
transaction and produces a redacted, hash/identifier-only description of an
already committed canonical action.  A later issuance service may assemble a
Passport only from this object; it must not accept a caller-created payload.

The reader does not own action transitions, profile activation, artifact
admission, signing, or worker scheduling.  Missing data and any detected
drift fail closed.  In particular, raw proposal, descriptor, and artifact
payloads are read only long enough to validate their durable hashes and are
never retained in the returned snapshot.
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Mapping

from yuvin.kernel.action_lifecycle import (
    ActionIdentity,
    ActionState,
    ArtifactKind,
    ArtifactRef,
    allowed_action_transition_v2,
    required_artifact_kinds_for_transition_v2,
)
from yuvin.kernel.action_evidence_contracts import (
    ActionEvidenceDecisionV2,
)
from yuvin.kernel.action_authority_contracts import (
    ApprovalAttestationV2,
    ApprovalRouteClosureReceiptV2,
    AuthorizationLeaseV2,
    GovernanceContextSnapshotV2,
    PolicyDecisionReceiptV2,
)
from yuvin.kernel.action_closure_runtime import (
    ClosureDimensionSnapshotV1,
    OutcomeObservationV2,
)
from yuvin.kernel.action_proposal_intake_contracts import (
    CanonicalProposalEnvelopeV1,
    ConnectorActionContractSnapshotV2,
    sha256_payload,
)
from yuvin.kernel.action_read_models import ActionDescriptor
from yuvin.kernel.action_transition_artifacts import (
    artifact_reference_is_safe,
)
from yuvin.kernel.consequence_assurance_profiles import (
    ActionAssuranceProfileBindingV1,
    ConsequenceAssuranceProfileV1,
)
from yuvin.kernel.consequence_passport_contracts_v2 import (
    sha256_consequence_passport_value_v2,
)
from yuvin.kernel.consequence_passport_claim_records import (
    ActionProposalGuardDecisionV1,
    ConsequenceReconciliationDecisionV2,
    ConsequenceReconciliationSourceObservationV1,
    SQLiteConsequencePassportClaimStore,
)
from yuvin.kernel.consequence_passport_reconciliation_gate import (
    consequence_passport_effect_reservation_hash_v2,
    consequence_passport_identifier_hash_v2,
)


CANONICAL_CONSEQUENCE_SNAPSHOT_V2_SCHEMA_VERSION = (
    "yuvin.canonical_consequence_snapshot.v2"
)

_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_SAFE_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:@/-]{0,255}$")
_FORBIDDEN_FIELD_SKELETONS = frozenset(
    {
        "privatekey",
        "secret",
        "password",
        "apikey",
        "accesskey",
        "authorization",
        "credential",
        "rawcustomerpayload",
        "customertext",
        "customeremail",
    }
)
_SECRET_PREFIXES = (
    "sk_live_",
    "sk_test_",
    "rk_live_",
    "rk_test_",
    "bearer ",
    "basic ",
)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _stable_error(code: str) -> ValueError:
    return ValueError(f"snapshot.{code}")


def _field_skeleton(value: Any) -> str:
    return "".join(character for character in str(value or "").lower() if character.isalnum())


def _safe_identifier(value: Any, *, code: str) -> str:
    text = str(value or "").strip()
    if not _SAFE_IDENTIFIER_RE.fullmatch(text):
        raise _stable_error(code)
    if text.lower().startswith(_SECRET_PREFIXES):
        raise _stable_error(code)
    return text


def _sha256(value: Any, *, code: str) -> str:
    digest = str(value or "").strip()
    if not _SHA256_RE.fullmatch(digest):
        raise _stable_error(code)
    return digest


def _positive_version(value: Any, *, code: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise _stable_error(code)
    return value


def _timestamp(value: Any, *, code: str) -> str:
    text = str(value or "").strip()
    if not text:
        raise _stable_error(code)
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise _stable_error(code) from exc
    if parsed.tzinfo is None:
        raise _stable_error(code)
    return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _hash_identifier(value: Any, *, code: str) -> str:
    """Hash a canonical internal identifier before it enters the snapshot."""

    text = _safe_identifier(value, code=code)
    return sha256_consequence_passport_value_v2({"identifier": text})


def _parse_object(raw: Any, *, code: str) -> dict[str, Any]:
    try:
        value = json.loads(str(raw))
    except (TypeError, ValueError, json.JSONDecodeError) as exc:
        raise _stable_error(code) from exc
    if not isinstance(value, dict):
        raise _stable_error(code)
    return value


def _assert_private_payload_safe(value: Any) -> None:
    """Reject secret-like material before it can influence a public snapshot.

    The returned snapshot never copies a payload.  We still reject a known
    secret-like payload rather than producing a hash-only attestation over an
    unsafe record that an issuer could later mishandle.
    """

    if isinstance(value, Mapping):
        for key, item in value.items():
            if _field_skeleton(key) in _FORBIDDEN_FIELD_SKELETONS:
                raise _stable_error("artifact_payload_unsafe")
            _assert_private_payload_safe(item)
        return
    if isinstance(value, (list, tuple)):
        for item in value:
            _assert_private_payload_safe(item)
        return
    if isinstance(value, str) and value.strip().lower().startswith(_SECRET_PREFIXES):
        raise _stable_error("artifact_payload_unsafe")


@dataclass(frozen=True)
class CanonicalConsequenceSnapshotV2:
    """The redacted canonical backing for a future Passport v2 issuer.

    Every mapping deliberately carries stable IDs, policy-safe state names, or
    hashes only.  It carries no raw proposal claims, descriptor values,
    evidence payloads, connector bodies, credentials, or filesystem paths.
    """

    tenant_id: str
    action_id: str
    expected_state_version: int
    transaction_domain_hash: str
    snapshot_observed_at: str
    action: Mapping[str, Any]
    proposal: Mapping[str, Any]
    contract: Mapping[str, Any]
    descriptor: Mapping[str, Any]
    assurance_profile: Mapping[str, Any]
    assurance_binding: Mapping[str, Any]
    proposal_guard: Mapping[str, Any]
    evidence: Mapping[str, Any]
    authority: Mapping[str, Any]
    reservation: Mapping[str, Any]
    execution: Mapping[str, Any]
    reality: Mapping[str, Any]
    obligations: Mapping[str, Any]
    transition_chain: tuple[Mapping[str, Any], ...]
    artifacts: tuple[Mapping[str, Any], ...]
    snapshot_hash: str
    schema_version: str = CANONICAL_CONSEQUENCE_SNAPSHOT_V2_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "tenant_id": self.tenant_id,
            "action_id": self.action_id,
            "expected_state_version": self.expected_state_version,
            "transaction_domain_hash": self.transaction_domain_hash,
            "snapshot_observed_at": self.snapshot_observed_at,
            "action": dict(self.action),
            "proposal": dict(self.proposal),
            "contract": dict(self.contract),
            "descriptor": dict(self.descriptor),
            "assurance_profile": dict(self.assurance_profile),
            "assurance_binding": dict(self.assurance_binding),
            "proposal_guard": dict(self.proposal_guard),
            "evidence": dict(self.evidence),
            "authority": dict(self.authority),
            "reservation": dict(self.reservation),
            "execution": dict(self.execution),
            "reality": dict(self.reality),
            "obligations": dict(self.obligations),
            "transition_chain": [dict(item) for item in self.transition_chain],
            "artifacts": [dict(item) for item in self.artifacts],
            "snapshot_hash": self.snapshot_hash,
        }


class SQLiteCanonicalConsequenceSnapshotReader:
    """Load one canonical VERIFIED action through exactly one SQLite reader.

    The supplied path must be the same canonical SQLite persistence domain
    used by action state, intake, descriptor, artifact, and assurance-profile
    stores.  This class never initializes tables; a missing schema is a
    configuration failure, not an invitation to create a parallel store.
    """

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        # The claim-store constructor initializes schema, which a read-only
        # snapshot must never do.  Its ``*_on_connection`` query methods need
        # only this path for same-domain validation, so use an uninitialized
        # read facade under this reader's existing transaction.
        self._claim_store = object.__new__(SQLiteConsequencePassportClaimStore)
        self._claim_store.path = self.path

    @contextmanager
    def _read_transaction(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.path, timeout=30.0, isolation_level=None)
        connection.row_factory = sqlite3.Row
        try:
            connection.execute("PRAGMA query_only = ON")
            connection.execute("BEGIN")
            yield connection
            connection.execute("COMMIT")
        except sqlite3.OperationalError as exc:
            try:
                connection.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            if "no such table" in str(exc).lower():
                raise _stable_error("persistence_schema_missing") from exc
            raise _stable_error("persistence_read_failed") from exc
        except Exception:
            try:
                connection.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        finally:
            connection.close()

    def load_canonical_snapshot(
        self,
        *,
        tenant_id: str,
        action_id: str,
        expected_state_version: int,
    ) -> CanonicalConsequenceSnapshotV2:
        """Return the exact committed VERIFIED snapshot or fail closed.

        This API intentionally accepts selectors only.  It has no parameter
        for a Passport payload, policy claim, signer, or state transition.
        """

        tenant = _safe_identifier(tenant_id, code="tenant_id_invalid")
        action = _safe_identifier(action_id, code="action_id_invalid")
        expected_version = _positive_version(
            expected_state_version, code="expected_state_version_invalid"
        )
        with self._read_transaction() as connection:
            transaction_domain_hash = self._transaction_domain_hash(connection)
            action_row = self._one_or_none(
                connection,
                """
                SELECT identity_json, state, state_version, last_transition_id,
                       created_at, updated_at, schema_version
                  FROM action_records_v2
                 WHERE tenant_id = ? AND action_id = ?
                """,
                (tenant, action),
                missing="action_missing",
                ambiguous="action_ambiguous",
            )
            if action_row is None:  # defensive, `_one_or_none` always raises here.
                raise _stable_error("action_missing")
            snapshot = self._assemble(
                connection=connection,
                tenant_id=tenant,
                action_id=action,
                expected_state_version=expected_version,
                transaction_domain_hash=transaction_domain_hash,
                action_row=action_row,
            )
        return snapshot

    def _assemble(
        self,
        *,
        connection: sqlite3.Connection,
        tenant_id: str,
        action_id: str,
        expected_state_version: int,
        transaction_domain_hash: str,
        action_row: sqlite3.Row,
    ) -> CanonicalConsequenceSnapshotV2:
        identity = self._action_identity(action_row, tenant_id=tenant_id, action_id=action_id)
        state = str(action_row["state"] or "").strip()
        committed_version = self._integer(action_row["state_version"], code="action_state_version_invalid")
        if committed_version != expected_state_version:
            raise _stable_error("state_version_mismatch")
        if state != ActionState.VERIFIED.value:
            raise _stable_error("verified_state_required")
        final_transition_id = _safe_identifier(
            action_row["last_transition_id"], code="final_transition_id_invalid"
        )

        envelope = self._proposal_envelope(
            connection, tenant_id=tenant_id, action_id=action_id
        )
        contract = self._contract_for_envelope(connection, envelope=envelope)
        descriptor = self._descriptor(
            connection, tenant_id=tenant_id, action_id=action_id, identity=identity
        )
        binding, profile = self._profile_binding(
            connection,
            tenant_id=tenant_id,
            action_id=action_id,
            contract=contract,
        )
        self._assert_identity_alignment(
            identity=identity,
            envelope=envelope,
            contract=contract,
            descriptor=descriptor,
            binding=binding,
            profile=profile,
        )
        transition_chain, artifacts = self._transition_chain_and_artifacts(
            connection,
            tenant_id=tenant_id,
            action_id=action_id,
            expected_state_version=expected_state_version,
            final_transition_id=final_transition_id,
            requested_by_principal_id=identity.requested_by_principal_id,
            required_transition_states=profile.required_transition_states,
        )
        proposal_guard_section = self._proposal_guard_section(
            connection,
            tenant_id=tenant_id,
            action_id=action_id,
            envelope=envelope,
            binding=binding,
            profile=profile,
            transition_chain=transition_chain,
        )
        evidence_section = self._evidence_section(
            connection,
            tenant_id=tenant_id,
            action_id=action_id,
            envelope=envelope,
            contract=contract,
            identity=identity,
            profile=profile,
            transition_chain=transition_chain,
        )
        authority_section, lease = self._authority_section(
            connection,
            tenant_id=tenant_id,
            action_id=action_id,
            identity=identity,
            contract=contract,
        )
        reservation_section = self._reservation_section(
            connection,
            tenant_id=tenant_id,
            action_id=action_id,
            lease=lease,
            transition_chain=transition_chain,
            required_reservation_types=profile.required_reservation_types,
        )
        execution_section = self._execution_section(
            connection,
            tenant_id=tenant_id,
            action_id=action_id,
            contract=contract,
            lease=lease,
            authority=authority_section,
            reservation=reservation_section,
            transition_chain=transition_chain,
        )
        reality_section = self._reality_section(
            connection,
            tenant_id=tenant_id,
            action_id=action_id,
            expected_state_version=expected_state_version,
            execution=execution_section,
        )
        reconciliation_section = self._reconciliation_section(
            connection,
            tenant_id=tenant_id,
            action_id=action_id,
            expected_state_version=expected_state_version,
            binding=binding,
            profile=profile,
            lease=lease,
            reservation=reservation_section,
            execution=execution_section,
            reality=reality_section,
            transition_chain=transition_chain,
        )
        if reconciliation_section is not None:
            reality_section = {**reality_section, **reconciliation_section}
        obligations_section = self._obligations_section(
            connection,
            tenant_id=tenant_id,
            action_id=action_id,
            execution=execution_section,
            max_blocking_open_obligations=profile.max_blocking_open_obligations,
        )

        action_section = {
            "action_id": action_id,
            "action_type": _safe_identifier(identity.action_type, code="action_type_invalid"),
            "state": state,
            "state_version": committed_version,
            "final_transition_id": final_transition_id,
            "process_id": _safe_identifier(identity.process_id, code="process_id_invalid"),
            "proposal_id": _safe_identifier(identity.proposal_id, code="proposal_id_invalid"),
            "target_hash": _sha256(identity.target_hash, code="target_hash_invalid"),
            "parameters_hash": _sha256(identity.parameters_hash, code="parameters_hash_invalid"),
            "intent_fingerprint": _safe_identifier(
                identity.intent_fingerprint, code="intent_fingerprint_invalid"
            ),
            "requested_by_principal_hash": _hash_identifier(
                identity.requested_by_principal_id, code="requested_principal_invalid"
            ),
        }
        proposal_section = {
            "canonical_proposal_id": _safe_identifier(
                envelope.canonical_proposal_id, code="proposal_id_invalid"
            ),
            "canonical_action_id": action_id,
            "provider_id": _safe_identifier(envelope.provider_id, code="provider_id_invalid"),
            "provider_provenance_hash": _sha256(
                envelope.provider_provenance_hash, code="provider_provenance_hash_invalid"
            ),
            "connector_id": _safe_identifier(envelope.connector_id, code="connector_id_invalid"),
            "action_type": _safe_identifier(envelope.action_type, code="action_type_invalid"),
            "envelope_hash": _sha256(envelope.envelope_hash, code="envelope_hash_invalid"),
            "connector_contract_hash": _sha256(
                envelope.connector_contract_hash, code="connector_contract_hash_invalid"
            ),
            "target_hash": _sha256(envelope.target_hash, code="target_hash_invalid"),
            "parameters_hash": _sha256(envelope.parameters_hash, code="parameters_hash_invalid"),
            "intent_fingerprint": _safe_identifier(
                envelope.intent_fingerprint, code="intent_fingerprint_invalid"
            ),
            "idempotency_key_hash": _sha256(
                envelope.idempotency_key_hash, code="idempotency_key_hash_invalid"
            ),
        }
        contract_section = {
            "connector_id": _safe_identifier(contract.connector_id, code="connector_id_invalid"),
            "connector_release_id": _safe_identifier(
                contract.connector_release_id, code="connector_release_id_invalid"
            ),
            "action_type": _safe_identifier(contract.action_type, code="action_type_invalid"),
            "connector_spec_hash": _sha256(
                contract.connector_spec_hash, code="connector_spec_hash_invalid"
            ),
            "connector_implementation_hash": _sha256(
                contract.connector_implementation_hash,
                code="connector_implementation_hash_invalid",
            ),
            "contract_hash": _sha256(contract.contract_hash, code="contract_hash_invalid"),
        }
        descriptor_section = {
            "descriptor_id": _safe_identifier(
                descriptor.descriptor_id, code="descriptor_id_invalid"
            ),
            "descriptor_hash": _sha256(
                descriptor.descriptor_hash, code="descriptor_hash_invalid"
            ),
            "target_hash": _sha256(descriptor.target_hash, code="target_hash_invalid"),
            "parameters_hash": _sha256(
                descriptor.parameters_hash, code="parameters_hash_invalid"
            ),
        }
        profile_section = profile.to_passport_profile()
        binding_section = {
            "binding_hash": _sha256(binding.binding_hash, code="binding_hash_invalid"),
            "profile_hash": _sha256(binding.profile_hash, code="profile_hash_invalid"),
            "environment_id": _safe_identifier(
                binding.environment_id, code="environment_id_invalid"
            ),
            "profile_id": _safe_identifier(binding.profile_id, code="profile_id_invalid"),
            "profile_revision_id": _safe_identifier(
                binding.profile_revision_id, code="profile_revision_id_invalid"
            ),
            "action_contract_hash": _sha256(
                binding.action_contract_hash, code="contract_hash_invalid"
            ),
        }
        material = {
            "schema_version": CANONICAL_CONSEQUENCE_SNAPSHOT_V2_SCHEMA_VERSION,
            "tenant_id": tenant_id,
            "action_id": action_id,
            "expected_state_version": expected_state_version,
            "transaction_domain_hash": transaction_domain_hash,
            "action": action_section,
            "proposal": proposal_section,
            "contract": contract_section,
            "descriptor": descriptor_section,
            "assurance_profile": profile_section,
            "assurance_binding": binding_section,
            "proposal_guard": proposal_guard_section,
            "evidence": evidence_section,
            "authority": authority_section,
            "reservation": reservation_section,
            "execution": execution_section,
            "reality": reality_section,
            "obligations": obligations_section,
            "transition_chain": list(transition_chain),
            "artifacts": list(artifacts),
        }
        return CanonicalConsequenceSnapshotV2(
            tenant_id=tenant_id,
            action_id=action_id,
            expected_state_version=expected_state_version,
            transaction_domain_hash=transaction_domain_hash,
            snapshot_observed_at=_now_iso(),
            action=action_section,
            proposal=proposal_section,
            contract=contract_section,
            descriptor=descriptor_section,
            assurance_profile=profile_section,
            assurance_binding=binding_section,
            proposal_guard=proposal_guard_section,
            evidence=evidence_section,
            authority=authority_section,
            reservation=reservation_section,
            execution=execution_section,
            reality=reality_section,
            obligations=obligations_section,
            transition_chain=transition_chain,
            artifacts=artifacts,
            snapshot_hash=sha256_consequence_passport_value_v2(material),
        )

    @staticmethod
    def _integer(value: Any, *, code: str) -> int:
        if isinstance(value, bool):
            raise _stable_error(code)
        try:
            result = int(value)
        except (TypeError, ValueError) as exc:
            raise _stable_error(code) from exc
        if result < 1:
            raise _stable_error(code)
        return result

    @staticmethod
    def _one_or_none(
        connection: sqlite3.Connection,
        query: str,
        parameters: tuple[Any, ...],
        *,
        missing: str,
        ambiguous: str,
    ) -> sqlite3.Row:
        rows = connection.execute(query, parameters).fetchall()
        if not rows:
            raise _stable_error(missing)
        if len(rows) != 1:
            raise _stable_error(ambiguous)
        return rows[0]

    @staticmethod
    def _transaction_domain_hash(connection: sqlite3.Connection) -> str:
        rows = connection.execute("PRAGMA database_list").fetchall()
        main_path = ""
        for row in rows:
            if str(row[1]) == "main":
                main_path = str(row[2] or "")
                break
        if not main_path:
            raise _stable_error("transaction_domain_missing")
        # The path is hashed immediately and never returned.  This lets a
        # verifier distinguish persistence domains without leaking an absolute
        # operator filesystem path.
        return "sha256:" + hashlib.sha256(
            ("sqlite:" + str(Path(main_path).resolve())).encode("utf-8")
        ).hexdigest()

    def _action_identity(
        self, row: sqlite3.Row, *, tenant_id: str, action_id: str
    ) -> ActionIdentity:
        try:
            identity = ActionIdentity(**_parse_object(row["identity_json"], code="action_identity_invalid"))
        except (TypeError, ValueError) as exc:
            raise _stable_error("action_identity_invalid") from exc
        if identity.tenant_id != tenant_id or identity.action_id != action_id:
            raise _stable_error("action_identity_mismatch")
        return identity

    def _proposal_envelope(
        self, connection: sqlite3.Connection, *, tenant_id: str, action_id: str
    ) -> CanonicalProposalEnvelopeV1:
        row = self._one_or_none(
            connection,
            """
            SELECT canonical_proposal_id, envelope_hash, envelope_json
              FROM action_proposal_envelopes_v1
             WHERE tenant_id = ? AND canonical_action_id = ?
            """,
            (tenant_id, action_id),
            missing="proposal_envelope_missing",
            ambiguous="proposal_envelope_ambiguous",
        )
        try:
            envelope = CanonicalProposalEnvelopeV1(
                **_parse_object(row["envelope_json"], code="proposal_envelope_invalid")
            )
        except (TypeError, ValueError) as exc:
            raise _stable_error("proposal_envelope_invalid") from exc
        if (
            envelope.tenant_id != tenant_id
            or envelope.canonical_action_id != action_id
            or envelope.canonical_proposal_id != str(row["canonical_proposal_id"])
            or envelope.envelope_hash != str(row["envelope_hash"])
        ):
            raise _stable_error("proposal_envelope_hash_mismatch")
        return envelope

    def _contract_for_envelope(
        self,
        connection: sqlite3.Connection,
        *,
        envelope: CanonicalProposalEnvelopeV1,
    ) -> ConnectorActionContractSnapshotV2:
        row = self._one_or_none(
            connection,
            """
            SELECT connector_id, action_type, contract_hash, snapshot_json
              FROM connector_contract_snapshots_v2
             WHERE tenant_id = ? AND contract_hash = ?
            """,
            (envelope.tenant_id, envelope.connector_contract_hash),
            missing="contract_snapshot_missing",
            ambiguous="contract_snapshot_ambiguous",
        )
        try:
            contract = ConnectorActionContractSnapshotV2(
                **_parse_object(row["snapshot_json"], code="contract_snapshot_invalid")
            )
        except (TypeError, ValueError) as exc:
            raise _stable_error("contract_snapshot_invalid") from exc
        if (
            contract.contract_hash != str(row["contract_hash"])
            or contract.connector_id != str(row["connector_id"])
            or contract.action_type != str(row["action_type"])
            or contract.connector_id != envelope.connector_id
            or contract.action_type != envelope.action_type
            or contract.connector_spec_hash != envelope.connector_spec_hash
            or contract.contract_hash != envelope.connector_contract_hash
        ):
            raise _stable_error("contract_snapshot_hash_mismatch")
        return contract

    def _descriptor(
        self,
        connection: sqlite3.Connection,
        *,
        tenant_id: str,
        action_id: str,
        identity: ActionIdentity,
    ) -> ActionDescriptor:
        row = self._one_or_none(
            connection,
            """
            SELECT descriptor_hash, descriptor_json
              FROM action_descriptors_v1
             WHERE tenant_id = ? AND action_id = ?
            """,
            (tenant_id, action_id),
            missing="descriptor_missing",
            ambiguous="descriptor_ambiguous",
        )
        try:
            descriptor = ActionDescriptor(
                **_parse_object(row["descriptor_json"], code="descriptor_invalid")
            )
        except (TypeError, ValueError) as exc:
            raise _stable_error("descriptor_invalid") from exc
        if (
            descriptor.descriptor_hash != str(row["descriptor_hash"])
            or not descriptor.matches_identity(identity)
        ):
            raise _stable_error("descriptor_hash_mismatch")
        return descriptor

    def _profile_binding(
        self,
        connection: sqlite3.Connection,
        *,
        tenant_id: str,
        action_id: str,
        contract: ConnectorActionContractSnapshotV2,
    ) -> tuple[ActionAssuranceProfileBindingV1, ConsequenceAssuranceProfileV1]:
        binding_row = self._one_or_none(
            connection,
            """
            SELECT binding_hash, profile_hash, payload_json
              FROM action_assurance_profile_bindings_v1
             WHERE tenant_id = ? AND action_id = ?
            """,
            (tenant_id, action_id),
            missing="assurance_binding_missing",
            ambiguous="assurance_binding_ambiguous",
        )
        try:
            binding = ActionAssuranceProfileBindingV1(
                **_parse_object(
                    binding_row["payload_json"], code="assurance_binding_invalid"
                )
            )
        except (TypeError, ValueError) as exc:
            raise _stable_error("assurance_binding_invalid") from exc
        if (
            binding.tenant_id != tenant_id
            or binding.action_id != action_id
            or binding.binding_hash != str(binding_row["binding_hash"])
            or binding.profile_hash != str(binding_row["profile_hash"])
        ):
            raise _stable_error("assurance_binding_hash_mismatch")
        profile_row = self._one_or_none(
            connection,
            """
            SELECT profile_hash, payload_json
              FROM consequence_assurance_profile_revisions_v1
             WHERE tenant_id = ? AND environment_id = ?
               AND profile_id = ? AND revision_id = ?
            """,
            (
                tenant_id,
                binding.environment_id,
                binding.profile_id,
                binding.profile_revision_id,
            ),
            missing="profile_revision_missing",
            ambiguous="profile_revision_ambiguous",
        )
        try:
            profile = ConsequenceAssuranceProfileV1(
                **_parse_object(profile_row["payload_json"], code="profile_revision_invalid")
            )
        except (TypeError, ValueError) as exc:
            raise _stable_error("profile_revision_invalid") from exc
        if (
            profile.profile_hash != str(profile_row["profile_hash"])
            or profile.profile_hash != binding.profile_hash
            or profile.tenant_id != binding.tenant_id
            or profile.environment_id != binding.environment_id
            or profile.profile_id != binding.profile_id
            or profile.revision_id != binding.profile_revision_id
        ):
            raise _stable_error("profile_revision_hash_mismatch")
        try:
            profile.assert_matches_contract(contract)
        except ValueError as exc:
            raise _stable_error("profile_contract_mismatch") from exc
        if (
            binding.connector_id != contract.connector_id
            or binding.action_type != contract.action_type
            or binding.action_contract_hash != contract.contract_hash
        ):
            raise _stable_error("assurance_binding_contract_mismatch")
        return binding, profile

    @staticmethod
    def _assert_identity_alignment(
        *,
        identity: ActionIdentity,
        envelope: CanonicalProposalEnvelopeV1,
        contract: ConnectorActionContractSnapshotV2,
        descriptor: ActionDescriptor,
        binding: ActionAssuranceProfileBindingV1,
        profile: ConsequenceAssuranceProfileV1,
    ) -> None:
        if (
            identity.proposal_id != envelope.canonical_proposal_id
            or identity.action_type != envelope.action_type
            or identity.target_hash != envelope.target_hash
            or identity.parameters_hash != envelope.parameters_hash
            or identity.intent_fingerprint != envelope.intent_fingerprint
            or identity.process_id != envelope.process_id
            or identity.scope_id != envelope.scope_id
            or identity.requested_by_principal_id != envelope.requesting_principal_id
            or descriptor.target_hash != envelope.target_hash
            or descriptor.parameters_hash != envelope.parameters_hash
            or binding.profile_hash != profile.profile_hash
            or binding.connector_id != contract.connector_id
            or binding.action_type != identity.action_type
        ):
            raise _stable_error("canonical_binding_mismatch")

    @staticmethod
    def _record_hash(value: Mapping[str, Any], *, code: str) -> str:
        """Hash verified private backing data without retaining it in output."""

        try:
            _assert_private_payload_safe(value)
            return sha256_consequence_passport_value_v2(dict(value))
        except ValueError as exc:
            raise _stable_error(code) from exc

    def _proposal_guard_section(
        self,
        connection: sqlite3.Connection,
        *,
        tenant_id: str,
        action_id: str,
        envelope: CanonicalProposalEnvelopeV1,
        binding: ActionAssuranceProfileBindingV1,
        profile: ConsequenceAssuranceProfileV1,
        transition_chain: tuple[Mapping[str, Any], ...],
    ) -> Mapping[str, Any]:
        """Load the exact durable proposal guard when the bound profile needs it.

        A Passport snapshot must not reconstruct a guard result from an agent
        evaluator or a current policy.  The only admissible fact is the one
        committed with the exact ``PROPOSED`` action creation bundle.  The
        output contains only policy-safe IDs, hashes, booleans, and reason
        codes; no request text, tool arguments, or guard payload is copied.
        """

        if profile.guard_decision_required is not True:
            return {"required": False, "authorized": False}
        proposed_versions = [
            int(item["state_version"])
            for item in transition_chain
            if item["to_state"] == ActionState.PROPOSED.value
        ]
        if proposed_versions != [1]:
            raise _stable_error("proposal_guard_transition_mismatch")
        try:
            decision = self._claim_store.guard_decision_for_action_state_on_connection(
                connection,
                tenant_id=tenant_id,
                action_id=action_id,
                state_version=1,
            )
        except ValueError as exc:
            if str(exc) == "consequence_passport_claim.guard_decision_missing":
                raise _stable_error("proposal_guard_missing") from exc
            if str(exc) == "consequence_passport_claim.guard_decision_ambiguous":
                raise _stable_error("proposal_guard_ambiguous") from exc
            raise _stable_error("proposal_guard_invalid") from exc
        if not isinstance(decision, ActionProposalGuardDecisionV1):
            raise _stable_error("proposal_guard_invalid")
        if (
            decision.tenant_id != tenant_id
            or decision.action_id != action_id
            or decision.state_version != 1
            or decision.assurance_profile_hash != binding.profile_hash
            or decision.assurance_profile_hash != profile.profile_hash
            or decision.proposal_snapshot_hash != envelope.envelope_hash
            or decision.agent_principal_hash
            != _hash_identifier(
                envelope.requesting_principal_id,
                code="proposal_guard_principal_hash_invalid",
            )
            or decision.authorized is not True
        ):
            raise _stable_error("proposal_guard_binding_mismatch")
        return {
            "required": True,
            "authorized": True,
            "decision_id": _safe_identifier(
                decision.guard_decision_id, code="proposal_guard_decision_id_invalid"
            ),
            "decision_hash": _sha256(
                decision.decision_hash, code="proposal_guard_decision_hash_invalid"
            ),
            "policy_hash": _sha256(
                decision.guard_policy_hash, code="proposal_guard_policy_hash_invalid"
            ),
            "grant_hash": _sha256(
                decision.grant_hash, code="proposal_guard_grant_hash_invalid"
            ),
            "agent_principal_hash": _sha256(
                decision.agent_principal_hash,
                code="proposal_guard_principal_hash_invalid",
            ),
            "allowed_tools_hash": _sha256(
                decision.allowed_tools_hash,
                code="proposal_guard_allowed_tools_hash_invalid",
            ),
            "revocation_watermark": _safe_identifier(
                decision.revocation_watermark,
                code="proposal_guard_revocation_watermark_invalid",
            ),
            "proposal_envelope_hash": _sha256(
                decision.proposal_snapshot_hash,
                code="proposal_guard_envelope_hash_invalid",
            ),
            "state_version": decision.state_version,
            "reason_codes": list(decision.reason_codes),
        }

    def _evidence_section(
        self,
        connection: sqlite3.Connection,
        *,
        tenant_id: str,
        action_id: str,
        envelope: CanonicalProposalEnvelopeV1,
        contract: ConnectorActionContractSnapshotV2,
        identity: ActionIdentity,
        profile: ConsequenceAssuranceProfileV1,
        transition_chain: tuple[Mapping[str, Any], ...],
    ) -> Mapping[str, Any]:
        """Read the admitted evidence decision and its source hashes exactly.

        The profile identifies the requirements.  The durable
        ``EVIDENCE_DECISION`` artifact is the source of the admission state,
        decision hash, source artifact hashes, and negative-evidence coverage
        fact.  We never recreate this section from request claims or from a
        currently configured evidence resolver.
        """

        requirement_ids = tuple(sorted(profile.required_evidence_requirements))
        evidence_artifact_ids = tuple(
            sorted(
                {
                    str(ref["artifact_id"])
                    for transition in transition_chain
                    for ref in transition["artifact_refs"]
                    if ref["artifact_kind"] == ArtifactKind.EVIDENCE_DECISION.value
                }
            )
        )
        if not evidence_artifact_ids:
            raise _stable_error("evidence_decision_missing")
        decisions: list[tuple[str, ActionEvidenceDecisionV2]] = []
        for artifact_id in evidence_artifact_ids:
            row = self._one_or_none(
                connection,
                """
                SELECT artifact_json, payload_json, content_sha256
                  FROM action_artifacts_v1
                 WHERE tenant_id = ? AND artifact_kind = ?
                   AND artifact_id = ? AND subject_action_id = ?
                """,
                (
                    tenant_id,
                    ArtifactKind.EVIDENCE_DECISION.value,
                    artifact_id,
                    action_id,
                ),
                missing="evidence_decision_missing",
                ambiguous="evidence_decision_ambiguous",
            )
            try:
                reference = ArtifactRef(
                    **_parse_object(row["artifact_json"], code="evidence_artifact_invalid")
                )
                payload = _parse_object(
                    row["payload_json"], code="evidence_decision_invalid"
                )
                _assert_private_payload_safe(payload)
                supplied_decision_hash = str(payload.pop("decision_hash", ""))
                decision = ActionEvidenceDecisionV2(**payload)
            except (TypeError, ValueError) as exc:
                raise _stable_error("evidence_decision_invalid") from exc
            if (
                reference.tenant_id != tenant_id
                or reference.subject_action_id != action_id
                or reference.kind is not ArtifactKind.EVIDENCE_DECISION
                or reference.artifact_id != artifact_id
                or reference.content_sha256 != str(row["content_sha256"])
                or sha256_payload({**payload, "decision_hash": supplied_decision_hash})
                != reference.content_sha256
                or supplied_decision_hash != decision.decision_hash
            ):
                raise _stable_error("evidence_decision_hash_mismatch")
            if (
                decision.tenant_id != tenant_id
                or decision.provider_proposal_id != envelope.provider_proposal_id
                or decision.canonical_proposal_id != envelope.canonical_proposal_id
                or decision.canonical_action_id != action_id
                or decision.action_type != identity.action_type
                or decision.connector_spec_hash != contract.connector_spec_hash
                or decision.target_hash != identity.target_hash
                or decision.parameter_bounds_hash != identity.parameters_hash
                or decision.intent_fingerprint != identity.intent_fingerprint
                or decision.admission_status != "admitted"
                or decision.negative_evidence_coverage_complete is not True
            ):
                raise _stable_error("evidence_decision_binding_mismatch")
            source_hashes = {
                _safe_identifier(name, code="evidence_source_requirement_invalid"): _sha256(
                    value, code="evidence_source_hash_invalid"
                )
                for name, value in decision.source_artifact_hashes.items()
            }
            if not set(requirement_ids).issubset(source_hashes):
                raise _stable_error("evidence_required_source_missing")
            decisions.append((artifact_id, decision))
        unique_hashes = {item.decision_hash for _, item in decisions}
        if len(unique_hashes) != 1:
            raise _stable_error("evidence_decision_ambiguous")
        artifact_id, selected = decisions[0]
        source_hashes = {
            requirement_id: _sha256(
                selected.source_artifact_hashes[requirement_id],
                code="evidence_source_hash_invalid",
            )
            for requirement_id in requirement_ids
        }
        requirement_set_hash = sha256_consequence_passport_value_v2(
            {
                "assurance_profile_hash": profile.profile_hash,
                "required_evidence_requirements": list(requirement_ids),
                "source_artifact_hashes": source_hashes,
            }
        )
        return {
            "status": "ADMITTED",
            "decision_id": _safe_identifier(
                artifact_id, code="evidence_decision_id_invalid"
            ),
            "decision_hash": _sha256(
                selected.decision_hash, code="evidence_decision_hash_invalid"
            ),
            "requirement_set_hash": requirement_set_hash,
            "source_artifact_hashes": source_hashes,
            "negative_evidence_coverage_complete": True,
        }

    def _reconciliation_section(
        self,
        connection: sqlite3.Connection,
        *,
        tenant_id: str,
        action_id: str,
        expected_state_version: int,
        binding: ActionAssuranceProfileBindingV1,
        profile: ConsequenceAssuranceProfileV1,
        lease: AuthorizationLeaseV2,
        reservation: Mapping[str, Any],
        execution: Mapping[str, Any],
        reality: Mapping[str, Any],
        transition_chain: tuple[Mapping[str, Any], ...],
    ) -> Mapping[str, Any] | None:
        """Return only hash-bound conjunctive reconciliation proof.

        The decision and every source observation are read through the same
        SQLite transaction as the action, reservation, attempt, and outcome.
        This blocks a Passport from joining a valid claim from a different
        attempt, action version, profile, operation, commit, or readback plan.
        """

        required_sources = tuple(sorted(profile.required_reconciliation_sources))
        if not required_sources:
            return None
        readback_versions = [
            int(item["state_version"])
            for item in transition_chain
            if item["to_state"] == ActionState.READBACK_PENDING.value
        ]
        if (
            len(readback_versions) != 1
            or readback_versions[0] != expected_state_version - 1
        ):
            raise _stable_error("reconciliation_transition_mismatch")
        readback_state_version = readback_versions[0]
        effect_row = self._one_or_none(
            connection,
            """
            SELECT effect_id, command_id, ownership_epoch
              FROM action_effect_reservations_v2
             WHERE tenant_id = ? AND action_id = ? AND effect_id = ?
            """,
            (tenant_id, action_id, lease.effect_id),
            missing="reconciliation_effect_reservation_missing",
            ambiguous="reconciliation_effect_reservation_ambiguous",
        )
        effect_id = _safe_identifier(
            effect_row["effect_id"], code="reconciliation_effect_id_invalid"
        )
        command_id = _safe_identifier(
            effect_row["command_id"], code="reconciliation_reservation_command_invalid"
        )
        ownership_epoch = self._integer(
            effect_row["ownership_epoch"],
            code="reconciliation_ownership_epoch_invalid",
        )
        reserved_commands = {
            str(item["command_id"])
            for item in transition_chain
            if item["to_state"] == ActionState.RESERVED.value
        }
        matching_reservations = [
            item
            for item in reservation["effect_reservations"]
            if item["effect_id_hash"]
            == _hash_identifier(effect_id, code="reconciliation_effect_id_invalid")
        ]
        if (
            command_id not in reserved_commands
            or ownership_epoch != int(reservation["ownership_epoch"])
            or len(matching_reservations) != 1
        ):
            raise _stable_error("reconciliation_reservation_binding_mismatch")
        external = self._one_or_none(
            connection,
            """
            SELECT external_authority_domain_id, command_id, ownership_epoch
              FROM action_external_effect_reservations_v2
             WHERE tenant_id = ? AND action_id = ? AND effect_id = ?
               AND ownership_epoch = ?
            """,
            (tenant_id, action_id, effect_id, ownership_epoch),
            missing="reconciliation_external_reservation_missing",
            ambiguous="reconciliation_external_reservation_ambiguous",
        )
        external_domain = _safe_identifier(
            external["external_authority_domain_id"],
            code="reconciliation_external_domain_invalid",
        )
        if (
            str(external["command_id"]) != command_id
            or self._integer(
                external["ownership_epoch"],
                code="reconciliation_external_ownership_epoch_invalid",
            )
            != ownership_epoch
        ):
            raise _stable_error("reconciliation_reservation_binding_mismatch")
        effect_reservation_hash = consequence_passport_effect_reservation_hash_v2(
            {
                "tenant_id": tenant_id,
                "action_id": action_id,
                "effect_id": effect_id,
                "external_authority_domain_id": external_domain,
                "command_id": command_id,
                "consequence_ownership_epoch": ownership_epoch,
            }
        )
        attempt_id = _safe_identifier(
            execution["attempt_id"], code="reconciliation_attempt_id_invalid"
        )
        operation_id = _safe_identifier(
            execution["operation_id"], code="reconciliation_operation_id_invalid"
        )
        readback_plan_id = _safe_identifier(
            execution["readback_plan_id"],
            code="reconciliation_readback_plan_id_invalid",
        )
        expected = {
            "tenant_id": tenant_id,
            "action_id": action_id,
            "state_version": readback_state_version,
            "assurance_profile_hash": binding.profile_hash,
            "attempt_id": attempt_id,
            "effect_reservation_hash": effect_reservation_hash,
            "operation_token_hash": consequence_passport_identifier_hash_v2(
                operation_id
            ),
            "commit_token_hash": execution["commit_token_hash"],
            "readback_plan_id": readback_plan_id,
        }
        try:
            decision = self._claim_store.reconciliation_decision_on_connection(
                connection,
                tenant_id=tenant_id,
                action_id=action_id,
                state_version=readback_state_version,
                attempt_id=attempt_id,
            )
        except ValueError as exc:
            if str(exc) == "consequence_passport_claim.reconciliation_decision_missing":
                raise _stable_error("reconciliation_decision_missing") from exc
            raise _stable_error("reconciliation_decision_invalid") from exc
        if not isinstance(decision, ConsequenceReconciliationDecisionV2):
            raise _stable_error("reconciliation_decision_invalid")
        if (
            decision.required_source_ids != required_sources
            or decision.verified is not True
            or any(getattr(decision, key) != value for key, value in expected.items())
        ):
            raise _stable_error("reconciliation_decision_binding_mismatch")
        if (
            reality["attempt_id"] != attempt_id
            or reality["operation_id"] != operation_id
            or reality["commit_token_hash"] != execution["commit_token_hash"]
            or reality["readback_plan_id"] != readback_plan_id
        ):
            raise _stable_error("reconciliation_reality_binding_mismatch")
        source_hashes: dict[str, str] = {}
        for source in decision.source_observations:
            if not isinstance(source, ConsequenceReconciliationSourceObservationV1):
                raise _stable_error("reconciliation_source_invalid")
            try:
                persisted = self._claim_store.source_observation_on_connection(
                    connection,
                    tenant_id=tenant_id,
                    action_id=action_id,
                    state_version=readback_state_version,
                    attempt_id=attempt_id,
                    source_id=source.source_id,
                )
            except ValueError as exc:
                if str(exc) == "consequence_passport_claim.source_observation_missing":
                    raise _stable_error("reconciliation_source_missing") from exc
                raise _stable_error("reconciliation_source_invalid") from exc
            if (
                persisted != source
                or source.source_id not in required_sources
                or source.verified is not True
                or any(getattr(source, key) != value for key, value in expected.items())
            ):
                raise _stable_error("reconciliation_source_binding_mismatch")
            source_hashes[source.source_id] = _sha256(
                source.observation_hash,
                code="reconciliation_source_hash_invalid",
            )
        if tuple(sorted(source_hashes)) != required_sources:
            raise _stable_error("reconciliation_source_set_mismatch")
        return {
            "reconciliation_decision_id": _safe_identifier(
                decision.reconciliation_decision_id,
                code="reconciliation_decision_id_invalid",
            ),
            "reconciliation_decision_hash": _sha256(
                decision.decision_hash,
                code="reconciliation_decision_hash_invalid",
            ),
            "reconciliation_state_version": readback_state_version,
            "source_hashes": source_hashes,
        }

    def _authority_section(
        self,
        connection: sqlite3.Connection,
        *,
        tenant_id: str,
        action_id: str,
        identity: ActionIdentity,
        contract: ConnectorActionContractSnapshotV2,
    ) -> tuple[Mapping[str, Any], AuthorizationLeaseV2]:
        context_row = self._one_or_none(
            connection,
            "SELECT content_hash, payload_json FROM action_authority_contexts_v2 WHERE tenant_id = ? AND action_id = ?",
            (tenant_id, action_id), missing="authority_context_missing", ambiguous="authority_context_ambiguous",
        )
        policy_row = self._one_or_none(
            connection,
            "SELECT content_hash, payload_json FROM action_authority_policy_decisions_v2 WHERE tenant_id = ? AND action_id = ?",
            (tenant_id, action_id), missing="authority_policy_missing", ambiguous="authority_policy_ambiguous",
        )
        route_row = self._one_or_none(
            connection,
            "SELECT route_hash, payload_json FROM action_authority_routes_v2 WHERE tenant_id = ? AND action_id = ?",
            (tenant_id, action_id), missing="authority_route_missing", ambiguous="authority_route_ambiguous",
        )
        closure_row = self._one_or_none(
            connection,
            "SELECT closure_hash, payload_json FROM action_authority_closures_v2 WHERE tenant_id = ? AND action_id = ?",
            (tenant_id, action_id), missing="authority_closure_missing", ambiguous="authority_closure_ambiguous",
        )
        try:
            context = GovernanceContextSnapshotV2.from_mapping(_parse_object(context_row["payload_json"], code="authority_context_invalid"))
            policy = PolicyDecisionReceiptV2(**_parse_object(policy_row["payload_json"], code="authority_policy_invalid"))
            route = _parse_object(route_row["payload_json"], code="authority_route_invalid")
            closure = ApprovalRouteClosureReceiptV2(**_parse_object(closure_row["payload_json"], code="authority_closure_invalid"))
        except (TypeError, ValueError) as exc:
            raise _stable_error("authority_record_invalid") from exc
        if (
            context.tenant_id != tenant_id or context.action_id != action_id
            or context.snapshot_hash != str(context_row["content_hash"])
            or context.target_hash != identity.target_hash
            or context.parameters_hash != identity.parameters_hash
            or context.connector_id != contract.connector_id
            or context.connector_release_id != contract.connector_release_id
            or context.connector_contract_hash != contract.contract_hash
            or policy.tenant_id != tenant_id or policy.action_id != action_id
            or policy.decision_hash != str(policy_row["content_hash"])
            or policy.governance_snapshot_hash != context.snapshot_hash
            or policy.decision != "require_approval"
            or str(route.get("tenant_id") or "") != tenant_id
            or str(route.get("action_id") or "") != action_id
            or str(route.get("route_hash") or "") != str(route_row["route_hash"])
            or closure.tenant_id != tenant_id or closure.action_id != action_id
            or closure.closure_hash != str(closure_row["closure_hash"])
            or closure.governance_snapshot_hash != context.snapshot_hash
            or closure.policy_decision_hash != policy.decision_hash
            or closure.route_id != str(route.get("route_id") or "")
            or closure.route_revision_id != str(route.get("route_revision_id") or "")
            or closure.route_hash != str(route.get("route_hash") or "")
        ):
            raise _stable_error("authority_binding_mismatch")
        attestation_rows = connection.execute(
            "SELECT attestation_id, attestation_hash, payload_json FROM action_authority_attestations_v2 WHERE tenant_id = ? AND action_id = ? ORDER BY issued_at, attestation_id",
            (tenant_id, action_id),
        ).fetchall()
        attestations: list[ApprovalAttestationV2] = []
        for row in attestation_rows:
            try:
                item = ApprovalAttestationV2(**_parse_object(row["payload_json"], code="authority_attestation_invalid"))
            except (TypeError, ValueError) as exc:
                raise _stable_error("authority_attestation_invalid") from exc
            if (
                item.tenant_id != tenant_id or item.action_id != action_id
                or item.attestation_id != str(row["attestation_id"])
                or item.attestation_hash != str(row["attestation_hash"])
                or item.governance_snapshot_hash != context.snapshot_hash
                or item.policy_decision_hash != policy.decision_hash
                or item.route_id != closure.route_id or item.route_revision_id != closure.route_revision_id
                or item.route_hash != closure.route_hash
            ):
                raise _stable_error("authority_attestation_binding_mismatch")
            attestations.append(item)
        attestation_ids = {item.attestation_id for item in attestations}
        if not set(closure.accepted_attestation_ids).issubset(attestation_ids) or not set(closure.rejected_attestation_ids).issubset(attestation_ids):
            raise _stable_error("authority_closure_attestation_mismatch")
        lease_row = self._one_or_none(
            connection,
            "SELECT lease_hash, payload_json FROM action_authorization_leases_v2 WHERE tenant_id = ? AND action_id = ? AND route_closure_hash = ?",
            (tenant_id, action_id, closure.closure_hash), missing="authority_lease_missing", ambiguous="authority_lease_ambiguous",
        )
        try:
            lease = AuthorizationLeaseV2(**_parse_object(lease_row["payload_json"], code="authority_lease_invalid"))
        except (TypeError, ValueError) as exc:
            raise _stable_error("authority_lease_invalid") from exc
        if (
            lease.tenant_id != tenant_id or lease.action_id != action_id
            or lease.lease_hash != str(lease_row["lease_hash"])
            or lease.governance_snapshot_hash != context.snapshot_hash
            or lease.policy_decision_hash != policy.decision_hash
            or lease.route_closure_hash != closure.closure_hash
            or lease.effect_id != context.effect_id
            or lease.target_hash != identity.target_hash or lease.parameters_hash != identity.parameters_hash
            or lease.connector_id != contract.connector_id
            or lease.connector_release_id != contract.connector_release_id
        ):
            raise _stable_error("authority_lease_binding_mismatch")
        revocation_rows = connection.execute(
            "SELECT revocation_watermark, principal_id, reason_code, record_hash, payload_json FROM action_authority_revocations_v2 WHERE tenant_id = ? AND action_id = ? ORDER BY revocation_watermark",
            (tenant_id, action_id),
        ).fetchall()
        revocations: list[Mapping[str, Any]] = []
        watermark = 0
        for row in revocation_rows:
            payload = _parse_object(row["payload_json"], code="authority_revocation_invalid")
            record_hash = str(payload.pop("record_hash", ""))
            if (
                payload.get("tenant_id") != tenant_id or payload.get("action_id") != action_id
                or int(payload.get("revocation_watermark") or -1) != int(row["revocation_watermark"])
                or record_hash != str(row["record_hash"])
                or self._record_hash(payload, code="authority_revocation_unsafe") != record_hash
            ):
                raise _stable_error("authority_revocation_binding_mismatch")
            watermark = int(row["revocation_watermark"])
            revocations.append({"watermark": str(watermark), "record_hash": record_hash, "status": "recorded"})
        if watermark != lease.revocation_watermark or closure.revocation_watermark != lease.revocation_watermark:
            raise _stable_error("authority_revocation_watermark_mismatch")
        return {
            "governance_snapshot_hash": context.snapshot_hash,
            "policy_id": _safe_identifier(policy.policy_id, code="authority_policy_id_invalid"),
            "policy_revision_id": _safe_identifier(policy.policy_revision_id, code="authority_policy_revision_invalid"),
            "policy_hash": policy.policy_hash,
            "policy_decision_hash": policy.decision_hash,
            "policy_status": policy.decision,
            "route_id": _safe_identifier(closure.route_id, code="authority_route_id_invalid"),
            "route_revision_id": _safe_identifier(closure.route_revision_id, code="authority_route_revision_invalid"),
            "route_hash": closure.route_hash,
            "closure_hash": closure.closure_hash,
            "approved": True,
            "requester_approver_separated": closure.requester_approver_separation_satisfied,
            "quorum_satisfied": bool(closure.accepted_attestation_ids),
            "accepted_attestations": [
                {"attestation_id": item.attestation_id, "attestation_hash": item.attestation_hash, "principal_hash": _hash_identifier(item.principal_id, code="authority_principal_invalid"), "decision": item.decision}
                for item in attestations if item.attestation_id in set(closure.accepted_attestation_ids)
            ],
            "authorization_lease_id": lease.lease_id,
            "authorization_lease_hash": lease.lease_hash,
            "authorization_generation": lease.authorization_generation,
            "operation_id": _safe_identifier(context.operation_id, code="authority_operation_id_invalid"),
            "revocation_watermark": str(watermark),
            "revocations": revocations,
        }, lease

    def _reservation_section(
        self,
        connection: sqlite3.Connection,
        *,
        tenant_id: str,
        action_id: str,
        lease: AuthorizationLeaseV2,
        transition_chain: tuple[Mapping[str, Any], ...],
        required_reservation_types: tuple[str, ...],
    ) -> Mapping[str, Any]:
        reserved_commands = {
            str(item["command_id"])
            for item in transition_chain
            if item["to_state"] == ActionState.RESERVED.value
        }
        if len(reserved_commands) != 1:
            raise _stable_error("reservation_transition_missing")
        effect_rows = connection.execute(
            "SELECT effect_id, command_id, ownership_epoch, created_at FROM action_effect_reservations_v2 WHERE tenant_id = ? AND action_id = ? ORDER BY effect_id",
            (tenant_id, action_id),
        ).fetchall()
        if not effect_rows:
            raise _stable_error("effect_reservation_missing")
        effects: list[Mapping[str, Any]] = []
        for row in effect_rows:
            effect_id = _safe_identifier(row["effect_id"], code="reservation_effect_id_invalid")
            command_id = _safe_identifier(row["command_id"], code="reservation_command_id_invalid")
            epoch = self._integer(row["ownership_epoch"], code="reservation_ownership_epoch_invalid")
            external = self._one_or_none(
                connection,
                "SELECT external_authority_domain_id, command_id, ownership_epoch FROM action_external_effect_reservations_v2 WHERE tenant_id = ? AND action_id = ? AND effect_id = ? AND ownership_epoch = ?",
                (tenant_id, action_id, effect_id, epoch), missing="external_effect_reservation_missing", ambiguous="external_effect_reservation_ambiguous",
            )
            if command_id not in reserved_commands or str(external["command_id"]) != command_id:
                raise _stable_error("effect_reservation_command_mismatch")
            effects.append({
                "effect_id_hash": _hash_identifier(effect_id, code="reservation_effect_id_invalid"),
                "ownership_epoch": epoch,
                "external_authority_domain_hash": _hash_identifier(external["external_authority_domain_id"], code="reservation_external_domain_invalid"),
                "record_hash": self._record_hash({"effect_id": effect_id, "command_id": command_id, "ownership_epoch": epoch, "external_authority_domain_id": str(external["external_authority_domain_id"])}, code="effect_reservation_unsafe"),
            })
        matching_effects = [item for item in effects if item["effect_id_hash"] == _hash_identifier(lease.effect_id, code="lease_effect_id_invalid")]
        if len(matching_effects) != 1:
            raise _stable_error("effect_reservation_lease_mismatch")
        lock_rows = connection.execute(
            "SELECT semantic_lock_id, command_id FROM action_semantic_lock_reservations_v2 WHERE tenant_id = ? AND action_id = ? ORDER BY semantic_lock_id",
            (tenant_id, action_id),
        ).fetchall()
        locks: list[Mapping[str, Any]] = []
        for row in lock_rows:
            lock_id = _safe_identifier(row["semantic_lock_id"], code="semantic_lock_id_invalid")
            command_id = _safe_identifier(row["command_id"], code="semantic_lock_command_id_invalid")
            if command_id not in reserved_commands:
                raise _stable_error("semantic_lock_command_mismatch")
            locks.append({"semantic_lock_hash": _hash_identifier(lock_id, code="semantic_lock_id_invalid"), "record_hash": self._record_hash({"semantic_lock_id": lock_id, "command_id": command_id}, code="semantic_lock_unsafe")})
        mandate_rows = connection.execute(
            "SELECT mandate_use_id, command_id FROM action_mandate_use_reservations_v2 WHERE tenant_id = ? AND action_id = ? ORDER BY mandate_use_id",
            (tenant_id, action_id),
        ).fetchall()
        mandates = []
        for row in mandate_rows:
            mandate_id = _safe_identifier(row["mandate_use_id"], code="mandate_use_id_invalid")
            command_id = _safe_identifier(row["command_id"], code="mandate_command_id_invalid")
            if command_id not in reserved_commands:
                raise _stable_error("mandate_command_mismatch")
            mandates.append({"mandate_use_hash": _hash_identifier(mandate_id, code="mandate_use_id_invalid"), "record_hash": self._record_hash({"mandate_use_id": mandate_id, "command_id": command_id}, code="mandate_reservation_unsafe")})
        exposure_rows = connection.execute(
            "SELECT dimension_id, window_start_epoch, window_seconds, command_id, amount_minor, limit_amount_minor, currency, status FROM action_exposure_reservations_v1 WHERE tenant_id = ? AND action_id = ? ORDER BY dimension_id, window_start_epoch, command_id",
            (tenant_id, action_id),
        ).fetchall()
        exposures = []
        for row in exposure_rows:
            command_id = _safe_identifier(row["command_id"], code="exposure_command_id_invalid")
            if command_id not in reserved_commands:
                raise _stable_error("exposure_command_mismatch")
            status = _safe_identifier(row["status"], code="exposure_status_invalid")
            if status not in {"reserved", "consumed", "released"}:
                raise _stable_error("exposure_status_invalid")
            payload = {key: row[key] for key in ("dimension_id", "window_start_epoch", "window_seconds", "command_id", "amount_minor", "limit_amount_minor", "currency", "status")}
            exposures.append({"record_hash": self._record_hash(payload, code="exposure_reservation_unsafe"), "status": status})
        present = {"effect"}
        if locks:
            present.add("semantic_lock")
        if mandates:
            present.add("mandate_use")
        if exposures:
            present.add("exposure")
        if not set(required_reservation_types).issubset(present):
            raise _stable_error("required_reservation_missing")
        return {
            "reservation_types": sorted(present),
            "effect_reservation_hash": sha256_consequence_passport_value_v2(effects),
            "semantic_lock_hash": sha256_consequence_passport_value_v2(locks),
            "ownership_epoch": int(matching_effects[0]["ownership_epoch"]),
            "effect_reservations": effects,
            "semantic_locks": locks,
            "mandate_use_reservations": mandates,
            "exposure_reservations": exposures,
        }

    def _execution_section(
        self,
        connection: sqlite3.Connection,
        *,
        tenant_id: str,
        action_id: str,
        contract: ConnectorActionContractSnapshotV2,
        lease: AuthorizationLeaseV2,
        authority: Mapping[str, Any],
        reservation: Mapping[str, Any],
        transition_chain: tuple[Mapping[str, Any], ...],
    ) -> Mapping[str, Any]:
        executing_versions = [int(item["state_version"]) for item in transition_chain if item["to_state"] == ActionState.EXECUTING.value]
        if len(executing_versions) != 1:
            raise _stable_error("execution_transition_missing")
        row = self._one_or_none(
            connection,
            "SELECT attempt_id, action_state_version, connector_id, operation_id, effect_id, idempotency_key, request_hash, readback_plan_id, source_system, dispatch_status, consequence_ownership_epoch, observation_json FROM connector_attempts_v2 WHERE tenant_id = ? AND action_id = ? AND action_state_version = ?",
            (tenant_id, action_id, executing_versions[0]), missing="connector_attempt_missing", ambiguous="connector_attempt_ambiguous",
        )
        observation = _parse_object(row["observation_json"], code="connector_observation_invalid")
        _assert_private_payload_safe(observation)
        attempt_id = _safe_identifier(row["attempt_id"], code="connector_attempt_id_invalid")
        effect_id = _safe_identifier(row["effect_id"], code="connector_effect_id_invalid")
        if (
            str(row["connector_id"]) != contract.connector_id
            or str(row["connector_id"]) != lease.connector_id
            or str(row["operation_id"]) != str(authority["operation_id"])
            or effect_id != lease.effect_id
            or self._integer(row["consequence_ownership_epoch"], code="connector_ownership_epoch_invalid") != int(reservation["ownership_epoch"])
            or str(row["dispatch_status"]) != "READBACK_RESOLVED"
        ):
            raise _stable_error("connector_attempt_binding_mismatch")
        operation_id = _safe_identifier(row["operation_id"], code="connector_operation_id_invalid")
        # Governance context binds the operation; its stable ID is represented
        # by the lease effect/connector chain, while the raw operation is never
        # returned outside this redacted section.
        return {
            "attempt_id": attempt_id,
            "attempt_hash": self._record_hash({"attempt_id": attempt_id, "action_state_version": int(row["action_state_version"]), "connector_id": str(row["connector_id"]), "operation_id": operation_id, "effect_id": effect_id, "request_hash": str(row["request_hash"]), "readback_plan_id": str(row["readback_plan_id"]), "source_system": str(row["source_system"]), "dispatch_status": str(row["dispatch_status"]), "observation_hash": self._record_hash(observation, code="connector_observation_unsafe")}, code="connector_attempt_unsafe"),
            "operation_id": operation_id,
            "effect_id_hash": _hash_identifier(effect_id, code="connector_effect_id_invalid"),
            "request_hash": _sha256(row["request_hash"], code="connector_request_hash_invalid"),
            "commit_token_hash": _hash_identifier(row["idempotency_key"], code="connector_commit_token_invalid"),
            "readback_plan_id": _safe_identifier(row["readback_plan_id"], code="readback_plan_id_invalid"),
            "source_system": _safe_identifier(row["source_system"], code="source_system_invalid"),
            "connector_id": contract.connector_id,
            "connector_release_id": contract.connector_release_id,
            "connection_binding_hash": lease.connection_binding_hash,
            "qualification_hash": lease.connector_qualification_hash or sha256_consequence_passport_value_v2({"qualification": "not-applicable"}),
            "consequence_profile_hash": lease.consequence_profile_hash or sha256_consequence_passport_value_v2({"profile": "not-applicable"}),
            "dispatch_status": "DISPATCHED",
            "stored_dispatch_status": str(row["dispatch_status"]),
            "provider_receipt_hash": self._record_hash(observation, code="connector_observation_unsafe"),
        }

    def _reality_section(
        self,
        connection: sqlite3.Connection,
        *,
        tenant_id: str,
        action_id: str,
        expected_state_version: int,
        execution: Mapping[str, Any],
    ) -> Mapping[str, Any]:
        observation_row = self._one_or_none(
            connection,
            "SELECT observation_id, observation_hash, payload_json FROM action_outcome_observations_v2 WHERE tenant_id = ? AND action_id = ? AND action_state_version = ?",
            (tenant_id, action_id, expected_state_version - 1), missing="outcome_observation_missing", ambiguous="outcome_observation_ambiguous",
        )
        try:
            observation = OutcomeObservationV2(**_parse_object(observation_row["payload_json"], code="outcome_observation_invalid"))
        except (TypeError, ValueError) as exc:
            raise _stable_error("outcome_observation_invalid") from exc
        _assert_private_payload_safe(observation.observed_facts)
        if (
            observation.tenant_id != tenant_id or observation.action_id != action_id
            or observation.observation_id != str(observation_row["observation_id"])
            or observation.observation_hash != str(observation_row["observation_hash"])
            or observation.attempt_id != execution["attempt_id"]
            or observation.operation_id != execution["operation_id"]
            or _hash_identifier(observation.commit_token, code="outcome_commit_token_invalid") != execution["commit_token_hash"]
            or observation.readback_plan_id != execution["readback_plan_id"]
            or observation.source_system != execution["source_system"]
        ):
            raise _stable_error("outcome_observation_binding_mismatch")
        dimensions_row = self._one_or_none(
            connection,
            "SELECT snapshot_hash, payload_json FROM action_closure_dimensions_v1 WHERE tenant_id = ? AND action_id = ? AND action_state_version = ?",
            (tenant_id, action_id, expected_state_version), missing="closure_dimensions_missing", ambiguous="closure_dimensions_ambiguous",
        )
        try:
            dimensions = ClosureDimensionSnapshotV1(**_parse_object(dimensions_row["payload_json"], code="closure_dimensions_invalid"))
        except (TypeError, ValueError) as exc:
            raise _stable_error("closure_dimensions_invalid") from exc
        if (
            dimensions.tenant_id != tenant_id or dimensions.action_id != action_id
            or dimensions.snapshot_hash != str(dimensions_row["snapshot_hash"])
            or dimensions.source_observation_id != observation.observation_id
            or dimensions.reality not in {"confirmed", "consistent"}
            or dimensions.remedy != "verified"
        ):
            raise _stable_error("closure_dimensions_binding_mismatch")
        return {
            "status": "VERIFIED",
            "readback_plan_id": observation.readback_plan_id,
            "source_reader_release_id": _safe_identifier(observation.source_reader_release_id, code="source_reader_release_invalid"),
            "attempt_id": observation.attempt_id,
            "operation_id": observation.operation_id,
            "commit_token_hash": _hash_identifier(observation.commit_token, code="outcome_commit_token_invalid"),
            "outcome_observation_id": observation.observation_id,
            "outcome_observation_hash": observation.observation_hash,
            "verification_status": _safe_identifier(observation.verification_status, code="outcome_verification_status_invalid"),
            "consistency_status": _safe_identifier(observation.consistency_status, code="outcome_consistency_status_invalid"),
            "closure_dimensions_hash": dimensions.snapshot_hash,
            "closure_statuses": {"dispatch": dimensions.dispatch, "reality": dimensions.reality, "remedy": dimensions.remedy, "obligation": dimensions.obligation, "uncertainty_class": dimensions.uncertainty_class},
        }

    def _obligations_section(
        self,
        connection: sqlite3.Connection,
        *,
        tenant_id: str,
        action_id: str,
        execution: Mapping[str, Any],
        max_blocking_open_obligations: int,
    ) -> Mapping[str, Any]:
        obligation_rows = connection.execute(
            "SELECT obligation_id, effect_id, readback_plan_id, status, payload_json FROM action_obligations_v2 WHERE tenant_id = ? AND action_id = ? ORDER BY obligation_id",
            (tenant_id, action_id),
        ).fetchall()
        obligations: list[Mapping[str, Any]] = []
        closed_statuses = {"closed", "settled", "resolved", "verified", "completed", "cancelled"}
        for row in obligation_rows:
            payload = _parse_object(row["payload_json"], code="obligation_payload_invalid")
            _assert_private_payload_safe(payload)
            obligation_id = _safe_identifier(row["obligation_id"], code="obligation_id_invalid")
            status = _safe_identifier(row["status"], code="obligation_status_invalid")
            if _hash_identifier(row["effect_id"], code="obligation_effect_id_invalid") != execution["effect_id_hash"] or str(row["readback_plan_id"]) != execution["readback_plan_id"]:
                raise _stable_error("obligation_execution_binding_mismatch")
            obligations.append({"obligation_id": obligation_id, "record_hash": self._record_hash({"obligation_id": obligation_id, "effect_id": str(row["effect_id"]), "readback_plan_id": str(row["readback_plan_id"]), "status": status, "payload_hash": self._record_hash(payload, code="obligation_payload_unsafe")}, code="obligation_record_unsafe"), "status": status, "blocking": status not in closed_statuses})
        blocking = sum(1 for item in obligations if item["blocking"])
        if blocking > max_blocking_open_obligations:
            raise _stable_error("blocking_obligation_present")
        recovery_rows = connection.execute(
            "SELECT recovery_case_id, effect_id, attempt_id, state_version, recovery_class, status, details_hash FROM action_recovery_cases_v1 WHERE tenant_id = ? AND action_id = ? ORDER BY recovery_case_id",
            (tenant_id, action_id),
        ).fetchall()
        recoveries: list[Mapping[str, Any]] = []
        for row in recovery_rows:
            if str(row["attempt_id"]) != execution["attempt_id"] or _hash_identifier(row["effect_id"], code="recovery_effect_id_invalid") != execution["effect_id_hash"]:
                raise _stable_error("recovery_execution_binding_mismatch")
            status = _safe_identifier(row["status"], code="recovery_status_invalid")
            if status not in closed_statuses:
                raise _stable_error("recovery_case_open")
            recoveries.append({"recovery_case_id": _safe_identifier(row["recovery_case_id"], code="recovery_case_id_invalid"), "details_hash": _sha256(row["details_hash"], code="recovery_details_hash_invalid"), "recovery_class": _safe_identifier(row["recovery_class"], code="recovery_class_invalid"), "status": status})
        compensation_rows = connection.execute(
            "SELECT compensation_key, parent_effect_id, capability_mode, child_action_id, status, payload_json FROM action_compensation_claims_v2 WHERE tenant_id = ? AND parent_action_id = ? ORDER BY compensation_key",
            (tenant_id, action_id),
        ).fetchall()
        compensations: list[Mapping[str, Any]] = []
        for row in compensation_rows:
            payload = _parse_object(row["payload_json"], code="compensation_payload_invalid")
            _assert_private_payload_safe(payload)
            status = _safe_identifier(row["status"], code="compensation_status_invalid")
            if _hash_identifier(row["parent_effect_id"], code="compensation_effect_id_invalid") != execution["effect_id_hash"]:
                raise _stable_error("compensation_execution_binding_mismatch")
            if status not in {"closed", "resolved", "compensated", "completed"}:
                raise _stable_error("compensation_claim_open")
            compensations.append({"compensation_key": _safe_identifier(row["compensation_key"], code="compensation_key_invalid"), "record_hash": self._record_hash({"compensation_key": str(row["compensation_key"]), "parent_effect_id": str(row["parent_effect_id"]), "capability_mode": str(row["capability_mode"]), "child_action_id": str(row["child_action_id"]), "status": status, "payload_hash": self._record_hash(payload, code="compensation_payload_unsafe")}, code="compensation_record_unsafe"), "status": status})
        return {
            "blocking_open_count": blocking,
            "open_obligations": [item for item in obligations if item["blocking"]],
            "records": obligations,
            "recovery_cases": recoveries,
            "compensation_claims": compensations,
        }

    def _transition_chain_and_artifacts(
        self,
        connection: sqlite3.Connection,
        *,
        tenant_id: str,
        action_id: str,
        expected_state_version: int,
        final_transition_id: str,
        requested_by_principal_id: str,
        required_transition_states: tuple[str, ...],
    ) -> tuple[tuple[Mapping[str, Any], ...], tuple[Mapping[str, Any], ...]]:
        creation = self._one_or_none(
            connection,
            """
            SELECT command_id, event_id, receipt_id, created_at
              FROM action_creation_commands_v2
             WHERE tenant_id = ? AND action_id = ?
            """,
            (tenant_id, action_id),
            missing="creation_record_missing",
            ambiguous="creation_record_ambiguous",
        )
        rows = connection.execute(
            """
            SELECT transition_id, from_state, to_state, expected_state_version,
                   state_version, command_id, command_actor_principal_id,
                   reason_code, evidence_refs_json, event_id, receipt_id, created_at
              FROM action_transitions_v2
             WHERE tenant_id = ? AND action_id = ?
             ORDER BY state_version ASC, transition_id ASC
            """,
            (tenant_id, action_id),
        ).fetchall()
        if len(rows) != expected_state_version - 1:
            raise _stable_error("transition_chain_invalid")

        chain: list[Mapping[str, Any]] = [
            {
                "transition_id": "creation-" + _safe_identifier(
                    creation["event_id"], code="creation_event_id_invalid"
                ),
                "from_state": "",
                "to_state": ActionState.PROPOSED.value,
                "state_version": 1,
                "command_id": _safe_identifier(
                    creation["command_id"], code="creation_command_id_invalid"
                ),
                "actor_principal_hash": _hash_identifier(
                    requested_by_principal_id, code="requested_principal_invalid"
                ),
                "actor_hash": _hash_identifier(
                    requested_by_principal_id, code="requested_principal_invalid"
                ),
                "reason_code": "canonical.action_created",
                "artifact_refs": [],
                "evidence_refs_hash": sha256_consequence_passport_value_v2([]),
                "occurred_at": _timestamp(
                    creation["created_at"], code="creation_occurred_at_invalid"
                ),
            }
        ]
        artifact_index: dict[tuple[str, str], Mapping[str, Any]] = {}
        previous_state = ActionState.PROPOSED.value
        observed_states = {ActionState.PROPOSED.value}
        for index, row in enumerate(rows, start=2):
            transition_id = _safe_identifier(row["transition_id"], code="transition_id_invalid")
            from_state = str(row["from_state"] or "").strip()
            to_state = str(row["to_state"] or "").strip()
            version = self._integer(row["state_version"], code="transition_version_invalid")
            expected_from_version = self._integer(
                row["expected_state_version"], code="transition_version_invalid"
            )
            if (
                version != index
                or expected_from_version != index - 1
                or from_state != previous_state
                or not allowed_action_transition_v2(from_state, to_state)
            ):
                raise _stable_error("transition_chain_invalid")
            refs = self._transition_artifacts(
                connection,
                tenant_id=tenant_id,
                action_id=action_id,
                raw_refs=row["evidence_refs_json"],
            )
            required_kinds = required_artifact_kinds_for_transition_v2(from_state, to_state)
            present_kinds = {item["artifact_kind"] for item in refs}
            if any(kind.value not in present_kinds for kind in required_kinds):
                raise _stable_error("transition_artifact_missing")
            for ref in refs:
                artifact_index[(str(ref["artifact_kind"]), str(ref["artifact_id"]))] = ref
            chain.append(
                {
                    "transition_id": transition_id,
                    "from_state": from_state,
                    "to_state": to_state,
                    "state_version": version,
                    "command_id": _safe_identifier(
                        row["command_id"], code="transition_command_id_invalid"
                    ),
                    "actor_principal_hash": _hash_identifier(
                        row["command_actor_principal_id"],
                        code="transition_actor_invalid",
                    ),
                    "actor_hash": _hash_identifier(
                        row["command_actor_principal_id"],
                        code="transition_actor_invalid",
                    ),
                    "reason_code": _safe_identifier(
                        row["reason_code"], code="transition_reason_code_invalid"
                    ),
                    "artifact_refs": [
                        {
                            "artifact_kind": item["artifact_kind"],
                            "artifact_id": item["artifact_id"],
                            "content_hash": item["content_hash"],
                        }
                        for item in refs
                    ],
                    "evidence_refs_hash": sha256_consequence_passport_value_v2(
                        [
                            {
                                "artifact_kind": item["artifact_kind"],
                                "artifact_id": item["artifact_id"],
                                "content_hash": item["content_hash"],
                            }
                            for item in refs
                        ]
                    ),
                    "occurred_at": _timestamp(
                        row["created_at"], code="transition_occurred_at_invalid"
                    ),
                }
            )
            previous_state = to_state
            observed_states.add(to_state)
        if previous_state != ActionState.VERIFIED.value:
            raise _stable_error("transition_chain_invalid")
        if str(rows[-1]["transition_id"] if rows else "") != final_transition_id:
            raise _stable_error("final_transition_mismatch")
        if not set(required_transition_states).issubset(observed_states):
            raise _stable_error("required_transition_missing")
        return tuple(chain), tuple(
            artifact_index[key] for key in sorted(artifact_index)
        )

    def _transition_artifacts(
        self,
        connection: sqlite3.Connection,
        *,
        tenant_id: str,
        action_id: str,
        raw_refs: Any,
    ) -> tuple[Mapping[str, Any], ...]:
        try:
            refs_payload = json.loads(str(raw_refs))
        except (TypeError, ValueError, json.JSONDecodeError) as exc:
            raise _stable_error("transition_artifacts_invalid") from exc
        if not isinstance(refs_payload, list):
            raise _stable_error("transition_artifacts_invalid")
        resolved: list[Mapping[str, Any]] = []
        seen: set[tuple[str, str]] = set()
        for raw in refs_payload:
            if not isinstance(raw, dict):
                raise _stable_error("transition_artifacts_invalid")
            try:
                ref = ArtifactRef(**raw)
            except (TypeError, ValueError) as exc:
                raise _stable_error("transition_artifacts_invalid") from exc
            if (
                not artifact_reference_is_safe(ref)
                or ref.tenant_id != tenant_id
                or ref.subject_action_id != action_id
            ):
                raise _stable_error("transition_artifact_binding_mismatch")
            key = (ref.kind.value, ref.artifact_id)
            if key in seen:
                raise _stable_error("transition_artifact_duplicate")
            seen.add(key)
            row = self._one_or_none(
                connection,
                """
                SELECT artifact_json, payload_json, content_sha256
                  FROM action_artifacts_v1
                 WHERE tenant_id = ? AND artifact_kind = ?
                   AND artifact_id = ? AND subject_action_id = ?
                """,
                (tenant_id, ref.kind.value, ref.artifact_id, action_id),
                missing="transition_artifact_missing",
                ambiguous="transition_artifact_ambiguous",
            )
            artifact_payload = _parse_object(row["artifact_json"], code="artifact_record_invalid")
            try:
                stored_ref = ArtifactRef(**artifact_payload)
            except (TypeError, ValueError) as exc:
                raise _stable_error("artifact_record_invalid") from exc
            if (
                stored_ref != ref
                or str(row["content_sha256"]) != ref.content_sha256
                or _sha256(ref.content_sha256, code="artifact_content_hash_invalid")
                != ref.content_sha256
            ):
                raise _stable_error("transition_artifact_hash_mismatch")
            payload = _parse_object(row["payload_json"], code="artifact_payload_invalid")
            if sha256_payload(payload) != ref.content_sha256:
                raise _stable_error("transition_artifact_hash_mismatch")
            _assert_private_payload_safe(payload)
            effect_hash = (
                _hash_identifier(ref.subject_effect_id, code="artifact_effect_id_invalid")
                if ref.subject_effect_id
                else ""
            )
            resolved.append(
                {
                    "artifact_kind": ref.kind.value,
                    "artifact_id": _safe_identifier(
                        ref.artifact_id, code="artifact_id_invalid"
                    ),
                    "content_hash": ref.content_sha256,
                    "subject_effect_hash": effect_hash,
                    "source_system_hash": _hash_identifier(
                        ref.source_system, code="artifact_source_system_invalid"
                    ),
                }
            )
        return tuple(sorted(resolved, key=lambda item: (str(item["artifact_kind"]), str(item["artifact_id"]))))


__all__ = [
    "CANONICAL_CONSEQUENCE_SNAPSHOT_V2_SCHEMA_VERSION",
    "CanonicalConsequenceSnapshotV2",
    "SQLiteCanonicalConsequenceSnapshotReader",
]
