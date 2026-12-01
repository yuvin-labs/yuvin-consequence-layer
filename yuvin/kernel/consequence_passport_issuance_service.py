"""Selector-only SQLite Consequence Passport v2 issuance boundary.

This service deliberately sits *after* the canonical action lifecycle.  It
does not accept a Passport document, evidence, policy claim, signer, or
connector result from its caller.  The only public operation accepts the
identity of an already committed action and an exact ``VERIFIED`` state
version, loads the redacted canonical snapshot, assembles the typed v2
payload, and records an idempotent intent for a separately owned signing
worker.

It owns neither a canonical state transition nor a signing capability.  A
missing snapshot section is a fail-closed eligibility failure; this boundary
must never fill an evidence, guard, or transition assertion from a convenient
default.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from yuvin.kernel.consequence_passport_contracts_v2 import (
    ConsequencePassportPayloadV2,
    _IDENTIFIER_RE,
    _SHA256_RE,
    build_consequence_passport_payload_v2,
    canonical_consequence_passport_json_v2,
    sha256_consequence_passport_value_v2,
)
from yuvin.kernel.consequence_passport_issuance_ledger import (
    ConsequencePassportIssuanceIntentV1,
    SQLiteConsequencePassportIssuanceLedger,
)
from yuvin.kernel.consequence_passport_snapshot import (
    CanonicalConsequenceSnapshotV2,
    SQLiteCanonicalConsequenceSnapshotReader,
)


def _error(code: str) -> ValueError:
    return ValueError(f"consequence_passport_issuance_service.{code}")


def _identifier(value: Any, *, code: str) -> str:
    text = str(value or "").strip()
    if not _IDENTIFIER_RE.fullmatch(text):
        raise _error(code)
    return text


def _hash(value: Any, *, code: str) -> str:
    text = str(value or "").strip()
    if not _SHA256_RE.fullmatch(text):
        raise _error(code)
    return text


def _mapping(value: Any, *, code: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise _error(code)
    return dict(value)


@dataclass(frozen=True)
class ConsequencePassportIssuerConfigurationV1:
    """Trusted, deployment-owned values that cannot come from an agent request.

    Configuration is intentionally typed rather than a free-form mapping so a
    caller of :meth:`SQLiteConsequencePassportIssuanceServiceV2.request_issuance`
    cannot smuggle arbitrary issuer or privacy claims into a Passport.
    """

    namespace: str
    deployment_hash: str
    environment: str
    assurance_level: str
    product_version: str
    redaction_profile_id: str
    redaction_profile_hash: str
    allowlisted_fields_hash: str

    def __post_init__(self) -> None:
        for name in (
            "namespace",
            "environment",
            "product_version",
            "redaction_profile_id",
        ):
            object.__setattr__(self, name, _identifier(getattr(self, name), code=f"{name}_invalid"))
        for name in (
            "deployment_hash",
            "redaction_profile_hash",
            "allowlisted_fields_hash",
        ):
            object.__setattr__(self, name, _hash(getattr(self, name), code=f"{name}_invalid"))
        if self.assurance_level not in {"development", "managed"}:
            raise _error("assurance_level_invalid")


class SQLiteConsequencePassportIssuanceServiceV2:
    """Assemble and queue a Passport from committed SQLite canonical state.

    The constructor accepts only the canonical snapshot reader, its co-located
    issuance ledger, and typed deployment configuration.  In particular, no
    signer is retained here: selecting or using a signing key belongs to the
    later worker boundary.
    """

    def __init__(
        self,
        *,
        snapshot_reader: SQLiteCanonicalConsequenceSnapshotReader,
        issuance_ledger: SQLiteConsequencePassportIssuanceLedger,
        issuer_configuration: ConsequencePassportIssuerConfigurationV1,
    ) -> None:
        if not isinstance(snapshot_reader, SQLiteCanonicalConsequenceSnapshotReader):
            raise TypeError("consequence_passport_issuance_service.canonical_snapshot_reader_required")
        if not isinstance(issuance_ledger, SQLiteConsequencePassportIssuanceLedger):
            raise TypeError("consequence_passport_issuance_service.sqlite_issuance_ledger_required")
        if not isinstance(issuer_configuration, ConsequencePassportIssuerConfigurationV1):
            raise TypeError("consequence_passport_issuance_service.issuer_configuration_required")
        snapshot_path = Path(snapshot_reader.path).resolve()
        ledger_path = Path(issuance_ledger.path).resolve()
        if snapshot_path != ledger_path:
            raise _error("persistence_domain_mismatch")
        self._snapshot_reader = snapshot_reader
        self._issuance_ledger = issuance_ledger
        self._issuer_configuration = issuer_configuration

    def request_issuance(
        self,
        *,
        tenant_id: str,
        action_id: str,
        expected_state_version: int,
    ) -> ConsequencePassportIssuanceIntentV1:
        """Queue one Passport intent for one committed ``VERIFIED`` action.

        This selector-only method intentionally has no payload, claim, signer,
        command-body, or externally supplied idempotency argument.  A repeated
        request reconstructs the same canonical payload and delegates the
        exact-byte identity check to the durable ledger.
        """

        tenant = _identifier(tenant_id, code="tenant_id_invalid")
        action = _identifier(action_id, code="action_id_invalid")
        if isinstance(expected_state_version, bool) or not isinstance(expected_state_version, int) or expected_state_version < 1:
            raise _error("expected_state_version_invalid")

        snapshot = self._snapshot_reader.load_canonical_snapshot(
            tenant_id=tenant,
            action_id=action,
            expected_state_version=expected_state_version,
        )
        if (
            snapshot.tenant_id != tenant
            or snapshot.action_id != action
            or snapshot.expected_state_version != expected_state_version
        ):
            raise _error("snapshot_selector_mismatch")
        payload = self._build_payload(snapshot)
        payload_json = canonical_consequence_passport_json_v2(payload.to_dict())
        return self._issuance_ledger.enqueue(
            tenant_id=tenant,
            action_id=action,
            expected_verified_state_version=expected_state_version,
            assurance_profile_binding_hash=str(snapshot.assurance_binding["binding_hash"]),
            canonical_snapshot_hash=snapshot.snapshot_hash,
            canonical_payload_hash=payload.to_dict()["payload_hash"],
            canonical_payload_json=payload_json,
        )

    def _build_payload(
        self, snapshot: CanonicalConsequenceSnapshotV2
    ) -> ConsequencePassportPayloadV2:
        """Project one canonical snapshot into the portable v2 schema.

        The projection is deliberately explicit.  It accepts only data already
        returned by :class:`CanonicalConsequenceSnapshotV2` and fails if a
        required canonical field is absent.  That prevents callers from
        replacing incomplete proof with hand-authored JSON.
        """

        if not isinstance(snapshot, CanonicalConsequenceSnapshotV2):
            raise TypeError("consequence_passport_issuance_service.canonical_snapshot_required")
        material = snapshot.to_dict()
        action = _mapping(material.get("action"), code="snapshot_action_missing")
        proposal = _mapping(material.get("proposal"), code="snapshot_proposal_missing")
        contract = _mapping(material.get("contract"), code="snapshot_contract_missing")
        descriptor = _mapping(material.get("descriptor"), code="snapshot_descriptor_missing")
        profile = _mapping(material.get("assurance_profile"), code="snapshot_profile_missing")
        binding = _mapping(material.get("assurance_binding"), code="snapshot_binding_missing")
        guard = _mapping(material.get("proposal_guard"), code="snapshot_guard_missing")
        evidence = _mapping(material.get("evidence"), code="snapshot_evidence_missing")
        authority = _mapping(material.get("authority"), code="snapshot_authority_missing")
        reservation = _mapping(material.get("reservation"), code="snapshot_reservation_missing")
        execution = _mapping(material.get("execution"), code="snapshot_execution_missing")
        reality = _mapping(material.get("reality"), code="snapshot_reality_missing")
        obligations = _mapping(material.get("obligations"), code="snapshot_obligations_missing")
        transitions = material.get("transition_chain")
        if not isinstance(transitions, list) or not transitions:
            raise _error("snapshot_transition_chain_missing")

        if (
            action.get("action_id") != snapshot.action_id
            or action.get("state") != "VERIFIED"
            or action.get("state_version") != snapshot.expected_state_version
            or binding.get("profile_hash") != profile.get("profile_hash")
            or binding.get("environment_id") != self._issuer_configuration.environment
        ):
            raise _error("snapshot_identity_or_environment_mismatch")
        _hash(snapshot.snapshot_hash, code="snapshot_hash_invalid")
        _hash(snapshot.transaction_domain_hash, code="snapshot_domain_hash_invalid")
        _hash(binding.get("binding_hash"), code="snapshot_binding_hash_invalid")

        projected_transitions = [
            self._project_transition(item, index=index)
            for index, item in enumerate(transitions, start=1)
        ]
        final_occurred_at = projected_transitions[-1]["occurred_at"]
        issuance_id = "issuance-" + sha256_consequence_passport_value_v2(
            {
                "tenant_id": snapshot.tenant_id,
                "action_id": snapshot.action_id,
                "state_version": snapshot.expected_state_version,
                "profile_binding_hash": binding["binding_hash"],
                "snapshot_hash": snapshot.snapshot_hash,
            }
        )[7:39]

        payload = build_consequence_passport_payload_v2(
            issuer={
                "namespace": self._issuer_configuration.namespace,
                "deployment_hash": self._issuer_configuration.deployment_hash,
                "environment": self._issuer_configuration.environment,
                "assurance_level": self._issuer_configuration.assurance_level,
                "product_version": self._issuer_configuration.product_version,
                "snapshot_domain_hash": snapshot.transaction_domain_hash,
            },
            subject={
                "tenant_binding_hash": sha256_consequence_passport_value_v2(
                    {
                        "tenant_id": snapshot.tenant_id,
                        "environment": self._issuer_configuration.environment,
                        "profile_binding_hash": binding["binding_hash"],
                    }
                ),
                "action_id": action["action_id"],
                "action_type": action["action_type"],
                "state": action["state"],
                "state_version": action["state_version"],
                "final_transition_id": action["final_transition_id"],
                "target_hash": action["target_hash"],
                "parameters_hash": action["parameters_hash"],
                "intent_fingerprint": action["intent_fingerprint"],
            },
            contract={
                "proposal_envelope_hash": proposal["envelope_hash"],
                "connector_contract_hash": contract["contract_hash"],
                "connector_spec_hash": contract["connector_spec_hash"],
                "connector_release_id": contract["connector_release_id"],
                "connector_implementation_hash": contract["connector_implementation_hash"],
                "descriptor_hash": descriptor["descriptor_hash"],
            },
            assurance_profile=profile,
            proposal_guard=self._project_guard(guard, profile=profile),
            evidence=self._project_evidence(evidence, profile=profile),
            authority=self._project_authority(authority),
            reservation=self._project_reservation(reservation),
            execution=self._project_execution(execution),
            reality=self._project_reality(reality),
            obligations={
                "blocking_open_count": obligations["blocking_open_count"],
                "open_obligations": list(obligations["open_obligations"]),
            },
            transition_chain=projected_transitions,
            privacy={
                "redaction_profile_id": self._issuer_configuration.redaction_profile_id,
                "redaction_profile_hash": self._issuer_configuration.redaction_profile_hash,
                "allowlisted_fields_hash": self._issuer_configuration.allowlisted_fields_hash,
                "contains_raw_customer_payload": False,
                "contains_credentials": False,
                "contains_private_key": False,
            },
            issuance={
                "issuance_id": issuance_id,
                # The timestamp is the committed terminal transition time, not
                # an arbitrary caller or process-wall-clock value.  This keeps
                # retry payload bytes deterministic and attests to the exact
                # canonical state that made the action eligible.
                "issued_at": final_occurred_at,
                "canonical_snapshot_hash": snapshot.snapshot_hash,
            },
        )
        return ConsequencePassportPayloadV2.from_mapping(payload)

    @staticmethod
    def _required_projection(
        section: Mapping[str, Any],
        names: tuple[str, ...],
        *,
        code: str,
    ) -> dict[str, Any]:
        missing = [name for name in names if name not in section]
        if missing:
            raise _error(code)
        return {name: section[name] for name in names}

    def _project_guard(self, guard: Mapping[str, Any], *, profile: Mapping[str, Any]) -> dict[str, Any]:
        requirements = _mapping(profile.get("public_requirements"), code="snapshot_profile_requirements_missing")
        if requirements.get("guard_required") is not True:
            return {"authorized": bool(guard.get("authorized"))}
        return self._required_projection(
            guard,
            (
                "authorized", "decision_id", "decision_hash", "policy_hash",
                "grant_hash", "agent_principal_hash", "allowed_tools_hash",
                "revocation_watermark",
            ),
            code="snapshot_guard_claim_incomplete",
        )

    def _project_evidence(self, evidence: Mapping[str, Any], *, profile: Mapping[str, Any]) -> dict[str, Any]:
        projected = self._required_projection(
            evidence,
            (
                "status", "decision_id", "decision_hash", "requirement_set_hash",
                "source_artifact_hashes", "negative_evidence_coverage_complete",
            ),
            code="snapshot_evidence_claim_incomplete",
        )
        requirements = _mapping(profile.get("public_requirements"), code="snapshot_profile_requirements_missing")
        sources = _mapping(projected["source_artifact_hashes"], code="snapshot_evidence_sources_invalid")
        required = requirements.get("required_evidence_requirements")
        if not isinstance(required, list) or any(name not in sources for name in required):
            raise _error("snapshot_evidence_requirements_incomplete")
        return {**projected, "source_artifact_hashes": sources}

    def _project_authority(self, authority: Mapping[str, Any]) -> dict[str, Any]:
        projected = self._required_projection(
            authority,
            (
                "policy_decision_hash", "authorization_lease_hash", "approved",
                "requester_approver_separated", "quorum_satisfied",
                "revocation_watermark",
            ),
            code="snapshot_authority_claim_incomplete",
        )
        # The canonical authority store uses an integer sequence watermark
        # (including ``0`` for no revocations); the portable schema uses a
        # stable identifier to avoid type ambiguity.  Preserve the exact
        # sequence value under an explicit immutable namespace rather than
        # inventing a wall-clock or request-controlled marker.
        raw_watermark = str(projected["revocation_watermark"] or "").strip()
        if raw_watermark.isascii() and raw_watermark.isdecimal():
            projected["revocation_watermark"] = "authority-revocation-" + raw_watermark
        else:
            projected["revocation_watermark"] = _identifier(
                raw_watermark, code="snapshot_authority_revocation_watermark_invalid"
            )
        return projected

    def _project_reservation(self, reservation: Mapping[str, Any]) -> dict[str, Any]:
        return self._required_projection(
            reservation,
            (
                "effect_reservation_hash", "semantic_lock_hash", "ownership_epoch",
                "reservation_types",
            ),
            code="snapshot_reservation_claim_incomplete",
        )

    def _project_execution(self, execution: Mapping[str, Any]) -> dict[str, Any]:
        return self._required_projection(
            execution,
            (
                "attempt_id", "operation_id", "request_hash", "commit_token_hash",
                "connector_id", "connector_release_id", "connection_binding_hash",
                "qualification_hash", "consequence_profile_hash", "dispatch_status",
                "provider_receipt_hash",
            ),
            code="snapshot_execution_claim_incomplete",
        )

    def _project_reality(self, reality: Mapping[str, Any]) -> dict[str, Any]:
        return self._required_projection(
            reality,
            (
                "status", "readback_plan_id", "source_reader_release_id", "attempt_id",
                "operation_id", "commit_token_hash", "outcome_observation_hash",
                "reconciliation_decision_hash", "source_hashes",
            ),
            code="snapshot_reality_claim_incomplete",
        )

    def _project_transition(self, transition: Any, *, index: int) -> dict[str, Any]:
        row = _mapping(transition, code="snapshot_transition_invalid")
        return self._required_projection(
            row,
            (
                "transition_id", "from_state", "to_state", "state_version",
                "reason_code", "actor_hash", "evidence_refs_hash", "occurred_at",
            ),
            code=f"snapshot_transition_claim_incomplete:{index}",
        )


__all__ = [
    "ConsequencePassportIssuerConfigurationV1",
    "SQLiteConsequencePassportIssuanceServiceV2",
]
