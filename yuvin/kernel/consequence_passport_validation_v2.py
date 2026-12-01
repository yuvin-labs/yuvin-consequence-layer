"""One side-effect-free semantic validator for Consequence Passport v2."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Mapping

from yuvin.kernel.consequence_passport_contracts_v2 import (
    CONSEQUENCE_PASSPORT_V2_CANONICALIZATION,
    CONSEQUENCE_PASSPORT_V2_SCHEMA_VERSION,
    ConsequencePassportSemanticResultV2,
    _IDENTIFIER_RE,
    _SECTION_NAMES,
    _SHA256_RE,
    canonical_consequence_passport_json_v2,
    compute_consequence_assurance_profile_hash_v2,
    compute_consequence_passport_id_v2,
    compute_consequence_passport_payload_hash_v2,
    compute_consequence_passport_section_hashes_v2,
    compute_consequence_passport_transition_chain_hash_v2,
)


_TOP_LEVEL_FIELDS = {
    "schema_version",
    "canonicalization",
    "passport_id",
    "payload_hash",
    "section_hashes",
    "transition_chain_hash",
    *_SECTION_NAMES,
}
_LEGAL_TRANSITIONS = {
    "PROPOSED": {"EVIDENCE_VERIFIED", "PENDING_APPROVAL", "REJECTED", "CANCELLED"},
    "EVIDENCE_VERIFIED": {"PENDING_APPROVAL", "AUTHORIZED", "CANCELLED"},
    "PENDING_APPROVAL": {"AUTHORIZED", "DENIED", "CANCELLED"},
    "AUTHORIZED": {"RESERVED", "CANCELLED"},
    "RESERVED": {"EXECUTING", "CANCELLED", "COMPENSATION_PENDING"},
    "EXECUTING": {"READBACK_PENDING", "COMPENSATION_PENDING", "FAILED"},
    "READBACK_PENDING": {"VERIFIED", "COMPENSATION_PENDING", "FAILED"},
}


class _Issues:
    def __init__(self) -> None:
        self.values: list[str] = []

    def add(self, code: str) -> None:
        if code not in self.values and len(self.values) < 32:
            self.values.append(code)


def _mapping(value: Any, issues: _Issues, code: str) -> Mapping[str, Any]:
    if isinstance(value, Mapping):
        return value
    issues.add(code)
    return {}


def _hash(value: Any, issues: _Issues, code: str) -> str:
    if not isinstance(value, str) or not _SHA256_RE.fullmatch(value):
        issues.add(code)
        return ""
    return value


def _identifier(value: Any, issues: _Issues, code: str) -> str:
    if not isinstance(value, str) or not _IDENTIFIER_RE.fullmatch(value):
        issues.add(code)
        return ""
    return value


def _positive_int(value: Any, issues: _Issues, code: str) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        issues.add(code)
        return None
    return value


def _nonnegative_int(value: Any, issues: _Issues, code: str) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        issues.add(code)
        return None
    return value


def _bool(value: Any, issues: _Issues, code: str) -> bool:
    if not isinstance(value, bool):
        issues.add(code)
        return False
    return value


def _timestamp(value: Any, issues: _Issues, code: str) -> None:
    if not isinstance(value, str):
        issues.add(code)
        return
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        issues.add(code)


def _string_list(value: Any, issues: _Issues, code: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value:
        issues.add(code)
        return ()
    result: list[str] = []
    for item in value:
        if not isinstance(item, str) or not _IDENTIFIER_RE.fullmatch(item):
            issues.add(code)
            continue
        if item in result:
            issues.add(code)
            continue
        result.append(item)
    return tuple(result)


def _validate_top_level(payload: Any, issues: _Issues) -> Mapping[str, Any]:
    if not isinstance(payload, Mapping):
        issues.add("passport_v2.payload.mapping_required")
        return {}
    try:
        canonical_consequence_passport_json_v2(payload)
    except ValueError as exc:
        issues.add(str(exc))
        return {}
    if set(payload) != _TOP_LEVEL_FIELDS:
        issues.add("passport_v2.payload.fields_invalid")
    if payload.get("schema_version") != CONSEQUENCE_PASSPORT_V2_SCHEMA_VERSION:
        issues.add("passport_v2.schema_version_invalid")
    if payload.get("canonicalization") != CONSEQUENCE_PASSPORT_V2_CANONICALIZATION:
        issues.add("passport_v2.canonicalization_invalid")
    return payload


def _validate_integrity(payload: Mapping[str, Any], issues: _Issues) -> None:
    section_hashes = _mapping(payload.get("section_hashes"), issues, "passport_v2.section_hashes_invalid")
    expected_sections = compute_consequence_passport_section_hashes_v2(payload)
    if set(section_hashes) != set(expected_sections):
        issues.add("passport_v2.section_hashes_invalid")
    for name, expected in expected_sections.items():
        if section_hashes.get(name) != expected:
            issues.add(f"passport_v2.section_hash_mismatch:{name}")
    if payload.get("transition_chain_hash") != compute_consequence_passport_transition_chain_hash_v2(payload.get("transition_chain")):
        issues.add("passport_v2.transition.chain_hash_mismatch")
    if payload.get("passport_id") != compute_consequence_passport_id_v2(payload):
        issues.add("passport_v2.passport_id_mismatch")
    if payload.get("payload_hash") != compute_consequence_passport_payload_hash_v2(payload):
        issues.add("passport_v2.payload_hash_mismatch")


def _validate_profile(payload: Mapping[str, Any], issues: _Issues) -> Mapping[str, Any]:
    profile = _mapping(payload.get("assurance_profile"), issues, "passport_v2.profile.mapping_required")
    _identifier(profile.get("profile_id"), issues, "passport_v2.profile.profile_id_invalid")
    _identifier(profile.get("revision_id"), issues, "passport_v2.profile.revision_id_invalid")
    requirements = _mapping(profile.get("public_requirements"), issues, "passport_v2.profile.requirements_invalid")
    if profile.get("profile_hash") != compute_consequence_assurance_profile_hash_v2(profile):
        issues.add("passport_v2.profile.hash_mismatch")
    if not isinstance(requirements.get("guard_required"), bool):
        issues.add("passport_v2.profile.guard_required_invalid")
    _string_list(requirements.get("required_transition_states"), issues, "passport_v2.profile.required_transitions_invalid")
    _string_list(requirements.get("required_reconciliation_sources"), issues, "passport_v2.profile.required_reconciliation_invalid")
    _string_list(requirements.get("required_reservation_types"), issues, "passport_v2.profile.required_reservations_invalid")
    _string_list(requirements.get("required_evidence_requirements"), issues, "passport_v2.profile.required_evidence_invalid")
    _nonnegative_int(requirements.get("max_blocking_open_obligations"), issues, "passport_v2.profile.max_blocking_obligations_invalid")
    return requirements


def _validate_issuer_subject_contract(payload: Mapping[str, Any], issues: _Issues) -> tuple[Mapping[str, Any], Mapping[str, Any]]:
    issuer = _mapping(payload.get("issuer"), issues, "passport_v2.issuer.mapping_required")
    _identifier(issuer.get("namespace"), issues, "passport_v2.issuer.namespace_invalid")
    _hash(issuer.get("deployment_hash"), issues, "passport_v2.issuer.deployment_hash_invalid")
    _identifier(issuer.get("environment"), issues, "passport_v2.issuer.environment_invalid")
    if issuer.get("assurance_level") not in {"development", "managed"}:
        issues.add("passport_v2.issuer.assurance_level_invalid")
    _identifier(issuer.get("product_version"), issues, "passport_v2.issuer.product_version_invalid")
    _hash(issuer.get("snapshot_domain_hash"), issues, "passport_v2.issuer.snapshot_domain_hash_invalid")

    subject = _mapping(payload.get("subject"), issues, "passport_v2.subject.mapping_required")
    _hash(subject.get("tenant_binding_hash"), issues, "passport_v2.subject.tenant_binding_hash_invalid")
    _identifier(subject.get("action_id"), issues, "passport_v2.subject.action_id_invalid")
    _identifier(subject.get("action_type"), issues, "passport_v2.subject.action_type_invalid")
    if subject.get("state") != "VERIFIED":
        issues.add("passport_v2.subject.verified_state_required")
    _positive_int(subject.get("state_version"), issues, "passport_v2.subject.state_version_invalid")
    _identifier(subject.get("final_transition_id"), issues, "passport_v2.subject.final_transition_id_required")
    for name in ("target_hash", "parameters_hash", "intent_fingerprint"):
        _hash(subject.get(name), issues, f"passport_v2.subject.{name}_invalid")

    contract = _mapping(payload.get("contract"), issues, "passport_v2.contract.mapping_required")
    for name in ("proposal_envelope_hash", "connector_contract_hash", "connector_spec_hash", "connector_implementation_hash", "descriptor_hash"):
        _hash(contract.get(name), issues, f"passport_v2.contract.{name}_invalid")
    _identifier(contract.get("connector_release_id"), issues, "passport_v2.contract.connector_release_id_invalid")
    return issuer, subject


def _validate_guard_evidence_authority(payload: Mapping[str, Any], requirements: Mapping[str, Any], issues: _Issues) -> None:
    guard = _mapping(payload.get("proposal_guard"), issues, "passport_v2.guard.mapping_required")
    guard_required = requirements.get("guard_required") is True
    guard_authorized = _bool(guard.get("authorized"), issues, "passport_v2.guard.authorized_invalid")
    if guard_required and not guard_authorized:
        issues.add("passport_v2.guard.authorization_required")
    if guard_required:
        _identifier(guard.get("decision_id"), issues, "passport_v2.guard.decision_id_invalid")
        for name in ("decision_hash", "policy_hash", "grant_hash", "agent_principal_hash", "allowed_tools_hash"):
            _hash(guard.get(name), issues, f"passport_v2.guard.{name}_invalid")
        _identifier(guard.get("revocation_watermark"), issues, "passport_v2.guard.revocation_watermark_invalid")

    evidence = _mapping(payload.get("evidence"), issues, "passport_v2.evidence.mapping_required")
    if evidence.get("status") != "ADMITTED":
        issues.add("passport_v2.evidence.admitted_required")
    _identifier(evidence.get("decision_id"), issues, "passport_v2.evidence.decision_id_invalid")
    _hash(evidence.get("decision_hash"), issues, "passport_v2.evidence.decision_hash_invalid")
    _hash(evidence.get("requirement_set_hash"), issues, "passport_v2.evidence.requirement_set_hash_invalid")
    source_hashes = _mapping(evidence.get("source_artifact_hashes"), issues, "passport_v2.evidence.source_hashes_invalid")
    for name in _string_list(requirements.get("required_evidence_requirements"), issues, "passport_v2.profile.required_evidence_invalid"):
        if not _SHA256_RE.fullmatch(str(source_hashes.get(name) or "")):
            issues.add("passport_v2.evidence.required_source_missing")
    if not _bool(evidence.get("negative_evidence_coverage_complete"), issues, "passport_v2.evidence.negative_coverage_invalid"):
        issues.add("passport_v2.evidence.negative_coverage_required")

    authority = _mapping(payload.get("authority"), issues, "passport_v2.authority.mapping_required")
    _hash(authority.get("policy_decision_hash"), issues, "passport_v2.authority.policy_decision_hash_invalid")
    _hash(authority.get("authorization_lease_hash"), issues, "passport_v2.authority.authorization_lease_hash_invalid")
    if not _bool(authority.get("approved"), issues, "passport_v2.authority.approved_invalid"):
        issues.add("passport_v2.authority.approval_required")
    if not _bool(authority.get("requester_approver_separated"), issues, "passport_v2.authority.separation_invalid"):
        issues.add("passport_v2.authority.separation_required")
    if not _bool(authority.get("quorum_satisfied"), issues, "passport_v2.authority.quorum_invalid"):
        issues.add("passport_v2.authority.quorum_required")
    _identifier(authority.get("revocation_watermark"), issues, "passport_v2.authority.revocation_watermark_invalid")


def _validate_reservation_execution_reality(payload: Mapping[str, Any], requirements: Mapping[str, Any], issues: _Issues) -> None:
    reservation = _mapping(payload.get("reservation"), issues, "passport_v2.reservation.mapping_required")
    _hash(reservation.get("effect_reservation_hash"), issues, "passport_v2.reservation.effect_hash_invalid")
    _hash(reservation.get("semantic_lock_hash"), issues, "passport_v2.reservation.semantic_lock_hash_invalid")
    _positive_int(reservation.get("ownership_epoch"), issues, "passport_v2.reservation.ownership_epoch_invalid")
    reservation_types = _string_list(reservation.get("reservation_types"), issues, "passport_v2.reservation.types_invalid")
    for required in _string_list(requirements.get("required_reservation_types"), issues, "passport_v2.profile.required_reservations_invalid"):
        if required not in reservation_types:
            issues.add("passport_v2.reservation.required_type_missing")

    execution = _mapping(payload.get("execution"), issues, "passport_v2.execution.mapping_required")
    for name in ("attempt_id", "operation_id", "connector_id", "connector_release_id"):
        _identifier(execution.get(name), issues, f"passport_v2.execution.{name}_invalid")
    for name in ("request_hash", "commit_token_hash", "connection_binding_hash", "qualification_hash", "consequence_profile_hash", "provider_receipt_hash"):
        _hash(execution.get(name), issues, f"passport_v2.execution.{name}_invalid")
    if execution.get("dispatch_status") != "DISPATCHED":
        issues.add("passport_v2.execution.dispatched_required")

    reality = _mapping(payload.get("reality"), issues, "passport_v2.reality.mapping_required")
    if reality.get("status") != "VERIFIED":
        issues.add("passport_v2.reality.verified_required")
    for name in ("readback_plan_id", "source_reader_release_id", "attempt_id", "operation_id"):
        _identifier(reality.get(name), issues, f"passport_v2.reality.{name}_invalid")
    for name in ("commit_token_hash", "outcome_observation_hash", "reconciliation_decision_hash"):
        _hash(reality.get(name), issues, f"passport_v2.reality.{name}_invalid")
    for name in ("attempt_id", "operation_id", "commit_token_hash"):
        if reality.get(name) != execution.get(name):
            issues.add("passport_v2.reality.execution_identity_mismatch")
            break
    source_hashes = _mapping(reality.get("source_hashes"), issues, "passport_v2.reality.source_hashes_invalid")
    for name in _string_list(requirements.get("required_reconciliation_sources"), issues, "passport_v2.profile.required_reconciliation_invalid"):
        if not _SHA256_RE.fullmatch(str(source_hashes.get(name) or "")):
            issues.add("passport_v2.reality.required_source_missing")


def _validate_obligations_privacy_issuance(payload: Mapping[str, Any], requirements: Mapping[str, Any], issues: _Issues) -> None:
    obligations = _mapping(payload.get("obligations"), issues, "passport_v2.obligations.mapping_required")
    blocking = _nonnegative_int(obligations.get("blocking_open_count"), issues, "passport_v2.obligations.blocking_count_invalid")
    max_blocking = _nonnegative_int(requirements.get("max_blocking_open_obligations"), issues, "passport_v2.profile.max_blocking_obligations_invalid")
    open_obligations = obligations.get("open_obligations")
    if not isinstance(open_obligations, list):
        issues.add("passport_v2.obligations.open_records_invalid")
    if blocking is not None and max_blocking is not None and blocking > max_blocking:
        issues.add("passport_v2.obligations.blocking_open")

    privacy = _mapping(payload.get("privacy"), issues, "passport_v2.privacy.mapping_required")
    _identifier(privacy.get("redaction_profile_id"), issues, "passport_v2.privacy.redaction_profile_id_invalid")
    _hash(privacy.get("redaction_profile_hash"), issues, "passport_v2.privacy.redaction_profile_hash_invalid")
    _hash(privacy.get("allowlisted_fields_hash"), issues, "passport_v2.privacy.allowlisted_fields_hash_invalid")
    for name in ("contains_raw_customer_payload", "contains_credentials", "contains_private_key"):
        if privacy.get(name) is not False:
            issues.add(f"passport_v2.privacy.{name}_must_be_false")

    issuance = _mapping(payload.get("issuance"), issues, "passport_v2.issuance.mapping_required")
    _identifier(issuance.get("issuance_id"), issues, "passport_v2.issuance.issuance_id_invalid")
    _timestamp(issuance.get("issued_at"), issues, "passport_v2.issuance.issued_at_invalid")
    _hash(issuance.get("canonical_snapshot_hash"), issues, "passport_v2.issuance.snapshot_hash_invalid")


def _validate_transition_chain(payload: Mapping[str, Any], requirements: Mapping[str, Any], subject: Mapping[str, Any], issues: _Issues) -> None:
    chain = payload.get("transition_chain")
    if not isinstance(chain, list) or not chain:
        issues.add("passport_v2.transition.chain_required")
        return
    previous_state = ""
    states: list[str] = []
    expected_version = 1
    final_id = ""
    for index, row in enumerate(chain):
        transition = _mapping(row, issues, "passport_v2.transition.record_invalid")
        transition_id = _identifier(transition.get("transition_id"), issues, "passport_v2.transition.id_invalid")
        from_state = transition.get("from_state")
        to_state = transition.get("to_state")
        if not isinstance(from_state, str) or not isinstance(to_state, str):
            issues.add("passport_v2.transition.state_invalid")
            continue
        version = _positive_int(transition.get("state_version"), issues, "passport_v2.transition.state_version_invalid")
        if version != expected_version:
            issues.add("passport_v2.transition.version_not_contiguous")
        expected_version += 1
        if index == 0:
            if from_state != "" or to_state != "PROPOSED":
                issues.add("passport_v2.transition.genesis_invalid")
        else:
            if from_state != previous_state or to_state not in _LEGAL_TRANSITIONS.get(from_state, set()):
                issues.add("passport_v2.transition.illegal")
        _identifier(transition.get("reason_code"), issues, "passport_v2.transition.reason_code_invalid")
        _hash(transition.get("actor_hash"), issues, "passport_v2.transition.actor_hash_invalid")
        _hash(transition.get("evidence_refs_hash"), issues, "passport_v2.transition.evidence_refs_hash_invalid")
        _timestamp(transition.get("occurred_at"), issues, "passport_v2.transition.occurred_at_invalid")
        previous_state = to_state
        states.append(to_state)
        final_id = transition_id
    if previous_state != "VERIFIED":
        issues.add("passport_v2.transition.verified_terminal_required")
    if final_id != subject.get("final_transition_id"):
        issues.add("passport_v2.transition.final_id_mismatch")
    if len(chain) != subject.get("state_version"):
        issues.add("passport_v2.transition.final_version_mismatch")
    for required in _string_list(requirements.get("required_transition_states"), issues, "passport_v2.profile.required_transitions_invalid"):
        if required not in states:
            issues.add("passport_v2.transition.required_state_missing")


def validate_consequence_passport_payload_v2(
    payload: Any,
    *,
    expected_profile: Mapping[str, Any] | None = None,
) -> ConsequencePassportSemanticResultV2:
    """Validate a v2 payload without signing, database, or network effects.

    Stable reason codes intentionally identify a failed predicate rather than
    echoing customer data, identifiers, or untrusted document content.
    """

    issues = _Issues()
    body = _validate_top_level(payload, issues)
    if not body:
        return ConsequencePassportSemanticResultV2(valid=False, reason_codes=tuple(issues.values))
    _validate_integrity(body, issues)
    requirements = _validate_profile(body, issues)
    issuer, subject = _validate_issuer_subject_contract(body, issues)
    _validate_guard_evidence_authority(body, requirements, issues)
    _validate_reservation_execution_reality(body, requirements, issues)
    _validate_obligations_privacy_issuance(body, requirements, issues)
    _validate_transition_chain(body, requirements, subject, issues)
    if expected_profile is not None:
        expected = expected_profile.to_dict() if hasattr(expected_profile, "to_dict") else expected_profile
        if not isinstance(expected, Mapping) or expected.get("profile_hash") != body.get("assurance_profile", {}).get("profile_hash"):
            issues.add("passport_v2.profile.binding_mismatch")
    return ConsequencePassportSemanticResultV2(
        valid=not issues.values,
        reason_codes=tuple(issues.values),
        passport_id=str(body.get("passport_id") or ""),
        action_id=str(subject.get("action_id") or ""),
        state_version=subject.get("state_version") if isinstance(subject.get("state_version"), int) and not isinstance(subject.get("state_version"), bool) else None,
    )


__all__ = ["validate_consequence_passport_payload_v2"]
