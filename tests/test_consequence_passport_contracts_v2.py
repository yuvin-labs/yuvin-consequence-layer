from __future__ import annotations

from copy import deepcopy

import pytest


def _hash(seed: str) -> str:
    from yuvin.kernel.consequence_passport_contracts_v2 import (
        sha256_consequence_passport_value_v2,
    )

    return sha256_consequence_passport_value_v2({"fixture": seed})


def _valid_sections() -> dict[str, object]:
    hashes = {name: _hash(name) for name in (
        "deployment", "snapshot-domain", "tenant", "target", "parameters",
        "intent", "proposal", "contract", "spec", "implementation",
        "descriptor", "guard", "guard-policy", "grant", "agent",
        "allowed-tools", "evidence", "requirements", "order", "customer",
        "payment", "remedy", "policy", "lease", "effect", "lock", "request",
        "commit", "connection", "qualification", "consequence-profile",
        "receipt", "outcome", "reconciliation", "stripe", "crm", "accounting",
        "final-transition", "redaction", "allowlist", "snapshot",
    )}
    requirements = {
        "guard_required": True,
        "required_transition_states": [
            "EVIDENCE_VERIFIED", "PENDING_APPROVAL", "AUTHORIZED", "RESERVED",
            "EXECUTING", "READBACK_PENDING", "VERIFIED",
        ],
        "required_reconciliation_sources": ["stripe", "crm", "accounting"],
        "required_reservation_types": ["effect", "semantic_lock"],
        "max_blocking_open_obligations": 0,
        "required_evidence_requirements": ["order", "customer", "stripe_payment", "complete_remedy_scan"],
    }
    return {
        "issuer": {
            "namespace": "yuvin.test", "deployment_hash": hashes["deployment"],
            "environment": "test", "assurance_level": "development",
            "product_version": "test-build", "snapshot_domain_hash": hashes["snapshot-domain"],
        },
        "subject": {
            "tenant_binding_hash": hashes["tenant"], "action_id": "action-001",
            "action_type": "issue_refund", "state": "VERIFIED", "state_version": 8,
            "final_transition_id": "transition-008", "target_hash": hashes["target"],
            "parameters_hash": hashes["parameters"], "intent_fingerprint": hashes["intent"],
        },
        "contract": {
            "proposal_envelope_hash": hashes["proposal"], "connector_contract_hash": hashes["contract"],
            "connector_spec_hash": hashes["spec"], "connector_release_id": "stripe-test-r1",
            "connector_implementation_hash": hashes["implementation"], "descriptor_hash": hashes["descriptor"],
        },
        "assurance_profile": {
            "profile_id": "support_refund_consequence", "revision_id": "r1",
            "public_requirements": requirements,
        },
        "proposal_guard": {
            "authorized": True, "decision_id": "guard-001", "decision_hash": hashes["guard"],
            "policy_hash": hashes["guard-policy"], "grant_hash": hashes["grant"],
            "agent_principal_hash": hashes["agent"], "allowed_tools_hash": hashes["allowed-tools"],
            "revocation_watermark": "guard-rev-001",
        },
        "evidence": {
            "status": "ADMITTED", "decision_id": "evidence-001", "decision_hash": hashes["evidence"],
            "requirement_set_hash": hashes["requirements"],
            "source_artifact_hashes": {
                "order": hashes["order"], "customer": hashes["customer"],
                "stripe_payment": hashes["payment"], "complete_remedy_scan": hashes["remedy"],
            },
            "negative_evidence_coverage_complete": True,
        },
        "authority": {
            "policy_decision_hash": hashes["policy"], "authorization_lease_hash": hashes["lease"],
            "approved": True, "requester_approver_separated": True, "quorum_satisfied": True,
            "revocation_watermark": "authority-rev-001",
        },
        "reservation": {
            "effect_reservation_hash": hashes["effect"], "semantic_lock_hash": hashes["lock"],
            "ownership_epoch": 1, "reservation_types": ["effect", "semantic_lock"],
        },
        "execution": {
            "attempt_id": "attempt-001", "operation_id": "operation-001", "request_hash": hashes["request"],
            "commit_token_hash": hashes["commit"], "connector_id": "stripe",
            "connector_release_id": "stripe-test-r1", "connection_binding_hash": hashes["connection"],
            "qualification_hash": hashes["qualification"],
            "consequence_profile_hash": hashes["consequence-profile"], "dispatch_status": "DISPATCHED",
            "provider_receipt_hash": hashes["receipt"],
        },
        "reality": {
            "status": "VERIFIED", "readback_plan_id": "readback-001", "source_reader_release_id": "reader-r1",
            "attempt_id": "attempt-001", "operation_id": "operation-001", "commit_token_hash": hashes["commit"],
            "outcome_observation_hash": hashes["outcome"], "reconciliation_decision_hash": hashes["reconciliation"],
            "source_hashes": {"stripe": hashes["stripe"], "crm": hashes["crm"], "accounting": hashes["accounting"]},
        },
        "obligations": {"blocking_open_count": 0, "open_obligations": []},
        "transition_chain": [
            {"transition_id": "transition-001", "from_state": "", "to_state": "PROPOSED", "state_version": 1, "reason_code": "proposal.received", "actor_hash": hashes["agent"], "evidence_refs_hash": hashes["evidence"], "occurred_at": "2026-08-03T00:00:00Z"},
            {"transition_id": "transition-002", "from_state": "PROPOSED", "to_state": "EVIDENCE_VERIFIED", "state_version": 2, "reason_code": "evidence.admitted", "actor_hash": hashes["agent"], "evidence_refs_hash": hashes["evidence"], "occurred_at": "2026-08-03T00:00:01Z"},
            {"transition_id": "transition-003", "from_state": "EVIDENCE_VERIFIED", "to_state": "PENDING_APPROVAL", "state_version": 3, "reason_code": "approval.required", "actor_hash": hashes["agent"], "evidence_refs_hash": hashes["evidence"], "occurred_at": "2026-08-03T00:00:02Z"},
            {"transition_id": "transition-004", "from_state": "PENDING_APPROVAL", "to_state": "AUTHORIZED", "state_version": 4, "reason_code": "approval.accepted", "actor_hash": hashes["agent"], "evidence_refs_hash": hashes["evidence"], "occurred_at": "2026-08-03T00:00:03Z"},
            {"transition_id": "transition-005", "from_state": "AUTHORIZED", "to_state": "RESERVED", "state_version": 5, "reason_code": "reservation.acquired", "actor_hash": hashes["agent"], "evidence_refs_hash": hashes["evidence"], "occurred_at": "2026-08-03T00:00:04Z"},
            {"transition_id": "transition-006", "from_state": "RESERVED", "to_state": "EXECUTING", "state_version": 6, "reason_code": "dispatch.started", "actor_hash": hashes["agent"], "evidence_refs_hash": hashes["evidence"], "occurred_at": "2026-08-03T00:00:05Z"},
            {"transition_id": "transition-007", "from_state": "EXECUTING", "to_state": "READBACK_PENDING", "state_version": 7, "reason_code": "readback.required", "actor_hash": hashes["agent"], "evidence_refs_hash": hashes["evidence"], "occurred_at": "2026-08-03T00:00:06Z"},
            {"transition_id": "transition-008", "from_state": "READBACK_PENDING", "to_state": "VERIFIED", "state_version": 8, "reason_code": "readback.verified", "actor_hash": hashes["agent"], "evidence_refs_hash": hashes["final-transition"], "occurred_at": "2026-08-03T00:00:07Z"},
        ],
        "privacy": {"redaction_profile_id": "default", "redaction_profile_hash": hashes["redaction"], "allowlisted_fields_hash": hashes["allowlist"], "contains_raw_customer_payload": False, "contains_credentials": False, "contains_private_key": False},
        "issuance": {"issuance_id": "issuance-001", "issued_at": "2026-08-03T00:00:08Z", "canonical_snapshot_hash": hashes["snapshot"]},
    }


def valid_payload() -> dict[str, object]:
    from yuvin.kernel.consequence_passport_contracts_v2 import (
        build_consequence_passport_payload_v2,
    )

    return build_consequence_passport_payload_v2(**_valid_sections())


def test_contract_builder_returns_payload_that_shared_validator_accepts():
    from yuvin.kernel.consequence_passport_contracts_v2 import (
        ConsequencePassportPayloadV2,
    )
    from yuvin.kernel.consequence_passport_validation_v2 import (
        validate_consequence_passport_payload_v2,
    )

    payload = valid_payload()
    result = validate_consequence_passport_payload_v2(payload)

    assert result.valid is True
    assert result.reason_codes == ()
    assert ConsequencePassportPayloadV2.from_mapping(payload).to_dict() == payload


def test_payload_identity_hashes_and_profile_hash_are_deterministic():
    payload = valid_payload()
    repeated = valid_payload()

    assert payload["passport_id"] == repeated["passport_id"]
    assert payload["payload_hash"] == repeated["payload_hash"]
    assert payload["assurance_profile"]["profile_hash"] == repeated["assurance_profile"]["profile_hash"]
    assert payload["transition_chain_hash"] == repeated["transition_chain_hash"]


def test_contract_rejects_malformed_arbitrary_mapping_before_it_becomes_a_payload():
    from yuvin.kernel.consequence_passport_contracts_v2 import (
        ConsequencePassportPayloadV2,
    )

    malformed = valid_payload()
    malformed["subject"]["state_version"] = True

    with pytest.raises(ValueError, match="passport_v2.subject.state_version_invalid"):
        ConsequencePassportPayloadV2.from_mapping(malformed)


def test_v2_parser_rejects_duplicate_json_keys_and_raw_secret_like_values():
    from yuvin.kernel.consequence_passport_contracts_v2 import (
        decode_consequence_passport_json_v2,
    )

    with pytest.raises(ValueError, match="passport_v2.duplicate_key"):
        decode_consequence_passport_json_v2('{"schema_version":"a","schema_version":"b"}')
    with pytest.raises(ValueError, match="passport_v2.secret_like_value"):
        decode_consequence_passport_json_v2('{"provider_receipt":"sk_test_redacted"}')
