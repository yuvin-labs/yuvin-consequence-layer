from __future__ import annotations

from copy import deepcopy

from tests.test_consequence_passport_contracts_v2 import valid_payload


def _validate(payload, *, expected_profile=None):
    from yuvin.kernel.consequence_passport_validation_v2 import (
        validate_consequence_passport_payload_v2,
    )

    return validate_consequence_passport_payload_v2(payload, expected_profile=expected_profile)


def _recompute_integrity(payload) -> None:
    """Model a compromised caller that recomputes hashes before seeking a signature."""
    from yuvin.kernel.consequence_passport_contracts_v2 import (
        compute_consequence_passport_id_v2,
        compute_consequence_passport_payload_hash_v2,
        compute_consequence_passport_section_hashes_v2,
        compute_consequence_passport_transition_chain_hash_v2,
    )

    payload["transition_chain_hash"] = compute_consequence_passport_transition_chain_hash_v2(
        payload["transition_chain"]
    )
    payload["section_hashes"] = compute_consequence_passport_section_hashes_v2(payload)
    payload["passport_id"] = compute_consequence_passport_id_v2(payload)
    payload["payload_hash"] = compute_consequence_passport_payload_hash_v2(payload)


def test_signed_but_guard_denied_payload_is_semantically_invalid():
    payload = valid_payload()
    payload["proposal_guard"]["authorized"] = False
    _recompute_integrity(payload)

    result = _validate(payload)

    assert result.valid is False
    assert result.reason_codes == ("passport_v2.guard.authorization_required",)


def test_missing_reservation_and_readback_transitions_fail_closed():
    payload = valid_payload()
    payload["transition_chain"] = [
        row for row in payload["transition_chain"]
        if row["to_state"] not in {"RESERVED", "READBACK_PENDING"}
    ]
    _recompute_integrity(payload)

    result = _validate(payload)

    assert result.valid is False
    assert "passport_v2.transition.version_not_contiguous" in result.reason_codes
    assert "passport_v2.transition.required_state_missing" in result.reason_codes


def test_missing_profile_required_reconciliation_source_fails_closed():
    payload = valid_payload()
    del payload["reality"]["source_hashes"]["accounting"]
    _recompute_integrity(payload)

    result = _validate(payload)

    assert result.valid is False
    assert "passport_v2.reality.required_source_missing" in result.reason_codes


def test_wrong_profile_binding_fails_closed_without_exposing_profile_values():
    payload = valid_payload()
    expected_profile = deepcopy(payload["assurance_profile"])
    expected_profile["profile_hash"] = "sha256:" + "0" * 64

    result = _validate(payload, expected_profile=expected_profile)

    assert result.valid is False
    assert result.reason_codes == ("passport_v2.profile.binding_mismatch",)


def test_arbitrary_mapping_with_v1_style_claimed_verified_state_fails():
    payload = valid_payload()
    payload["subject"] = {"action_id": "claimed-action", "state": "VERIFIED", "state_version": 1}

    result = _validate(payload)

    assert result.valid is False
    assert "passport_v2.subject.tenant_binding_hash_invalid" in result.reason_codes
    assert "passport_v2.subject.final_transition_id_required" in result.reason_codes


def test_profile_guard_requirement_is_not_optional_when_claim_is_omitted():
    payload = valid_payload()
    payload["proposal_guard"] = {}

    result = _validate(payload)

    assert result.valid is False
    assert "passport_v2.guard.authorization_required" in result.reason_codes
