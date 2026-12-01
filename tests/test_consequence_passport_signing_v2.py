from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timedelta, timezone

import pytest

from tests.test_consequence_passport_contracts_v2 import valid_payload


def _recompute_integrity(payload) -> None:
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


def _trust_bundle(*, signer, status: str = "active", valid_from: str | None = None, valid_until: str | None = None, retired_at: str | None = None, revoked_at: str | None = None):
    from yuvin.kernel.consequence_passport_signing_v2 import (
        ConsequencePassportTrustBundleV2,
        ConsequencePassportTrustKeyV2,
    )

    now = datetime.now(timezone.utc)
    key = ConsequencePassportTrustKeyV2(
        key_id=signer.key_id,
        algorithm="Ed25519",
        public_key=signer.public_key_b64url(),
        assurance_level="development",
        status=status,
        valid_from=valid_from or (now - timedelta(minutes=1)).isoformat(),
        valid_until=valid_until,
        retired_at=retired_at,
        revoked_at=revoked_at,
    )
    return ConsequencePassportTrustBundleV2(
        bundle_id="yuvin-test-bundle",
        version="v1",
        issuer_namespace="yuvin.test",
        environment="test",
        keys=(key,),
    )


def _issue(*, payload=None, bundle=None):
    from yuvin.kernel.consequence_passport_contracts_v2 import (
        ConsequencePassportPayloadV2,
    )
    from yuvin.kernel.consequence_passport_signing_v2 import (
        DevelopmentEd25519PassportSignerV2,
        issue_consequence_passport_envelope_v2,
    )

    signer = DevelopmentEd25519PassportSignerV2(key_id="passport-dev-test-1")
    material = payload or valid_payload()
    material["issuance"]["issued_at"] = datetime.now(timezone.utc).isoformat()
    _recompute_integrity(material)
    typed_payload = ConsequencePassportPayloadV2.from_mapping(material)
    trust_bundle = bundle or _trust_bundle(signer=signer)
    return issue_consequence_passport_envelope_v2(
        payload=typed_payload,
        signer=signer,
        pinned_trust_bundle=trust_bundle,
    ), signer, trust_bundle


def test_development_signer_issues_only_a_self_verified_v2_envelope():
    from yuvin.kernel.consequence_passport_contracts_v2 import (
        ConsequencePassportEnvelopeV2,
    )
    from yuvin.kernel.consequence_passport_signing_v2 import (
        verify_consequence_passport_envelope_v2,
    )

    envelope, signer, trust_bundle = _issue()
    result = verify_consequence_passport_envelope_v2(
        envelope,
        pinned_trust_bundle=trust_bundle,
    )

    assert envelope["signature"]["algorithm"] == "Ed25519"
    assert envelope["signature"]["key_id"] == signer.key_id
    assert envelope["signer"] == {
        "assurance_level": "development",
        "provider_class": "in_memory_development",
    }
    assert envelope["trust_bundle"] == {"bundle_id": "yuvin-test-bundle", "version": "v1"}
    assert "public_key" not in str(envelope)
    assert result.valid is True
    assert result.signature_valid is True
    assert result.semantics_valid is True
    assert result.trust_valid is True
    assert result.assurance_level == "development"
    # Regression: the typed transport contract, signer, independent verifier,
    # and durable ledger all bind the envelope to payload.payload_hash.
    assert ConsequencePassportEnvelopeV2.from_mapping(envelope).to_dict() == envelope


def test_issuer_revalidates_typed_payload_before_calling_a_signer():
    from yuvin.kernel.consequence_passport_contracts_v2 import (
        ConsequencePassportPayloadV2,
    )
    from yuvin.kernel.consequence_passport_signing_v2 import (
        DevelopmentEd25519PassportSignerV2,
        issue_consequence_passport_envelope_v2,
    )

    payload = valid_payload()
    payload["proposal_guard"]["authorized"] = False
    # Deliberately instantiate the immutable wrapper directly, modelling a
    # compromised in-process caller that bypasses its constructor.
    forged_typed_payload = ConsequencePassportPayloadV2(payload)
    signer = DevelopmentEd25519PassportSignerV2(key_id="passport-dev-test-2")
    trust_bundle = _trust_bundle(signer=signer)

    with pytest.raises(ValueError, match="passport_v2.guard.authorization_required"):
        issue_consequence_passport_envelope_v2(
            payload=forged_typed_payload,
            signer=signer,
            pinned_trust_bundle=trust_bundle,
        )


@pytest.mark.parametrize("removed_state", ["RESERVED", "READBACK_PENDING"])
def test_issuer_rejects_a_forged_typed_payload_missing_required_transition_before_signing(removed_state):
    from yuvin.kernel.consequence_passport_contracts_v2 import (
        ConsequencePassportPayloadV2,
    )
    from yuvin.kernel.consequence_passport_signing_v2 import (
        DevelopmentEd25519PassportSignerV2,
        issue_consequence_passport_envelope_v2,
    )

    payload = valid_payload()
    payload["transition_chain"] = [
        row for row in payload["transition_chain"] if row["to_state"] != removed_state
    ]
    forged_typed_payload = ConsequencePassportPayloadV2(payload)
    signer = DevelopmentEd25519PassportSignerV2(key_id="passport-dev-test-3")

    with pytest.raises(ValueError, match="passport_v2.transition"):
        issue_consequence_passport_envelope_v2(
            payload=forged_typed_payload,
            signer=signer,
            pinned_trust_bundle=_trust_bundle(signer=signer),
        )


def test_verifier_fails_closed_for_tampered_payload_signature_unknown_and_revoked_key():
    from yuvin.kernel.consequence_passport_signing_v2 import (
        verify_consequence_passport_envelope_v2,
    )

    envelope, signer, trust_bundle = _issue()

    tampered_payload = deepcopy(envelope)
    tampered_payload["payload"]["proposal_guard"]["authorized"] = False
    tampered_payload_result = verify_consequence_passport_envelope_v2(
        tampered_payload, pinned_trust_bundle=trust_bundle
    )
    assert tampered_payload_result.valid is False
    assert tampered_payload_result.signature_valid is False
    assert "passport_v2.verification.payload_hash_mismatch" in tampered_payload_result.reason_codes

    tampered_signature = deepcopy(envelope)
    tampered_signature["signature"]["value"] = "A" * len(tampered_signature["signature"]["value"])
    tampered_signature_result = verify_consequence_passport_envelope_v2(
        tampered_signature, pinned_trust_bundle=trust_bundle
    )
    assert tampered_signature_result.valid is False
    assert tampered_signature_result.signature_valid is False
    assert "passport_v2.verification.signature_invalid" in tampered_signature_result.reason_codes

    unknown_key = deepcopy(envelope)
    unknown_key["signature"]["key_id"] = "passport-dev-unknown"
    unknown_result = verify_consequence_passport_envelope_v2(
        unknown_key, pinned_trust_bundle=trust_bundle
    )
    assert unknown_result.valid is False
    assert unknown_result.trust_valid is False
    assert "passport_v2.verification.key_unknown" in unknown_result.reason_codes

    revoked_bundle = _trust_bundle(
        signer=signer,
        status="revoked",
        revoked_at=datetime.now(timezone.utc).isoformat(),
    )
    revoked_result = verify_consequence_passport_envelope_v2(
        envelope, pinned_trust_bundle=revoked_bundle
    )
    assert revoked_result.valid is False
    assert revoked_result.trust_valid is False
    assert "passport_v2.verification.key_revoked" in revoked_result.reason_codes


def test_retired_key_verifies_only_passports_issued_before_retirement():
    from yuvin.kernel.consequence_passport_contracts_v2 import (
        ConsequencePassportPayloadV2,
    )
    from yuvin.kernel.consequence_passport_signing_v2 import (
        DevelopmentEd25519PassportSignerV2,
        issue_consequence_passport_envelope_v2,
        verify_consequence_passport_envelope_v2,
    )

    signer = DevelopmentEd25519PassportSignerV2(key_id="passport-dev-test-4")
    retired_at = datetime.now(timezone.utc)
    payload = valid_payload()
    payload["issuance"]["issued_at"] = (retired_at - timedelta(seconds=10)).isoformat()
    _recompute_integrity(payload)
    typed_payload = ConsequencePassportPayloadV2.from_mapping(payload)
    active_bundle = _trust_bundle(signer=signer)
    envelope = issue_consequence_passport_envelope_v2(
        payload=typed_payload,
        signer=signer,
        pinned_trust_bundle=active_bundle,
    )
    retired_bundle = _trust_bundle(
        signer=signer,
        status="retired",
        retired_at=retired_at.isoformat(),
    )
    assert verify_consequence_passport_envelope_v2(
        envelope, pinned_trust_bundle=retired_bundle
    ).valid is True

    expired_bundle = _trust_bundle(
        signer=signer,
        status="retired",
        valid_from=(retired_at - timedelta(hours=1)).isoformat(),
        retired_at=(retired_at - timedelta(minutes=1)).isoformat(),
    )
    result = verify_consequence_passport_envelope_v2(
        envelope, pinned_trust_bundle=expired_bundle
    )
    assert result.valid is False
    assert "passport_v2.verification.key_retired_before_issuance" in result.reason_codes


def test_verifier_rejects_embedded_key_material_and_never_accepts_raw_payload_mappings_for_issuance():
    from yuvin.kernel.consequence_passport_signing_v2 import (
        DevelopmentEd25519PassportSignerV2,
        issue_consequence_passport_envelope_v2,
        verify_consequence_passport_envelope_v2,
    )

    envelope, signer, trust_bundle = _issue()
    injected_key = deepcopy(envelope)
    injected_key["trust_bundle"]["public_key"] = signer.public_key_b64url()
    result = verify_consequence_passport_envelope_v2(
        injected_key, pinned_trust_bundle=trust_bundle
    )
    assert result.valid is False
    assert "passport_v2.verification.envelope_invalid" in result.reason_codes

    with pytest.raises(TypeError, match="passport_v2.issuance.validated_payload_required"):
        issue_consequence_passport_envelope_v2(
            payload=valid_payload(),
            signer=signer,
            pinned_trust_bundle=trust_bundle,
        )
