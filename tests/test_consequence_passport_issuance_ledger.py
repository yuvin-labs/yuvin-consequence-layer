from __future__ import annotations

from copy import deepcopy

import pytest


def _hash(seed: str) -> str:
    from yuvin.kernel.consequence_passport_contracts_v2 import (
        sha256_consequence_passport_value_v2,
    )

    return sha256_consequence_passport_value_v2({"fixture": seed})


def _binding(path, *, tenant_id: str = "tenant-a", action_id: str = "action-001"):
    from yuvin.kernel.consequence_assurance_profiles import (
        ActionAssuranceProfileBindingV1,
        ConsequenceAssuranceProfileV1,
        SQLiteConsequenceAssuranceProfileStore,
    )
    from tests.test_consequence_assurance_profiles import _contract, _profile

    profile_store = SQLiteConsequenceAssuranceProfileStore(path)
    # Passport v2 identifiers require an alphabetic prefix; the legacy profile
    # fixture intentionally uses numeric revision ``1`` for its own tests.
    profile = ConsequenceAssuranceProfileV1.issue(
        **{
            **_profile().to_dict(),
            "revision_id": "r1",
            "required_evidence_requirements": (
                "order", "customer", "stripe_payment", "complete_remedy_scan"
            ),
            "profile_hash": "",
        }
    )
    profile_store.activate(profile)
    binding = ActionAssuranceProfileBindingV1.issue(
        tenant_id=tenant_id,
        action_id=action_id,
        profile=profile,
        contract=_contract(),
    )
    profile_store.bind_action(binding)
    return binding, profile


def _payload(*, profile, action_id: str = "action-001", snapshot_hash: str | None = None):
    from yuvin.kernel.consequence_passport_contracts_v2 import (
        build_consequence_passport_payload_v2,
    )
    from tests.test_consequence_passport_contracts_v2 import _valid_sections

    sections = _valid_sections()
    sections["assurance_profile"] = profile.to_passport_profile()
    sections["subject"]["action_id"] = action_id
    sections["issuance"]["canonical_snapshot_hash"] = snapshot_hash or _hash("snapshot")
    return build_consequence_passport_payload_v2(**sections)


def _frozen(payload):
    from yuvin.kernel.consequence_passport_contracts_v2 import (
        canonical_consequence_passport_json_v2,
    )

    return payload["payload_hash"], canonical_consequence_passport_json_v2(payload)


def _envelope(payload):
    from yuvin.kernel.consequence_passport_contracts_v2 import (
        CONSEQUENCE_PASSPORT_V2_CANONICALIZATION,
        CONSEQUENCE_PASSPORT_V2_ENVELOPE_SCHEMA_VERSION,
        sha256_consequence_passport_value_v2,
    )

    return {
        "schema_version": CONSEQUENCE_PASSPORT_V2_ENVELOPE_SCHEMA_VERSION,
        "canonicalization": CONSEQUENCE_PASSPORT_V2_CANONICALIZATION,
        "envelope_id": "envelope-001",
        "payload": payload,
        # Envelope payload binding uses the declared v2 payload hash.  The
        # payload hash itself excludes its self-referential field, matching
        # the signer and independent verifier.
        "payload_hash": payload["payload_hash"],
        "signature": {"algorithm": "Ed25519", "key_id": "test-key-1", "value": "self-verified-test"},
        "signer": {"assurance_level": "development", "provider_class": "test-signer"},
        "trust_bundle": {"bundle_id": "test-bundle", "version": "v1"},
    }


def _ledger(path, *, verifier=lambda _envelope: True):
    from yuvin.kernel.consequence_passport_issuance_ledger import (
        SQLiteConsequencePassportIssuanceLedger,
    )

    return SQLiteConsequencePassportIssuanceLedger(path, envelope_verifier=verifier)


def _enqueue(ledger, *, binding, profile, action_id: str = "action-001", snapshot_hash: str | None = None):
    payload = _payload(profile=profile, action_id=action_id, snapshot_hash=snapshot_hash)
    payload_hash, payload_json = _frozen(payload)
    return ledger.enqueue(
        tenant_id="tenant-a",
        action_id=action_id,
        expected_verified_state_version=8,
        assurance_profile_binding_hash=binding.binding_hash,
        canonical_snapshot_hash=snapshot_hash or _hash("snapshot"),
        canonical_payload_hash=payload_hash,
        canonical_payload_json=payload_json,
    ), payload


def test_enqueue_is_deterministic_idempotent_and_freezes_one_canonical_payload(tmp_path):
    path = tmp_path / "shared.sqlite3"
    binding, profile = _binding(path)
    ledger = _ledger(path)

    first, payload = _enqueue(ledger, binding=binding, profile=profile)
    second, _ = _enqueue(ledger, binding=binding, profile=profile)

    assert first == second
    assert first.status == "QUEUED"
    assert first.intent_id.startswith("cpi1_")
    assert first.idempotency_fingerprint.startswith("sha256:")
    assert first.canonical_payload_hash == payload["payload_hash"]

    changed = deepcopy(payload)
    changed["issuer"]["product_version"] = "different-build"
    from yuvin.kernel.consequence_passport_contracts_v2 import (
        build_consequence_passport_payload_v2,
    )
    changed = build_consequence_passport_payload_v2(
        **{name: changed[name] for name in (
            "issuer", "subject", "contract", "assurance_profile", "proposal_guard",
            "evidence", "authority", "reservation", "execution", "reality",
            "obligations", "transition_chain", "privacy", "issuance",
        )}
    )
    changed_hash, changed_json = _frozen(changed)
    with pytest.raises(ValueError, match="identity_payload_conflict"):
        ledger.enqueue(
            tenant_id="tenant-a",
            action_id="action-001",
            expected_verified_state_version=8,
            assurance_profile_binding_hash=binding.binding_hash,
            canonical_snapshot_hash=_hash("snapshot"),
            canonical_payload_hash=changed_hash,
            canonical_payload_json=changed_json,
        )


def test_action_version_lookup_fails_closed_when_multiple_frozen_intents_match(tmp_path):
    """A product projection must never guess which historical intent is current."""

    path = tmp_path / "shared.sqlite3"
    binding, profile = _binding(path)
    ledger = _ledger(path)
    _enqueue(ledger, binding=binding, profile=profile, snapshot_hash=_hash("snapshot-a"))
    _enqueue(ledger, binding=binding, profile=profile, snapshot_hash=_hash("snapshot-b"))

    with pytest.raises(ValueError, match="action_version_ambiguous"):
        ledger.intent_for_action_version(
            tenant_id="tenant-a",
            action_id="action-001",
            expected_verified_state_version=8,
        )


def test_enqueue_fails_closed_when_profile_binding_or_verified_version_disagrees(tmp_path):
    path = tmp_path / "shared.sqlite3"
    binding, profile = _binding(path)
    ledger = _ledger(path)
    payload = _payload(profile=profile)
    payload_hash, payload_json = _frozen(payload)

    with pytest.raises(ValueError, match="profile_binding_mismatch"):
        ledger.enqueue(
            tenant_id="tenant-a", action_id="action-001", expected_verified_state_version=8,
            assurance_profile_binding_hash=_hash("different-binding"),
            canonical_snapshot_hash=_hash("snapshot"), canonical_payload_hash=payload_hash,
            canonical_payload_json=payload_json,
        )
    with pytest.raises(ValueError, match="payload_state_version_mismatch"):
        ledger.enqueue(
            tenant_id="tenant-a", action_id="action-001", expected_verified_state_version=7,
            assurance_profile_binding_hash=binding.binding_hash,
            canonical_snapshot_hash=_hash("snapshot"), canonical_payload_hash=payload_hash,
            canonical_payload_json=payload_json,
        )


def test_claim_expiry_and_retry_are_leased_and_tenant_scoped(tmp_path):
    path = tmp_path / "shared.sqlite3"
    binding, profile = _binding(path)
    ledger = _ledger(path)
    intent, _payload_value = _enqueue(ledger, binding=binding, profile=profile)

    claimed = ledger.claim_next(
        tenant_id="tenant-a", worker_id="worker-a", now="2026-08-03T00:00:00Z", lease_seconds=30
    )
    assert claimed is not None
    assert claimed.intent_id == intent.intent_id
    assert claimed.attempt_count == 1
    assert ledger.claim_next(
        tenant_id="tenant-a", worker_id="worker-b", now="2026-08-03T00:00:10Z", lease_seconds=30
    ) is None
    assert ledger.claim_next(
        tenant_id="tenant-b", worker_id="worker-b", now="2026-08-03T00:00:31Z", lease_seconds=30
    ) is None

    reclaimed = ledger.claim_next(
        tenant_id="tenant-a", worker_id="worker-b", now="2026-08-03T00:00:31Z", lease_seconds=30
    )
    assert reclaimed is not None
    assert reclaimed.attempt_count == 2
    retry = ledger.record_retry(
        tenant_id="tenant-a", intent_id=intent.intent_id, worker_id="worker-b",
        lease_id=reclaimed.lease_id, reason_code="passport.signer.transient",
        retry_after_seconds=60, now="2026-08-03T00:00:31Z",
    )
    assert retry.status == "RETRY_SCHEDULED"
    assert ledger.claim_next(
        tenant_id="tenant-a", worker_id="worker-c", now="2026-08-03T00:01:00Z", lease_seconds=30
    ) is None
    after_retry = ledger.claim_next(
        tenant_id="tenant-a", worker_id="worker-c", now="2026-08-03T00:01:31Z", lease_seconds=30
    )
    assert after_retry is not None
    assert after_retry.attempt_count == 3
    with pytest.raises(ValueError, match="intent_missing"):
        ledger.intent_for_tenant(tenant_id="tenant-b", intent_id=intent.intent_id)
    with pytest.raises(ValueError, match="failure_records_missing"):
        ledger.failure_records(tenant_id="tenant-b", intent_id=intent.intent_id)


def test_operations_counts_each_durable_intervention_reason_once(tmp_path):
    """Operator metrics count immutable failure records, not mirrored intent fields."""

    path = tmp_path / "shared.sqlite3"
    binding, profile = _binding(path)
    ledger = _ledger(path)
    intent, _payload_value = _enqueue(ledger, binding=binding, profile=profile)
    claimed = ledger.claim_next(
        tenant_id="tenant-a", worker_id="worker-a", now="2026-08-04T00:00:00Z", lease_seconds=60
    )
    assert claimed is not None
    ledger.record_intervention_required(
        tenant_id="tenant-a",
        intent_id=intent.intent_id,
        worker_id="worker-a",
        lease_id=claimed.lease_id,
        reason_code="passport.signer.permanent",
        now="2026-08-04T00:00:01Z",
    )

    operations = ledger.operations_for_tenant(tenant_id="tenant-a", now="2026-08-04T00:00:02Z")

    assert operations["status_counts"]["INTERVENTION_REQUIRED"] == 1
    assert operations["intervention_count"] == 1
    assert operations["reason_code_counts"] == {"passport.signer.permanent": 1}


def test_self_verified_envelope_is_exactly_bound_and_failures_create_safe_intervention(tmp_path):
    path = tmp_path / "shared.sqlite3"
    binding, profile = _binding(path)
    ledger = _ledger(path)
    intent, payload = _enqueue(ledger, binding=binding, profile=profile)
    claimed = ledger.claim_next(
        tenant_id="tenant-a", worker_id="worker-a", now="2026-08-03T00:00:00Z", lease_seconds=60
    )
    assert claimed is not None

    envelope = _envelope(payload)
    stored = ledger.persist_self_verified_envelope(
        tenant_id="tenant-a", intent_id=intent.intent_id, worker_id="worker-a",
        lease_id=claimed.lease_id, envelope=envelope, now="2026-08-03T00:00:01Z",
    )
    assert stored.intent_id == intent.intent_id
    assert stored.envelope_hash.startswith("sha256:")
    assert ledger.envelope_for_tenant(tenant_id="tenant-a", intent_id=intent.intent_id) == stored
    assert ledger.intent_for_tenant(tenant_id="tenant-a", intent_id=intent.intent_id).status == "ENVELOPE_RECORDED"

    bad_path = tmp_path / "bad.sqlite3"
    bad_binding, bad_profile = _binding(bad_path)
    rejected = _ledger(bad_path, verifier=lambda _candidate: False)
    failed_intent, failed_payload = _enqueue(rejected, binding=bad_binding, profile=bad_profile)
    failed_claim = rejected.claim_next(
        tenant_id="tenant-a", worker_id="worker-a", now="2026-08-03T00:00:00Z", lease_seconds=60
    )
    assert failed_claim is not None
    with pytest.raises(ValueError, match="self_verification_failed"):
        rejected.persist_self_verified_envelope(
            tenant_id="tenant-a", intent_id=failed_intent.intent_id, worker_id="worker-a",
            lease_id=failed_claim.lease_id, envelope=_envelope(failed_payload),
            now="2026-08-03T00:00:01Z",
        )
    assert rejected.intent_for_tenant(
        tenant_id="tenant-a", intent_id=failed_intent.intent_id
    ).status == "INTERVENTION_REQUIRED"
    failures = rejected.failure_records(tenant_id="tenant-a", intent_id=failed_intent.intent_id)
    assert failures[-1].reason_code == "passport.self_verification_failed"
    assert "self-verified-test" not in failures[-1].to_dict().values()
