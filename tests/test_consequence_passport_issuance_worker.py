from __future__ import annotations

import pytest


class _SimulatedProcessCrash(BaseException):
    """Deliberately bypass normal worker exception handling in a crash test."""


class _TrustedTestIssuer:
    """A test-only boundary that accepts only a validated typed payload."""

    def __init__(
        self,
        *,
        signer,
        trust_bundle,
        failures: int = 0,
        crash: bool = False,
        crash_after_sign: bool = False,
    ) -> None:
        self._signer = signer
        self._trust_bundle = trust_bundle
        self._failures = failures
        self._crash = crash
        self._crash_after_sign = crash_after_sign
        self.calls = 0
        self.payloads = []
        self.envelopes = []

    def issue_frozen_payload(self, payload):
        from yuvin.kernel.consequence_passport_contracts_v2 import (
            ConsequencePassportPayloadV2,
        )
        from yuvin.kernel.consequence_passport_signing_v2 import (
            issue_consequence_passport_envelope_v2,
        )

        assert isinstance(payload, ConsequencePassportPayloadV2)
        self.calls += 1
        self.payloads.append(payload)
        if self._crash:
            raise _SimulatedProcessCrash("simulated process death")
        if self.calls <= self._failures:
            raise TimeoutError("KMS request timed out: never persist this raw detail")
        envelope = issue_consequence_passport_envelope_v2(
            payload=payload,
            signer=self._signer,
            pinned_trust_bundle=self._trust_bundle,
        )
        self.envelopes.append(envelope)
        if self._crash_after_sign:
            raise _SimulatedProcessCrash("simulated process death after signing")
        return envelope


def _trust_material():
    from tests.test_consequence_passport_signing_v2 import _trust_bundle
    from yuvin.kernel.consequence_passport_signing_v2 import (
        DevelopmentEd25519PassportSignerV2,
    )

    signer = DevelopmentEd25519PassportSignerV2(key_id="passport-worker-test-1")
    return signer, _trust_bundle(
        signer=signer,
        # Frozen ledger fixtures carry a committed terminal time at midnight;
        # keep test trust valid before that immutable issuance timestamp.
        valid_from="2026-08-02T00:00:00Z",
    )


def _verified_by(bundle):
    from yuvin.kernel.consequence_passport_signing_v2 import (
        verify_consequence_passport_envelope_v2,
    )

    return lambda envelope: verify_consequence_passport_envelope_v2(
        envelope,
        pinned_trust_bundle=bundle,
    ).valid


def _trust_material_for(*, namespace: str, environment: str):
    """Build a pinned development bundle matching a typed issuer configuration."""

    from yuvin.kernel.consequence_passport_signing_v2 import (
        ConsequencePassportTrustBundleV2,
        ConsequencePassportTrustKeyV2,
        DevelopmentEd25519PassportSignerV2,
    )

    signer = DevelopmentEd25519PassportSignerV2(key_id="passport-worker-e2e-1")
    key = ConsequencePassportTrustKeyV2(
        key_id=signer.key_id,
        algorithm="Ed25519",
        public_key=signer.public_key_b64url(),
        assurance_level="development",
        status="active",
        valid_from="2026-08-02T00:00:00Z",
    )
    return signer, ConsequencePassportTrustBundleV2(
        bundle_id="yuvin-e2e-bundle",
        version="v1",
        issuer_namespace=namespace,
        environment=environment,
        keys=(key,),
    )


def _queued_ledger(path, *, verifier):
    from yuvin.kernel.consequence_passport_issuance_ledger import (
        SQLiteConsequencePassportIssuanceLedger,
    )
    from tests.test_consequence_passport_issuance_ledger import _binding, _enqueue

    binding, profile = _binding(path)
    ledger = SQLiteConsequencePassportIssuanceLedger(path, envelope_verifier=verifier)
    intent, payload = _enqueue(ledger, binding=binding, profile=profile)
    return ledger, intent, payload


def _worker(*, ledger, trust_bundle, issuer, worker_id="passport-worker-a", verifier=None):
    from yuvin.kernel.consequence_passport_issuance_worker import (
        SQLiteConsequencePassportIssuanceWorkerV2,
    )

    return SQLiteConsequencePassportIssuanceWorkerV2(
        issuance_ledger=ledger,
        worker_id=worker_id,
        trusted_issuer=issuer,
        pinned_trust_verifier=verifier or _verified_by(trust_bundle),
        lease_seconds=30,
        retry_after_seconds=10,
    )


def test_worker_signs_only_the_frozen_typed_payload_then_persists_one_pinned_verified_envelope(tmp_path):
    signer, trust_bundle = _trust_material()
    verifier = _verified_by(trust_bundle)
    ledger, intent, payload = _queued_ledger(tmp_path / "passport.sqlite3", verifier=verifier)
    issuer = _TrustedTestIssuer(signer=signer, trust_bundle=trust_bundle)
    worker = _worker(ledger=ledger, trust_bundle=trust_bundle, issuer=issuer)

    result = worker.run_once(tenant_id="tenant-a", now="2026-08-03T00:00:00Z")

    assert result.status == "ENVELOPE_RECORDED", result
    assert result.intent_id == intent.intent_id
    assert issuer.calls == 1
    assert issuer.payloads[0].to_dict() == payload
    from yuvin.kernel.consequence_passport_contracts_v2 import (
        decode_consequence_passport_json_v2,
    )

    record = ledger.envelope_for_tenant(tenant_id="tenant-a", intent_id=intent.intent_id)
    assert verifier(decode_consequence_passport_json_v2(record.canonical_envelope_json)) is True
    assert ledger.intent_for_tenant(tenant_id="tenant-a", intent_id=intent.intent_id).status == "ENVELOPE_RECORDED"
    assert worker.run_once(tenant_id="tenant-a", now="2026-08-03T00:00:01Z").status == "IDLE"
    assert issuer.calls == 1


def test_worker_schedules_a_safe_retry_for_transient_signing_failure_then_completes(tmp_path):
    signer, trust_bundle = _trust_material()
    verifier = _verified_by(trust_bundle)
    ledger, intent, _payload = _queued_ledger(tmp_path / "passport.sqlite3", verifier=verifier)
    issuer = _TrustedTestIssuer(signer=signer, trust_bundle=trust_bundle, failures=1)
    worker = _worker(ledger=ledger, trust_bundle=trust_bundle, issuer=issuer)

    retry = worker.run_once(tenant_id="tenant-a", now="2026-08-03T00:00:00Z")
    assert retry.status == "RETRY_SCHEDULED"
    assert retry.reason_code == "passport.signer.transient"
    assert ledger.intent_for_tenant(tenant_id="tenant-a", intent_id=intent.intent_id).status == "RETRY_SCHEDULED"
    failures = ledger.failure_records(tenant_id="tenant-a", intent_id=intent.intent_id)
    assert failures[-1].reason_code == "passport.signer.transient"
    assert all("KMS request" not in str(value) for item in failures for value in item.to_dict().values())

    assert worker.run_once(tenant_id="tenant-a", now="2026-08-03T00:00:09Z").status == "IDLE"
    completed = worker.run_once(tenant_id="tenant-a", now="2026-08-03T00:00:10Z")
    assert completed.status == "ENVELOPE_RECORDED"
    assert issuer.calls == 2


def test_worker_treats_failed_pinned_self_verification_as_a_terminal_intervention(tmp_path):
    signer, trust_bundle = _trust_material()
    ledger, intent, _payload = _queued_ledger(
        tmp_path / "passport.sqlite3", verifier=lambda _envelope: True
    )
    issuer = _TrustedTestIssuer(signer=signer, trust_bundle=trust_bundle)
    worker = _worker(
        ledger=ledger,
        trust_bundle=trust_bundle,
        issuer=issuer,
        verifier=lambda _envelope: False,
    )

    result = worker.run_once(tenant_id="tenant-a", now="2026-08-03T00:00:00Z")

    assert result.status == "INTERVENTION_REQUIRED"
    assert result.reason_code == "passport.self_verification_failed"
    assert ledger.intent_for_tenant(tenant_id="tenant-a", intent_id=intent.intent_id).status == "INTERVENTION_REQUIRED"
    assert ledger.failure_records(tenant_id="tenant-a", intent_id=intent.intent_id)[-1].reason_code == "passport.self_verification_failed"
    with pytest.raises(ValueError, match="envelope_missing"):
        ledger.envelope_for_tenant(tenant_id="tenant-a", intent_id=intent.intent_id)


def test_crash_after_claim_leaves_only_a_lease_and_recovery_reclaims_the_same_frozen_intent(tmp_path):
    signer, trust_bundle = _trust_material()
    verifier = _verified_by(trust_bundle)
    ledger, intent, payload = _queued_ledger(tmp_path / "passport.sqlite3", verifier=verifier)
    crashing_issuer = _TrustedTestIssuer(
        signer=signer,
        trust_bundle=trust_bundle,
        crash_after_sign=True,
    )
    crashing_worker = _worker(ledger=ledger, trust_bundle=trust_bundle, issuer=crashing_issuer)

    with pytest.raises(_SimulatedProcessCrash):
        crashing_worker.run_once(tenant_id="tenant-a", now="2026-08-03T00:00:00Z")
    claimed = ledger.intent_for_tenant(tenant_id="tenant-a", intent_id=intent.intent_id)
    assert claimed.status == "CLAIMED"
    assert claimed.canonical_payload_json
    assert crashing_issuer.envelopes[0]["payload"] == payload

    recovery_issuer = _TrustedTestIssuer(signer=signer, trust_bundle=trust_bundle)
    recovery_worker = _worker(
        ledger=ledger,
        trust_bundle=trust_bundle,
        issuer=recovery_issuer,
        worker_id="passport-worker-b",
    )
    recovered = recovery_worker.run_once(tenant_id="tenant-a", now="2026-08-03T00:00:31Z")

    assert recovered.status == "ENVELOPE_RECORDED"
    assert recovery_issuer.payloads[0].to_dict() == payload
    assert recovery_issuer.envelopes[0]["payload"] == crashing_issuer.envelopes[0]["payload"]
    assert ledger.intent_for_tenant(tenant_id="tenant-a", intent_id=intent.intent_id).status == "ENVELOPE_RECORDED"
    assert ledger.failure_records(tenant_id="tenant-a", intent_id=intent.intent_id)[-1].reason_code == "passport.lease.expired"


def test_real_verified_action_flows_from_canonical_snapshot_to_pinned_signed_envelope(tmp_path):
    """Exercise the product boundaries without supplying a Passport document.

    The action fixture creates a real profile-bound, guard-authorized,
    evidence-admitted, reconciled canonical action.  This test deliberately
    gives the issuance service only selectors and the worker only the frozen
    ledger intent; neither caller may manufacture claims or choose signer
    input.
    """

    from yuvin.kernel.consequence_passport_issuance_ledger import (
        SQLiteConsequencePassportIssuanceLedger,
    )
    from yuvin.kernel.consequence_passport_issuance_service import (
        SQLiteConsequencePassportIssuanceServiceV2,
    )
    from yuvin.kernel.consequence_passport_snapshot import (
        SQLiteCanonicalConsequenceSnapshotReader,
    )
    from yuvin.kernel.consequence_passport_contracts_v2 import (
        decode_consequence_passport_json_v2,
    )
    from tests.test_consequence_passport_issuance_service import _configuration
    from tests.test_consequence_passport_snapshot import _seed_verified_action

    database, action_id = _seed_verified_action(tmp_path)
    signer, trust_bundle = _trust_material_for(
        namespace="yuvin-test", environment="sandbox"
    )
    verifier = _verified_by(trust_bundle)
    ledger = SQLiteConsequencePassportIssuanceLedger(
        database, envelope_verifier=verifier
    )
    issuance = SQLiteConsequencePassportIssuanceServiceV2(
        snapshot_reader=SQLiteCanonicalConsequenceSnapshotReader(database),
        issuance_ledger=ledger,
        issuer_configuration=_configuration(),
    )

    intent = issuance.request_issuance(
        tenant_id="tenant-a", action_id=action_id, expected_state_version=8
    )
    worker = _worker(
        ledger=ledger,
        trust_bundle=trust_bundle,
        issuer=_TrustedTestIssuer(signer=signer, trust_bundle=trust_bundle),
    )

    result = worker.run_once(tenant_id="tenant-a", now="2026-08-03T00:00:00Z")
    assert result.status == "ENVELOPE_RECORDED", result
    record = ledger.envelope_for_tenant(tenant_id="tenant-a", intent_id=intent.intent_id)
    envelope = decode_consequence_passport_json_v2(record.canonical_envelope_json)

    assert verifier(envelope) is True
    assert envelope["payload"]["subject"]["action_id"] == action_id
    assert envelope["payload"]["proposal_guard"]["authorized"] is True
    assert set(envelope["payload"]["reality"]["source_hashes"]) == {
        "stripe",
        "crm",
        "accounting",
    }
