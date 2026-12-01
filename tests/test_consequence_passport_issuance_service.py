from __future__ import annotations

import inspect
import json

import pytest

from yuvin.kernel.consequence_passport_snapshot import (
    CanonicalConsequenceSnapshotV2,
)


def _hash(seed: str) -> str:
    from yuvin.kernel.consequence_passport_contracts_v2 import (
        sha256_consequence_passport_value_v2,
    )

    return sha256_consequence_passport_value_v2({"fixture": seed})


class _SnapshotWithCanonicalEvidence:
    @staticmethod
    def issue(*, binding, profile):
        from yuvin.kernel.consequence_passport_contracts_v2 import (
            build_consequence_passport_payload_v2,
        )
        from tests.test_consequence_passport_contracts_v2 import _valid_sections

        sections = _valid_sections()
        action_id = "action-001"
        sections["assurance_profile"] = profile.to_passport_profile()
        sections["subject"]["action_id"] = action_id
        payload = build_consequence_passport_payload_v2(**sections)
        snapshot = CanonicalConsequenceSnapshotV2(
            tenant_id="tenant-a",
            action_id=action_id,
            expected_state_version=8,
            transaction_domain_hash=_hash("sqlite-domain"),
            snapshot_observed_at="2026-08-03T00:01:00Z",
            action={
                "action_id": action_id,
                "action_type": payload["subject"]["action_type"],
                "state": "VERIFIED",
                "state_version": 8,
                "final_transition_id": payload["subject"]["final_transition_id"],
                "target_hash": payload["subject"]["target_hash"],
                "parameters_hash": payload["subject"]["parameters_hash"],
                "intent_fingerprint": payload["subject"]["intent_fingerprint"],
            },
            proposal={
                "envelope_hash": payload["contract"]["proposal_envelope_hash"],
            },
            contract={
                "contract_hash": payload["contract"]["connector_contract_hash"],
                "connector_spec_hash": payload["contract"]["connector_spec_hash"],
                "connector_release_id": payload["contract"]["connector_release_id"],
                "connector_implementation_hash": payload["contract"]["connector_implementation_hash"],
            },
            descriptor={"descriptor_hash": payload["contract"]["descriptor_hash"]},
            assurance_profile=payload["assurance_profile"],
            assurance_binding={
                "binding_hash": binding.binding_hash,
                "profile_hash": profile.profile_hash,
                "environment_id": "sandbox",
            },
            proposal_guard=payload["proposal_guard"],
            evidence=payload["evidence"],
            authority=payload["authority"],
            reservation=payload["reservation"],
            execution=payload["execution"],
            reality=payload["reality"],
            obligations=payload["obligations"],
            transition_chain=tuple(payload["transition_chain"]),
            artifacts=(),
            snapshot_hash=_hash("canonical-snapshot"),
        )
        return snapshot


def _fixture(tmp_path):
    from yuvin.kernel.consequence_passport_issuance_ledger import (
        SQLiteConsequencePassportIssuanceLedger,
    )
    from yuvin.kernel.consequence_passport_issuance_service import (
        ConsequencePassportIssuerConfigurationV1,
        SQLiteConsequencePassportIssuanceServiceV2,
    )
    from yuvin.kernel.consequence_passport_snapshot import (
        SQLiteCanonicalConsequenceSnapshotReader,
    )
    from tests.test_consequence_passport_issuance_ledger import _binding

    database = tmp_path / "governance.sqlite3"
    binding, profile = _binding(database)
    snapshot = _SnapshotWithCanonicalEvidence.issue(binding=binding, profile=profile)
    reader = SQLiteCanonicalConsequenceSnapshotReader(database)
    reader.load_canonical_snapshot = lambda **_selectors: snapshot
    service = SQLiteConsequencePassportIssuanceServiceV2(
        snapshot_reader=reader,
        issuance_ledger=SQLiteConsequencePassportIssuanceLedger(database),
        issuer_configuration=ConsequencePassportIssuerConfigurationV1(
            namespace="yuvin-test",
            deployment_hash=_hash("deployment"),
            environment="sandbox",
            assurance_level="development",
            product_version="test-1",
            redaction_profile_id="passport-redaction-v1",
            redaction_profile_hash=_hash("redaction-profile"),
            allowlisted_fields_hash=_hash("allowlist"),
        ),
    )
    return service, snapshot


def _configuration():
    from yuvin.kernel.consequence_passport_issuance_service import (
        ConsequencePassportIssuerConfigurationV1,
    )

    return ConsequencePassportIssuerConfigurationV1(
        namespace="yuvin-test",
        deployment_hash=_hash("deployment"),
        environment="sandbox",
        assurance_level="development",
        product_version="test-1",
        redaction_profile_id="passport-redaction-v1",
        redaction_profile_hash=_hash("redaction-profile"),
        allowlisted_fields_hash=_hash("allowlist"),
    )


def test_public_issuance_api_accepts_only_canonical_action_selectors(tmp_path):
    from yuvin.kernel.consequence_passport_issuance_service import (
        SQLiteConsequencePassportIssuanceServiceV2,
    )

    service, _snapshot = _fixture(tmp_path)
    parameters = set(inspect.signature(
        SQLiteConsequencePassportIssuanceServiceV2.request_issuance
    ).parameters)
    assert parameters == {"self", "tenant_id", "action_id", "expected_state_version"}

    with pytest.raises(TypeError):
        service.request_issuance(
            tenant_id="tenant-a",
            action_id="action-001",
            expected_state_version=8,
            payload={"issuer": "attacker"},
        )


def test_service_queues_one_idempotent_payload_built_only_from_canonical_snapshot(tmp_path):
    service, snapshot = _fixture(tmp_path)

    first = service.request_issuance(
        tenant_id="tenant-a", action_id="action-001", expected_state_version=8
    )
    second = service.request_issuance(
        tenant_id="tenant-a", action_id="action-001", expected_state_version=8
    )

    assert first == second
    assert first.canonical_snapshot_hash == snapshot.snapshot_hash
    assert first.status == "QUEUED"
    assert '"attacker"' not in first.canonical_payload_json
    assert '"canonical_snapshot_hash":"' + snapshot.snapshot_hash + '"' in first.canonical_payload_json


def test_service_propagates_fail_closed_verified_state_and_version_gate(tmp_path):
    service, _snapshot = _fixture(tmp_path)

    def reject_nonverified(**_selectors):
        raise ValueError("snapshot.verified_state_required")

    service._snapshot_reader.load_canonical_snapshot = reject_nonverified
    with pytest.raises(ValueError, match="snapshot.verified_state_required"):
        service.request_issuance(
            tenant_id="tenant-a", action_id="action-001", expected_state_version=7
        )


def test_service_rejects_a_snapshot_that_does_not_match_the_requested_selector(tmp_path):
    service, _snapshot = _fixture(tmp_path)

    with pytest.raises(
        ValueError, match="consequence_passport_issuance_service.snapshot_selector_mismatch"
    ):
        service.request_issuance(
            tenant_id="tenant-a", action_id="action-other", expected_state_version=8
        )


def test_service_uses_the_real_committed_snapshot_and_freezes_one_payload(tmp_path):
    from yuvin.kernel.consequence_passport_issuance_ledger import (
        SQLiteConsequencePassportIssuanceLedger,
    )
    from yuvin.kernel.consequence_passport_issuance_service import (
        SQLiteConsequencePassportIssuanceServiceV2,
    )
    from yuvin.kernel.consequence_passport_snapshot import (
        SQLiteCanonicalConsequenceSnapshotReader,
    )
    from tests.test_consequence_passport_snapshot import _seed_verified_action

    database, action_id = _seed_verified_action(tmp_path)
    reader = SQLiteCanonicalConsequenceSnapshotReader(database)
    service = SQLiteConsequencePassportIssuanceServiceV2(
        snapshot_reader=reader,
        issuance_ledger=SQLiteConsequencePassportIssuanceLedger(database),
        issuer_configuration=_configuration(),
    )

    first = service.request_issuance(
        tenant_id="tenant-a", action_id=action_id, expected_state_version=8
    )
    second = service.request_issuance(
        tenant_id="tenant-a", action_id=action_id, expected_state_version=8
    )

    payload = json.loads(first.canonical_payload_json)
    assert first == second
    assert payload["subject"]["action_id"] == action_id
    assert payload["subject"]["state"] == "VERIFIED"
    assert payload["issuance"]["canonical_snapshot_hash"] == first.canonical_snapshot_hash
    assert payload["proposal_guard"]["authorized"] is True
    assert set(payload["reality"]["source_hashes"]) == {"stripe", "crm", "accounting"}
