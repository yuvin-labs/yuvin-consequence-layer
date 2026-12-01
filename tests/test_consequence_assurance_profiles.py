from __future__ import annotations

from dataclasses import replace

import pytest


def _contract():
    from yuvin.kernel.action_proposal_intake_contracts import (
        ConnectorActionContractSnapshotV2,
    )

    return ConnectorActionContractSnapshotV2(
        connector_id="stripe",
        connector_release_id="stripe-payments-v2",
        connector_spec_hash="sha256:" + "1" * 64,
        action_type="issue_refund",
        risk_tier="high",
        approval_required=True,
        effect_bearing=True,
        readback_required=True,
        idempotency_fields=("payment_intent_id",),
        target_schema={"type": "object"},
        parameter_schema={"type": "object"},
        allowed_agent_supplied_fields=("amount_cents",),
        trusted_resolver_fields=(),
        kernel_generated_fields=(),
        secret_reference_fields=(),
        evidence_requirements=("support_order_verified",),
        readback_identity_fields=("payment_intent_id",),
        canonical_source_identity_rules={"payment_intent_id": "exact"},
        connector_implementation_hash="sha256:" + "2" * 64,
    )


def _profile(*, revision_id: str = "1", contract_hash: str = ""):
    from yuvin.kernel.consequence_assurance_profiles import (
        ConsequenceAssuranceProfileV1,
    )

    contract = _contract()
    return ConsequenceAssuranceProfileV1.issue(
        tenant_id="tenant-a",
        environment_id="sandbox",
        profile_id="support-refund",
        revision_id=revision_id,
        connector_id="stripe",
        action_type="issue_refund",
        action_contract_hash=contract_hash or contract.contract_hash,
        guard_decision_required=True,
        required_reconciliation_sources=("stripe", "crm", "accounting"),
        required_transition_states=("RESERVED", "READBACK_PENDING", "VERIFIED"),
        required_evidence_requirements=("support_order_verified",),
        required_reservation_types=("effect", "semantic_lock"),
        max_blocking_open_obligations=0,
    )


def test_profile_hash_is_deterministic_and_rejects_content_drift():
    first = _profile()
    second = _profile()

    assert first == second
    assert first.profile_hash == second.profile_hash
    with pytest.raises(ValueError, match="profile_hash_mismatch"):
        replace(first, guard_decision_required=False)


def test_profile_uses_the_exact_same_hash_as_its_v2_portable_section():
    from yuvin.kernel.consequence_passport_contracts_v2 import (
        compute_consequence_assurance_profile_hash_v2,
    )

    profile = _profile()

    assert profile.to_passport_profile()["profile_hash"] == profile.profile_hash
    assert (
        compute_consequence_assurance_profile_hash_v2(
            profile.to_passport_profile()
        )
        == profile.profile_hash
    )


def test_profile_requires_exact_contract_identity():
    profile = _profile()
    profile.assert_matches_contract(_contract())

    wrong_contract = {**_contract().to_dict(), "action_type": "create_refund"}
    with pytest.raises(ValueError, match="contract_action_type_mismatch"):
        profile.assert_matches_contract(wrong_contract)
    with pytest.raises(ValueError, match="contract_hash_mismatch"):
        _profile(contract_hash="sha256:" + "f" * 64).assert_matches_contract(
            _contract()
        )


def test_sqlite_store_resolves_only_exact_active_profile(tmp_path):
    from yuvin.kernel.consequence_assurance_profiles import (
        SQLiteConsequenceAssuranceProfileStore,
    )

    store = SQLiteConsequenceAssuranceProfileStore(tmp_path / "profiles.sqlite3")
    profile = _profile()
    store.activate(profile)

    assert store.resolve_active_for_contract(
        tenant_id="tenant-a",
        environment_id="sandbox",
        contract=_contract(),
    ) == profile
    with pytest.raises(ValueError, match="active_profile_missing"):
        store.resolve_active_for_contract(
            tenant_id="tenant-a",
            environment_id="production",
            contract=_contract(),
        )
    with pytest.raises(ValueError, match="active_profile_missing"):
        store.resolve_active_for_contract(
            tenant_id="tenant-b",
            environment_id="sandbox",
            contract=_contract(),
        )


def test_sqlite_store_preserves_immutable_revisions_and_allows_new_activation(tmp_path):
    from yuvin.kernel.consequence_assurance_profiles import (
        ConsequenceAssuranceProfileV1,
        SQLiteConsequenceAssuranceProfileStore,
    )

    store = SQLiteConsequenceAssuranceProfileStore(tmp_path / "profiles.sqlite3")
    first = _profile(revision_id="1")
    store.activate(first)
    second = ConsequenceAssuranceProfileV1.issue(
        **{
            **first.to_dict(),
            "revision_id": "2",
            "profile_hash": "",
        }
    )
    store.activate(second)

    assert store.resolve_active_for_contract(
        tenant_id="tenant-a", environment_id="sandbox", contract=_contract()
    ) == second
    forged_same_revision = ConsequenceAssuranceProfileV1.issue(
        **{
            **first.to_dict(),
            "guard_decision_required": False,
            "profile_hash": "",
        }
    )
    with pytest.raises(ValueError, match="revision_identity_drift"):
        store.activate(forged_same_revision)


def test_action_binding_is_tenant_scoped_immutable_and_contract_bound(tmp_path):
    from yuvin.kernel.consequence_assurance_profiles import (
        ActionAssuranceProfileBindingV1,
        SQLiteConsequenceAssuranceProfileStore,
    )

    store = SQLiteConsequenceAssuranceProfileStore(tmp_path / "profiles.sqlite3")
    profile = _profile()
    store.activate(profile)
    binding = ActionAssuranceProfileBindingV1.issue(
        tenant_id="tenant-a",
        action_id="act-1",
        profile=profile,
        contract=_contract(),
    )

    assert store.bind_action(binding) == binding
    assert store.binding_for_action(tenant_id="tenant-a", action_id="act-1") == binding
    assert store.bind_action(binding) == binding
    replacement = ActionAssuranceProfileBindingV1.issue(
        tenant_id="tenant-a",
        action_id="act-1",
        profile=_profile(revision_id="2"),
        contract=_contract(),
    )
    with pytest.raises(ValueError, match="action_binding_replacement_forbidden"):
        store.bind_action(replacement)
    with pytest.raises(ValueError, match="action_binding_missing"):
        store.binding_for_action(tenant_id="tenant-b", action_id="act-1")
