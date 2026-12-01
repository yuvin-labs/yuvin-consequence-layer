from __future__ import annotations

import sqlite3
from datetime import datetime, timezone

import pytest


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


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
        idempotency_fields=("order_id",),
        target_schema={"required": ["order_id"]},
        parameter_schema={"required": ["order_id", "reason"]},
        allowed_agent_supplied_fields=("order_id", "reason"),
        trusted_resolver_fields=("customer_id",),
        kernel_generated_fields=("effect_token",),
        secret_reference_fields=(),
        evidence_requirements=("refund_proof",),
        readback_identity_fields=("order_id",),
        canonical_source_identity_rules={"order_id": "$.order_id"},
        connector_implementation_hash="sha256:" + "2" * 64,
    )


def _candidate(*, proposal_id: str = "proposal-1") -> dict[str, object]:
    from yuvin.kernel.action_proposal_intake_contracts import sha256_payload

    payload: dict[str, object] = {
        "provider_id": "test-agent",
        "provider_model_id": "test-model",
        "provider_request_id": "request-1",
        "provider_proposal_id": proposal_id,
        "idempotency_key": f"refund-order-123-{proposal_id}",
        "connector_id": "stripe",
        "action_type": "issue_refund",
        "target_claim": {"order_id": "order-123"},
        "parameters_claim": {"order_id": "order-123", "reason": "damaged"},
        "claimed_evidence_handles": (),
        "expected_external_mutation": True,
        "proposal_created_at": _now_iso(),
    }
    payload["provider_payload_hash"] = sha256_payload(payload)
    return payload


def _principal():
    from yuvin.kernel.action_command_contracts import TrustedActionPrincipal

    return TrustedActionPrincipal(
        tenant_id="tenant-a",
        principal_id="agent:test",
        roles=("proposal_submitter",),
        trust_source="test",
    )


def _profile(contract, *, revision_id: str = "r1"):
    from yuvin.kernel.consequence_assurance_profiles import (
        ConsequenceAssuranceProfileV1,
    )

    return ConsequenceAssuranceProfileV1.issue(
        tenant_id="tenant-a",
        environment_id="sandbox",
        profile_id="support-refund",
        revision_id=revision_id,
        connector_id=contract.connector_id,
        action_type=contract.action_type,
        action_contract_hash=contract.contract_hash,
        guard_decision_required=True,
        required_reconciliation_sources=("stripe", "crm", "accounting"),
        required_transition_states=("RESERVED", "READBACK_PENDING", "VERIFIED"),
        required_evidence_requirements=("refund_proof",),
        required_reservation_types=("effect", "semantic_lock"),
        max_blocking_open_obligations=0,
    )


def _authorized_guard_factory(**kwargs):
    """Test-only trusted factory; candidates never carry guard decisions."""

    from yuvin.kernel.consequence_passport_claim_records import (
        ActionProposalGuardDecisionV1,
    )

    envelope = kwargs["envelope"]
    profile = kwargs["assurance_profile"]
    return ActionProposalGuardDecisionV1.issue(
        tenant_id=envelope.tenant_id,
        action_id=envelope.canonical_action_id,
        state_version=kwargs["state_version"],
        assurance_profile_hash=profile.profile_hash,
        proposal_snapshot_hash=envelope.envelope_hash,
        guard_decision_id=f"guard:{envelope.canonical_action_id}",
        guard_policy_hash="sha256:" + "d" * 64,
        grant_hash="sha256:" + "e" * 64,
        agent_principal_hash="sha256:" + "f" * 64,
        allowed_tools_hash="sha256:" + "0" * 64,
        revocation_watermark="guard-revocation-0",
        authorized=True,
        reason_codes=("guard.authorized",),
    )


def _build_intake(tmp_path, *, profile_store=None, profile_resolver=None):
    from yuvin.kernel.action_proposal_intake import (
        CanonicalProposalIntakeService,
    )
    from yuvin.kernel.action_state_store import SQLiteActionStateStore
    from yuvin.kernel.connector_contract_registry import (
        InMemoryConnectorContractRegistry,
    )
    from yuvin.kernel.consequence_passport_claim_records import (
        SQLiteConsequencePassportClaimStore,
    )

    action_store = SQLiteActionStateStore(tmp_path / "governance.sqlite3")
    claim_store = (
        SQLiteConsequencePassportClaimStore(action_store.path)
        if profile_store is not None
        else None
    )
    intake = CanonicalProposalIntakeService.build_for_tests(
        action_store=action_store,
        contract_registry=InMemoryConnectorContractRegistry((_contract(),)),
        auto_admit_evidence=False,
        assurance_profile_store=profile_store,
        assurance_profile_resolver=profile_resolver,
        proposal_guard_claim_store=claim_store,
        proposal_guard_decision_factory=(
            _authorized_guard_factory if profile_store is not None else None
        ),
    )
    return intake, action_store


def _row_count(path, table: str) -> int:
    with sqlite3.connect(path) as connection:
        return int(connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])


def test_intake_binds_the_exact_active_profile_in_its_creation_transaction(tmp_path):
    from yuvin.kernel.consequence_assurance_profiles import (
        SQLiteConsequenceAssuranceProfileStore,
    )

    database = tmp_path / "governance.sqlite3"
    profiles = SQLiteConsequenceAssuranceProfileStore(database)
    profile = _profile(_contract())
    profiles.activate(profile)
    intake, _action_store = _build_intake(
        tmp_path,
        profile_store=profiles,
        profile_resolver=lambda **kwargs: profiles.resolve_active_for_contract(
            tenant_id=kwargs["tenant_id"],
            environment_id="sandbox",
            contract=kwargs["connector_contract"],
        ),
    )

    accepted = intake.submit(_candidate(), principal=_principal())

    binding = profiles.binding_for_action(
        tenant_id="tenant-a", action_id=accepted.canonical_action_id
    )
    assert binding.profile_hash == profile.profile_hash
    assert binding.action_contract_hash == _contract().contract_hash
    assert _row_count(database, "action_records_v2") == 1
    assert _row_count(database, "action_assurance_profile_bindings_v1") == 1


def test_intake_without_a_profile_resolver_preserves_existing_default_behavior(tmp_path):
    intake, action_store = _build_intake(tmp_path)

    accepted = intake.submit(_candidate(), principal=_principal())

    assert accepted.canonical_state == "PROPOSED"
    assert _row_count(action_store.path, "action_records_v2") == 1


def test_missing_or_mismatched_profile_rejects_before_action_creation(tmp_path):
    from yuvin.kernel.consequence_assurance_profiles import (
        SQLiteConsequenceAssuranceProfileStore,
    )

    database = tmp_path / "governance.sqlite3"
    profiles = SQLiteConsequenceAssuranceProfileStore(database)
    intake, action_store = _build_intake(
        tmp_path,
        profile_store=profiles,
        profile_resolver=lambda **_kwargs: profiles.resolve_active_for_contract(
            tenant_id="tenant-a", environment_id="sandbox", contract=_contract()
        ),
    )

    with pytest.raises(ValueError, match="active_profile_missing"):
        intake.submit(_candidate(), principal=_principal())
    assert _row_count(action_store.path, "action_records_v2") == 0

    wrong_contract_profile = _profile(_contract())
    profiles.activate(wrong_contract_profile)

    def wrong_tenant_resolver(**_kwargs):
        from yuvin.kernel.consequence_assurance_profiles import (
            ConsequenceAssuranceProfileV1,
        )

        return ConsequenceAssuranceProfileV1.issue(
            **{**wrong_contract_profile.to_dict(), "tenant_id": "tenant-b", "profile_hash": ""}
        )

    intake, action_store = _build_intake(
        tmp_path,
        profile_store=profiles,
        profile_resolver=wrong_tenant_resolver,
    )
    with pytest.raises(ValueError, match="profile_tenant_mismatch"):
        intake.submit(_candidate(proposal_id="proposal-2"), principal=_principal())
    assert _row_count(action_store.path, "action_records_v2") == 0


def test_resolved_profile_is_revalidated_on_the_creation_connection(tmp_path):
    from yuvin.kernel.consequence_assurance_profiles import (
        ConsequenceAssuranceProfileV1,
        SQLiteConsequenceAssuranceProfileStore,
    )

    database = tmp_path / "governance.sqlite3"
    profiles = SQLiteConsequenceAssuranceProfileStore(database)
    first = _profile(_contract(), revision_id="r1")
    second = ConsequenceAssuranceProfileV1.issue(
        **{**first.to_dict(), "revision_id": "r2", "profile_hash": ""}
    )
    profiles.activate(first)

    def stale_resolver(**_kwargs):
        # Simulate an operator switching the exact active revision after the
        # resolver selected one, but before proposal creation opens its DB tx.
        profiles.activate(second)
        return first

    intake, action_store = _build_intake(
        tmp_path,
        profile_store=profiles,
        profile_resolver=stale_resolver,
    )

    with pytest.raises(ValueError, match="active_profile_mismatch"):
        intake.submit(_candidate(), principal=_principal())

    assert _row_count(action_store.path, "action_records_v2") == 0
    assert _row_count(database, "action_assurance_profile_bindings_v1") == 0


def test_profile_binding_failure_rolls_back_the_canonical_action_creation(tmp_path):
    from yuvin.kernel.consequence_assurance_profiles import (
        SQLiteConsequenceAssuranceProfileStore,
    )

    class FailingProfileStore(SQLiteConsequenceAssuranceProfileStore):
        def bind_action_on_connection(self, connection, binding, *, contract):
            super().bind_action_on_connection(connection, binding, contract=contract)
            raise RuntimeError("test.profile_binding_write_failure")

    database = tmp_path / "governance.sqlite3"
    profiles = FailingProfileStore(database)
    profile = _profile(_contract())
    profiles.activate(profile)
    intake, action_store = _build_intake(
        tmp_path,
        profile_store=profiles,
        profile_resolver=lambda **kwargs: profiles.resolve_active_for_contract(
            tenant_id=kwargs["tenant_id"],
            environment_id="sandbox",
            contract=kwargs["connector_contract"],
        ),
    )

    with pytest.raises(RuntimeError, match="profile_binding_write_failure"):
        intake.submit(_candidate(), principal=_principal())

    assert _row_count(action_store.path, "action_records_v2") == 0
    assert _row_count(database, "action_assurance_profile_bindings_v1") == 0
