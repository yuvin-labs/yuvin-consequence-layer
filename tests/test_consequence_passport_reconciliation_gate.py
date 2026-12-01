from __future__ import annotations

from types import SimpleNamespace

import pytest


def _hash(value: str) -> str:
    return "sha256:" + value * 64


def _attempt() -> dict[str, object]:
    return {
        "tenant_id": "tenant-a",
        "action_id": "action-1",
        "action_state_version": 6,
        "attempt_id": "attempt-1",
        "connector_id": "stripe",
        "operation_id": "refund.create",
        "effect_id": "refund:1",
        "idempotency_key": "commit-1",
        "request_hash": _hash("a"),
        "readback_plan_id": "refund-readback-1",
        "source_system": "stripe-api",
        "dispatch_status": "READBACK_REQUIRED",
    }


def _profile():
    from yuvin.kernel.consequence_assurance_profiles import (
        ConsequenceAssuranceProfileV1,
    )

    return ConsequenceAssuranceProfileV1.issue(
        tenant_id="tenant-a",
        environment_id="development",
        profile_id="support-refund",
        revision_id="1",
        connector_id="stripe",
        action_type="refund_customer",
        action_contract_hash=_hash("b"),
        guard_decision_required=False,
        required_reconciliation_sources=("stripe", "crm"),
        required_transition_states=("PROPOSED", "RESERVED", "READBACK_PENDING", "VERIFIED"),
        required_evidence_requirements=("order",),
        required_reservation_types=("effect",),
        max_blocking_open_obligations=0,
    )


def _binding(profile):
    from yuvin.kernel.consequence_assurance_profiles import (
        ActionAssuranceProfileBindingV1,
    )

    return ActionAssuranceProfileBindingV1.issue(
        tenant_id="tenant-a",
        action_id="action-1",
        profile=profile,
        contract={
            "connector_id": "stripe",
            "action_type": "refund_customer",
            "contract_hash": _hash("b"),
        },
    )


def _dispatch_snapshot(attempt: dict[str, object]) -> dict[str, object]:
    return {
        "record": {
            "state": "READBACK_PENDING",
            "state_version": 7,
        },
        "attempt": dict(attempt),
        "ownership": {
            "tenant_id": "tenant-a",
            "action_id": "action-1",
            "effect_id": "refund:1",
            "external_authority_domain_id": "tenant:tenant-a",
            "command_id": "reserve-1",
            "consequence_ownership_epoch": 1,
        },
    }


class _ActionStore:
    def __init__(self, attempt: dict[str, object]) -> None:
        self.attempt = attempt

    def current_dispatch_snapshot_v2(self, **_kwargs):
        return _dispatch_snapshot(self.attempt)


def _persist_conjunctive_decision(
    *, claim_store, profile_hash: str, attempt, required_sources=("stripe", "crm")
):
    from yuvin.kernel.consequence_passport_reconciliation_gate import (
        consequence_passport_effect_reservation_hash_v2,
        consequence_passport_identifier_hash_v2,
    )
    from yuvin.kernel.consequence_passport_claim_records import (
        ConsequenceReconciliationDecisionV2,
        ConsequenceReconciliationSourceObservationV1,
    )

    ownership = _dispatch_snapshot(attempt)["ownership"]
    binding = {
        "tenant_id": "tenant-a",
        "action_id": "action-1",
        "state_version": 7,
        "assurance_profile_hash": profile_hash,
        "attempt_id": "attempt-1",
        "effect_reservation_hash": consequence_passport_effect_reservation_hash_v2(
            ownership
        ),
        "operation_token_hash": consequence_passport_identifier_hash_v2(
            "refund.create"
        ),
        "commit_token_hash": consequence_passport_identifier_hash_v2("commit-1"),
        "readback_plan_id": "refund-readback-1",
    }
    observations = tuple(
        ConsequenceReconciliationSourceObservationV1.issue(
            **binding,
            source_id=source_id,
            external_receipt_hash=_hash(chr(ord("c") + index)),
            readback_payload_hash=_hash(chr(ord("e") + index)),
            verified=True,
        )
        for index, source_id in enumerate(required_sources)
    )
    for observation in observations:
        claim_store.record_source_observation(observation)
    decision = ConsequenceReconciliationDecisionV2.issue(
        **binding,
        reconciliation_decision_id="reconcile-1",
        required_source_ids=required_sources,
        source_observations=observations,
        verified=True,
    )
    return claim_store.record_reconciliation_decision(decision)


def _gate(tmp_path):
    from yuvin.kernel.consequence_assurance_profiles import (
        SQLiteConsequenceAssuranceProfileStore,
    )
    from yuvin.kernel.consequence_passport_claim_records import (
        SQLiteConsequencePassportClaimStore,
    )
    from yuvin.kernel.consequence_passport_reconciliation_gate import (
        PassportReconciliationReadbackGateV2,
    )

    database = tmp_path / "governance.sqlite3"
    profiles = SQLiteConsequenceAssuranceProfileStore(database)
    profile = _profile()
    profiles.activate(profile)
    profiles.bind_action(_binding(profile))
    claims = SQLiteConsequencePassportClaimStore(database)
    attempt = _attempt()
    return (
        PassportReconciliationReadbackGateV2(
            action_store=_ActionStore(attempt),
            assurance_profile_store=profiles,
            claim_store=claims,
        ),
        profile,
        claims,
        attempt,
    )


def test_profile_bound_readback_requires_exact_persisted_conjunctive_decision(tmp_path):
    gate, profile, claims, attempt = _gate(tmp_path)
    persisted = _persist_conjunctive_decision(
        claim_store=claims,
        profile_hash=profile.profile_hash,
        attempt=attempt,
    )

    result = gate.assert_verified_transition(
        tenant_id="tenant-a",
        action_id="action-1",
        state_version=7,
        attempt=attempt,
    )

    assert result == persisted


def test_profile_bound_readback_fails_closed_without_persisted_reconciliation(tmp_path):
    gate, _profile_value, _claims, attempt = _gate(tmp_path)

    with pytest.raises(ValueError, match="reconciliation_decision_missing"):
        gate.assert_verified_transition(
            tenant_id="tenant-a",
            action_id="action-1",
            state_version=7,
            attempt=attempt,
        )


def test_reconciliation_gate_rejects_stale_or_wrong_profile_claim(tmp_path):
    gate, profile, claims, attempt = _gate(tmp_path)
    _persist_conjunctive_decision(
        claim_store=claims,
        profile_hash=profile.profile_hash,
        attempt=attempt,
    )

    with pytest.raises(ValueError, match="state_version_mismatch"):
        gate.assert_verified_transition(
            tenant_id="tenant-a",
            action_id="action-1",
            state_version=8,
            attempt=attempt,
        )

    other_gate, _other_profile, other_claims, other_attempt = _gate(
        tmp_path / "wrong-profile"
    )
    _persist_conjunctive_decision(
        claim_store=other_claims,
        profile_hash=_hash("9"),
        attempt=other_attempt,
    )
    with pytest.raises(ValueError, match="profile_or_conjunction_mismatch"):
        other_gate.assert_verified_transition(
            tenant_id="tenant-a",
            action_id="action-1",
            state_version=7,
            attempt=other_attempt,
        )


def test_reconciliation_gate_rejects_a_conjunction_missing_profile_source(tmp_path):
    gate, profile, claims, attempt = _gate(tmp_path)
    _persist_conjunctive_decision(
        claim_store=claims,
        profile_hash=profile.profile_hash,
        attempt=attempt,
        required_sources=("stripe",),
    )

    with pytest.raises(ValueError, match="profile_or_conjunction_mismatch"):
        gate.assert_verified_transition(
            tenant_id="tenant-a",
            action_id="action-1",
            state_version=7,
            attempt=attempt,
        )


def test_unprofiled_action_remains_compatible_and_does_not_require_claim(tmp_path):
    from yuvin.kernel.consequence_assurance_profiles import (
        SQLiteConsequenceAssuranceProfileStore,
    )
    from yuvin.kernel.consequence_passport_claim_records import (
        SQLiteConsequencePassportClaimStore,
    )
    from yuvin.kernel.consequence_passport_reconciliation_gate import (
        PassportReconciliationReadbackGateV2,
    )

    database = tmp_path / "governance.sqlite3"
    attempt = _attempt()
    gate = PassportReconciliationReadbackGateV2(
        action_store=_ActionStore(attempt),
        assurance_profile_store=SQLiteConsequenceAssuranceProfileStore(database),
        claim_store=SQLiteConsequencePassportClaimStore(database),
    )

    assert gate.assert_verified_transition(
        tenant_id="tenant-a",
        action_id="action-1",
        state_version=7,
        attempt=attempt,
    ) is None


def test_readback_kernel_stops_before_transition_when_optional_gate_rejects(tmp_path):
    from yuvin.kernel.action_closure_runtime import (
        CanonicalReadbackRetryKernel,
        SQLiteRecoveryCaseStore,
        TrustedSourceReaderRegistry,
    )
    from yuvin.kernel.action_command_contracts import (
        ActionCommandKind,
        ActionCommandRequest,
        TrustedActionPrincipal,
    )
    from yuvin.kernel.action_command_work import ActionCommandWorkRequest
    from yuvin.kernel.action_lifecycle import ActionState
    from yuvin.kernel.readback import (
        ReadbackDecision,
        source_bound_readback_metadata,
    )

    attempt = _attempt()

    class _AttemptStore:
        def latest_connector_attempt_for_action_v2(self, _tenant_id, _action_id):
            return attempt

    class _ReadbackService:
        called = False

        def apply(self, _command):
            self.called = True
            raise AssertionError("the gate must stop verified transition")

    class _RejectingGate:
        def assert_verified_transition(self, **_kwargs):
            raise ValueError("passport_reconciliation.reconciliation_decision_missing")

    readers = TrustedSourceReaderRegistry()
    readers.register(
        connector_id="stripe",
        source_system="stripe-api",
        readback_plan_id="refund-readback-1",
        release_id="stripe-reader@1",
        reader=lambda _request: ReadbackDecision(
            decision_id="readback-1",
            plan_id="refund-readback-1",
            contract_id="contract-1",
            state={"status": "succeeded"},
            observed=True,
            source_system="stripe-api",
            verification_status="readback_verified",
            consistency_status="consistent",
            commit_token_observed=True,
            metadata=source_bound_readback_metadata(
                action_id="action-1",
                effect_id="refund:1",
                operation_id="refund.create",
                commit_token="commit-1",
                readback_plan_id="refund-readback-1",
                source_system="stripe-api",
            ),
        ),
    )
    readback_service = _ReadbackService()
    kernel = CanonicalReadbackRetryKernel(
        action_store=_AttemptStore(),
        readback_service=readback_service,
        source_readers=readers,
        recovery_cases=SQLiteRecoveryCaseStore(tmp_path / "recovery.sqlite3"),
        reconciliation_gate=_RejectingGate(),
    )

    result = kernel.execute(
        work=ActionCommandWorkRequest(
            tenant_id="tenant-a",
            action_id="action-1",
            command_id="readback-command-1",
            work_type="readback_retry",
            owner_service="readback_kernel",
            state_version=7,
            actor_principal_id="operator-1",
        ),
        command=ActionCommandRequest(
            action_id="action-1",
            command=ActionCommandKind.RETRY_READBACK,
            expected_state=ActionState.READBACK_PENDING,
            expected_state_version=7,
            command_id="readback-command-1",
            actor=TrustedActionPrincipal(
                tenant_id="tenant-a",
                principal_id="operator-1",
                roles=("operator",),
            ),
        ),
        record=SimpleNamespace(state=ActionState.READBACK_PENDING, state_version=7),
    )

    assert result["canonical_transition_applied"] is False
    assert result["recovery_class"] == "SOURCE_CONTRADICTORY"
    assert readback_service.called is False
