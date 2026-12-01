from __future__ import annotations

from dataclasses import replace
import sqlite3

import pytest


def _hash(character: str) -> str:
    return "sha256:" + character * 64


def _guard(*, authorized: bool = True, action_id: str = "action-1"):
    from yuvin.kernel.consequence_passport_claim_records import (
        ActionProposalGuardDecisionV1,
    )

    return ActionProposalGuardDecisionV1.issue(
        tenant_id="tenant-a",
        action_id=action_id,
        state_version=1,
        assurance_profile_hash=_hash("a"),
        proposal_snapshot_hash=_hash("b"),
        guard_decision_id="guard-1",
        guard_policy_hash=_hash("c"),
        grant_hash=_hash("d"),
        agent_principal_hash=_hash("e"),
        allowed_tools_hash=_hash("f"),
        revocation_watermark="guard-revocation-0",
        authorized=authorized,
        reason_codes=("guard.authorized",) if authorized else ("guard.denied",),
    )


def _source(
    *,
    source_id: str,
    verified: bool = True,
    commit_hash: str = "f",
    action_id: str = "action-1",
):
    from yuvin.kernel.consequence_passport_claim_records import (
        ConsequenceReconciliationSourceObservationV1,
    )

    return ConsequenceReconciliationSourceObservationV1.issue(
        tenant_id="tenant-a",
        action_id=action_id,
        state_version=7,
        assurance_profile_hash=_hash("a"),
        attempt_id="attempt-1",
        effect_reservation_hash=_hash("d"),
        operation_token_hash=_hash("e"),
        commit_token_hash=_hash(commit_hash),
        readback_plan_id="refund-readback-1",
        source_id=source_id,
        external_receipt_hash=_hash("1" if source_id == "stripe" else "2"),
        readback_payload_hash=_hash("3" if source_id == "stripe" else "4"),
        verified=verified,
    )


def _decision(
    *,
    observations=(),
    verified: bool = True,
    required_sources=("stripe", "crm"),
    action_id: str = "action-1",
):
    from yuvin.kernel.consequence_passport_claim_records import (
        ConsequenceReconciliationDecisionV2,
    )

    return ConsequenceReconciliationDecisionV2.issue(
        tenant_id="tenant-a",
        action_id=action_id,
        state_version=7,
        assurance_profile_hash=_hash("a"),
        attempt_id="attempt-1",
        effect_reservation_hash=_hash("d"),
        operation_token_hash=_hash("e"),
        commit_token_hash=_hash("f"),
        readback_plan_id="refund-readback-1",
        reconciliation_decision_id="reconciliation-1",
        required_source_ids=required_sources,
        source_observations=observations,
        verified=verified,
    )


def test_guard_decision_is_typed_hashed_and_does_not_accept_raw_customer_or_secret_fields():
    decision = _guard()

    assert decision.authorized is True
    assert decision.decision_hash.startswith("sha256:")
    with pytest.raises(TypeError):
        type(decision).issue(  # type: ignore[call-arg]
            **{**decision.to_dict(), "customer_text": "please refund"}
        )
    with pytest.raises(ValueError, match="proposal_snapshot_hash_invalid"):
        type(decision).issue(
            **{
                **decision.to_dict(),
                "proposal_snapshot_hash": "not-a-sha256-digest",
                "decision_hash": "",
            }
        )


def test_reconciliation_decision_requires_exact_sources_hashed_observations_and_conjunctive_result():
    stripe = _source(source_id="stripe")
    crm = _source(source_id="crm")
    decision = _decision(observations=(crm, stripe))

    assert decision.verified is True
    assert tuple(item.source_id for item in decision.source_observations) == ("crm", "stripe")
    with pytest.raises(ValueError, match="required_source_set_mismatch"):
        _decision(observations=(stripe, crm), required_sources=("stripe",))
    with pytest.raises(ValueError, match="verified_not_conjunctive"):
        _decision(
            observations=(stripe, _source(source_id="crm", verified=False)),
            verified=True,
        )
    with pytest.raises(ValueError, match="binding_mismatch"):
        _decision(
            observations=(stripe, _source(source_id="crm", commit_hash="9")),
        )
    with pytest.raises(ValueError, match="observation_hash_mismatch"):
        replace(stripe, external_receipt_hash=_hash("9"))


def test_sqlite_store_is_immutable_idempotent_and_cross_tenant_fail_closed(tmp_path):
    from yuvin.kernel.consequence_passport_claim_records import (
        SQLiteConsequencePassportClaimStore,
    )

    store = SQLiteConsequencePassportClaimStore(tmp_path / "claim-records.sqlite3")
    guard = _guard()
    assert store.record_guard_decision(guard) == guard
    assert store.record_guard_decision(guard) == guard
    with pytest.raises(ValueError, match="guard_decision_replacement_forbidden"):
        store.record_guard_decision(_guard(authorized=False))
    with pytest.raises(ValueError, match="guard_decision_missing"):
        store.guard_decision(
            tenant_id="tenant-b",
            action_id="action-1",
            state_version=1,
            guard_decision_id="guard-1",
        )

    stripe = _source(source_id="stripe")
    crm = _source(source_id="crm")
    assert store.record_source_observation(stripe) == stripe
    assert store.record_source_observation(crm) == crm
    assert store.record_source_observation(stripe) == stripe

    decision = _decision(observations=(stripe, crm))
    assert store.record_reconciliation_decision(decision) == decision
    assert store.record_reconciliation_decision(decision) == decision
    with pytest.raises(ValueError, match="reconciliation_decision_missing"):
        store.reconciliation_decision(
            tenant_id="tenant-b",
            action_id="action-1",
            state_version=7,
            attempt_id="attempt-1",
        )


def test_sqlite_store_requires_previously_persisted_exact_source_set(tmp_path):
    from yuvin.kernel.consequence_passport_claim_records import (
        SQLiteConsequencePassportClaimStore,
    )

    store = SQLiteConsequencePassportClaimStore(tmp_path / "claim-records.sqlite3")
    stripe = _source(source_id="stripe")
    crm = _source(source_id="crm")
    store.record_source_observation(stripe)

    with pytest.raises(ValueError, match="source_observations_not_persisted"):
        store.record_reconciliation_decision(_decision(observations=(stripe, crm)))

    store.record_source_observation(crm)
    store.record_source_observation(
        _source(source_id="accounting")
    )
    with pytest.raises(ValueError, match="persisted_source_set_mismatch"):
        store.record_reconciliation_decision(_decision(observations=(stripe, crm)))


def test_sqlite_store_connection_owned_methods_share_the_canonical_transaction_path(
    tmp_path,
):
    from yuvin.kernel.action_proposal_intake import SQLiteProposalIntakeStore
    from yuvin.kernel.consequence_passport_claim_records import (
        SQLiteConsequencePassportClaimStore,
    )

    database_path = tmp_path / "canonical-actions.sqlite3"
    proposal_store = SQLiteProposalIntakeStore(database_path)
    store = SQLiteConsequencePassportClaimStore(database_path)
    guard = _guard()
    stripe = _source(source_id="stripe")
    crm = _source(source_id="crm")
    decision = _decision(observations=(stripe, crm))

    with proposal_store._connect() as connection:
        connection.execute("BEGIN IMMEDIATE")
        assert store.record_guard_decision_on_connection(connection, guard) == guard
        assert store.guard_decision_on_connection(
            connection,
            tenant_id=guard.tenant_id,
            action_id=guard.action_id,
            state_version=guard.state_version,
            guard_decision_id=guard.guard_decision_id,
        ) == guard
        assert store.record_source_observation_on_connection(connection, stripe) == stripe
        assert store.record_source_observation_on_connection(connection, crm) == crm
        assert store.source_observation_on_connection(
            connection,
            tenant_id=stripe.tenant_id,
            action_id=stripe.action_id,
            state_version=stripe.state_version,
            attempt_id=stripe.attempt_id,
            source_id=stripe.source_id,
        ) == stripe
        assert store.record_reconciliation_decision_on_connection(
            connection, decision
        ) == decision
        assert store.reconciliation_decision_on_connection(
            connection,
            tenant_id=decision.tenant_id,
            action_id=decision.action_id,
            state_version=decision.state_version,
            attempt_id=decision.attempt_id,
        ) == decision
        with pytest.raises(ValueError, match="guard_decision_missing"):
            store.guard_decision(
                tenant_id=guard.tenant_id,
                action_id=guard.action_id,
                state_version=guard.state_version,
                guard_decision_id=guard.guard_decision_id,
            )

    assert store.guard_decision(
        tenant_id=guard.tenant_id,
        action_id=guard.action_id,
        state_version=guard.state_version,
        guard_decision_id=guard.guard_decision_id,
    ) == guard
    assert store.reconciliation_decision(
        tenant_id=decision.tenant_id,
        action_id=decision.action_id,
        state_version=decision.state_version,
        attempt_id=decision.attempt_id,
    ) == decision

    same_path_connection = sqlite3.connect(database_path)
    try:
        with pytest.raises(ValueError, match="connection_transaction_required"):
            store.record_guard_decision_on_connection(same_path_connection, _guard())
    finally:
        same_path_connection.close()

    other_connection = sqlite3.connect(tmp_path / "other.sqlite3")
    try:
        with pytest.raises(ValueError, match="connection_store_mismatch"):
            store.record_guard_decision_on_connection(other_connection, _guard())
    finally:
        other_connection.close()


def test_sqlite_store_connection_owned_methods_roll_back_with_canonical_transaction(
    tmp_path,
):
    from yuvin.kernel.action_proposal_intake import SQLiteProposalIntakeStore
    from yuvin.kernel.consequence_passport_claim_records import (
        SQLiteConsequencePassportClaimStore,
    )

    database_path = tmp_path / "canonical-actions.sqlite3"
    proposal_store = SQLiteProposalIntakeStore(database_path)
    store = SQLiteConsequencePassportClaimStore(database_path)
    action_id = "action-rollback"
    guard = _guard(action_id=action_id)
    stripe = _source(source_id="stripe", action_id=action_id)
    crm = _source(source_id="crm", action_id=action_id)
    decision = _decision(
        observations=(stripe, crm),
        action_id=action_id,
    )

    with pytest.raises(RuntimeError, match="force_rollback"):
        with proposal_store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                "INSERT INTO action_intake_receipts_v1 ("
                "tenant_id, receipt_id, canonical_proposal_id, canonical_action_id, "
                "receipt_type, payload_json, created_at, schema_version"
                ") VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    "tenant-a",
                    "receipt-rollback",
                    "proposal-rollback",
                    action_id,
                    "test",
                    "{}",
                    "2026-08-03T00:00:00Z",
                    "test.v1",
                ),
            )
            store.record_guard_decision_on_connection(connection, guard)
            store.record_source_observation_on_connection(connection, stripe)
            store.record_source_observation_on_connection(connection, crm)
            store.record_reconciliation_decision_on_connection(connection, decision)
            raise RuntimeError("force_rollback")

    with sqlite3.connect(database_path) as connection:
        assert connection.execute(
            "SELECT 1 FROM action_intake_receipts_v1 WHERE receipt_id = ?",
            ("receipt-rollback",),
        ).fetchone() is None
    with pytest.raises(ValueError, match="guard_decision_missing"):
        store.guard_decision(
            tenant_id="tenant-a",
            action_id=action_id,
            state_version=1,
            guard_decision_id="guard-1",
        )
    with pytest.raises(ValueError, match="reconciliation_decision_missing"):
        store.reconciliation_decision(
            tenant_id="tenant-a",
            action_id=action_id,
            state_version=7,
            attempt_id="attempt-1",
        )
