import pytest


def test_action_lifecycle_transition_table_requires_readback_for_verified():
    from yuvin.kernel.action_lifecycle import (
        ActionState,
        InMemoryActionTransitionStore,
    )

    store = InMemoryActionTransitionStore()
    record = store.create_action(action_id="action-1", actor_principal_id="kernel:test")

    assert record.state == ActionState.PROPOSED
    assert record.state_version == 1

    with pytest.raises(ValueError, match="readback"):
        store.transition_action(
            action_id="action-1",
            expected_state=ActionState.PROPOSED,
            to_state=ActionState.VERIFIED,
            command_id="cmd-invalid",
            actor_principal_id="kernel:test",
            reason_code="executor_claimed_success",
            artifact_refs=("executor:accepted",),
        )

    for to_state, command_id, reason, artifacts in (
        (ActionState.EVIDENCE_VERIFIED, "cmd-evidence", "evidence_admitted", ("proof:1",)),
        (ActionState.PENDING_APPROVAL, "cmd-pending", "approval_required", ("proof:1",)),
        (ActionState.AUTHORIZED, "cmd-authorized", "approval_valid", ("approval:1",)),
        (ActionState.RESERVED, "cmd-reserved", "business_effect_reserved", ("effect-token:1", "semantic-lock:1")),
        (ActionState.EXECUTING, "cmd-executing", "connector_attempt_started", ("connector-attempt:1",)),
        (ActionState.READBACK_PENDING, "cmd-readback", "effect_possible_readback_required", ("connector-result:1",)),
        (ActionState.VERIFIED, "cmd-verified", "source_of_truth_readback_verified", ("readback:source:1",)),
    ):
        result = store.transition_action(
            action_id="action-1",
            expected_state=record.state,
            to_state=to_state,
            command_id=command_id,
            actor_principal_id="kernel:test",
            reason_code=reason,
            artifact_refs=artifacts,
        )
        record = result.record

    assert record.state == ActionState.VERIFIED
    assert record.state_version == 8
    assert record.terminal is True


def test_action_lifecycle_rejects_shortcuts_that_skip_mandatory_stages():
    from yuvin.kernel.action_lifecycle import (
        ActionState,
        InMemoryActionTransitionStore,
    )

    for from_state, to_state, artifact_refs in (
        (ActionState.PROPOSED, ActionState.PENDING_APPROVAL, ("proof:1",)),
        (ActionState.EVIDENCE_VERIFIED, ActionState.AUTHORIZED, ("approval:1",)),
        (ActionState.RESERVED, ActionState.READBACK_PENDING, ("connector-result:1",)),
        (ActionState.RESERVED, ActionState.EXECUTION_FAILED, ("connector-attempt:failed-before-start",)),
    ):
        store = InMemoryActionTransitionStore()
        record = store.create_action(action_id=f"shortcut-{from_state.value}", actor_principal_id="kernel:test")
        if from_state != ActionState.PROPOSED:
            for target, command_id, reason, artifacts in (
                (ActionState.EVIDENCE_VERIFIED, "cmd-evidence", "evidence_admitted", ("proof:1",)),
                (ActionState.PENDING_APPROVAL, "cmd-pending", "approval_required", ("approval-request:1",)),
                (ActionState.AUTHORIZED, "cmd-authorized", "approval_valid", ("approval:1",)),
                (ActionState.RESERVED, "cmd-reserved", "business_effect_reserved", ("effect-token:1", "semantic-lock:1")),
            ):
                if record.state == from_state:
                    break
                record = store.transition_action(
                    action_id=record.action_id,
                    expected_state=record.state,
                    to_state=target,
                    command_id=command_id,
                    actor_principal_id="kernel:test",
                    reason_code=reason,
                    artifact_refs=artifacts,
                ).record

        with pytest.raises(ValueError, match="illegal action transition"):
            store.transition_action(
                action_id=record.action_id,
                expected_state=record.state,
                to_state=to_state,
                command_id="cmd-shortcut",
                actor_principal_id="kernel:test",
                reason_code="shortcut_attempt",
                artifact_refs=artifact_refs,
            )


def test_action_lifecycle_command_id_is_idempotent_and_conflict_guarded():
    from yuvin.kernel.action_lifecycle import (
        ActionState,
        InMemoryActionTransitionStore,
    )

    store = InMemoryActionTransitionStore()
    store.create_action(action_id="action-2", actor_principal_id="kernel:test")

    first = store.transition_action(
        action_id="action-2",
        expected_state=ActionState.PROPOSED,
        to_state=ActionState.REJECTED,
        command_id="cmd-reject",
        actor_principal_id="kernel:test",
        reason_code="proposal_firewall_rejected",
        artifact_refs=("quarantine:1",),
    )
    replay = store.transition_action(
        action_id="action-2",
        expected_state=ActionState.PROPOSED,
        to_state=ActionState.REJECTED,
        command_id="cmd-reject",
        actor_principal_id="kernel:test",
        reason_code="proposal_firewall_rejected",
        artifact_refs=("quarantine:1",),
    )

    assert replay.idempotent_replay is True
    assert replay.record == first.record
    assert replay.transition == first.transition

    with pytest.raises(ValueError, match="conflicting command_id"):
        store.transition_action(
            action_id="action-2",
            expected_state=ActionState.PROPOSED,
            to_state=ActionState.DENIED,
            command_id="cmd-reject",
            actor_principal_id="kernel:test",
            reason_code="different_decision",
            artifact_refs=("approval:denied",),
        )
