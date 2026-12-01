from __future__ import annotations

import pytest


def test_kernel_stable_identity_preserves_existing_receipt_ids():
    from yuvin.kernel.stable_identity import stable_id

    assert stable_id("action", {"b": 2, "a": ["x", 1]}) == (
        "action_6d909e207bba7d71"
    )


def test_kernel_lifecycle_requires_every_stage_and_source_readback():
    from yuvin.kernel.action_lifecycle import (
        ActionState,
        InMemoryActionTransitionStore,
        SUCCESSFUL_TERMINAL_ACTION_STATES,
        action_state_is_success,
    )

    assert SUCCESSFUL_TERMINAL_ACTION_STATES == frozenset({ActionState.VERIFIED})
    assert action_state_is_success(ActionState.VERIFIED) is True
    assert action_state_is_success(ActionState.COMPENSATED) is False

    store = InMemoryActionTransitionStore()
    record = store.create_action(
        action_id="kernel-lifecycle-1",
        actor_principal_id="kernel:test",
    )
    transitions = (
        (ActionState.EVIDENCE_VERIFIED, "evidence", ("proof:1",)),
        (ActionState.PENDING_APPROVAL, "approval_required", ("proof:1",)),
        (ActionState.AUTHORIZED, "approval_valid", ("approval:1",)),
        (
            ActionState.RESERVED,
            "effect_reserved",
            ("effect-token:1", "semantic-lock:1"),
        ),
        (ActionState.EXECUTING, "attempt_started", ("connector-attempt:1",)),
        (
            ActionState.READBACK_PENDING,
            "readback_required",
            ("connector-result:1",),
        ),
        (ActionState.VERIFIED, "source_readback_verified", ("readback:source:1",)),
    )
    for index, (target, reason, artifacts) in enumerate(transitions, start=1):
        record = store.transition_action(
            action_id=record.action_id,
            expected_state=record.state,
            to_state=target,
            command_id=f"kernel-command-{index}",
            actor_principal_id="kernel:test",
            reason_code=reason,
            artifact_refs=artifacts,
        ).record

    assert record.state == ActionState.VERIFIED
    assert record.terminal is True


def test_kernel_lifecycle_rejects_shortcut_and_conflicting_replay():
    from yuvin.kernel.action_lifecycle import (
        ActionState,
        InMemoryActionTransitionStore,
    )

    store = InMemoryActionTransitionStore()
    record = store.create_action(
        action_id="kernel-lifecycle-2",
        actor_principal_id="kernel:test",
    )
    with pytest.raises(ValueError, match="illegal action transition"):
        store.transition_action(
            action_id=record.action_id,
            expected_state=ActionState.PROPOSED,
            to_state=ActionState.AUTHORIZED,
            command_id="kernel-shortcut",
            actor_principal_id="kernel:test",
            reason_code="shortcut_attempt",
            artifact_refs=("approval:1",),
        )

    first = store.transition_action(
        action_id=record.action_id,
        expected_state=ActionState.PROPOSED,
        to_state=ActionState.REJECTED,
        command_id="kernel-reject",
        actor_principal_id="kernel:test",
        reason_code="proposal_rejected",
        artifact_refs=("quarantine:1",),
    )
    replay = store.transition_action(
        action_id=record.action_id,
        expected_state=ActionState.PROPOSED,
        to_state=ActionState.REJECTED,
        command_id="kernel-reject",
        actor_principal_id="kernel:test",
        reason_code="proposal_rejected",
        artifact_refs=("quarantine:1",),
    )
    assert replay.idempotent_replay is True
    assert replay.record == first.record

    with pytest.raises(ValueError, match="conflicting command_id"):
        store.transition_action(
            action_id=record.action_id,
            expected_state=ActionState.PROPOSED,
            to_state=ActionState.DENIED,
            command_id="kernel-reject",
            actor_principal_id="kernel:test",
            reason_code="different_decision",
            artifact_refs=("approval:denied",),
        )
