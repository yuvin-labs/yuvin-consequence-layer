import pytest


def test_canonical_action_state_view_only_marks_verified_successful():
    from yuvin.kernel.action_lifecycle import ActionState
    from yuvin.kernel.action_read_models import CanonicalActionStateView

    states = {state: CanonicalActionStateView(state).to_dict() for state in ActionState}

    assert states[ActionState.VERIFIED]["successful"] is True
    assert states[ActionState.VERIFIED]["tone"] == "success"
    assert states[ActionState.AUTHORIZED]["successful"] is False
    assert states[ActionState.AUTHORIZED]["tone"] == "info"
    assert states[ActionState.COMPENSATED]["successful"] is False
    assert states[ActionState.DUPLICATE_BLOCKED]["successful"] is False


def test_canonical_state_view_rejects_unknown_state():
    from yuvin.kernel.action_read_models import CanonicalActionStateView

    with pytest.raises(ValueError, match="unknown action state"):
        CanonicalActionStateView("completed")


def test_action_descriptor_binds_exact_hashes_to_identity():
    from yuvin.kernel.action_lifecycle import ActionIdentity
    from yuvin.kernel.action_read_models import ActionDescriptor, canonical_payload_hash

    target = {"repo": "acme/widgets"}
    parameters = {"title": "Fix widget", "body": "Source-bound"}
    identity = ActionIdentity(
        tenant_id="tenant-1",
        action_id="action-1",
        process_id="process-1",
        proposal_id="proposal-1",
        action_type="create_github_issue",
        requested_by_principal_id="user:requester",
        scope_id="workspace-1",
        target_hash=canonical_payload_hash(target),
        parameters_hash=canonical_payload_hash(parameters),
        intent_fingerprint="intent-1",
    )

    descriptor = ActionDescriptor(
        tenant_id="tenant-1",
        action_id="action-1",
        target=target,
        parameters=parameters,
    )

    assert descriptor.matches_identity(identity) is True
    assert descriptor.to_dict()["target"] == target
    assert descriptor.to_dict(include_exact=False).get("target") is None

