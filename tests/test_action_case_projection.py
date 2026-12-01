def _target():
    return {"repo": "acme/widgets"}


def _parameters():
    return {"title": "Fix widget", "body": "Source-bound"}


def _identity(action_id="action-1", *, tenant_id="tenant-1"):
    from yuvin.kernel.action_lifecycle import ActionIdentity
    from yuvin.kernel.action_read_models import canonical_payload_hash

    return ActionIdentity(
        tenant_id=tenant_id,
        action_id=action_id,
        process_id="process-1",
        proposal_id=f"proposal-{action_id}",
        action_type="create_github_issue",
        requested_by_principal_id="user:requester",
        scope_id="workspace-1",
        target_hash=canonical_payload_hash(_target()),
        parameters_hash=canonical_payload_hash(_parameters()),
        intent_fingerprint=f"intent-{action_id}",
    )


def _record(state="PENDING_APPROVAL", *, action_id="action-1", version=3):
    from yuvin.kernel.action_transition_service import StoredActionRecord

    return StoredActionRecord(
        identity=_identity(action_id),
        state=state,
        state_version=version,
        created_at="2026-07-25T00:00:00Z",
        updated_at="2026-07-25T00:01:00Z",
    )


def test_action_case_projection_v1_uses_business_language_and_safe_command_descriptors():
    from yuvin.kernel.action_case_projection import project_action_case_v1
    from yuvin.kernel.action_read_models import ActionDescriptor, CanonicalActionView

    identity = _identity()
    view = CanonicalActionView(
        record=_record(),
        descriptor=ActionDescriptor(identity.tenant_id, identity.action_id, _target(), _parameters()),
        descriptor_status="hash_valid",
        available_commands=("approve", "deny", "request_proof"),
    )

    case = project_action_case_v1(view).to_dict()

    assert case["schema_version"] == "yuvin.action_case_projection.v1"
    assert case["case_id"] == "action-1"
    assert case["business_status"] == "needs_approval"
    assert case["headline"] == "create_github_issue for workspace-1 needs approval"
    assert case["safe_command_controls"][0] == {
        "command": "approve",
        "requires_expected_state": "PENDING_APPROVAL",
        "requires_expected_state_version": 3,
        "requires_descriptor_hash": view.descriptor.descriptor_hash,
        "idempotency_key_required": True,
        "mutates_canonical_state": True,
        "plain_reason": "Approve only if the evidence and requested outcome still match this exact action version.",
    }
    assert case["canonical"]["state_successful"] is False
    assert "legacy_action_compatibility" not in case


def test_intervention_case_v1_prioritizes_compensation_and_never_marks_it_successful():
    from yuvin.kernel.action_case_projection import project_intervention_case_v1
    from yuvin.kernel.action_read_models import CanonicalActionView

    view = CanonicalActionView(record=_record("COMPENSATION_REQUIRED", version=8), available_commands=("start_compensation",))

    intervention = project_intervention_case_v1(view).to_dict()

    assert intervention["schema_version"] == "yuvin.intervention_case.v1"
    assert intervention["intervention_type"] == "compensation"
    assert intervention["priority"] == "critical"
    assert intervention["next_safe_step"] == "Start compensation from the canonical command path."
    assert intervention["canonical"]["state"] == "COMPENSATION_REQUIRED"
    assert intervention["canonical"]["state_successful"] is False


def test_action_case_false_success_states_never_display_as_verified():
    from yuvin.kernel.action_case_projection import project_action_case_v1
    from yuvin.kernel.action_read_models import CanonicalActionView

    for state in ("DENIED", "READBACK_PENDING", "COMPENSATION_REQUIRED"):
        view = CanonicalActionView(record=_record(state, version=5))
        case = project_action_case_v1(view).to_dict()

        assert case["canonical"]["state"] == state
        assert case["canonical"]["state_successful"] is False
        assert case["outcome_check"]["verified"] is False
        assert case["outcome_check"]["status"] == "not_verified"
        assert case["business_status"] != "verified"


def test_action_case_view_rejects_noncanonical_state_source():
    from yuvin.kernel.action_read_models import CanonicalActionView
    import pytest

    with pytest.raises(ValueError, match="unknown action state source"):
        CanonicalActionView(
            record=_record("DENIED", version=6),
            state_source="noncanonical_projection",
        )
