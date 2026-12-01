import pytest


def test_action_lifecycle_v2_transition_matrix_is_exact():
    from yuvin.kernel.action_lifecycle import (
        ACTION_LIFECYCLE_V2_SCHEMA_VERSION,
        ALLOWED_ACTION_TRANSITIONS_V2,
        ActionState,
        action_state_is_success,
        action_state_is_terminal,
        allowed_action_transition_v2,
    )

    expected = {
        ActionState.PROPOSED: {
            ActionState.EVIDENCE_VERIFIED,
            ActionState.REJECTED,
            ActionState.CANCELLED,
        },
        ActionState.EVIDENCE_VERIFIED: {
            ActionState.PENDING_APPROVAL,
            ActionState.REJECTED,
            ActionState.CANCELLED,
        },
        ActionState.PENDING_APPROVAL: {
            ActionState.AUTHORIZED,
            ActionState.DENIED,
            ActionState.EXPIRED,
            ActionState.REVOKED,
            ActionState.CANCELLED,
        },
        ActionState.AUTHORIZED: {
            ActionState.RESERVED,
            ActionState.DUPLICATE_BLOCKED,
            ActionState.EXPIRED,
            ActionState.REVOKED,
        },
        ActionState.RESERVED: {
            ActionState.EXECUTING,
            ActionState.REVOKED,
        },
        ActionState.EXECUTING: {
            ActionState.READBACK_PENDING,
            ActionState.EXECUTION_FAILED,
        },
        ActionState.READBACK_PENDING: {
            ActionState.VERIFIED,
            ActionState.SETTLEMENT_PENDING,
            ActionState.COMPENSATION_REQUIRED,
        },
        ActionState.SETTLEMENT_PENDING: {
            ActionState.VERIFIED,
            ActionState.COMPENSATION_REQUIRED,
        },
        ActionState.COMPENSATION_REQUIRED: {
            ActionState.COMPENSATED,
            ActionState.COMPENSATION_FAILED,
        },
    }

    assert ACTION_LIFECYCLE_V2_SCHEMA_VERSION == "yuvin.action_lifecycle.v2"
    assert ALLOWED_ACTION_TRANSITIONS_V2 == {key: frozenset(value) for key, value in expected.items()}
    assert action_state_is_terminal(ActionState.CANCELLED) is True
    assert action_state_is_success(ActionState.CANCELLED) is False
    assert action_state_is_success(ActionState.COMPENSATED) is False

    all_states = set(ActionState)
    for from_state in all_states:
        for to_state in all_states:
            assert allowed_action_transition_v2(from_state, to_state) is (to_state in expected.get(from_state, set()))

    assert allowed_action_transition_v2(ActionState.AUTHORIZED, ActionState.DENIED) is False
    assert allowed_action_transition_v2(ActionState.RESERVED, ActionState.DUPLICATE_BLOCKED) is False
    assert allowed_action_transition_v2(ActionState.SETTLEMENT_PENDING, ActionState.COMPENSATION_FAILED) is False


def test_phase3_identity_and_principal_contracts_are_tenant_scoped_and_separate():
    from yuvin.kernel.action_lifecycle import (
        ACTION_LIFECYCLE_V2_SCHEMA_VERSION,
        ActionIdentity,
        ComponentPrincipalContext,
    )

    identity = ActionIdentity(
        tenant_id="tenant-1",
        action_id="action-1",
        process_id="process-1",
        proposal_id="proposal-1",
        action_type="send_customer_email",
        requested_by_principal_id="user:requester",
        scope_id="workspace-1",
        target_hash="target-hash",
        parameters_hash="parameters-hash",
        intent_fingerprint="intent-fingerprint",
    )
    command_principal = ComponentPrincipalContext(
        tenant_id="tenant-1",
        principal_id="kernel:authority",
        component_class="authority_kernel",
        allowed_transition_roles=("authority",),
    )

    assert identity.schema_version == ACTION_LIFECYCLE_V2_SCHEMA_VERSION
    assert identity.requested_by_principal_id == "user:requester"
    assert command_principal.principal_id == "kernel:authority"
    assert identity.requested_by_principal_id != command_principal.principal_id
    assert identity.to_dict()["action_relationship"] == "primary"

    with pytest.raises(ValueError, match="tenant_id is required"):
        ActionIdentity(
            tenant_id="",
            action_id="action-1",
            process_id="process-1",
            proposal_id="proposal-1",
            action_type="send_customer_email",
            requested_by_principal_id="user:requester",
            scope_id="workspace-1",
            target_hash="target-hash",
            parameters_hash="parameters-hash",
            intent_fingerprint="intent-fingerprint",
        )
    with pytest.raises(ValueError, match="allowed_transition_roles"):
        ComponentPrincipalContext(
            tenant_id="tenant-1",
            principal_id="kernel:authority",
            component_class="authority_kernel",
            allowed_transition_roles=(),
        )


def test_connector_attempt_state_machine_and_effect_semantics_are_frozen():
    from yuvin.kernel.action_lifecycle import (
        ALLOWED_CONNECTOR_ATTEMPT_TRANSITIONS,
        ConnectorAttemptStatus,
        allowed_connector_attempt_transition,
        connector_attempt_dispatch_was_ever_possible,
        connector_attempt_effect_may_have_occurred,
    )

    expected = {
        ConnectorAttemptStatus.PREPARED: {
            ConnectorAttemptStatus.DISPATCH_STARTED,
            ConnectorAttemptStatus.NO_DISPATCH_PROVEN,
        },
        ConnectorAttemptStatus.DISPATCH_STARTED: {
            ConnectorAttemptStatus.DISPATCH_ACKNOWLEDGED,
            ConnectorAttemptStatus.RESPONSE_OBSERVED,
            ConnectorAttemptStatus.READBACK_REQUIRED,
            ConnectorAttemptStatus.NO_DISPATCH_PROVEN,
            ConnectorAttemptStatus.NO_EFFECT_PROVEN,
        },
        ConnectorAttemptStatus.DISPATCH_ACKNOWLEDGED: {
            ConnectorAttemptStatus.RESPONSE_OBSERVED,
            ConnectorAttemptStatus.READBACK_REQUIRED,
            ConnectorAttemptStatus.NO_EFFECT_PROVEN,
        },
        ConnectorAttemptStatus.RESPONSE_OBSERVED: {
            ConnectorAttemptStatus.READBACK_REQUIRED,
            ConnectorAttemptStatus.NO_EFFECT_PROVEN,
        },
        ConnectorAttemptStatus.READBACK_REQUIRED: {
            ConnectorAttemptStatus.READBACK_RESOLVED,
        },
    }

    assert ALLOWED_CONNECTOR_ATTEMPT_TRANSITIONS == {key: frozenset(value) for key, value in expected.items()}
    assert connector_attempt_dispatch_was_ever_possible(ConnectorAttemptStatus.PREPARED) is False
    assert connector_attempt_effect_may_have_occurred(ConnectorAttemptStatus.PREPARED) is False
    assert connector_attempt_dispatch_was_ever_possible(ConnectorAttemptStatus.DISPATCH_STARTED) is True
    assert connector_attempt_effect_may_have_occurred(ConnectorAttemptStatus.DISPATCH_STARTED) is True
    assert connector_attempt_effect_may_have_occurred(ConnectorAttemptStatus.NO_DISPATCH_PROVEN) is False
    assert connector_attempt_effect_may_have_occurred(ConnectorAttemptStatus.NO_EFFECT_PROVEN) is False
    assert allowed_connector_attempt_transition(
        ConnectorAttemptStatus.PREPARED,
        ConnectorAttemptStatus.READBACK_REQUIRED,
    ) is False


def test_lifecycle_v2_requires_conjunctive_typed_artifacts_for_writer_edges():
    from yuvin.kernel.action_lifecycle import (
        ActionState,
        ArtifactKind,
        ArtifactRef,
        TransitionEvidence,
        validate_transition_evidence_v2,
    )

    def ref(kind, artifact_id, *, action_id="action-1", tenant_id="tenant-1"):
        return ArtifactRef(
            tenant_id=tenant_id,
            kind=kind,
            artifact_id=artifact_id,
            subject_action_id=action_id,
        )

    with pytest.raises(ValueError, match="policy_snapshot"):
        validate_transition_evidence_v2(
            ActionState.PENDING_APPROVAL,
            ActionState.AUTHORIZED,
            TransitionEvidence(refs=(ref(ArtifactKind.AUTHORITY_DECISION, "authority-1"),)),
            tenant_id="tenant-1",
            action_id="action-1",
        )

    validate_transition_evidence_v2(
        ActionState.PENDING_APPROVAL,
        ActionState.AUTHORIZED,
        TransitionEvidence(
            refs=(
                ref(ArtifactKind.AUTHORITY_DECISION, "authority-1"),
                ref(ArtifactKind.POLICY_SNAPSHOT, "policy-1"),
            )
        ),
        tenant_id="tenant-1",
        action_id="action-1",
    )

    with pytest.raises(ValueError, match="subject action"):
        validate_transition_evidence_v2(
            ActionState.READBACK_PENDING,
            ActionState.VERIFIED,
            TransitionEvidence(
                refs=(ref(ArtifactKind.READBACK_DECISION, "readback-1", action_id="other-action"),),
                operation_id="operation-action-1",
            ),
            tenant_id="tenant-1",
            action_id="action-1",
        )

    with pytest.raises(ValueError, match="source-bound identity"):
        validate_transition_evidence_v2(
            ActionState.READBACK_PENDING,
            ActionState.VERIFIED,
            TransitionEvidence(refs=(ref(ArtifactKind.READBACK_DECISION, "readback-1"),)),
            tenant_id="tenant-1",
            action_id="action-1",
        )

    validate_transition_evidence_v2(
        ActionState.READBACK_PENDING,
        ActionState.VERIFIED,
        TransitionEvidence(
            refs=(ref(ArtifactKind.READBACK_DECISION, "readback-1"),),
            operation_id="operation-action-1",
            observed_state_hash="state-hash",
        ),
        tenant_id="tenant-1",
        action_id="action-1",
    )
