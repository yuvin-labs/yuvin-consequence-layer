import pytest


def _identity(*, tenant_id="tenant-1", action_id="action-1", target_hash="target-hash"):
    from yuvin.kernel.action_lifecycle import ActionIdentity

    return ActionIdentity(
        tenant_id=tenant_id,
        action_id=action_id,
        process_id="process-1",
        proposal_id="proposal-1",
        action_type="send_customer_email",
        requested_by_principal_id="user:requester",
        scope_id="workspace-1",
        target_hash=target_hash,
        parameters_hash="parameters-hash",
        intent_fingerprint="intent-fingerprint",
    )


def _principal(role, *, tenant_id="tenant-1", principal_id="kernel:test", component_class="test_kernel"):
    from yuvin.kernel.action_lifecycle import ComponentPrincipalContext

    return ComponentPrincipalContext(
        tenant_id=tenant_id,
        principal_id=principal_id,
        component_class=component_class,
        allowed_transition_roles=(role,),
    )


def _artifact(kind, artifact_id, *, tenant_id="tenant-1", action_id="action-1", effect_id="effect-1"):
    from yuvin.kernel.action_lifecycle import ArtifactRef

    return ArtifactRef(
        tenant_id=tenant_id,
        kind=kind,
        artifact_id=artifact_id,
        subject_action_id=action_id,
        subject_effect_id=effect_id,
        source_system="system-of-record",
        content_sha256=f"sha256:{artifact_id}",
    )


def _evidence(*refs, operation_id=""):
    from yuvin.kernel.action_lifecycle import TransitionEvidence

    return TransitionEvidence(refs=tuple(refs), operation_id=operation_id)


def _create_command(identity=None, *, command_id="cmd-create", reason_code="proposal_admitted"):
    from yuvin.kernel.action_transition_service import CreateActionCommand

    return CreateActionCommand(
        identity=identity or _identity(),
        command_id=command_id,
        reason_code=reason_code,
        admitted_artifact_refs=(),
    )


def _transition_command(*, command_id="cmd-evidence", expected_version=1, reason_code="evidence_admitted"):
    from yuvin.kernel.action_lifecycle import ActionState, ArtifactKind
    from yuvin.kernel.action_transition_service import TransitionActionCommand

    return TransitionActionCommand(
        tenant_id="tenant-1",
        action_id="action-1",
        expected_state=ActionState.PROPOSED,
        expected_state_version=expected_version,
        to_state=ActionState.EVIDENCE_VERIFIED,
        command_id=command_id,
        reason_code=reason_code,
        evidence=_evidence(_artifact(ArtifactKind.EVIDENCE_DECISION, "evidence-1")),
    )


@pytest.fixture(params=("memory", "sqlite"))
def transition_service(request, tmp_path):
    from yuvin.kernel.action_lifecycle import ArtifactKind
    from yuvin.kernel.action_state_store import SQLiteActionStateStore
    from yuvin.kernel.action_transition_artifacts import InMemoryArtifactResolver
    from yuvin.kernel.action_transition_service import (
        CanonicalActionTransitionService,
        InMemoryActionStateStore,
    )

    store = (
        InMemoryActionStateStore()
        if request.param == "memory"
        else SQLiteActionStateStore(tmp_path / "actions.sqlite3")
    )
    resolver = InMemoryArtifactResolver(
        (
            _artifact(ArtifactKind.EVIDENCE_DECISION, "evidence-1"),
            _artifact(ArtifactKind.EVIDENCE_DECISION, "evidence-2"),
            _artifact(ArtifactKind.AUTHORITY_DECISION, "authority-1"),
            _artifact(ArtifactKind.POLICY_SNAPSHOT, "policy-1"),
            _artifact(ArtifactKind.PROPOSAL_QUARANTINE, "quarantine-1"),
        )
    )
    return CanonicalActionTransitionService(store=store, artifact_resolver=resolver)


def test_transition_service_creates_tenant_scoped_actions_idempotently(transition_service):
    from yuvin.kernel.action_lifecycle import ActionState

    command = _create_command()
    principal = _principal("create_action", principal_id="kernel:proposal")

    result = transition_service.create(command, principal=principal)
    replay = transition_service.create(command, principal=principal)

    assert result.record.identity == command.identity
    assert result.record.state == ActionState.PROPOSED
    assert result.record.state_version == 1
    assert result.event_id == replay.event_id
    assert result.receipt_id == replay.receipt_id
    assert replay.idempotent_replay is True
    assert transition_service.get_action("tenant-1", "action-1") == result.record

    drift = _create_command(
        _identity(target_hash="different-target"),
        command_id="cmd-create-drift",
    )
    with pytest.raises(ValueError, match="action identity mismatch"):
        transition_service.create(drift, principal=principal)


def test_transition_service_enforces_principal_edge_reason_evidence_and_idempotency(transition_service):
    from yuvin.kernel.action_lifecycle import ActionState, ArtifactKind
    from yuvin.kernel.action_transition_service import TransitionActionCommand

    transition_service.create(_create_command(), principal=_principal("create_action"))

    result = transition_service.transition(
        _transition_command(),
        principal=_principal("evidence_verifier", principal_id="kernel:evidence"),
    )
    replay = transition_service.transition(
        _transition_command(),
        principal=_principal("evidence_verifier", principal_id="kernel:evidence"),
    )

    assert result.record.state == ActionState.EVIDENCE_VERIFIED
    assert result.record.state_version == 2
    assert result.transition.expected_state_version == 1
    assert result.transition.state_version == 2
    assert result.transition.command_actor_principal_id == "kernel:evidence"
    assert replay.idempotent_replay is True
    assert replay.transition.transition_id == result.transition.transition_id

    with pytest.raises(ValueError, match="conflicting command_id"):
        transition_service.transition(
            TransitionActionCommand(
                tenant_id="tenant-1",
                action_id="action-1",
                expected_state=ActionState.PROPOSED,
                expected_state_version=1,
                to_state=ActionState.EVIDENCE_VERIFIED,
                command_id="cmd-evidence",
                reason_code="evidence_admitted",
                evidence=_evidence(_artifact(ArtifactKind.EVIDENCE_DECISION, "evidence-2")),
            ),
            principal=_principal("evidence_verifier", principal_id="kernel:evidence"),
        )


def test_transition_service_rejects_wrong_principal_reason_edge_and_stale_version(transition_service):
    from yuvin.kernel.action_lifecycle import ActionState, ArtifactKind, TransitionEvidence
    from yuvin.kernel.action_transition_service import TransitionActionCommand

    transition_service.create(_create_command(), principal=_principal("create_action"))

    with pytest.raises(ValueError, match="principal tenant"):
        transition_service.transition(
            _transition_command(command_id="cmd-tenant"),
            principal=_principal("evidence_verifier", tenant_id="tenant-2"),
        )

    with pytest.raises(ValueError, match="principal role"):
        transition_service.transition(
            _transition_command(command_id="cmd-role"),
            principal=_principal("authority"),
        )

    with pytest.raises(ValueError, match="reason_code"):
        transition_service.transition(
            _transition_command(command_id="cmd-reason", reason_code="authorized_with_readback_required"),
            principal=_principal("evidence_verifier"),
        )

    with pytest.raises(ValueError, match="illegal action transition"):
        transition_service.transition(
            TransitionActionCommand(
                tenant_id="tenant-1",
                action_id="action-1",
                expected_state=ActionState.PROPOSED,
                expected_state_version=1,
                to_state=ActionState.PENDING_APPROVAL,
                command_id="cmd-shortcut",
                reason_code="approval_required",
                evidence=TransitionEvidence(
                    refs=(
                        _artifact(ArtifactKind.APPROVAL_REQUEST, "approval-request-1"),
                        _artifact(ArtifactKind.EVIDENCE_DECISION, "evidence-1"),
                    )
                ),
            ),
            principal=_principal("action_kernel"),
        )

    result = transition_service.transition(
        _transition_command(command_id="cmd-ok"),
        principal=_principal("evidence_verifier"),
    )
    assert result.record.state_version == 2

    with pytest.raises(ValueError, match="stale action state_version"):
        transition_service.transition(
            TransitionActionCommand(
                tenant_id="tenant-1",
                action_id="action-1",
                expected_state=ActionState.EVIDENCE_VERIFIED,
                expected_state_version=1,
                to_state=ActionState.REJECTED,
                command_id="cmd-stale-version",
                reason_code="proposal_firewall_rejected",
                evidence=_evidence(_artifact(ArtifactKind.PROPOSAL_QUARANTINE, "quarantine-1")),
            ),
            principal=_principal("proposal_firewall"),
        )


def test_transition_service_fingerprints_match_across_memory_and_sqlite(tmp_path):
    from yuvin.kernel.action_lifecycle import ArtifactKind
    from yuvin.kernel.action_state_store import SQLiteActionStateStore
    from yuvin.kernel.action_transition_artifacts import InMemoryArtifactResolver
    from yuvin.kernel.action_transition_service import (
        CanonicalActionTransitionService,
        InMemoryActionStateStore,
    )

    resolver = InMemoryArtifactResolver((_artifact(ArtifactKind.EVIDENCE_DECISION, "evidence-1"),))
    memory = CanonicalActionTransitionService(
        store=InMemoryActionStateStore(),
        artifact_resolver=resolver,
    )
    sqlite = CanonicalActionTransitionService(
        store=SQLiteActionStateStore(tmp_path / "actions.sqlite3"),
        artifact_resolver=resolver,
    )

    for service in (memory, sqlite):
        service.create(_create_command(), principal=_principal("create_action"))

    memory_result = memory.transition(
        _transition_command(command_id="cmd-shared"),
        principal=_principal("evidence_verifier"),
    )
    sqlite_result = sqlite.transition(
        _transition_command(command_id="cmd-shared"),
        principal=_principal("evidence_verifier"),
    )

    assert sqlite_result.transition.transition_id == memory_result.transition.transition_id
    assert sqlite_result.event_id == memory_result.event_id
    assert sqlite_result.receipt_id == memory_result.receipt_id
