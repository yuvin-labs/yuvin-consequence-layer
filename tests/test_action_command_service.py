import pytest


def _target():
    return {"repo": "acme/widgets"}


def _parameters():
    return {"title": "Fix widget", "body": "Source-bound"}


def _identity(action_id="action-1"):
    from yuvin.kernel.action_lifecycle import ActionIdentity
    from yuvin.kernel.action_read_models import canonical_payload_hash

    return ActionIdentity(
        tenant_id="tenant-1",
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


def _component(role):
    from yuvin.kernel.action_lifecycle import ComponentPrincipalContext

    return ComponentPrincipalContext(
        tenant_id="tenant-1",
        principal_id=f"kernel:{role}",
        component_class="test",
        allowed_transition_roles=(role,),
    )


def _artifact(kind, artifact_id, action_id="action-1"):
    from yuvin.kernel.action_lifecycle import ArtifactRef

    return ArtifactRef(
        tenant_id="tenant-1",
        kind=kind,
        artifact_id=artifact_id,
        subject_action_id=action_id,
        content_sha256=f"sha256:{artifact_id}",
    )


def _evidence(*refs):
    from yuvin.kernel.action_lifecycle import TransitionEvidence

    return TransitionEvidence(refs=tuple(refs))


def _pending_action(action_id="action-1"):
    from yuvin.kernel.action_lifecycle import ActionState, ArtifactKind
    from yuvin.kernel.action_transition_artifacts import InMemoryArtifactResolver
    from yuvin.kernel.action_transition_service import (
        CanonicalActionTransitionService,
        CreateActionCommand,
        InMemoryActionStateStore,
        TransitionActionCommand,
    )

    store = InMemoryActionStateStore()
    resolver = InMemoryArtifactResolver()
    service = CanonicalActionTransitionService(store=store, artifact_resolver=resolver)
    identity = _identity(action_id)
    service.create(
        CreateActionCommand(identity=identity, command_id=f"cmd-create:{action_id}", reason_code="proposal_admitted"),
        principal=_component("create_action"),
    )
    evidence = _artifact(ArtifactKind.EVIDENCE_DECISION, f"evidence:{action_id}", action_id)
    approval = _artifact(ArtifactKind.APPROVAL_REQUEST, f"approval-request:{action_id}", action_id)
    resolver.add(evidence)
    resolver.add(approval)
    service.transition(
        TransitionActionCommand(
            tenant_id="tenant-1",
            action_id=action_id,
            expected_state=ActionState.PROPOSED,
            expected_state_version=1,
            to_state=ActionState.EVIDENCE_VERIFIED,
            command_id=f"cmd-evidence:{action_id}",
            reason_code="evidence_admitted",
            evidence=_evidence(evidence),
        ),
        principal=_component("evidence_verifier"),
    )
    service.transition(
        TransitionActionCommand(
            tenant_id="tenant-1",
            action_id=action_id,
            expected_state=ActionState.EVIDENCE_VERIFIED,
            expected_state_version=2,
            to_state=ActionState.PENDING_APPROVAL,
            command_id=f"cmd-pending:{action_id}",
            reason_code="approval_required",
            evidence=_evidence(evidence, approval),
        ),
        principal=_component("action_kernel"),
    )
    return service, resolver, identity


def _actor(*roles):
    from yuvin.kernel.action_command_contracts import TrustedActionPrincipal

    return TrustedActionPrincipal(
        tenant_id="tenant-1",
        principal_id="operator:1",
        roles=roles or ("operator_command",),
    )


def _command(command, *, actor=None, command_id="cmd-operator", action_id="action-1"):
    from yuvin.kernel.action_command_contracts import ActionCommandRequest

    return ActionCommandRequest(
        action_id=action_id,
        command=command,
        expected_state="PENDING_APPROVAL",
        expected_state_version=3,
        command_id=command_id,
        actor=actor or _actor("authority", "operator_command"),
        note="operator note",
    )


def test_admit_evidence_command_delegates_to_trusted_admission_service_and_replays():
    from types import SimpleNamespace

    from yuvin.kernel.action_command_contracts import (
        ActionCommandRequest,
        TrustedActionPrincipal,
    )
    from yuvin.kernel.action_command_service import ActionCommandService
    from yuvin.kernel.action_lifecycle import ActionState, ArtifactKind
    from yuvin.kernel.action_transition_artifacts import (
        InMemoryArtifactResolver,
    )
    from yuvin.kernel.action_transition_service import (
        CanonicalActionTransitionService,
        CreateActionCommand,
        InMemoryActionStateStore,
        TransitionActionCommand,
    )

    resolver = InMemoryArtifactResolver()
    transition = CanonicalActionTransitionService(
        store=InMemoryActionStateStore(),
        artifact_resolver=resolver,
    )
    identity = _identity()
    transition.create(
        CreateActionCommand(
            identity=identity,
            command_id="cmd-create",
            reason_code="proposal_admitted",
        ),
        principal=_component("create_action"),
    )

    class TrustedEvidenceAdmission:
        calls = 0

        def admit_evidence(self, action_id, *, principal, evidence_handles):
            self.calls += 1
            assert action_id == identity.action_id
            assert principal.roles == ("evidence_verifier",)
            assert evidence_handles == ("trusted-evidence:1",)
            artifact = _artifact(
                ArtifactKind.EVIDENCE_DECISION,
                "evidence:operator-admitted",
            )
            resolver.add(artifact)
            result = transition.transition(
                TransitionActionCommand(
                    tenant_id=identity.tenant_id,
                    action_id=identity.action_id,
                    expected_state=ActionState.PROPOSED,
                    expected_state_version=1,
                    to_state=ActionState.EVIDENCE_VERIFIED,
                    command_id="trusted-evidence-transition",
                    reason_code="evidence_admitted",
                    evidence=_evidence(artifact),
                ),
                principal=_component("evidence_verifier"),
            )
            return SimpleNamespace(
                canonical_state=result.record.state.value,
                evidence_status="admitted",
                intake_receipt_id="evidence-admission:1",
            )

    admission = TrustedEvidenceAdmission()
    service = ActionCommandService(
        transition_service=transition,
        artifact_resolver=resolver,
        evidence_admission_service=admission,
    )
    command = ActionCommandRequest(
        action_id=identity.action_id,
        command="admit_evidence",
        expected_state="PROPOSED",
        expected_state_version=1,
        command_id="cmd-admit-evidence",
        actor=TrustedActionPrincipal(
            tenant_id=identity.tenant_id,
            principal_id="operator:evidence",
            roles=("evidence_verifier",),
        ),
        evidence_refs=("trusted-evidence:1",),
    )

    first = service.handle(command)
    replay = service.handle(command)

    assert first.status == "evidence_admitted"
    assert first.view.record.state is ActionState.EVIDENCE_VERIFIED
    assert first.view.record.state_version == 2
    assert first.receipt_ids
    assert replay.idempotent_replay is True
    assert admission.calls == 1


def test_admit_evidence_requires_evidence_verifier_role_and_handles():
    from yuvin.kernel.action_command_contracts import (
        ActionCommandRequest,
        TrustedActionPrincipal,
    )
    from yuvin.kernel.action_command_service import (
        ActionCommandError,
        ActionCommandService,
    )
    from yuvin.kernel.action_transition_service import (
        CanonicalActionTransitionService,
        CreateActionCommand,
        InMemoryActionStateStore,
    )

    transition = CanonicalActionTransitionService(store=InMemoryActionStateStore())
    transition.create(
        CreateActionCommand(
            identity=_identity(),
            command_id="cmd-create",
            reason_code="proposal_admitted",
        ),
        principal=_component("create_action"),
    )
    service = ActionCommandService(
        transition_service=transition,
        evidence_admission_service=object(),
    )

    def request(*, roles, evidence_refs):
        return ActionCommandRequest(
            action_id="action-1",
            command="admit_evidence",
            expected_state="PROPOSED",
            expected_state_version=1,
            command_id="cmd-admit-" + "-".join(roles),
            actor=TrustedActionPrincipal(
                tenant_id="tenant-1",
                principal_id="operator:1",
                roles=roles,
            ),
            evidence_refs=evidence_refs,
        )

    with pytest.raises(ActionCommandError, match="trusted evidence verifier"):
        service.handle(
            request(roles=("operator_command",), evidence_refs=("trusted:1",))
        )
    with pytest.raises(ActionCommandError, match="trusted evidence handle"):
        service.handle(
            request(roles=("evidence_verifier",), evidence_refs=())
        )


def test_command_service_authorizes_pending_action_through_transition_service():
    from yuvin.kernel.action_command_service import ActionCommandService
    from yuvin.kernel.action_command_journal import InMemoryActionCommandJournal
    from yuvin.kernel.action_descriptor_store import InMemoryActionDescriptorStore

    transition_service, resolver, identity = _pending_action()
    descriptors = InMemoryActionDescriptorStore()
    descriptors.bind_descriptor(identity, target=_target(), parameters=_parameters())
    service = ActionCommandService(
        transition_service=transition_service,
        descriptor_store=descriptors,
        artifact_resolver=resolver,
    )

    result = service.handle(_command("approve"))
    replay = service.handle(_command("approve"))

    assert result.view.record.state.value == "AUTHORIZED"
    assert result.transition is not None
    assert result.transition.transition.reason_code == "authorized_with_readback_required"
    assert replay.idempotent_replay is True
    assert transition_service.get_action("tenant-1", "action-1").state.value == "AUTHORIZED"

    recovered = ActionCommandService(
        transition_service=transition_service,
        descriptor_store=descriptors,
        artifact_resolver=resolver,
        command_journal=InMemoryActionCommandJournal(),
    ).handle(_command("approve"))

    assert recovered.idempotent_replay is True
    assert recovered.status == "approve_accepted"
    assert recovered.receipt_ids == result.receipt_ids


def test_unjournaled_recovery_does_not_match_command_id_from_other_action():
    from yuvin.kernel.action_command_service import ActionCommandError, ActionCommandService
    from yuvin.kernel.action_command_journal import InMemoryActionCommandJournal
    from yuvin.kernel.action_descriptor_store import InMemoryActionDescriptorStore
    from yuvin.kernel.action_lifecycle import ActionState, ArtifactKind
    from yuvin.kernel.action_transition_service import CreateActionCommand, TransitionActionCommand

    transition_service, resolver, identity = _pending_action()
    identity_2 = _identity("action-2")
    transition_service.create(
        CreateActionCommand(identity=identity_2, command_id="cmd-create:action-2", reason_code="proposal_admitted"),
        principal=_component("create_action"),
    )
    evidence = _artifact(ArtifactKind.EVIDENCE_DECISION, "evidence:action-2", "action-2")
    approval = _artifact(ArtifactKind.APPROVAL_REQUEST, "approval-request:action-2", "action-2")
    resolver.add(evidence)
    resolver.add(approval)
    transition_service.transition(
        TransitionActionCommand(
            tenant_id="tenant-1",
            action_id="action-2",
            expected_state=ActionState.PROPOSED,
            expected_state_version=1,
            to_state=ActionState.EVIDENCE_VERIFIED,
            command_id="cmd-evidence:action-2",
            reason_code="evidence_admitted",
            evidence=_evidence(evidence),
        ),
        principal=_component("evidence_verifier"),
    )
    transition_service.transition(
        TransitionActionCommand(
            tenant_id="tenant-1",
            action_id="action-2",
            expected_state=ActionState.EVIDENCE_VERIFIED,
            expected_state_version=2,
            to_state=ActionState.PENDING_APPROVAL,
            command_id="cmd-pending:action-2",
            reason_code="approval_required",
            evidence=_evidence(evidence, approval),
        ),
        principal=_component("action_kernel"),
    )
    descriptors = InMemoryActionDescriptorStore()
    descriptors.bind_descriptor(identity, target=_target(), parameters=_parameters())
    descriptors.bind_descriptor(identity_2, target=_target(), parameters=_parameters())
    service = ActionCommandService(
        transition_service=transition_service,
        descriptor_store=descriptors,
        artifact_resolver=resolver,
    )

    service.handle(_command("approve", command_id="cmd-operator"))
    service.handle(_command("approve", command_id="cmd-action2-approved", action_id="action-2"))

    recovery_probe = ActionCommandService(
        transition_service=transition_service,
        descriptor_store=descriptors,
        artifact_resolver=resolver,
        command_journal=InMemoryActionCommandJournal(),
    )
    with pytest.raises(ActionCommandError, match="stale action state"):
        recovery_probe.handle(_command("approve", command_id="cmd-operator", action_id="action-2"))


def test_command_service_blocks_approval_without_authority_descriptor_or_closed_hold():
    from yuvin.kernel.action_command_service import ActionCommandError, ActionCommandService
    from yuvin.kernel.action_descriptor_store import InMemoryActionDescriptorStore
    from yuvin.kernel.action_proof_holds import InMemoryProofHoldStore

    transition_service, resolver, identity = _pending_action()
    service = ActionCommandService(transition_service=transition_service, artifact_resolver=resolver)
    with pytest.raises(ActionCommandError, match="approval requires trusted authority role"):
        service.handle(_command("approve", actor=_actor("operator_command"), command_id="cmd-no-authority"))
    with pytest.raises(ActionCommandError, match="action descriptor is missing"):
        service.handle(_command("approve", command_id="cmd-no-descriptor"))

    descriptors = InMemoryActionDescriptorStore()
    descriptors.bind_descriptor(identity, target=_target(), parameters=_parameters())
    holds = InMemoryProofHoldStore()
    holds.open_hold(
        tenant_id="tenant-1",
        action_id="action-1",
        state_version=3,
        command_id="cmd-proof",
        actor_principal_id="operator:1",
    )
    blocked = ActionCommandService(
        transition_service=transition_service,
        descriptor_store=descriptors,
        proof_hold_store=holds,
        artifact_resolver=resolver,
    )
    with pytest.raises(ActionCommandError, match="proof hold is open"):
        blocked.handle(_command("approve", command_id="cmd-hold-open"))


def test_request_more_proof_leaves_canonical_state_pending():
    from yuvin.kernel.action_command_service import ActionCommandService
    from yuvin.kernel.action_proof_holds import InMemoryProofHoldStore

    transition_service, resolver, _identity = _pending_action()
    holds = InMemoryProofHoldStore()
    service = ActionCommandService(
        transition_service=transition_service,
        proof_hold_store=holds,
        artifact_resolver=resolver,
    )

    result = service.handle(_command("request_proof", actor=_actor("operator_command"), command_id="cmd-proof"))

    assert result.status == "proof_hold_opened"
    assert result.view.record.state.value == "PENDING_APPROVAL"
    assert holds.open_hold_for_action("tenant-1", "action-1") is not None


def test_deny_and_cancel_use_legal_canonical_transitions():
    from yuvin.kernel.action_command_service import ActionCommandService

    transition_service, resolver, _identity = _pending_action()
    service = ActionCommandService(transition_service=transition_service, artifact_resolver=resolver)

    result = service.handle(_command("deny", actor=_actor("operator_command"), command_id="cmd-deny"))

    assert result.view.record.state.value == "DENIED"
    assert result.transition.transition.reason_code == "approval_denied"


def test_retry_readback_and_compensation_create_durable_owner_work_requests():
    from yuvin.kernel.action_command_contracts import ActionCommandRequest
    from yuvin.kernel.action_command_service import ActionCommandService
    from yuvin.kernel.action_command_work import (
        CompensationCommandOwner,
        InMemoryActionCommandWorkQueue,
        ReadbackCommandOwner,
    )
    from yuvin.kernel.action_transition_service import StoredActionRecord

    class FakeTransitionService:
        def __init__(self, state):
            self.record = StoredActionRecord(identity=_identity(), state=state, state_version=6)

        def get_action(self, tenant_id, action_id):
            return self.record

    queue = InMemoryActionCommandWorkQueue()
    readback_service = ActionCommandService(
        transition_service=FakeTransitionService("READBACK_PENDING"),
        readback_owner=ReadbackCommandOwner(queue),
        compensation_owner=CompensationCommandOwner(queue),
    )
    readback = readback_service.handle(
        ActionCommandRequest(
            action_id="action-1",
            command="retry_readback",
            expected_state="READBACK_PENDING",
            expected_state_version=6,
            command_id="cmd-readback",
            actor=_actor("operator_command"),
        )
    )

    compensation_service = ActionCommandService(
        transition_service=FakeTransitionService("COMPENSATION_REQUIRED"),
        readback_owner=ReadbackCommandOwner(queue),
        compensation_owner=CompensationCommandOwner(queue),
    )
    compensation = compensation_service.handle(
        ActionCommandRequest(
            action_id="action-1",
            command="start_compensation",
            expected_state="COMPENSATION_REQUIRED",
            expected_state_version=6,
            command_id="cmd-compensation",
            actor=_actor("operator_command"),
        )
    )

    work = [item.to_dict() for item in queue.list_for_action("tenant-1", "action-1")]
    assert readback.work_request.owner_service == "readback_kernel"
    assert readback.work_request.status == "owner_invoked"
    assert readback.idempotent_replay is False
    assert readback.work_request.owner_result["owner_invoked"] is True
    assert compensation.work_request.owner_service == "compensation_kernel"
    assert compensation.work_request.status == "owner_invoked"
    assert compensation.idempotent_replay is False
    assert compensation.work_request.owner_result["owner_invoked"] is True
    assert {item["work_type"] for item in work} == {"readback_retry", "compensation_start"}
    assert readback.receipt_ids == (readback.work_request.work_id, readback.work_request.owner_receipt_id)
    assert compensation.receipt_ids == (compensation.work_request.work_id, compensation.work_request.owner_receipt_id)

    recovered = ActionCommandService(
        transition_service=FakeTransitionService("VERIFIED"),
        readback_owner=ReadbackCommandOwner(queue),
        compensation_owner=CompensationCommandOwner(queue),
    ).handle(
        ActionCommandRequest(
            action_id="action-1",
            command="retry_readback",
            expected_state="READBACK_PENDING",
            expected_state_version=6,
            command_id="cmd-readback",
            actor=_actor("operator_command"),
        )
    )

    assert recovered.idempotent_replay is True
    assert recovered.work_request.work_id == readback.work_request.work_id
