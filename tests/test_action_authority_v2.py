from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _now() -> datetime:
    return datetime(2026, 7, 28, 10, 0, tzinfo=timezone.utc)


def _context():
    from yuvin.kernel.action_authority_contracts import GovernanceContextSnapshotV2

    return GovernanceContextSnapshotV2.issue(
        tenant_id="tenant-1",
        environment="sandbox",
        workflow_id="refund-workflow",
        workflow_revision_id="workflow-rev-1",
        action_id="action-1",
        proposal_id="proposal-1",
        action_type="issue_refund",
        effect_id="refund:charge-1:500:usd",
        operation_id="refund.create",
        target_hash="sha256:" + "1" * 64,
        parameters_hash="sha256:" + "2" * 64,
        connector_id="stripe",
        connector_release_id="stripe-v3",
        connector_contract_hash="sha256:" + "3" * 64,
        connection_binding_hash="sha256:" + "4" * 64,
        requester_principal_id="user:maker",
        identity_facts_hash="sha256:" + "5" * 64,
        evidence_digest="sha256:" + "6" * 64,
        external_authority_domain_id="stripe:sha256:account",
        connector_qualification_hash="sha256:" + "b" * 64,
        consequence_profile_hash="sha256:" + "c" * 64,
        required_qualification_tier="external_sandbox",
        connector_implementation_hash="sha256:" + "d" * 64,
        state_version=3,
        captured_at=_iso(_now()),
    )


def _policy(context):
    from yuvin.kernel.action_authority_contracts import PolicyDecisionReceiptV2

    return PolicyDecisionReceiptV2.issue(
        context=context,
        policy_id="refund-policy",
        policy_revision_id="policy-rev-1",
        policy_hash="sha256:" + "7" * 64,
        evaluator_build_hash="sha256:" + "8" * 64,
        ruleset_hash="sha256:" + "9" * 64,
        decision="require_approval",
        matched_rule_ids=("refund-under-limit",),
        reason_codes=("approval_required",),
        approval_route_id="refund-route",
        evaluated_at=_iso(_now()),
        max_authorization_lifetime_seconds=300,
        issuer_key_id="authority-key-1",
    )


def _attestation(context, policy, *, principal_id: str, roles=("refund_approver",), issued_offset=0):
    from yuvin.kernel.action_authority_contracts import ApprovalAttestationV2

    issued = _now() + timedelta(seconds=issued_offset)
    return ApprovalAttestationV2.issue_trusted(
        context=context,
        policy_decision=policy,
        route_id="refund-route",
        route_revision_id="route-rev-1",
        route_hash="sha256:" + "a" * 64,
        step_id="maker-checker",
        principal_id=principal_id,
        eligible_roles=roles,
        decision="approve",
        identity_session_hash="sha256:" + "b" * 64,
        identity_jti_hash="sha256:" + "c" * 64,
        acr="urn:yuvin:mfa",
        amr=("pwd", "otp"),
        auth_time=_iso(issued - timedelta(seconds=10)),
        issued_at=_iso(issued),
        expires_at=_iso(issued + timedelta(minutes=5)),
        issuer_key_id="authority-key-1",
        signature="sha256:" + "d" * 64,
    )


def test_authority_contract_hashes_are_recomputed_and_exactly_bound():
    from yuvin.kernel.action_authority_contracts import (
        GovernanceContextSnapshotV2,
        PolicyDecisionReceiptV2,
    )

    context = _context()
    policy = _policy(context)
    attestation = _attestation(context, policy, principal_id="user:checker")

    assert context.snapshot_hash.startswith("sha256:")
    assert policy.governance_snapshot_hash == context.snapshot_hash
    assert attestation.action_id == context.action_id
    assert attestation.policy_decision_hash == policy.decision_hash

    legacy_policy_payload = policy.to_dict()
    legacy_policy_payload.pop("mandate_requirements")
    legacy_policy_payload.pop("exposure_requirements")
    assert PolicyDecisionReceiptV2(**legacy_policy_payload).decision_hash == policy.decision_hash

    payload = context.to_dict()
    payload["action_id"] = "action-other"
    with pytest.raises(ValueError, match="snapshot_hash"):
        GovernanceContextSnapshotV2.from_mapping(payload)


def test_trusted_attestation_rejects_future_time_and_requester_self_approval():
    from yuvin.kernel.action_authority_closure import (
        ApprovalRouteStepV2,
        CanonicalAuthorityClosureService,
    )
    from yuvin.kernel.action_authority_store import SQLiteActionAuthorityStore

    context = _context()
    policy = _policy(context)
    store = SQLiteActionAuthorityStore(":memory:")
    service = CanonicalAuthorityClosureService(store=store, clock=_now)
    store.put_governance_snapshot(context)
    store.put_policy_decision(policy)

    with pytest.raises(ValueError, match="future"):
        service.record_attestation(_attestation(context, policy, principal_id="user:checker", issued_offset=60))

    service.configure_route(
        tenant_id=context.tenant_id,
        action_id=context.action_id,
        route_id="refund-route",
        route_revision_id="route-rev-1",
        route_hash="sha256:" + "a" * 64,
        steps=(
            ApprovalRouteStepV2(
                step_id="maker-checker",
                required_roles=("refund_approver",),
                quorum=1,
                self_approval_allowed=False,
                expires_in_seconds=300,
            ),
        ),
    )
    with pytest.raises(ValueError, match="self_approval"):
        service.record_attestation(_attestation(context, policy, principal_id="user:maker"))


def test_duplicate_principal_cannot_satisfy_quorum_and_final_vote_issues_one_lease(tmp_path):
    from yuvin.kernel.action_authority_closure import (
        ApprovalRouteStepV2,
        CanonicalAuthorityClosureService,
    )
    from yuvin.kernel.action_authority_store import SQLiteActionAuthorityStore

    context = _context()
    policy = _policy(context)
    store = SQLiteActionAuthorityStore(tmp_path / "authority.sqlite3")
    store.put_governance_snapshot(context)
    store.put_policy_decision(policy)
    service = CanonicalAuthorityClosureService(store=store, clock=_now)
    service.configure_route(
        tenant_id=context.tenant_id,
        action_id=context.action_id,
        route_id="refund-route",
        route_revision_id="route-rev-1",
        route_hash="sha256:" + "a" * 64,
        steps=(
            ApprovalRouteStepV2(
                step_id="maker-checker",
                required_roles=("refund_approver",),
                quorum=2,
                self_approval_allowed=False,
                expires_in_seconds=300,
            ),
        ),
    )

    first = service.record_attestation(_attestation(context, policy, principal_id="user:checker-1"))
    replay = service.record_attestation(_attestation(context, policy, principal_id="user:checker-1"))

    assert first.status == "pending_quorum"
    assert replay.status == "pending_quorum"
    assert store.current_authorization_lease("tenant-1", "action-1") is None

    final = service.record_attestation(_attestation(context, policy, principal_id="user:checker-2"))
    repeated = service.close_if_satisfied(tenant_id="tenant-1", action_id="action-1")

    assert final.status == "authorized"
    assert final.authorization_lease is not None
    assert (
        final.authorization_lease.connector_qualification_hash
        == context.connector_qualification_hash
    )
    assert (
        final.authorization_lease.external_authority_domain_id
        == context.external_authority_domain_id
    )
    assert (
        final.authorization_lease.consequence_profile_hash
        == context.consequence_profile_hash
    )
    assert repeated.authorization_lease is not None
    assert repeated.authorization_lease.lease_hash == final.authorization_lease.lease_hash
    assert len(store.list_authorization_leases("tenant-1", "action-1")) == 1


def test_denial_or_revocation_dominates_and_invalidates_live_lease(tmp_path):
    from yuvin.kernel.action_authority_closure import (
        ApprovalRouteStepV2,
        CanonicalAuthorityClosureService,
    )
    from yuvin.kernel.action_authority_store import SQLiteActionAuthorityStore

    context = _context()
    policy = _policy(context)
    store = SQLiteActionAuthorityStore(tmp_path / "authority.sqlite3")
    store.put_governance_snapshot(context)
    store.put_policy_decision(policy)
    service = CanonicalAuthorityClosureService(store=store, clock=_now)
    service.configure_route(
        tenant_id=context.tenant_id,
        action_id=context.action_id,
        route_id="refund-route",
        route_revision_id="route-rev-1",
        route_hash="sha256:" + "a" * 64,
        steps=(
            ApprovalRouteStepV2(
                step_id="maker-checker",
                required_roles=("refund_approver",),
                quorum=1,
                self_approval_allowed=False,
                expires_in_seconds=300,
            ),
        ),
    )
    authorized = service.record_attestation(_attestation(context, policy, principal_id="user:checker"))
    assert authorized.authorization_lease is not None

    service.revoke_authority(
        tenant_id="tenant-1",
        action_id="action-1",
        principal_id="user:risk",
        reason_code="risk_hold",
    )

    with pytest.raises(ValueError, match="revoked"):
        service.require_live_lease(
            tenant_id="tenant-1",
            action_id="action-1",
            state_version=4,
        )


def test_action_command_records_votes_and_only_final_quorum_transitions(tmp_path):
    from yuvin.kernel.action_authority_adapter import ProofCarryingActionAuthorityService
    from yuvin.kernel.action_authority_closure import (
        ApprovalRouteStepV2,
        CanonicalAuthorityClosureService,
    )
    from yuvin.kernel.action_authority_contracts import GovernanceContextSnapshotV2
    from yuvin.kernel.action_authority_store import SQLiteActionAuthorityStore
    from yuvin.kernel.action_command_service import ActionCommandService
    from yuvin.kernel.action_descriptor_store import InMemoryActionDescriptorStore
    from tests.test_action_command_service import _actor, _command, _parameters, _pending_action, _target

    transition, resolver, identity = _pending_action()
    descriptors = InMemoryActionDescriptorStore()
    descriptor = descriptors.bind_descriptor(identity, target=_target(), parameters=_parameters()).descriptor
    context = GovernanceContextSnapshotV2.issue(
        tenant_id=identity.tenant_id,
        environment="sandbox",
        workflow_id=identity.scope_id,
        workflow_revision_id="workflow-rev-1",
        action_id=identity.action_id,
        proposal_id=identity.proposal_id,
        action_type=identity.action_type,
        effect_id=identity.intent_fingerprint,
        operation_id=identity.action_type,
        target_hash=identity.target_hash,
        parameters_hash=identity.parameters_hash,
        connector_id="github",
        connector_release_id="github-v2",
        connector_contract_hash="sha256:" + "3" * 64,
        connection_binding_hash="sha256:" + "4" * 64,
        requester_principal_id=identity.requested_by_principal_id,
        identity_facts_hash="sha256:" + "5" * 64,
        evidence_digest="sha256:" + "6" * 64,
        state_version=3,
        captured_at=_iso(_now()),
    )
    policy = _policy(context)
    store = SQLiteActionAuthorityStore(tmp_path / "authority.sqlite3")
    store.put_governance_snapshot(context)
    store.put_policy_decision(policy)
    closure = CanonicalAuthorityClosureService(store=store, clock=_now)
    closure.configure_route(
        tenant_id="tenant-1",
        action_id="action-1",
        route_id="refund-route",
        route_revision_id="route-rev-1",
        route_hash="sha256:" + "a" * 64,
        steps=(
            ApprovalRouteStepV2(
                step_id="maker-checker",
                required_roles=("authority",),
                quorum=2,
                self_approval_allowed=False,
                expires_in_seconds=300,
            ),
        ),
    )
    authority = ProofCarryingActionAuthorityService(
        closure_service=closure,
        attestation_signing_key=b"x" * 32,
        issuer_key_id="authority-key-1",
        require_identity_assurance=False,
        clock=_now,
    )
    transition.set_authorization_evidence_validator(authority)
    service = ActionCommandService(
        transition_service=transition,
        descriptor_store=descriptors,
        artifact_resolver=resolver,
        authority_service=authority,
    )

    first = service.handle(_command("approve", command_id="approve-1"))
    second_actor = _actor("authority", "operator_command").__class__(
        tenant_id="tenant-1",
        principal_id="operator:2",
        roles=("authority", "operator_command"),
    )
    second = service.handle(_command("approve", actor=second_actor, command_id="approve-2"))

    assert first.status == "approval_recorded_pending_quorum"
    assert first.view.record.state.value == "PENDING_APPROVAL"
    assert second.status == "approve_accepted"
    assert second.view.record.state.value == "AUTHORIZED"
    assert second.transition is not None
    assert second.transition.transition.reason_code == "authority_quorum_closed"
    assert {ref.source_system for ref in second.transition.transition.evidence_refs} == {
        "canonical_authority_closure"
    }
    assert descriptor.matches_identity(second.view.record.identity)


def test_final_vote_authority_bundle_rolls_back_with_failed_action_transition(tmp_path, monkeypatch):
    from yuvin.kernel.action_artifact_store import SQLiteActionArtifactRegistry
    from yuvin.kernel.action_authority_adapter import ProofCarryingActionAuthorityService
    from yuvin.kernel.action_authority_closure import (
        ApprovalRouteStepV2,
        CanonicalAuthorityClosureService,
    )
    from yuvin.kernel.action_authority_store import SQLiteActionAuthorityStore
    from yuvin.kernel.action_command_service import ActionCommandService
    from yuvin.kernel.action_descriptor_store import SQLiteActionDescriptorStore
    from yuvin.kernel.action_lifecycle import (
        ActionIdentity,
        ActionState,
        ArtifactKind,
        ArtifactRef,
        ComponentPrincipalContext,
        TransitionEvidence,
    )
    from yuvin.kernel.action_read_models import canonical_payload_hash
    from yuvin.kernel.action_state_store import SQLiteActionStateStore
    from yuvin.kernel.action_transition_service import (
        CanonicalActionTransitionService,
        CreateActionCommand,
        TransitionActionCommand,
    )
    from tests.test_action_command_service import _actor, _command, _parameters, _target

    path = tmp_path / "atomic-authority.sqlite3"
    state_store = SQLiteActionStateStore(path)
    artifacts = SQLiteActionArtifactRegistry(path)
    transition = CanonicalActionTransitionService(
        store=state_store,
        artifact_resolver=artifacts,
    )
    identity = ActionIdentity(
        tenant_id="tenant-1",
        action_id="action-1",
        process_id="process-1",
        proposal_id="proposal-1",
        action_type="issue_refund",
        requested_by_principal_id="user:maker",
        scope_id="workspace-1",
        target_hash=canonical_payload_hash(_target()),
        parameters_hash=canonical_payload_hash(_parameters()),
        intent_fingerprint="sha256:" + "e" * 64,
    )
    transition.create(
        CreateActionCommand(
            identity=identity,
            command_id="create-action-1",
            reason_code="proposal_admitted",
        ),
        principal=ComponentPrincipalContext(
            tenant_id="tenant-1",
            principal_id="proposal-firewall",
            component_class="test",
            allowed_transition_roles=("create_action",),
        ),
    )
    prior_refs = []
    for index, (from_state, to_state, role, reason, kind) in enumerate(
        (
            (
                ActionState.PROPOSED,
                ActionState.EVIDENCE_VERIFIED,
                "evidence_verifier",
                "evidence_admitted",
                ArtifactKind.EVIDENCE_DECISION,
            ),
            (
                ActionState.EVIDENCE_VERIFIED,
                ActionState.PENDING_APPROVAL,
                "action_kernel",
                "approval_required",
                ArtifactKind.APPROVAL_REQUEST,
            ),
        ),
        start=1,
    ):
        ref = ArtifactRef(
            tenant_id="tenant-1",
            kind=kind,
            artifact_id=f"artifact-{index}",
            subject_action_id="action-1",
            source_system="trusted-test",
            content_sha256="sha256:" + str(index) * 64,
        )
        artifacts.register_artifact(ref)
        prior_refs.append(ref)
        transition.transition(
            TransitionActionCommand(
                tenant_id="tenant-1",
                action_id="action-1",
                expected_state=from_state,
                expected_state_version=index,
                to_state=to_state,
                command_id=f"transition-{index}",
                reason_code=reason,
                evidence=TransitionEvidence(refs=tuple(prior_refs)),
            ),
            principal=ComponentPrincipalContext(
                tenant_id="tenant-1",
                principal_id=f"component-{index}",
                component_class="test",
                allowed_transition_roles=(role,),
            ),
        )

    descriptors = SQLiteActionDescriptorStore(path)
    descriptors.bind_descriptor(identity, target=_target(), parameters=_parameters())
    authority_store = SQLiteActionAuthorityStore(path)
    from yuvin.kernel.action_authority_contracts import GovernanceContextSnapshotV2

    context = GovernanceContextSnapshotV2.issue(
        tenant_id=identity.tenant_id,
        environment="sandbox",
        workflow_id=identity.scope_id,
        workflow_revision_id="workflow-rev-1",
        action_id=identity.action_id,
        proposal_id=identity.proposal_id,
        action_type=identity.action_type,
        effect_id=identity.intent_fingerprint,
        operation_id=identity.action_type,
        target_hash=identity.target_hash,
        parameters_hash=identity.parameters_hash,
        connector_id="github",
        connector_release_id="github-v2",
        connector_contract_hash="sha256:" + "3" * 64,
        connection_binding_hash="sha256:" + "4" * 64,
        requester_principal_id=identity.requested_by_principal_id,
        identity_facts_hash="sha256:" + "5" * 64,
        evidence_digest="sha256:" + "6" * 64,
        state_version=3,
        captured_at=_iso(_now()),
    )
    authority_store.put_governance_snapshot(context)
    authority_store.put_policy_decision(_policy(context))
    closure = CanonicalAuthorityClosureService(
        store=authority_store,
        clock=_now,
        issuer_key_id="authority-key-1",
    )
    closure.configure_route(
        tenant_id="tenant-1",
        action_id="action-1",
        route_id="refund-route",
        route_revision_id="route-rev-1",
        route_hash="sha256:" + "a" * 64,
        steps=(
            ApprovalRouteStepV2(
                step_id="maker-checker",
                required_roles=("authority",),
                quorum=2,
                self_approval_allowed=False,
                expires_in_seconds=300,
            ),
        ),
    )
    authority = ProofCarryingActionAuthorityService(
        closure_service=closure,
        attestation_signing_key=b"x" * 32,
        issuer_key_id="authority-key-1",
        require_identity_assurance=False,
        clock=_now,
    )
    transition.set_authorization_evidence_validator(authority)
    service = ActionCommandService(
        transition_service=transition,
        descriptor_store=descriptors,
        artifact_resolver=artifacts,
        authority_service=authority,
    )
    service.handle(_command("approve", command_id="approve-1"))

    original = authority_store.persist_authorization_bundle_on_connection

    def _fail_after_authority_write(connection, **kwargs):
        original(connection, **kwargs)
        raise RuntimeError("fault_after_authority_write")

    monkeypatch.setattr(
        authority_store,
        "persist_authorization_bundle_on_connection",
        _fail_after_authority_write,
    )
    second_actor = _actor("authority", "operator_command").__class__(
        tenant_id="tenant-1",
        principal_id="operator:2",
        roles=("authority", "operator_command"),
    )
    second_command = _command(
        "approve",
        actor=second_actor,
        command_id="approve-2",
    )
    with pytest.raises(RuntimeError, match="fault_after_authority_write"):
        service.handle(second_command)

    assert transition.get_action("tenant-1", "action-1").state is ActionState.PENDING_APPROVAL
    assert len(authority_store.list_attestations("tenant-1", "action-1")) == 1
    assert authority_store.route_closure("tenant-1", "action-1") is None
    assert authority_store.current_authorization_lease("tenant-1", "action-1") is None

    monkeypatch.setattr(
        authority_store,
        "persist_authorization_bundle_on_connection",
        original,
    )
    completed = service.handle(second_command)
    assert completed.view.record.state is ActionState.AUTHORIZED
    assert len(authority_store.list_attestations("tenant-1", "action-1")) == 2
    assert authority_store.current_authorization_lease("tenant-1", "action-1") is not None

    authority_artifacts = {
        artifact.kind: artifact
        for artifact in completed.transition.transition.evidence_refs
        if artifact.kind
        in {
            ArtifactKind.AUTHORITY_DECISION,
            ArtifactKind.POLICY_SNAPSHOT,
        }
    }
    assert set(authority_artifacts) == {
        ArtifactKind.AUTHORITY_DECISION,
        ArtifactKind.POLICY_SNAPSHOT,
    }
    from yuvin.kernel.action_proposal_intake_contracts import sha256_payload

    for artifact in authority_artifacts.values():
        payload = artifacts.resolve_payload(artifact)
        assert payload
        assert sha256_payload(payload) == artifact.content_sha256
