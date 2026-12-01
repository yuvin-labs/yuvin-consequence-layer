from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone

import pytest


def _now() -> datetime:
    return datetime(2026, 7, 28, 12, 0, tzinfo=timezone.utc)


def _policy_payload() -> dict:
    return {
        "schema_version": "yuvin.policy_ir.v1",
        "tenant_id": "tenant-1",
        "environment": "sandbox",
        "workflow_id": "refund-workflow",
        "policy_id": "refund-policy",
        "revision_id": "policy-rev-1",
        "default_decision": "require_approval",
        "rules": [
            {
                "rule_id": "refund-limit",
                "kind": "amount_limit",
                "effect_field": "amount_minor",
                "currency_field": "currency",
                "max_amount_minor": 5000,
                "currency": "usd",
            },
            {
                "rule_id": "refund-proof",
                "kind": "evidence_required",
                "category": "refund_proof",
                "source_id": "stripe-ledger",
                "max_age_seconds": 300,
            },
            {
                "rule_id": "daily-refund-exposure",
                "kind": "aggregate_exposure",
                "dimension_id": "refunds:usd:daily",
                "effect_field": "amount_minor",
                "currency_field": "currency",
                "limit_amount_minor": 10000,
                "currency": "usd",
                "window_seconds": 86400,
            },
            {
                "rule_id": "refund-mandate",
                "kind": "mandate_required",
                "mandate_id": "mandate:refunds",
            },
        ],
    }


def _route_payload() -> dict:
    return {
        "schema_version": "yuvin.approval_route.v1",
        "tenant_id": "tenant-1",
        "environment": "sandbox",
        "workflow_id": "refund-workflow",
        "route_id": "refund-route",
        "revision_id": "route-rev-1",
        "steps": [
            {
                "step_id": "maker-checker",
                "required_roles": ["authority"],
                "quorum": 2,
                "self_approval_allowed": False,
                "expires_in_seconds": 300,
            }
        ],
    }


def _contract():
    from yuvin.kernel.action_proposal_intake_contracts import (
        ConnectorActionContractSnapshotV2,
    )

    return ConnectorActionContractSnapshotV2(
        connector_id="stripe",
        connector_release_id="stripe-v3",
        connector_spec_hash="sha256:" + "1" * 64,
        action_type="issue_refund",
        risk_tier="high",
        approval_required=True,
        effect_bearing=True,
        readback_required=True,
        idempotency_fields=("charge_id",),
        target_schema={"type": "object"},
        parameter_schema={"type": "object"},
        allowed_agent_supplied_fields=("charge_id", "amount_minor", "currency"),
        trusted_resolver_fields=("account_id",),
        kernel_generated_fields=("effect_id",),
        secret_reference_fields=(),
        evidence_requirements=("refund_proof",),
        readback_identity_fields=("charge_id",),
        canonical_source_identity_rules={"source_system": "stripe"},
        connector_implementation_hash="sha256:" + "2" * 64,
    )


def _record_and_descriptor(*, amount_minor: int = 2500):
    from yuvin.kernel.action_lifecycle import ActionIdentity, ActionState
    from yuvin.kernel.action_read_models import ActionDescriptor, canonical_payload_hash
    from yuvin.kernel.action_transition_service import StoredActionRecord

    target = {"charge_id": "ch_demo"}
    parameters = {"amount_minor": amount_minor, "currency": "usd"}
    identity = ActionIdentity(
        tenant_id="tenant-1",
        action_id="action-1",
        process_id="process-1",
        proposal_id="proposal-1",
        action_type="issue_refund",
        requested_by_principal_id="user:maker",
        scope_id="workspace-1",
        target_hash=canonical_payload_hash(target),
        parameters_hash=canonical_payload_hash(parameters),
        intent_fingerprint="sha256:" + "3" * 64,
    )
    descriptor = ActionDescriptor(
        tenant_id=identity.tenant_id,
        action_id=identity.action_id,
        target=target,
        parameters=parameters,
    )
    return (
        StoredActionRecord(identity=identity, state=ActionState.PENDING_APPROVAL, state_version=3),
        descriptor,
    )


class _ProposalStore:
    def __init__(self, envelope):
        self.envelope = envelope

    def get_envelope_for_action(self, *, tenant_id: str, canonical_action_id: str):
        assert tenant_id == self.envelope.tenant_id
        assert canonical_action_id == self.envelope.canonical_action_id
        return self.envelope


def _envelope(contract, *, amount_minor: int = 2500):
    from yuvin.kernel.action_proposal_intake_contracts import CanonicalProposalEnvelopeV1

    record, descriptor = _record_and_descriptor(amount_minor=amount_minor)
    return CanonicalProposalEnvelopeV1(
        tenant_id="tenant-1",
        requesting_principal_id="user:maker",
        scope_id="workspace-1",
        process_id="process-1",
        canonical_proposal_id="proposal-1",
        canonical_action_id="action-1",
        provider_id="gemini",
        provider_model_id="gemini-flash",
        provider_request_id="provider-request-1",
        provider_proposal_id="provider-proposal-1",
        provider_provenance_hash="sha256:" + "4" * 64,
        connector_id="stripe",
        connector_spec_hash=contract.connector_spec_hash,
        connector_contract_hash=contract.contract_hash,
        action_type="issue_refund",
        target_claim=dict(descriptor.target),
        parameters_claim=dict(descriptor.parameters),
        claimed_evidence_handles=("evidence-1",),
        target_hash=record.identity.target_hash,
        parameters_hash=record.identity.parameters_hash,
        intent_fingerprint=record.identity.intent_fingerprint,
        idempotency_key_hash="sha256:" + "5" * 64,
        creation_command_id="create-action-1",
        requesting_principal_roles=("proposal_submitter",),
        requester_identity_facts_hash="sha256:" + "6" * 64,
    )


def _compiler(
    tmp_path,
    *,
    bind: bool = True,
    amount_minor: int = 2500,
    conflicting_projection: bool = False,
):
    from yuvin.kernel.action_authority_closure import CanonicalAuthorityClosureService
    from yuvin.kernel.action_authority_store import SQLiteActionAuthorityStore
    from yuvin.kernel.action_governance_context import (
        GovernanceActionBindingV1,
        GovernanceContextCompilerV2,
        SQLiteGovernanceActionBindingStore,
    )
    from yuvin.kernel.connector_contract_registry import InMemoryConnectorContractRegistry
    from yuvin.kernel.product_trust_contracts import (
        SQLiteProductTrustRegistry,
        YuvinProductTrustService,
    )

    path = tmp_path / "authority.sqlite3"
    trust = YuvinProductTrustService(SQLiteProductTrustRegistry(path))
    trust.activate_policy(_policy_payload(), actor_id="bootstrap")
    trust.activate_approval_route(_route_payload(), actor_id="bootstrap")
    reconciliation_guard = None
    if conflicting_projection:
        from yuvin.kernel.governed_configuration_registry import (
            SQLiteGovernedConfigurationRegistryCoordinator,
        )
        from yuvin.kernel.product_control_plane import (
            SQLiteProductControlPlaneStore,
            YuvinProductControlPlaneService,
        )

        control = YuvinProductControlPlaneService(SQLiteProductControlPlaneStore(path))
        control.activate_policy(
            {
                "schema_version": "yuvin.policy_ir.v1",
                "tenant_id": "tenant-1",
                "environment": "sandbox",
                "policy_id": "refund-policy",
                "revision_id": "legacy-conflicting-revision",
                "rules": [
                    {
                        "rule_id": "legacy-limit",
                        "kind": "amount_limit",
                        "effect": "deny",
                        "currency": "usd",
                        "max_amount_minor": 1,
                        "roles": ["authority"],
                    }
                ],
                "test_report": {"passed": True, "case_count": 1},
                "activation_approval_receipt_hash": "sha256:" + "9" * 64,
            },
            actor_id="legacy-bootstrap",
        )
        reconciliation_guard = SQLiteGovernedConfigurationRegistryCoordinator(
            product_control_store=control.store,
            product_trust_registry=trust.registry,
        ).reconcile
    bindings = SQLiteGovernanceActionBindingStore(path)
    if bind:
        bindings.activate(
            GovernanceActionBindingV1.issue(
                tenant_id="tenant-1",
                environment="sandbox",
                scope_id="workspace-1",
                connector_id="stripe",
                action_type="issue_refund",
                workflow_id="refund-workflow",
                workflow_revision_id="workflow-rev-1",
                policy_id="refund-policy",
                approval_route_id="refund-route",
                connection_binding_hash="sha256:" + "7" * 64,
                activated_by="bootstrap",
                activated_at="2026-07-28T11:00:00Z",
            )
        )
    contract = _contract()
    registry = InMemoryConnectorContractRegistry((contract,))
    authority_store = SQLiteActionAuthorityStore(path)
    closure = CanonicalAuthorityClosureService(
        store=authority_store,
        clock=_now,
        issuer_key_id="kms:authority-key-1",
    )
    return GovernanceContextCompilerV2(
        binding_store=bindings,
        product_trust_registry=trust.registry,
        connector_contract_registry=registry,
        proposal_store=_ProposalStore(_envelope(contract, amount_minor=amount_minor)),
        authority_store=authority_store,
        closure_service=closure,
        environment="sandbox",
        configuration_reconciliation_guard=reconciliation_guard,
        clock=_now,
    ), authority_store


def test_compiler_freezes_active_policy_route_connector_identity_and_evidence(tmp_path):
    compiler, store = _compiler(tmp_path)
    record, descriptor = _record_and_descriptor()

    compiled = compiler.ensure_for_action(
        action=record,
        descriptor=descriptor,
        admitted_evidence_refs=(
            {
                "artifact_id": "evidence-1",
                "content_sha256": "sha256:" + "8" * 64,
                "source_system": "stripe_source",
            },
        ),
    )

    assert compiled.context.workflow_id == "refund-workflow"
    assert compiled.context.connector_release_id == "stripe-v3"
    assert compiled.policy.decision == "require_approval"
    assert compiled.policy.policy_revision_id == "policy-rev-1"
    assert compiled.policy.mandate_requirements == ("mandate:refunds",)
    assert compiled.policy.exposure_requirements[0]["amount_minor"] == 2500
    assert compiled.route["route_revision_id"] == "route-rev-1"
    assert compiled.context.requester_principal_id == "user:maker"
    assert store.governance_snapshot("tenant-1", "action-1") == compiled.context


def test_compiler_fails_closed_without_explicit_binding_or_on_descriptor_drift(tmp_path):
    missing, _store = _compiler(tmp_path / "missing", bind=False)
    record, descriptor = _record_and_descriptor()

    with pytest.raises(ValueError, match="governance_binding_missing"):
        missing.ensure_for_action(action=record, descriptor=descriptor, admitted_evidence_refs=())

    compiler, _store = _compiler(tmp_path / "drift")
    with pytest.raises(ValueError, match="descriptor"):
        compiler.ensure_for_action(
            action=record,
            descriptor=replace(descriptor, parameters_hash="sha256:" + "f" * 64),
            admitted_evidence_refs=(),
        )


def test_policy_denial_is_persisted_but_cannot_configure_approval_route(tmp_path):
    compiler, _store = _compiler(tmp_path, amount_minor=9000)
    record, denied = _record_and_descriptor(amount_minor=9000)

    with pytest.raises(ValueError, match="policy_denied"):
        compiler.ensure_for_action(
            action=record,
            descriptor=denied,
            admitted_evidence_refs=(
                {
                    "artifact_id": "evidence-1",
                    "content_sha256": "sha256:" + "8" * 64,
                    "source_system": "stripe_source",
                },
            ),
        )


def test_compiler_rejects_conflicting_product_control_projection(tmp_path):
    compiler, _store = _compiler(tmp_path, conflicting_projection=True)
    record, descriptor = _record_and_descriptor()

    with pytest.raises(ValueError, match="configuration_registry_conflict"):
        compiler.ensure_for_action(
            action=record,
            descriptor=descriptor,
            admitted_evidence_refs=(
                {
                    "artifact_id": "evidence-1",
                    "content_sha256": "sha256:" + "8" * 64,
                    "source_system": "stripe_source",
                },
            ),
        )


def test_compiler_freezes_exact_connector_qualification_and_provider_effect(
    tmp_path,
):
    from types import SimpleNamespace

    from yuvin.kernel.connector_consequence_profiles import (
        ConsequenceProfileV1,
        derive_external_effect_id,
    )

    compiler, _store = _compiler(tmp_path)
    record, descriptor = _record_and_descriptor()
    contract = _contract()
    profile = ConsequenceProfileV1.issue(
        profile_id="stripe.issue_refund@1",
        connector_id="stripe",
        action_type="issue_refund",
        connector_release_id=contract.connector_release_id,
        action_contract_hash=contract.contract_hash,
        implementation_build_hash=contract.connector_implementation_hash,
        provider_idempotency_semantics="PROVIDER_IDEMPOTENT",
        unsafe_retry_class="READBACK_BEFORE_RETRY",
        effect_identity_fields=("charge_id", "amount_minor", "currency"),
        partial_effect_modes=("partial_refund",),
        response_ambiguity_modes=("timeout_after_provider",),
        source_reader_release_id="stripe.refund.reader@1",
        source_readback_profile_hash="sha256:" + "a" * 64,
        settlement_model="immediate_with_source_readback",
        reversibility_class="partially_reversible",
        compensation_program_id="stripe.refund.followup@1",
        authority_dimensions=("stripe_account",),
        exposure_dimensions=("refunds:usd:daily",),
        egress_policy_hash="sha256:" + "b" * 64,
        credential_broker_policy_hash="sha256:" + "c" * 64,
    )
    connection = SimpleNamespace(
        tenant_id="tenant-1",
        connector_id="stripe",
        connector_release_id=contract.connector_release_id,
        binding_hash="sha256:" + "7" * 64,
        external_authority_domain_id="stripe:sha256:shared-account",
        status="ready",
        scope_drift=False,
    )
    qualification = SimpleNamespace(
        qualification_hash="sha256:" + "d" * 64,
        qualification_tier="external_sandbox",
        external_authority_domain_id=connection.external_authority_domain_id,
        connection_binding_hash=connection.binding_hash,
        profile=profile,
    )
    calls: list[dict] = []

    class ConnectionStore:
        def get_by_binding_hash(self, *, tenant_id, binding_hash):
            assert tenant_id == "tenant-1"
            assert binding_hash == connection.binding_hash
            return connection

    class QualificationRegistry:
        def resolve_required(self, **kwargs):
            calls.append(dict(kwargs))
            return qualification

    compiler.set_connector_qualification_authority(
        connection_binding_store=ConnectionStore(),
        qualification_registry=QualificationRegistry(),
        required_tier="external_sandbox",
        required=True,
    )
    compiled = compiler.ensure_for_action(
        action=record,
        descriptor=descriptor,
        admitted_evidence_refs=(
            {
                "artifact_id": "evidence-1",
                "content_sha256": "sha256:" + "8" * 64,
                "source_system": "stripe_source",
            },
        ),
    )

    assert len(calls) == 1
    assert compiled.context.connector_qualification_hash == (
        qualification.qualification_hash
    )
    assert compiled.context.consequence_profile_hash == profile.content_hash
    assert compiled.context.external_authority_domain_id == (
        connection.external_authority_domain_id
    )
    assert compiled.context.required_qualification_tier == "external_sandbox"
    assert compiled.context.connector_implementation_hash == (
        contract.connector_implementation_hash
    )
    assert compiled.context.effect_id == derive_external_effect_id(
        profile,
        external_authority_domain_id=connection.external_authority_domain_id,
        target=descriptor.target,
        parameters=descriptor.parameters,
    )


def test_existing_external_context_without_qualification_still_fails_when_required(
    tmp_path,
):
    compiler, _store = _compiler(tmp_path)
    record, descriptor = _record_and_descriptor()
    compiler.ensure_for_action(
        action=record,
        descriptor=descriptor,
        admitted_evidence_refs=(
            {
                "artifact_id": "evidence-1",
                "content_sha256": "sha256:" + "8" * 64,
                "source_system": "stripe_source",
            },
        ),
    )

    class ConnectionStore:
        def get_by_binding_hash(self, *, tenant_id, binding_hash):
            raise AssertionError("existing external context should fail before lookup")

    class QualificationRegistry:
        def resolve_required(self, **kwargs):
            raise AssertionError("existing external context should fail before lookup")

    compiler.set_connector_qualification_authority(
        connection_binding_store=ConnectionStore(),
        qualification_registry=QualificationRegistry(),
        required_tier="external_sandbox",
        required=True,
    )

    with pytest.raises(
        ValueError,
        match="authority_context_connector_qualification_missing",
    ):
        compiler.ensure_for_action(action=record, descriptor=descriptor)


def test_existing_internal_configuration_context_is_not_external_qualification_gated(
    tmp_path,
):
    from yuvin.kernel.action_authority_closure import (
        ApprovalRouteStepV2,
    )
    from yuvin.kernel.action_authority_contracts import (
        GovernanceContextSnapshotV2,
        PolicyDecisionReceiptV2,
    )
    from yuvin.kernel.action_governance_context import (
        GovernanceActionBindingV1,
    )
    from yuvin.kernel.action_lifecycle import ActionIdentity, ActionState
    from yuvin.kernel.action_read_models import (
        ActionDescriptor,
        canonical_payload_hash,
    )
    from yuvin.kernel.action_transition_service import StoredActionRecord
    from yuvin.kernel.governed_configuration_mutations import (
        CONFIGURATION_CONNECTOR_ID,
        CONFIGURATION_CONNECTOR_RELEASE_ID,
    )
    from yuvin.kernel.product_trust_contracts import sha256_payload

    compiler, store = _compiler(tmp_path)
    target = {
        "record_type": "connector_bundle",
        "record_id": "github",
        "revision_id": "sha256:" + "a" * 64,
    }
    parameters = {
        "candidate_hash": "sha256:" + "b" * 64,
        "compiled_content_hash": "sha256:" + "c" * 64,
        "constitution_hash": "sha256:" + "d" * 64,
        "temporal_semantics": "REAUTHORIZE_NOT_DISPATCHED",
    }
    identity = ActionIdentity(
        tenant_id="tenant-1",
        action_id="configuration-action-1",
        process_id="configuration-process-1",
        proposal_id="configuration-proposal-1",
        action_type="configuration.connector_bundle.activate",
        requested_by_principal_id="operator:connector-maker",
        scope_id="configuration:sandbox",
        target_hash=canonical_payload_hash(target),
        parameters_hash=canonical_payload_hash(parameters),
        intent_fingerprint="sha256:" + "e" * 64,
    )
    action = StoredActionRecord(
        identity=identity,
        state=ActionState.PENDING_APPROVAL,
        state_version=3,
    )
    descriptor = ActionDescriptor(
        tenant_id=identity.tenant_id,
        action_id=identity.action_id,
        target=target,
        parameters=parameters,
    )
    connection_binding_hash = sha256_payload(
        {
            "tenant_id": identity.tenant_id,
            "environment": "sandbox",
            "connector_id": CONFIGURATION_CONNECTOR_ID,
        }
    )
    compiler.binding_store.activate(
        GovernanceActionBindingV1.issue(
            tenant_id=identity.tenant_id,
            environment="sandbox",
            scope_id=identity.scope_id,
            connector_id=CONFIGURATION_CONNECTOR_ID,
            action_type=identity.action_type,
            workflow_id="constitution:tenant-root",
            workflow_revision_id="constitution-rev-1",
            policy_id="tenant-root:meta-policy",
            approval_route_id="tenant-root:meta-route",
            connection_binding_hash=connection_binding_hash,
            activated_by="constitution:sha256:" + "d" * 64,
            activated_at="2026-08-12T00:00:00Z",
        )
    )
    context = GovernanceContextSnapshotV2.issue(
        tenant_id=identity.tenant_id,
        environment="sandbox",
        workflow_id="constitution:tenant-root",
        workflow_revision_id="constitution-rev-1",
        action_id=identity.action_id,
        proposal_id=identity.proposal_id,
        action_type=identity.action_type,
        effect_id=identity.intent_fingerprint,
        operation_id=identity.action_type,
        target_hash=identity.target_hash,
        parameters_hash=identity.parameters_hash,
        connector_id=CONFIGURATION_CONNECTOR_ID,
        connector_release_id=CONFIGURATION_CONNECTOR_RELEASE_ID,
        connector_contract_hash=sha256_payload(
            {
                "connector_id": CONFIGURATION_CONNECTOR_ID,
                "release_id": CONFIGURATION_CONNECTOR_RELEASE_ID,
                "operation": identity.action_type,
            }
        ),
        connection_binding_hash=connection_binding_hash,
        requester_principal_id=identity.requested_by_principal_id,
        identity_facts_hash="sha256:" + "1" * 64,
        evidence_digest="sha256:" + "2" * 64,
        state_version=action.state_version,
        captured_at="2026-08-12T00:00:00Z",
    )
    policy = PolicyDecisionReceiptV2.issue(
        context=context,
        policy_id="tenant-root:meta-policy",
        policy_revision_id="constitution-rev-1",
        policy_hash="sha256:" + "d" * 64,
        evaluator_build_hash=sha256_payload({"build": "yuvin.constitution_policy.v1"}),
        ruleset_hash=sha256_payload({"required_roles": ["governance_admin"]}),
        decision="require_approval",
        matched_rule_ids=("tenant_governance_constitution",),
        reason_codes=("constitution_approval_required",),
        approval_route_id="tenant-root:meta-route",
        evaluated_at="2026-08-12T00:00:00Z",
        max_authorization_lifetime_seconds=300,
        issuer_key_id="deployment-root-1",
    )
    store.put_governance_snapshot(context)
    store.put_policy_decision(policy)
    compiler.closure_service.configure_route(
        tenant_id=identity.tenant_id,
        action_id=identity.action_id,
        route_id="tenant-root:meta-route",
        route_revision_id="constitution-rev-1",
        route_hash="sha256:" + "d" * 64,
        steps=(
            ApprovalRouteStepV2(
                step_id="constitution-approval",
                required_roles=("governance_admin",),
                quorum=1,
                self_approval_allowed=False,
                expires_in_seconds=300,
            ),
        ),
    )

    class ConnectionStore:
        def get_by_binding_hash(self, *, tenant_id, binding_hash):
            raise AssertionError("internal configuration actions must not lease provider credentials")

    class QualificationRegistry:
        def resolve_required(self, **kwargs):
            raise AssertionError("internal configuration actions must not require provider qualification")

    compiler.set_connector_qualification_authority(
        connection_binding_store=ConnectionStore(),
        qualification_registry=QualificationRegistry(),
        required_tier="external_sandbox",
        required=True,
    )

    compiled = compiler.ensure_for_action(action=action, descriptor=descriptor)

    assert compiled.context.connector_id == CONFIGURATION_CONNECTOR_ID
    assert compiled.context.connector_qualification_hash == ""
