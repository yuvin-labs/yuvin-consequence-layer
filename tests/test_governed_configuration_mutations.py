from __future__ import annotations

import pytest


def _policy_candidate(**overrides):
    payload = {
        "schema_version": "yuvin.policy_ir.v1",
        "tenant_id": "tenant-1",
        "environment": "sandbox",
        "workflow_id": "stripe_refund_operations",
        "policy_id": "refund-policy",
        "revision_id": "rev-001",
        "default_decision": "require_approval",
        "rules": [
            {
                "rule_id": "refund-ceiling",
                "kind": "amount_limit",
                "effect_field": "amount_minor",
                "currency_field": "currency",
                "currency": "usd",
                "max_amount_minor": 5000,
                "on_violation": "deny",
            }
        ],
        "test_report": {"passed": True, "case_count": 3},
        "temporal_semantics": "REAUTHORIZE_NOT_DISPATCHED",
    }
    payload.update(overrides)
    return payload


def _route_candidate(**overrides):
    payload = {
        "schema_version": "yuvin.approval_route.v1",
        "tenant_id": "tenant-1",
        "environment": "sandbox",
        "workflow_id": "stripe_refund_operations",
        "route_id": "refund-route",
        "revision_id": "rev-001",
        "steps": [
            {
                "step_id": "refund-checker",
                "required_roles": ["refund_approver"],
                "quorum": 1,
                "self_approval_allowed": False,
                "expires_in_seconds": 300,
            }
        ],
    }
    payload.update(overrides)
    return payload


def _identity_candidate(**overrides):
    payload = {
        "schema_version": "yuvin.identity_provider.v1",
        "tenant_id": "tenant-1",
        "environment": "sandbox",
        "provider_id": "corp-oidc",
        "revision_id": "rev-001",
        "mode": "oidc_jwks",
        "issuer": "https://issuer.example",
        "audience": "yuvin",
        "jwks_uri": "https://issuer.example/.well-known/jwks.json",
        "group_role_mapping": {"refund-team": ["refund_approver"]},
    }
    payload.update(overrides)
    return payload


def _evidence_source_candidate(**overrides):
    payload = {
        "schema_version": "yuvin.evidence_source_contract.v1",
        "tenant_id": "tenant-1",
        "environment": "sandbox",
        "workflow_id": "stripe_refund_operations",
        "source_id": "stripe-api",
        "revision_id": "rev-001",
        "connector_id": "stripe",
        "adapter_build_id": "stripe-source-reader@1",
        "source_system": "stripe",
        "retrieval_operation": "retrieve_refund",
        "freshness_seconds": 300,
        "quality": "sandbox_authoritative",
        "allowed_categories": ["refund_proof"],
    }
    payload.update(overrides)
    return payload


def _outcome_candidate(**overrides):
    payload = {
        "schema_version": "yuvin.outcome_verification_contract.v1",
        "tenant_id": "tenant-1",
        "environment": "sandbox",
        "workflow_id": "stripe_refund_operations",
        "verification_id": "stripe-refund-readback",
        "revision_id": "rev-001",
        "source_id": "stripe-api",
        "expected_effect_identity_fields": ["refund_id", "payment_intent"],
        "freshness_seconds": 300,
        "partial_effect_policy": "settlement_pending",
        "verified_state_predicate": {"refund.status": "succeeded"},
    }
    payload.update(overrides)
    return payload


def _connector_connection_candidate(**overrides):
    payload = {
        "schema_version": "yuvin.connector_connection_candidate.v1",
        "tenant_id": "tenant-1",
        "environment_id": "sandbox",
        "connector_id": "github",
        "connector_release_id": "github@2026-07",
        "connection_id": "github-sandbox",
        "auth_scheme_id": "github_app_installation",
        "secret_refs": [
            {
                "provider": "developer_encrypted",
                "name": "github_token_ref",
                "version": "v1",
            }
        ],
        "discovered_identity": {
            "installation_id": "install-1",
            "account_login": "ducon-sandbox",
        },
        "granted_scopes": ["issues:write", "metadata:read"],
        "required_scopes": ["issues:write", "metadata:read"],
        "allowed_resources": ["repo-id-1"],
        "created_at": "2026-08-11T00:00:00Z",
        "expires_at": "2027-08-11T00:00:00Z",
    }
    payload.update(overrides)
    return payload


def _principal(principal_id: str, *roles: str):
    from yuvin.kernel.action_command_contracts import TrustedActionPrincipal

    return TrustedActionPrincipal(
        tenant_id="tenant-1",
        principal_id=principal_id,
        roles=roles,
    )


def _constitution(runtime):
    from yuvin.kernel.governed_configuration_mutations import (
        TenantGovernanceConstitutionV1,
    )

    constitution = TenantGovernanceConstitutionV1.issue(
        tenant_id="tenant-1",
        environment="sandbox",
        constitution_id="tenant-root",
        revision_id="constitution-rev-1",
        required_roles=("governance_admin",),
        quorum=1,
        self_approval_allowed=False,
        approval_ttl_seconds=300,
        deployment_key_id="deployment-root-1",
        recovery_share_hashes=("sha256:" + "2" * 64, "sha256:" + "3" * 64),
        signing_key=runtime.constitution_signing_key,
    )
    return runtime.constitution_store.bootstrap(
        constitution,
        bootstrap_principal_id="installer:root",
        bootstrap_proof_hash="sha256:" + "4" * 64,
    )


def _approve(runtime, *, action_id: str, state_version: int, principal_id: str = "operator:checker"):
    from yuvin.kernel.action_command_contracts import ActionCommandRequest

    return runtime.action_command_service.handle(
        ActionCommandRequest(
            action_id=action_id,
            command="approve",
            expected_state="PENDING_APPROVAL",
            expected_state_version=state_version,
            command_id=f"approve:{action_id}:{principal_id}",
            actor=_principal(principal_id, "authority", "operator_command", "governance_admin"),
            note="constitution-bound approval",
        )
    )


def test_configuration_activation_is_a_canonical_meta_action_with_exact_readback(tmp_path):
    from yuvin.kernel.action_lifecycle import ActionState
    from yuvin.kernel.governed_configuration_mutations import (
        GovernedConfigurationRuntime,
    )

    runtime = GovernedConfigurationRuntime.build_for_tests(
        tmp_path / "governed-config.sqlite3",
        constitution_signing_key=b"c" * 32,
        authority_signing_key=b"a" * 32,
    )
    _constitution(runtime)
    maker = _principal("operator:maker", "policy_author", "operator_command")

    submitted = runtime.mutation_service.submit(
        record_type="policy",
        candidate=_policy_candidate(),
        actor=maker,
        command_id="activate-refund-policy",
    )

    assert submitted.record.state is ActionState.PENDING_APPROVAL
    assert runtime.product_control_plane.store.get_active(
        tenant_id="tenant-1",
        environment="sandbox",
        record_type="policy",
        record_id="refund-policy",
    ) is None

    authorized = _approve(
        runtime,
        action_id=submitted.record.identity.action_id,
        state_version=submitted.record.state_version,
    )
    assert authorized.view.record.state is ActionState.AUTHORIZED

    completed = runtime.mutation_service.resume(
        tenant_id="tenant-1",
        action_id=submitted.record.identity.action_id,
    )
    active = runtime.product_control_plane.store.get_active(
        tenant_id="tenant-1",
        environment="sandbox",
        record_type="policy",
        record_id="refund-policy",
    )
    trust_active = runtime.product_trust_registry.get_active(
        tenant_id="tenant-1",
        environment="sandbox",
        workflow_id="stripe_refund_operations",
        contract_kind="policy",
        contract_id="refund-policy",
    )

    assert completed.record.state is ActionState.VERIFIED
    assert completed.source_readback_verified is True
    assert completed.connector_invocation_count == 1
    assert active is not None
    assert active.content_hash == submitted.compiled_content_hash
    assert trust_active is not None
    assert trust_active.content_hash == submitted.compiled_content_hash
    assert completed.active_content_hash == submitted.compiled_content_hash


def test_connector_bundle_activation_uses_the_same_canonical_meta_action(tmp_path):
    from yuvin.kernel.connector_bundle_registry import (
        connector_bundles_from_snapshot_registry,
    )
    from yuvin.kernel.connector_contract_registry import (
        production_connector_contract_registry,
    )
    from yuvin.kernel.governed_configuration_mutations import (
        GovernedConfigurationRuntime,
    )

    runtime = GovernedConfigurationRuntime.build_for_tests(
        tmp_path / "governed-config.sqlite3",
        constitution_signing_key=b"c" * 32,
        authority_signing_key=b"a" * 32,
    )
    _constitution(runtime)
    bundle = next(
        item
        for item in connector_bundles_from_snapshot_registry(
            production_connector_contract_registry(),
            tenant_id="tenant-1",
            environment_id="sandbox",
            qualification_tier="development",
        )
        if item.connector_id == "github"
    )
    submitted = runtime.mutation_service.submit(
        record_type="connector_bundle",
        candidate=bundle.to_dict(),
        actor=_principal(
            "operator:connector-maker",
            "connector_admin",
            "operator_command",
        ),
        command_id="activate-github-bundle",
    )
    _approve(
        runtime,
        action_id=submitted.record.identity.action_id,
        state_version=submitted.record.state_version,
    )
    completed = runtime.mutation_service.resume(
        tenant_id="tenant-1",
        action_id=submitted.record.identity.action_id,
    )
    active = runtime.product_control_plane.store.get_active(
        tenant_id="tenant-1",
        environment="sandbox",
        record_type="connector_bundle",
        record_id="github",
    )

    assert completed.record.state.value == "VERIFIED"
    assert completed.source_readback_verified is True
    assert active is not None
    assert active.content_hash == bundle.content_hash


def test_connector_connection_activation_uses_the_same_canonical_meta_action(tmp_path):
    from yuvin.kernel.action_lifecycle import ActionState
    from yuvin.kernel.governed_configuration_mutations import (
        GovernedConfigurationRuntime,
    )

    runtime = GovernedConfigurationRuntime.build_for_tests(
        tmp_path / "governed-config.sqlite3",
        constitution_signing_key=b"c" * 32,
        authority_signing_key=b"a" * 32,
    )
    _constitution(runtime)
    candidate = _connector_connection_candidate()
    runtime.connector_secret_provider.put(
        runtime.connection_activation_service.secret_ref_from_candidate(
            candidate,
            candidate["secret_refs"][0],
        ),
        "lease-only-secret",
    )

    submitted = runtime.mutation_service.submit(
        record_type="connector_connection",
        candidate=candidate,
        actor=_principal(
            "operator:connector-maker",
            "connector_admin",
            "operator_command",
        ),
        command_id="activate-github-connection",
    )
    _approve(
        runtime,
        action_id=submitted.record.identity.action_id,
        state_version=submitted.record.state_version,
    )
    completed = runtime.mutation_service.resume(
        tenant_id="tenant-1",
        action_id=submitted.record.identity.action_id,
    )
    active = runtime.connector_connection_store.get(
        tenant_id="tenant-1",
        connection_id="github-sandbox",
    )

    assert submitted.record.state is ActionState.PENDING_APPROVAL
    assert completed.record.state is ActionState.VERIFIED
    assert completed.source_readback_verified is True
    assert active is not None
    assert active.status == "ready"
    assert active.scope_drift is False
    assert completed.active_content_hash == active.binding_hash


def test_configuration_activation_blocks_conflicting_dual_registry_meaning(tmp_path):
    from yuvin.kernel.governed_configuration_mutations import (
        GovernedConfigurationRuntime,
    )
    from yuvin.kernel.product_trust_contracts import compile_policy_ir_v1

    runtime = GovernedConfigurationRuntime.build_for_tests(
        tmp_path / "governed-config.sqlite3",
        constitution_signing_key=b"c" * 32,
        authority_signing_key=b"a" * 32,
    )
    _constitution(runtime)
    maker = _principal("operator:maker", "policy_author", "operator_command")
    runtime.product_trust_registry.activate(
        compile_policy_ir_v1(_policy_candidate(revision_id="trust-old")),
        actor_id="bootstrap:trusted",
    )
    runtime.product_control_plane.activate_policy(
        {
            "schema_version": "yuvin.policy_ir.v1",
            "tenant_id": "tenant-1",
            "environment": "sandbox",
            "policy_id": "refund-policy",
            "revision_id": "projection-old",
            "rules": [
                {
                    "rule_id": "legacy-refund-ceiling",
                    "kind": "amount_limit",
                    "effect": "deny",
                    "currency": "usd",
                    "max_amount_minor": 2500,
                    "roles": ["refund_approver"],
                }
            ],
            "test_report": {"passed": True, "case_count": 1},
            "activation_approval_receipt_hash": "sha256:" + "a" * 64,
        },
        actor_id="bootstrap:legacy",
    )
    submitted = runtime.mutation_service.submit(
        record_type="policy",
        candidate=_policy_candidate(revision_id="rev-002"),
        actor=maker,
        command_id="activate-conflicting-policy",
    )
    authorized = _approve(
        runtime,
        action_id=submitted.record.identity.action_id,
        state_version=submitted.record.state_version,
    )

    completed = runtime.mutation_service.resume(
        tenant_id="tenant-1",
        action_id=submitted.record.identity.action_id,
    )
    trust_active = runtime.product_trust_registry.get_active(
        tenant_id="tenant-1",
        environment="sandbox",
        workflow_id="stripe_refund_operations",
        contract_kind="policy",
        contract_id="refund-policy",
    )
    projected_active = runtime.product_control_plane.store.get_active(
        tenant_id="tenant-1",
        environment="sandbox",
        record_type="policy",
        record_id="refund-policy",
    )

    assert authorized.view.record.state.value == "AUTHORIZED"
    assert completed.record.state.value == "COMPENSATION_REQUIRED"
    assert trust_active is not None
    assert trust_active.revision_id == "trust-old"
    assert projected_active is not None
    assert projected_active.revision_id == "projection-old"


def test_approval_route_meta_action_activates_runtime_authority_and_projection(tmp_path):
    from yuvin.kernel.governed_configuration_mutations import (
        GovernedConfigurationRuntime,
    )

    runtime = GovernedConfigurationRuntime.build_for_tests(
        tmp_path / "governed-config.sqlite3",
        constitution_signing_key=b"c" * 32,
        authority_signing_key=b"a" * 32,
    )
    _constitution(runtime)
    submitted = runtime.mutation_service.submit(
        record_type="approval_route",
        candidate=_route_candidate(),
        actor=_principal("operator:maker", "policy_author", "operator_command"),
        command_id="activate-refund-route",
    )
    authorized = _approve(
        runtime,
        action_id=submitted.record.identity.action_id,
        state_version=submitted.record.state_version,
    )
    completed = runtime.mutation_service.resume(
        tenant_id="tenant-1",
        action_id=submitted.record.identity.action_id,
    )
    trust_active = runtime.product_trust_registry.get_active(
        tenant_id="tenant-1",
        environment="sandbox",
        workflow_id="stripe_refund_operations",
        contract_kind="approval_route",
        contract_id="refund-route",
    )
    projected_active = runtime.product_control_plane.store.get_active(
        tenant_id="tenant-1",
        environment="sandbox",
        record_type="approval_route",
        record_id="refund-route",
    )

    assert authorized.view.record.state.value == "AUTHORIZED"
    assert completed.record.state.value == "VERIFIED"
    assert trust_active is not None
    assert projected_active is not None
    assert trust_active.content_hash == projected_active.content_hash
    assert trust_active.content_hash == submitted.compiled_content_hash


@pytest.mark.parametrize(
    ("record_type", "candidate_factory", "workflow_id", "record_id"),
    (
        ("identity_provider", _identity_candidate, "corp-oidc", "corp-oidc"),
        (
            "evidence_source",
            _evidence_source_candidate,
            "stripe_refund_operations",
            "stripe-api",
        ),
        (
            "outcome_verification",
            _outcome_candidate,
            "stripe_refund_operations",
            "stripe-refund-readback",
        ),
    ),
)
def test_trust_configuration_families_activate_only_through_canonical_meta_action(
    tmp_path,
    record_type,
    candidate_factory,
    workflow_id,
    record_id,
):
    from yuvin.kernel.governed_configuration_mutations import (
        GovernedConfigurationRuntime,
    )

    runtime = GovernedConfigurationRuntime.build_for_tests(
        tmp_path / f"{record_type}.sqlite3",
        constitution_signing_key=b"c" * 32,
        authority_signing_key=b"a" * 32,
    )
    _constitution(runtime)
    submitted = runtime.mutation_service.submit(
        record_type=record_type,
        candidate=candidate_factory(),
        actor=_principal("operator:maker", "governance_admin", "operator_command"),
        command_id=f"activate-{record_type}",
    )
    authorized = _approve(
        runtime,
        action_id=submitted.record.identity.action_id,
        state_version=submitted.record.state_version,
    )
    completed = runtime.mutation_service.resume(
        tenant_id="tenant-1",
        action_id=submitted.record.identity.action_id,
    )
    trust_active = runtime.product_trust_registry.get_active(
        tenant_id="tenant-1",
        environment="sandbox",
        workflow_id=workflow_id,
        contract_kind=record_type,
        contract_id=record_id,
    )
    projected_active = runtime.product_control_plane.store.get_active(
        tenant_id="tenant-1",
        environment="sandbox",
        record_type=record_type,
        record_id=record_id,
    )

    assert authorized.view.record.state.value == "AUTHORIZED"
    assert completed.record.state.value == "VERIFIED"
    assert trust_active is not None
    assert projected_active is not None
    assert trust_active.content_hash == submitted.compiled_content_hash
    assert projected_active.content_hash == trust_active.content_hash


def test_meta_action_is_idempotent_and_candidate_drift_cannot_mutate_active_revision(tmp_path):
    from yuvin.kernel.governed_configuration_mutations import (
        GovernedConfigurationRuntime,
    )

    runtime = GovernedConfigurationRuntime.build_for_tests(
        tmp_path / "governed-config.sqlite3",
        constitution_signing_key=b"c" * 32,
        authority_signing_key=b"a" * 32,
    )
    _constitution(runtime)
    maker = _principal("operator:maker", "policy_author", "operator_command")
    first = runtime.mutation_service.submit(
        record_type="policy",
        candidate=_policy_candidate(),
        actor=maker,
        command_id="activate-refund-policy",
    )
    replay = runtime.mutation_service.submit(
        record_type="policy",
        candidate=_policy_candidate(),
        actor=maker,
        command_id="activate-refund-policy",
    )
    assert replay.record.identity.action_id == first.record.identity.action_id
    assert replay.idempotent_replay is True

    with pytest.raises(ValueError, match="configuration_command_id_conflict"):
        runtime.mutation_service.submit(
            record_type="policy",
            candidate=_policy_candidate(revision_id="rev-002"),
            actor=maker,
            command_id="activate-refund-policy",
        )
    assert runtime.product_control_plane.store.get_active(
        tenant_id="tenant-1",
        environment="sandbox",
        record_type="policy",
        record_id="refund-policy",
    ) is None


def test_configuration_commit_is_recovered_without_second_connector_invocation(tmp_path, monkeypatch):
    from yuvin.kernel.action_lifecycle import ConnectorAttemptStatus
    from yuvin.kernel.governed_configuration_mutations import (
        GovernedConfigurationRuntime,
    )

    runtime = GovernedConfigurationRuntime.build_for_tests(
        tmp_path / "governed-config.sqlite3",
        constitution_signing_key=b"c" * 32,
        authority_signing_key=b"a" * 32,
    )
    _constitution(runtime)
    submitted = runtime.mutation_service.submit(
        record_type="policy",
        candidate=_policy_candidate(),
        actor=_principal("operator:maker", "policy_author", "operator_command"),
        command_id="activate-recoverable-policy",
    )
    authorized = _approve(
        runtime,
        action_id=submitted.record.identity.action_id,
        state_version=submitted.record.state_version,
    )
    invocation_count = 0
    original_apply = runtime.mutation_service._apply_configuration

    def counted_apply(binding):
        nonlocal invocation_count
        invocation_count += 1
        return original_apply(binding)

    monkeypatch.setattr(runtime.mutation_service, "_apply_configuration", counted_apply)
    original_update = (
        runtime.mutation_service.execution_service._store.update_connector_attempt_status_v2
    )
    injected = False

    def fail_after_registry_commit(**kwargs):
        nonlocal injected
        if (
            kwargs.get("to_status") is ConnectorAttemptStatus.RESPONSE_OBSERVED
            and not injected
        ):
            injected = True
            raise RuntimeError("injected_after_configuration_commit")
        return original_update(**kwargs)

    monkeypatch.setattr(
        runtime.mutation_service.execution_service._store,
        "update_connector_attempt_status_v2",
        fail_after_registry_commit,
    )
    with pytest.raises(RuntimeError, match="injected_after_configuration_commit"):
        runtime.mutation_service.resume(
            tenant_id="tenant-1",
            action_id=submitted.record.identity.action_id,
        )
    executing = runtime.transition_service.get_action(
        "tenant-1",
        submitted.record.identity.action_id,
    )
    assert authorized.view.record.state.value == "AUTHORIZED"
    assert executing is not None
    assert executing.state.value == "EXECUTING"
    assert invocation_count == 1

    completed = runtime.mutation_service.resume(
        tenant_id="tenant-1",
        action_id=submitted.record.identity.action_id,
    )

    assert completed.record.state.value == "VERIFIED"
    assert invocation_count == 1


def test_constitution_is_signed_immutable_and_cannot_be_silently_rebootstrapped(tmp_path):
    from yuvin.kernel.governed_configuration_mutations import (
        GovernedConfigurationRuntime,
    )

    runtime = GovernedConfigurationRuntime.build_for_tests(
        tmp_path / "governed-config.sqlite3",
        constitution_signing_key=b"c" * 32,
        authority_signing_key=b"a" * 32,
    )
    first = _constitution(runtime)
    assert runtime.constitution_store.require_active("tenant-1", "sandbox") == first

    from yuvin.kernel.governed_configuration_mutations import (
        TenantGovernanceConstitutionV1,
    )

    changed = TenantGovernanceConstitutionV1.issue(
        tenant_id="tenant-1",
        environment="sandbox",
        constitution_id="tenant-root",
        revision_id="constitution-rev-2",
        required_roles=("governance_admin",),
        quorum=1,
        self_approval_allowed=False,
        approval_ttl_seconds=300,
        deployment_key_id="deployment-root-1",
        recovery_share_hashes=("sha256:" + "2" * 64, "sha256:" + "3" * 64),
        signing_key=b"wrong-deployment-root".ljust(32, b"!"),
    )
    with pytest.raises(ValueError, match="constitution_signature"):
        runtime.constitution_store.bootstrap(
            changed,
            bootstrap_principal_id="installer:root",
            bootstrap_proof_hash="sha256:" + "4" * 64,
        )

    with pytest.raises(ValueError, match="constitution_already_bootstrapped"):
        runtime.constitution_store.bootstrap(
            first,
            bootstrap_principal_id="installer:root",
            bootstrap_proof_hash="sha256:" + "4" * 64,
        )
