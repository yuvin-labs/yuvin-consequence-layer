import pytest


def _settings(tmp_path, *, profile_id: str = "governance"):
    from yuvin.app_settings import YuvinAppSettings

    return YuvinAppSettings.resolve(
        {
            "state_root": str(tmp_path),
            "action_db_path": str(tmp_path / "actions.sqlite3"),
            "console_asset_root": str(tmp_path / "console"),
            "profile_id": profile_id,
        },
        environ={},
    )


def _container_composed_pending_authority_action(tmp_path):
    """Build a real container action that needs a two-principal approval."""

    from yuvin.kernel.action_authority_closure import ApprovalRouteStepV2
    from yuvin.kernel.action_authority_contracts import GovernanceContextSnapshotV2
    from yuvin.kernel.action_governance_context import GovernanceActionBindingV1
    from yuvin.kernel.action_lifecycle import (
        ActionState,
        ArtifactKind,
        ArtifactRef,
        ComponentPrincipalContext,
        TransitionEvidence,
    )
    from yuvin.kernel.action_read_models import canonical_payload_hash
    from yuvin.kernel.action_transition_service import (
        CreateActionCommand,
        TransitionActionCommand,
    )
    from tests.test_action_authority_v2 import _iso, _now, _policy
    from tests.test_action_command_service import _identity, _parameters, _target
    from yuvin.service_container import YuvinServiceContainer, YuvinServiceOverrides

    container = YuvinServiceContainer.build(
        _settings(tmp_path),
        overrides=YuvinServiceOverrides(clock=_now),
    )
    identity = _identity()
    container.transition_service.create(
        CreateActionCommand(
            identity=identity,
            command_id="container-create-action",
            reason_code="proposal_admitted",
        ),
        principal=ComponentPrincipalContext(
            tenant_id=identity.tenant_id,
            principal_id="container:proposal-firewall",
            component_class="test",
            allowed_transition_roles=("create_action",),
        ),
    )
    prior_refs = []
    for index, (from_state, to_state, role, reason_code, kind) in enumerate(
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
        artifact = ArtifactRef(
            tenant_id=identity.tenant_id,
            kind=kind,
            artifact_id=f"container-prior-artifact-{index}",
            subject_action_id=identity.action_id,
            source_system="container-test",
            content_sha256="sha256:" + str(index) * 64,
        )
        container.artifact_resolver.add(artifact)
        prior_refs.append(artifact)
        container.transition_service.transition(
            TransitionActionCommand(
                tenant_id=identity.tenant_id,
                action_id=identity.action_id,
                expected_state=from_state,
                expected_state_version=index,
                to_state=to_state,
                command_id=f"container-transition-{index}",
                reason_code=reason_code,
                evidence=TransitionEvidence(refs=tuple(prior_refs)),
            ),
            principal=ComponentPrincipalContext(
                tenant_id=identity.tenant_id,
                principal_id=f"container:{role}",
                component_class="test",
                allowed_transition_roles=(role,),
            ),
        )

    container.descriptor_store.bind_descriptor(
        identity,
        target=_target(),
        parameters=_parameters(),
    )
    context = GovernanceContextSnapshotV2.issue(
        tenant_id=identity.tenant_id,
        environment="development",
        workflow_id="container-approval-workflow",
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
    container.action_authority_store.put_governance_snapshot(context)
    container.action_authority_store.put_policy_decision(policy)
    container.governance_action_binding_store.activate(
        GovernanceActionBindingV1.issue(
            tenant_id=identity.tenant_id,
            environment=context.environment,
            scope_id=identity.scope_id,
            connector_id=context.connector_id,
            action_type=identity.action_type,
            workflow_id=context.workflow_id,
            workflow_revision_id=context.workflow_revision_id,
            policy_id=policy.policy_id,
            approval_route_id=policy.approval_route_id,
            connection_binding_hash=context.connection_binding_hash,
            activated_by="container-test",
            activated_at=_iso(_now()),
        )
    )
    container.action_authority_closure_service.configure_route(
        tenant_id=identity.tenant_id,
        action_id=identity.action_id,
        route_id=policy.approval_route_id,
        route_revision_id="route-rev-1",
        route_hash="sha256:" + "a" * 64,
        steps=(
            ApprovalRouteStepV2(
                step_id="container-maker-checker",
                required_roles=("authority",),
                quorum=2,
                self_approval_allowed=False,
                expires_in_seconds=300,
            ),
        ),
    )

    from yuvin.kernel.action_command_contracts import (
        ActionCommandRequest,
        TrustedActionPrincipal,
    )

    first_command = ActionCommandRequest(
        action_id=identity.action_id,
        command="approve",
        expected_state=ActionState.PENDING_APPROVAL,
        expected_state_version=3,
        command_id="container-approve-1",
        actor=TrustedActionPrincipal(
            tenant_id=identity.tenant_id,
            principal_id="operator:1",
            roles=("authority", "operator_command"),
        ),
    )
    second_command = ActionCommandRequest(
        action_id=identity.action_id,
        command="approve",
        expected_state=ActionState.PENDING_APPROVAL,
        expected_state_version=3,
        command_id="container-approve-2",
        actor=TrustedActionPrincipal(
            tenant_id=identity.tenant_id,
            principal_id="operator:2",
            roles=("authority", "operator_command"),
        ),
    )
    assert container.artifact_resolver is not container.artifact_registry
    assert canonical_payload_hash(_target()) == identity.target_hash
    return container, identity, first_command, second_command


def test_container_composed_approval_persists_hash_exact_authority_artifacts(tmp_path):
    from yuvin.kernel.action_lifecycle import ActionState, ArtifactKind
    from yuvin.kernel.action_proposal_intake_contracts import sha256_payload

    container, identity, first_command, second_command = _container_composed_pending_authority_action(
        tmp_path
    )
    first = container.action_command_service.handle(first_command)
    completed = container.action_command_service.handle(second_command)

    assert first.status == "approval_recorded_pending_quorum"
    assert completed.view.record.state is ActionState.AUTHORIZED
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
    for artifact in authority_artifacts.values():
        payload = container.artifact_registry.resolve_payload(artifact)
        assert payload
        assert sha256_payload(payload) == artifact.content_sha256
    assert completed.view.descriptor.matches_identity(identity)


def test_container_composed_approval_rolls_back_authority_artifacts_with_transition(
    tmp_path,
    monkeypatch,
):
    import sqlite3

    from yuvin.kernel.action_lifecycle import ActionState, ArtifactKind

    container, identity, first_command, second_command = _container_composed_pending_authority_action(
        tmp_path
    )
    container.action_command_service.handle(first_command)
    before_transitions = container.transition_service.transitions(
        identity.tenant_id,
        identity.action_id,
    )
    original = container.artifact_registry.register_artifact_on_connection

    def _fail_after_first_authority_artifact(connection, ref, *, payload=None):
        original(connection, ref, payload=payload)
        staged_closure = connection.execute(
            """
            SELECT COUNT(*)
              FROM action_authority_closures_v2
             WHERE tenant_id = ? AND action_id = ?
            """,
            (identity.tenant_id, identity.action_id),
        ).fetchone()
        assert staged_closure[0] == 1, "fault must execute inside the authority transition transaction"
        raise RuntimeError("fault_after_authority_artifact_write")

    monkeypatch.setattr(
        container.artifact_registry,
        "register_artifact_on_connection",
        _fail_after_first_authority_artifact,
    )
    with pytest.raises(RuntimeError, match="fault_after_authority_artifact_write"):
        container.action_command_service.handle(second_command)

    assert container.transition_service.get_action(
        identity.tenant_id,
        identity.action_id,
    ).state is ActionState.PENDING_APPROVAL
    assert container.transition_service.transitions(
        identity.tenant_id,
        identity.action_id,
    ) == before_transitions
    assert len(container.action_authority_store.list_attestations(identity.tenant_id, identity.action_id)) == 1
    assert container.action_authority_store.route_closure(identity.tenant_id, identity.action_id) is None
    assert container.action_authority_store.current_authorization_lease(identity.tenant_id, identity.action_id) is None
    with sqlite3.connect(container.settings.action_db_path) as connection:
        row = connection.execute(
            """
            SELECT COUNT(*)
              FROM action_artifacts_v1
             WHERE tenant_id = ? AND subject_action_id = ?
               AND artifact_kind IN (?, ?)
            """,
            (
                identity.tenant_id,
                identity.action_id,
                ArtifactKind.AUTHORITY_DECISION.value,
                ArtifactKind.POLICY_SNAPSHOT.value,
            ),
        ).fetchone()
    assert row[0] == 0


def test_service_container_owns_one_action_graph(tmp_path):
    from yuvin.service_container import YuvinServiceContainer

    container = YuvinServiceContainer.build(_settings(tmp_path))
    report = container.ownership_report()

    assert report["query_and_transition_share_store"] is True
    assert report["command_uses_transition_service"] is True
    assert report["readback_and_compensation_share_work_queue"] is True
    assert report["duplicate_action_service_graph_count"] == 0
    assert report["governance_profile_id"] == "governance"
    assert "dashboard_runtime_configured" not in report
    assert report["authority_store_container_owned"] is True
    assert report["governance_context_compiler_owned"] is True
    assert report["active_governance_action_binding_count"] == 0
    assert report["role_only_authority_active"] is False
    assert report["rich_authority_enforced"] is True
    assert report["authority_enforcement_mode"] == "proof_carrying_v2_local_evaluation"
    assert report["real_readback_closure_owner"] is True
    assert report["real_settlement_closure_owner"] is True
    assert report["real_compensation_closure_owner"] is True
    assert report["closure_scheduler_container_owned"] is True
    assert report["closure_evidence_store_container_owned"] is True
    assert report["closure_workers_production_ready"] is False
    assert report["trusted_source_reader_count"] == 0
    assert report["compensation_program_count"] == 0


def test_service_container_owns_action_pack_runtime_assembler_and_reconciles_safely(tmp_path):
    from yuvin.service_container import YuvinServiceContainer

    settings = _settings(tmp_path)
    container = YuvinServiceContainer.build(settings)
    report = container.ownership_report()

    assert report["action_pack_runtime_factory_registry_owned"] is True
    assert report["action_pack_runtime_factory_count"] == 3
    assert report["action_pack_runtime_assembler_owned"] is True
    assert report["action_pack_qualification_runner_owned"] is True
    assert report["action_pack_connection_activation_service_owned"] is True
    assert report["action_pack_runtime_reconcile_scope"] == {
        "tenant_id": settings.tenant_id,
        "environment_id": settings.qualification_environment_id,
    }
    assert report["action_pack_runtime_ready_count"] == 0
    assert report["action_pack_runtime_readiness"] == []
    factories = container.action_pack_runtime_factory_registry.factories()
    assert len(factories) == 3
    assert [(item.connector_id, item.action_type) for item in factories] == [
        ("github", "close_issue"),
        ("github", "create_issue"),
        ("stripe", "issue_refund"),
    ]
    assert container.action_pack_runtime_readiness.ready_count == 0
    assert container.canonical_action_runtime_registry.registration_count == 0
    assert container.action_pack_qualification_runner is not None


def test_service_container_api_runner_qualification_survives_local_restart(tmp_path):
    from tests.test_yuvin_action_pack_qualification_runner import (
        _actor,
        _connection,
        _evidence_bundle,
        _github_bundle_and_contract,
    )
    from yuvin.app_settings import YuvinAppSettings
    from yuvin.service_container import YuvinServiceContainer

    settings = YuvinAppSettings.resolve(
        {
            "auth_mode": "test",
            "profile_id": "governance",
            "state_root": str(tmp_path / "state"),
            "action_db_path": str(tmp_path / "state" / "actions.sqlite3"),
            "console_asset_root": str(tmp_path / "console"),
            "qualification_environment_id": "sandbox",
        },
        environ={"YUVIN_TENANT_ID": "tenant-a"},
    )
    first = YuvinServiceContainer.build(settings)
    bundle, contract = _github_bundle_and_contract(
        tenant_id="tenant-a",
        environment_id="sandbox",
    )
    binding = _connection(contract, tenant_id="tenant-a")
    first.connector_bundle_registry.activate(
        bundle,
        activation_principal_id="operator:bundle",
    )
    first.connector_connection_store.create(binding)

    issued = first.action_pack_qualification_runner.qualify_from_api(
        {
            "connector_id": "github",
            "action_type": "create_issue",
            "connection_id": "github-sandbox",
            "environment": "sandbox",
            "resource": "repo-id-1",
            "campaign_id": "campaign-1",
            "max_effect_count": 1,
            "confirm_external_effects": True,
            "qualification_evidence": _evidence_bundle(),
        },
        actor=_actor(tenant_id="tenant-a"),
    )

    restarted = YuvinServiceContainer.build(settings)
    resolved = restarted.connector_action_qualification_registry.resolve_required(
        tenant_id="tenant-a",
        environment_id="sandbox",
        connector_id="github",
        action_type="create_issue",
        connector_release_id=contract.connector_release_id,
        action_contract_hash=contract.contract_hash,
        implementation_build_hash=contract.connector_implementation_hash,
        external_authority_domain_id=binding.external_authority_domain_id,
        connection_binding_hash=binding.binding_hash,
        required_tier="external_sandbox",
    )

    assert issued["activated"] is True
    assert resolved.qualification_hash == issued["qualification_hash"]


def test_service_container_local_qualification_survives_container_rebuild(tmp_path):
    from tests.test_yuvin_action_pack_qualification_runner import (
        _actor,
        _connection,
        _evidence_bundle,
        _github_bundle_and_contract,
    )
    from yuvin.app_settings import YuvinAppSettings
    from yuvin.service_container import YuvinServiceContainer

    state_root = tmp_path / "state"
    action_db_path = state_root / "actions.sqlite3"

    def settings():
        return YuvinAppSettings.resolve(
            {
                "auth_mode": "test",
                "profile_id": "governance",
                "state_root": str(state_root),
                "action_db_path": str(action_db_path),
                "console_asset_root": str(tmp_path / "console"),
                "qualification_environment_id": "sandbox",
            },
            environ={"YUVIN_TENANT_ID": "tenant-a"},
        )

    resolved_settings = settings()
    first = YuvinServiceContainer.build(resolved_settings)
    bundle, contract = _github_bundle_and_contract(
        tenant_id="tenant-a",
        environment_id="sandbox",
    )
    binding = _connection(contract, tenant_id="tenant-a")
    first.connector_bundle_registry.activate(
        bundle,
        activation_principal_id="operator:bundle",
    )
    first.connector_connection_store.create(binding)
    issued = first.action_pack_qualification_runner.qualify_from_api(
        {
            "connector_id": "github",
            "action_type": "create_issue",
            "connection_id": "github-sandbox",
            "environment": "sandbox",
            "resource": "repo-id-1",
            "campaign_id": "campaign-1",
            "max_effect_count": 1,
            "confirm_external_effects": True,
            "qualification_evidence": _evidence_bundle(),
        },
        actor=_actor(tenant_id="tenant-a"),
    )

    restarted = YuvinServiceContainer.build(resolved_settings)
    resolved = restarted.connector_action_qualification_registry.resolve_required(
        tenant_id="tenant-a",
        environment_id="sandbox",
        connector_id="github",
        action_type="create_issue",
        connector_release_id=contract.connector_release_id,
        action_contract_hash=contract.contract_hash,
        implementation_build_hash=contract.connector_implementation_hash,
        external_authority_domain_id=binding.external_authority_domain_id,
        connection_binding_hash=binding.binding_hash,
        required_tier="external_sandbox",
    )

    assert issued["activated"] is True
    assert resolved.qualification_hash == issued["qualification_hash"]


def test_service_container_restarted_action_pack_runtime_satisfies_closure_wiring(tmp_path):
    from yuvin.kernel.action_packs.starters import (
        load_action_pack_starter,
    )
    from yuvin.kernel.connector_connections import (
        ConnectionBindingV1,
        ConnectorSecretRefV1,
    )
    from yuvin.kernel.connector_definition_v2 import (
        compile_connector_definition,
    )
    from tests.test_yuvin_action_pack_qualification_runner import (
        _actor,
        _evidence_bundle,
    )
    from yuvin.app_settings import YuvinAppSettings
    from yuvin.service_container import YuvinServiceContainer

    settings = YuvinAppSettings.resolve(
        {
            "auth_mode": "test",
            "profile_id": "governance",
            "state_root": str(tmp_path / "state"),
            "action_db_path": str(tmp_path / "state" / "actions.sqlite3"),
            "console_asset_root": str(tmp_path / "console"),
            "qualification_environment_id": "sandbox",
        },
        environ={"YUVIN_TENANT_ID": "tenant-a"},
    )
    compiled = compile_connector_definition(
        load_action_pack_starter("github-issue").render(),
        tenant_id="tenant-a",
        environment_id="sandbox",
        effective_from="2026-08-12T00:00:00Z",
        expires_at="2027-08-12T00:00:00Z",
    )
    contract = compiled.action_contract_map["create_issue"]
    connection = ConnectionBindingV1.create(
        tenant_id="tenant-a",
        connection_id="github-starter-sandbox",
        connector_id="github",
        connector_release_id=contract.connector_release_id,
        auth_scheme_id="github_app_installation",
        secret_refs=(
            ConnectorSecretRefV1(
                tenant_id="tenant-a",
                connection_id="github-starter-sandbox",
                provider="developer_encrypted",
                name="github_app_private_key_ref",
                version="v1",
            ),
        ),
        discovered_identity={
            "app_id": "12345",
            "installation_id": "install-1",
            "account_login": "ducon-sandbox",
            "repository_id": "repo-id-1",
            "repository_node_id": "R_repo",
            "repository_full_name": "acme/sandbox",
        },
        granted_scopes=("issues:write", "metadata:read"),
        required_scopes=("issues:write", "metadata:read"),
        allowed_resources=("repository:repo-id-1",),
        status="ready",
        scope_drift=False,
        created_at="2026-08-12T00:00:00Z",
        expires_at="2027-08-12T00:00:00Z",
    )

    first = YuvinServiceContainer.build(settings)
    first.connector_bundle_registry.activate(
        compiled.bundle,
        activation_principal_id="operator:bundle",
    )
    first.connector_connection_store.create(connection)
    issued = first.action_pack_qualification_runner.qualify_from_api(
        {
            "connector_id": "github",
            "action_type": "create_issue",
            "connection_id": connection.connection_id,
            "environment": "sandbox",
            "resource": "repository:repo-id-1",
            "campaign_id": "campaign-closure-wiring",
            "max_effect_count": 1,
            "confirm_external_effects": True,
            "qualification_evidence": _evidence_bundle(),
        },
        actor=_actor(tenant_id="tenant-a"),
    )
    assert issued["activated"] is True
    assert issued["runtime_binding_ready"] is True

    restarted = YuvinServiceContainer.build(settings)
    report = restarted.ownership_report()

    assert report["action_pack_runtime_ready_count"] == 1
    assert report["canonical_action_runtime_binding_count"] == 1
    assert report["dynamic_runtime_source_reader_count"] == 1
    assert report["available_source_reader_count"] == 1
    assert report["compensation_program_count"] == 1
    assert report["closure_workers_production_ready"] is True
    assert report["active_governance_action_binding_count"] == 1

    preflight = restarted.governance_context_compiler.preflight_connector_qualification(
        tenant_id="tenant-a",
        scope_id="workspace-1",
        connector_contract=contract,
        target={"repository_id": "repo-id-1"},
        parameters={
            "repository_id": "repo-id-1",
            "title": "pilot issue",
            "body": "pilot body",
        },
    )
    assert preflight["qualification_hash"] == issued["qualification_hash"]
    assert preflight["external_authority_domain_id"] == connection.external_authority_domain_id


def test_service_container_projects_governed_connector_bundle_into_runtime_registry(tmp_path):
    from yuvin.kernel.connector_bundle_registry import (
        connector_bundles_from_snapshot_registry,
    )
    from yuvin.kernel.connector_contract_registry import (
        production_connector_contract_registry,
    )
    from yuvin.kernel.product_control_plane import (
        CompiledProductRecordV1,
        SQLiteProductControlPlaneStore,
        YuvinProductControlPlaneService,
    )
    from yuvin.service_container import YuvinServiceContainer

    settings = _settings(tmp_path)
    bundle = next(
        item
        for item in connector_bundles_from_snapshot_registry(
            production_connector_contract_registry(),
            tenant_id=settings.tenant_id,
            environment_id=settings.qualification_environment_id,
            qualification_tier="development",
        )
        if item.connector_id == "github"
    )
    control = YuvinProductControlPlaneService(
        SQLiteProductControlPlaneStore(settings.action_db_path)
    )
    control.store.activate_record_and_record_command(
        CompiledProductRecordV1(
            schema_version=bundle.schema_version,
            tenant_id=bundle.tenant_id,
            environment=bundle.environment_id,
            record_type="connector_bundle",
            record_id=bundle.connector_id,
            revision_id=bundle.release_hash,
            content_hash=bundle.content_hash,
            payload=bundle.to_dict(),
        ),
        actor_id="operator:connector-admin",
        command_id="install-github",
        fingerprint="sha256:" + "1" * 64,
        require_approval_hash="sha256:" + "2" * 64,
        result_metadata={
            "schema_version": "yuvin.governed_configuration_connector_result.v1",
            "writer": "governed_configuration_connector",
            "canonical_action_state_mutated": False,
        },
    )

    container = YuvinServiceContainer.build(settings)

    active = container.connector_bundle_registry.get_active(
        tenant_id=settings.tenant_id,
        environment_id=settings.qualification_environment_id,
        connector_id="github",
    )
    assert active.content_hash == bundle.content_hash


def test_service_container_exposes_only_governance_composition(tmp_path):
    from yuvin.service_container import YuvinServiceContainer

    container = YuvinServiceContainer.build(_settings(tmp_path))
    report = container.ownership_report()

    assert container.governance_profile_id == "governance"
    assert report["governance_profile_id"] == "governance"
    assert "dashboard_runtime_configured" not in report
    assert not hasattr(container, "runtime_profile")
    assert not hasattr(container, "capability_runtime")


def test_two_containers_are_isolated(tmp_path):
    from yuvin.service_container import YuvinServiceContainer

    first = YuvinServiceContainer.build(_settings(tmp_path / "one"))
    second = YuvinServiceContainer.build(_settings(tmp_path / "two"))

    assert first.action_store is not second.action_store
    assert first.transition_service is not second.transition_service
    assert first.command_work_queue is not second.command_work_queue


@pytest.mark.parametrize(
    ("runtime_mode", "qualification_environment", "reason"),
    (
        (
            "single_tenant_pilot",
            "development",
            "pilot runtime requires a non-development qualification environment",
        ),
        (
            "production",
            "sandbox",
            "production runtime requires qualification environment=production",
        ),
    ),
)
def test_strict_runtime_rejects_mismatched_qualification_environment(
    tmp_path,
    monkeypatch,
    runtime_mode,
    qualification_environment,
    reason,
):
    from yuvin.app_settings import YuvinAppSettings
    from yuvin.service_container import YuvinServiceContainer

    monkeypatch.setenv("YUVIN_RUNTIME_MODE", runtime_mode)
    settings = YuvinAppSettings.resolve(
        {
            "state_root": str(tmp_path / "state"),
            "action_db_path": str(tmp_path / "state" / "actions.sqlite3"),
            "console_asset_root": str(tmp_path / "console"),
            "qualification_environment_id": qualification_environment,
        },
        environ={},
    )

    with pytest.raises(ValueError, match=reason):
        YuvinServiceContainer.build(settings)


def test_single_tenant_pilot_requires_external_connector_qualification(
    tmp_path,
    monkeypatch,
):
    from yuvin.app_settings import YuvinAppSettings
    from yuvin.service_container import YuvinServiceContainer

    monkeypatch.setenv("YUVIN_RUNTIME_MODE", "single_tenant_pilot")
    settings = YuvinAppSettings.resolve(
        {
            "state_root": str(tmp_path / "state"),
            "action_db_path": str(tmp_path / "state" / "actions.sqlite3"),
            "console_asset_root": str(tmp_path / "console"),
            "qualification_environment_id": "sandbox",
        },
        environ={},
    )

    container = YuvinServiceContainer.build(settings)

    assert container.governance_context_compiler.require_connector_qualification is True
    assert container.governance_context_compiler.required_qualification_tier == (
        "external_sandbox"
    )


def test_trusted_proxy_requires_injected_identity_resolver(tmp_path, monkeypatch):
    import pytest

    from yuvin.kernel.action_command_contracts import TrustedActionPrincipal
    from yuvin.app_settings import YuvinAppSettings
    from yuvin.service_container import TrustedPrincipalProvider, YuvinServiceContainer, YuvinServiceOverrides

    settings = YuvinAppSettings.resolve(
        {
            "host": "0.0.0.0",
            "state_root": str(tmp_path),
            "action_db_path": str(tmp_path / "actions.sqlite3"),
        },
        environ={"YUVIN_PRODUCTION_IDENTITY_PROVIDER": "trusted-proxy"},
    )
    with pytest.raises(RuntimeError, match="injected production identity provider"):
        YuvinServiceContainer.build(settings)

    provider = TrustedPrincipalProvider(
        auth_mode="trusted_proxy",
        provider_id="trusted-proxy",
        principal_resolver=lambda _request: TrustedActionPrincipal(
            tenant_id="tenant-1",
            principal_id="operator-1",
            roles=("authority", "operator_command"),
        ),
    )
    monkeypatch.setenv("YUVIN_GOVERNANCE_CONSTITUTION_SIGNING_KEY", "c" * 48)
    monkeypatch.setenv("YUVIN_GOVERNANCE_CONSTITUTION_KEY_ID", "kms:constitution-key-1")
    container = YuvinServiceContainer.build(settings, overrides=YuvinServiceOverrides(principal_provider=provider))

    assert container.principal_provider.provider_id == "trusted-proxy"
    assert container.ownership_report()["trusted_principal_provider"]["resolver_configured"] is True
    assert container.ownership_report()["production_authority_blocked"] is True


def test_nonlocal_container_only_enables_rich_authority_with_deployment_key(tmp_path, monkeypatch):
    from yuvin.kernel.action_command_contracts import TrustedActionPrincipal
    from yuvin.app_settings import YuvinAppSettings
    from yuvin.service_container import TrustedPrincipalProvider, YuvinServiceContainer, YuvinServiceOverrides

    monkeypatch.setenv("YUVIN_AUTHORITY_ATTESTATION_SIGNING_KEY", "k" * 48)
    monkeypatch.setenv("YUVIN_AUTHORITY_SIGNING_KEY_ID", "kms:authority-key-1")
    monkeypatch.setenv("YUVIN_GOVERNANCE_CONSTITUTION_SIGNING_KEY", "c" * 48)
    monkeypatch.setenv("YUVIN_GOVERNANCE_CONSTITUTION_KEY_ID", "kms:constitution-key-1")
    settings = YuvinAppSettings.resolve(
        {
            "host": "0.0.0.0",
            "state_root": str(tmp_path),
            "action_db_path": str(tmp_path / "actions.sqlite3"),
        },
        environ={"YUVIN_PRODUCTION_IDENTITY_PROVIDER": "trusted-proxy"},
    )
    provider = TrustedPrincipalProvider(
        auth_mode="trusted_proxy",
        provider_id="trusted-proxy",
        principal_resolver=lambda _request: TrustedActionPrincipal(
            tenant_id="tenant-1",
            principal_id="operator-1",
            roles=("authority", "operator_command"),
            identity_provider_id="trusted-proxy",
            identity_session_hash="sha256:" + "1" * 64,
            identity_jti_hash="sha256:" + "2" * 64,
            acr="mfa",
            amr=("pwd", "otp"),
            auth_time="2026-07-28T00:00:00Z",
            trust_source="injected_trusted_proxy",
        ),
    )

    container = YuvinServiceContainer.build(
        settings,
        overrides=YuvinServiceOverrides(principal_provider=provider),
    )
    report = container.ownership_report()

    assert report["authority_enforcement_mode"] == "proof_carrying_v2"
    assert report["rich_authority_enforced"] is True
    assert report["role_only_authority_active"] is False
    assert report["direct_product_trust_activation_allowed"] is False
    assert report["production_authority_blocked"] is False


def test_development_passport_signer_rejects_plaintext_compat_without_material(
    tmp_path, monkeypatch
):
    from yuvin.service_container import YuvinServiceContainer, YuvinServiceOverrides

    monkeypatch.setenv("YUVIN_ALLOW_PLAINTEXT_LOCAL_SECRETS", "1")

    with pytest.raises(
        RuntimeError, match="passport.development_signing_backend_unavailable"
    ):
        YuvinServiceContainer.build(
            _settings(tmp_path),
            overrides=YuvinServiceOverrides(
                enable_development_passport_worker=True
            ),
        )

    assert not (tmp_path / "consequence_passport" / "development").exists()


def test_development_passport_signer_rejects_preexisting_plaintext_key(
    tmp_path, monkeypatch
):
    import base64
    import json
    import os

    from yuvin.service_container import YuvinServiceContainer, YuvinServiceOverrides

    if os.name != "nt":
        pytest.skip("Windows DPAPI custody is unavailable on this platform")
    monkeypatch.delenv("YUVIN_ALLOW_PLAINTEXT_LOCAL_SECRETS", raising=False)
    settings = _settings(tmp_path)
    signing_root = tmp_path / "consequence_passport" / "development"
    signing_root.mkdir(parents=True)
    private_path = signing_root / "ed25519-private.protected.json"
    private_path.write_text(
        json.dumps(base64.urlsafe_b64encode(b"p" * 32).decode("ascii")),
        encoding="utf-8",
    )
    with pytest.raises(
        RuntimeError, match="passport.development_signing_material_protection_invalid"
    ):
        YuvinServiceContainer.build(
            settings,
            overrides=YuvinServiceOverrides(
                enable_development_passport_worker=True
            ),
        )

    assert not (signing_root / "trust-bundle.v2.json").exists()


@pytest.mark.parametrize("stored_kind", ["wrong-purpose", "malformed"])
def test_development_passport_signer_rejects_nonconforming_dpapi_envelope(
    tmp_path, monkeypatch, stored_kind
):
    import base64
    import json
    import os

    from yuvin.kernel.security.local_secret_storage import protect_secret
    from yuvin.service_container import YuvinServiceContainer, YuvinServiceOverrides

    if os.name != "nt":
        pytest.skip("Windows DPAPI custody is unavailable on this platform")
    monkeypatch.delenv("YUVIN_ALLOW_PLAINTEXT_LOCAL_SECRETS", raising=False)
    settings = _settings(tmp_path)
    signing_root = tmp_path / "consequence_passport" / "development"
    signing_root.mkdir(parents=True)
    if stored_kind == "wrong-purpose":
        protected = protect_secret(
            json.dumps(
                {
                    "private_key_b64url": base64.urlsafe_b64encode(b"p" * 32).decode(
                        "ascii"
                    ),
                    "purpose": "another.development.purpose",
                },
                sort_keys=True,
                separators=(",", ":"),
            ),
            purpose="yuvin.consequence_passport.development.ed25519.v2",
        )
    else:
        protected = {
            "schema_version": "yuvin.local_secret.v1",
            "backend": "windows_dpapi",
            "purpose": "yuvin.consequence_passport.development.ed25519.v2",
            "ciphertext": "not-valid-base64!",
        }
    (signing_root / "ed25519-private.protected.json").write_text(
        json.dumps(protected), encoding="utf-8"
    )

    with pytest.raises(
        RuntimeError,
        match="passport.development_signing_material_(?:protection_)?invalid",
    ):
        YuvinServiceContainer.build(
            settings,
            overrides=YuvinServiceOverrides(
                enable_development_passport_worker=True
            ),
        )

    assert not (signing_root / "trust-bundle.v2.json").exists()


def test_development_passport_signer_preserves_dpapi_material_and_trust_on_reopen(
    tmp_path, monkeypatch
):
    import json
    import os

    from yuvin.kernel.security.local_secret_storage import unprotect_secret
    from yuvin.service_container import YuvinServiceContainer, YuvinServiceOverrides

    if os.name != "nt":
        pytest.skip("Windows DPAPI custody is unavailable on this platform")
    monkeypatch.delenv("YUVIN_ALLOW_PLAINTEXT_LOCAL_SECRETS", raising=False)
    overrides = YuvinServiceOverrides(enable_development_passport_worker=True)
    settings = _settings(tmp_path)
    first = YuvinServiceContainer.build(settings, overrides=overrides)
    signing_root = tmp_path / "consequence_passport" / "development"
    private_path = signing_root / "ed25519-private.protected.json"
    trust_path = signing_root / "trust-bundle.v2.json"
    private_before = private_path.read_bytes()
    trust_before = trust_path.read_bytes()
    protected = json.loads(private_before)
    protected_payload = json.loads(
        unprotect_secret(
            protected,
            purpose="yuvin.consequence_passport.development.ed25519.v2",
        )
    )

    second = YuvinServiceContainer.build(settings, overrides=overrides)

    assert protected["schema_version"] == "yuvin.local_secret.v1"
    assert protected["backend"] == "windows_dpapi"
    assert protected["purpose"] == (
        "yuvin.consequence_passport.development.ed25519.v2"
    )
    assert isinstance(protected["ciphertext"], str) and protected["ciphertext"]
    assert protected_payload["purpose"] == (
        "yuvin.consequence_passport.development.ed25519.v2"
    )
    assert isinstance(protected_payload["private_key_b64url"], str)
    assert private_path.read_bytes() == private_before
    assert trust_path.read_bytes() == trust_before
    assert (
        first.consequence_passport_trust_bundle_path
        == second.consequence_passport_trust_bundle_path
        == trust_path
    )
