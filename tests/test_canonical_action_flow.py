from __future__ import annotations

from datetime import datetime, timedelta, timezone


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _future_iso() -> str:
    return (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat().replace(
        "+00:00", "Z"
    )


def test_evidence_policy_trusts_the_canonical_provider_source_for_stripe():
    """A new Stripe runtime must not be forced onto the legacy stripe_source alias."""

    from yuvin.kernel.action_evidence_contracts import (
        trusted_evidence_policy_for_contract,
    )
    from yuvin.kernel.connector_contract_registry import (
        production_connector_contract_registry,
    )

    contract = production_connector_contract_registry().resolve(
        "stripe", "issue_refund"
    )
    policy = trusted_evidence_policy_for_contract(
        tenant_id="tenant-a",
        scope_id="workspace-1",
        connector_snapshot=contract,
        evidence_category="stripe_refund_guard_verified",
    )

    assert "stripe" in policy.allowed_source_systems
    assert "stripe" in policy.trusted_issuer_ids
    # The historical qualification label remains usable for read-only evidence.
    assert "stripe_source" in policy.allowed_source_systems
    # Test-only source identities must never become evidence issuers for a
    # real Stripe action merely because they share the generic policy helper.
    assert "fake_payment_ledger" not in policy.allowed_source_systems
    assert "fake_travel_policy_source" not in policy.allowed_source_systems
    assert "phase9_fake_source_adapter" not in policy.trusted_verifier_ids


def _contract():
    from yuvin.kernel.action_proposal_intake_contracts import (
        ConnectorActionContractSnapshotV2,
    )

    return ConnectorActionContractSnapshotV2(
        connector_id="test_payment",
        connector_release_id="test-payment@1",
        connector_spec_hash="sha256:test-payment-spec",
        action_type="issue_refund",
        risk_tier="standard",
        approval_required=True,
        effect_bearing=True,
        readback_required=True,
        idempotency_fields=("order_id",),
        target_schema={"required": ["order_id"]},
        parameter_schema={"required": ["order_id", "reason"]},
        allowed_agent_supplied_fields=("order_id", "reason"),
        trusted_resolver_fields=("customer_id",),
        kernel_generated_fields=("effect_token",),
        secret_reference_fields=(),
        evidence_requirements=("refund_proof",),
        readback_identity_fields=("order_id",),
        canonical_source_identity_rules={"order_id": "$.order_id"},
        connector_implementation_hash="sha256:test-payment-impl",
    )


def _candidate():
    from yuvin.kernel.action_proposal_intake_contracts import sha256_payload

    payload = {
        "provider_id": "test-agent",
        "provider_model_id": "test-model",
        "provider_request_id": "request-1",
        "provider_proposal_id": "proposal-1",
        "idempotency_key": "refund-order-123",
        "connector_id": "test_payment",
        "action_type": "issue_refund",
        "target_claim": {"order_id": "order-123"},
        "parameters_claim": {"order_id": "order-123", "reason": "damaged"},
        "claimed_evidence_handles": (),
        "expected_external_mutation": True,
        "proposal_created_at": _now_iso(),
    }
    payload["provider_payload_hash"] = sha256_payload(payload)
    return payload


def _principal():
    from yuvin.kernel.action_command_contracts import TrustedActionPrincipal

    return TrustedActionPrincipal(
        tenant_id="tenant-a",
        principal_id="agent:test",
        roles=("proposal_submitter",),
        trust_source="test",
    )


def _admit_trusted_evidence(intake) -> str:
    from yuvin.kernel.action_proposal_intake_contracts import sha256_payload
    from yuvin.kernel.action_trusted_evidence_sources import (
        SQLiteConnectorEvidenceIngestionWriter,
        SourceReadReceiptV1,
        TrustedEvidenceSourceSnapshotV1,
        connector_evidence_ingestion_capability,
    )

    contract = _contract()
    handle = "evidence:order-123"
    snapshot = TrustedEvidenceSourceSnapshotV1(
        handle=handle,
        tenant_id="tenant-a",
        scope_id="workspace-1",
        connector_id=contract.connector_id,
        action_type=contract.action_type,
        subject_kind="order",
        subject_id="order-123",
        category="refund_proof",
        source_system="test_payment_ledger",
        source_snapshot_id="snapshot-order-123",
        observed_at=_now_iso(),
        expires_at=_future_iso(),
        payload={"order_id": "order-123", "refund_allowed": True},
        parameter_bounds={"order_id": "order-123"},
    )
    capability = connector_evidence_ingestion_capability(
        tenant_id="tenant-a",
        connector_snapshot=contract,
        source_system=snapshot.source_system,
        adapter_build_id="test-payment-source@1",
        issued_to_component_id="test-payment-source",
    )
    receipt = SourceReadReceiptV1(
        tenant_id="tenant-a",
        connector_id=contract.connector_id,
        connector_release_id=contract.connector_release_id,
        connector_spec_hash=contract.connector_spec_hash,
        connector_contract_hash=contract.contract_hash,
        action_type=contract.action_type,
        source_system=snapshot.source_system,
        adapter_build_id=capability.adapter_build_id,
        handle=handle,
        subject_id="order-123",
        exact_source_identity=snapshot.exact_source_identity,
        retrieval_command_id="read:test_payment:order-123",
        source_response_hash=sha256_payload(snapshot.payload),
        observed_at=snapshot.observed_at,
        expires_at=snapshot.expires_at,
        authenticated=True,
        source_authentication_hash=sha256_payload({"source": snapshot.source_system, "handle": handle}),
    )
    SQLiteConnectorEvidenceIngestionWriter(
        intake._evidence_source_resolver.path,
        capability=capability,
    ).ingest_source_snapshot(
        snapshot,
        connector_snapshot=contract,
        source_read_receipt=receipt,
    )
    return handle


def _build_flow(tmp_path, *, evidence_requirement_resolver=None, intelligence_bridge=None):
    from yuvin.kernel.action_artifact_store import SQLiteActionArtifactRegistry
    from yuvin.kernel.action_closure_runtime import (
        CanonicalLocalClosureWorkerRuntime,
        CanonicalReadbackRetryKernel,
        SQLiteClosureEvidenceStore,
        SQLiteRecoveryCaseStore,
        TrustedSourceReaderRegistry,
    )
    from yuvin.kernel.action_command_work import SQLiteActionCommandWorkQueue
    from yuvin.kernel.action_execution_attempts import (
        CanonicalActionExecutionMembrane,
    )
    from yuvin.kernel.action_proposal_intake import (
        CanonicalProposalIntakeService,
        SQLiteProposalIntakeStore,
    )
    from yuvin.kernel.action_readback_transitions import (
        CanonicalActionReadbackTransitionService,
    )
    from yuvin.kernel.action_reservations import (
        CanonicalConsequenceReservationService,
    )
    from yuvin.kernel.action_state_store import SQLiteActionStateStore
    from yuvin.kernel.action_transition_service import (
        CanonicalActionTransitionService,
    )
    from yuvin.kernel.action_trusted_evidence_sources import (
        SQLiteTrustedEvidenceSourceResolver,
    )
    from yuvin.kernel.canonical_action_flow import (
        CanonicalActionFlowService,
        CanonicalActionRuntimeBinding,
        CanonicalActionRuntimeRegistry,
    )
    from yuvin.kernel.connector_contract_registry import (
        InMemoryConnectorContractRegistry,
    )
    from yuvin.kernel.connector_worker import (
        GovernedConnectorExecutorRegistry,
    )

    db = tmp_path / "canonical-flow.sqlite3"
    store = SQLiteActionStateStore(db)
    artifacts = SQLiteActionArtifactRegistry(db)
    transitions = CanonicalActionTransitionService(
        store=store,
        artifact_resolver=artifacts,
    )
    intake = CanonicalProposalIntakeService(
        action_store=store,
        transition_service=transitions,
        descriptor_store=__import__(
            "yuvin.kernel.action_descriptor_store",
            fromlist=["SQLiteActionDescriptorStore"],
        ).SQLiteActionDescriptorStore(db),
        artifact_registry=artifacts,
        contract_registry=InMemoryConnectorContractRegistry((_contract(),)),
        intake_store=SQLiteProposalIntakeStore(db),
        evidence_source_resolver=SQLiteTrustedEvidenceSourceResolver(db),
        evidence_requirement_resolver=evidence_requirement_resolver,
        auto_admit_evidence=False,
    )
    readers = TrustedSourceReaderRegistry()
    queue = SQLiteActionCommandWorkQueue(db)
    readback = CanonicalReadbackRetryKernel(
        action_store=store,
        readback_service=CanonicalActionReadbackTransitionService(
            store=store,
            artifact_resolver=artifacts,
        ),
        source_readers=readers,
        recovery_cases=SQLiteRecoveryCaseStore(db),
        closure_evidence=SQLiteClosureEvidenceStore(db),
    )
    closures = CanonicalLocalClosureWorkerRuntime(
        action_store=store,
        work_queue=queue,
        readback_kernel=readback,
        settlement_kernel=None,
        compensation_kernel=None,
    )
    executor_registry = GovernedConnectorExecutorRegistry()
    runtime_registry = CanonicalActionRuntimeRegistry()
    flow = CanonicalActionFlowService(
        proposal_intake_service=intake,
        transition_service=transitions,
        action_store=store,
        artifact_registry=artifacts,
        descriptor_store=intake._descriptor_store,
        contract_registry=InMemoryConnectorContractRegistry((_contract(),)),
        reservation_service=CanonicalConsequenceReservationService(
            store=store,
            artifact_resolver=artifacts,
        ),
        execution_service=CanonicalActionExecutionMembrane(
            store=store,
            artifact_resolver=artifacts,
        ),
        source_readers=readers,
        closure_worker_runtime=closures,
        work_queue=queue,
        runtime_registry=runtime_registry,
        executor_registry=executor_registry,
        intelligence_bridge=intelligence_bridge,
    )
    return flow, intake, store, runtime_registry, executor_registry


def test_canonical_proposal_acceptance_binds_the_trusted_scope(tmp_path):
    flow, _intake, store, _runtime_registry, _executor_registry = _build_flow(tmp_path)

    accepted = flow.accept_proposal(
        _candidate(),
        principal=_principal(),
        scope_id="company-support-west",
    )

    record = store.get_action_v2("tenant-a", accepted.canonical_action_id)
    assert record is not None
    assert record.identity.scope_id == "company-support-west"


def test_canonical_flow_is_the_one_durable_path_from_proposal_to_verified(tmp_path):
    from yuvin.kernel.action_command_contracts import (
        ActionCommandKind,
        ActionCommandRequest,
        TrustedActionPrincipal,
    )
    from yuvin.kernel.action_command_journal import SQLiteActionCommandJournal
    from yuvin.kernel.action_command_service import (
        ActionCommandService,
        SimpleAuthorityService,
    )
    from yuvin.kernel.canonical_action_flow import (
        CanonicalActionRuntimeBinding,
    )
    from yuvin.kernel.readback import (
        ReadbackDecision,
        source_bound_readback_metadata,
    )

    flow, intake, store, runtime_registry, executor_registry = _build_flow(tmp_path)
    evidence_handle = _admit_trusted_evidence(intake)
    observed_contexts = []

    class _Executor:
        governed_dispatch_executor = True

        def __call__(self, context):
            observed_contexts.append(context)
            return {"status": "accepted", "provider_commit": context.idempotency_key}

    executor = _Executor()
    executor_registry.register(executor)

    def source_reader(request):
        return ReadbackDecision(
            decision_id=f"readback:{request.action_id}",
            plan_id=request.readback_plan_id,
            contract_id="test-payment-readback.v1",
            source_system="test_payment_ledger",
            observed=True,
            commit_token_observed=True,
            state={"order_id": "order-123", "status": "refunded"},
            consistency_status="consistent",
            verification_status="readback_verified",
            reason="exact_source_state_observed",
            metadata=source_bound_readback_metadata(
                action_id=request.action_id,
                effect_id=request.effect_id,
                operation_id=request.operation_id,
                commit_token=request.commit_token,
                readback_plan_id=request.readback_plan_id,
                source_system=request.source_system,
            ),
        )

    runtime_registry.register(
        CanonicalActionRuntimeBinding(
            tenant_id="tenant-a",
            connector_id="test_payment",
            action_type="issue_refund",
            source_system="test_payment_ledger",
            reader_release_id="test-payment-reader@1",
            evidence_acquirer=lambda _context: (evidence_handle,),
            dispatch_request_builder=lambda context: {
                "order_id": context.descriptor.target["order_id"],
                "reason": context.descriptor.parameters["reason"],
                "refund_effect": "customer_refund",
            },
            executor=executor,
            source_reader=source_reader,
        )
    )

    proposed = flow.submit(_candidate(), principal=_principal())
    assert proposed.canonical_state == "PENDING_APPROVAL"
    record = store.get_action_v2("tenant-a", proposed.canonical_action_id)
    assert record is not None and record.state.value == "PENDING_APPROVAL"

    commands = ActionCommandService(
        transition_service=flow.transition_service,
        descriptor_store=intake._descriptor_store,
        command_journal=SQLiteActionCommandJournal(tmp_path / "canonical-flow.sqlite3"),
        artifact_resolver=flow.artifact_registry,
        authority_service=SimpleAuthorityService(),
        post_command_hook=flow.after_action_command,
    )
    approved = commands.handle(
        ActionCommandRequest(
            action_id=record.identity.action_id,
            command=ActionCommandKind.APPROVE,
            expected_state=record.state,
            expected_state_version=record.state_version,
            command_id="approve-1",
            actor=TrustedActionPrincipal(
                tenant_id="tenant-a",
                principal_id="operator:alice",
                roles=("authority", "operator_command"),
                trust_source="test",
            ),
        )
    )
    flow.run_until_idle()

    final = store.get_action_v2("tenant-a", proposed.canonical_action_id)
    assert final is not None and final.state.value == "VERIFIED"
    assert len(observed_contexts) == 1
    assert observed_contexts[0].dispatch_request == {
        "order_id": "order-123",
        "reason": "damaged",
        "refund_effect": "customer_refund",
    }


def test_recover_open_actions_primes_source_reader_for_pending_readback(tmp_path):
    from yuvin.kernel.action_command_contracts import (
        ActionCommandKind,
        ActionCommandRequest,
        TrustedActionPrincipal,
    )
    from yuvin.kernel.action_command_journal import SQLiteActionCommandJournal
    from yuvin.kernel.action_closure_runtime import (
        TrustedSourceReaderRegistry,
    )
    from yuvin.kernel.action_command_service import (
        ActionCommandService,
        SimpleAuthorityService,
    )
    from yuvin.kernel.action_lifecycle import ActionState
    from yuvin.kernel.canonical_action_flow import (
        CanonicalActionRuntimeBinding,
    )
    from yuvin.kernel.readback import (
        ReadbackDecision,
        source_bound_readback_metadata,
    )

    flow, intake, store, runtime_registry, executor_registry = _build_flow(tmp_path)
    evidence_handle = _admit_trusted_evidence(intake)

    class _Executor:
        governed_dispatch_executor = True

        def __call__(self, context):
            return {"status": "accepted", "provider_commit": context.idempotency_key}

    executor = _Executor()
    executor_registry.register(executor)

    def source_reader(request):
        return ReadbackDecision(
            decision_id=f"readback:{request.action_id}",
            plan_id=request.readback_plan_id,
            contract_id="test-payment-readback.v1",
            source_system="test_payment_ledger",
            observed=True,
            commit_token_observed=True,
            state={"order_id": "order-123", "status": "refunded"},
            consistency_status="consistent",
            verification_status="readback_verified",
            reason="exact_source_state_observed",
            metadata=source_bound_readback_metadata(
                action_id=request.action_id,
                effect_id=request.effect_id,
                operation_id=request.operation_id,
                commit_token=request.commit_token,
                readback_plan_id=request.readback_plan_id,
                source_system=request.source_system,
            ),
        )

    runtime_registry.register(
        CanonicalActionRuntimeBinding(
            tenant_id="tenant-a",
            connector_id="test_payment",
            action_type="issue_refund",
            source_system="test_payment_ledger",
            reader_release_id="test-payment-reader@1",
            evidence_acquirer=lambda _context: (evidence_handle,),
            dispatch_request_builder=lambda context: {
                "order_id": context.descriptor.target["order_id"],
                "reason": context.descriptor.parameters["reason"],
            },
            executor=executor,
            source_reader=source_reader,
        )
    )

    proposed = flow.submit(_candidate(), principal=_principal())
    record = store.get_action_v2("tenant-a", proposed.canonical_action_id)
    assert record is not None and record.state is ActionState.PENDING_APPROVAL
    commands = ActionCommandService(
        transition_service=flow.transition_service,
        descriptor_store=intake._descriptor_store,
        command_journal=SQLiteActionCommandJournal(tmp_path / "canonical-flow.sqlite3"),
        artifact_resolver=flow.artifact_registry,
        authority_service=SimpleAuthorityService(),
        post_command_hook=flow.after_action_command,
    )
    commands.handle(
        ActionCommandRequest(
            action_id=record.identity.action_id,
            command=ActionCommandKind.APPROVE,
            expected_state=record.state,
            expected_state_version=record.state_version,
            command_id="approve-before-restart",
            actor=TrustedActionPrincipal(
                tenant_id="tenant-a",
                principal_id="operator:alice",
                roles=("authority", "operator_command"),
                trust_source="test",
            ),
        )
    )
    for _ in range(8):
        flow.run_once()
        current = store.get_action_v2("tenant-a", proposed.canonical_action_id)
        if current is not None and current.state is ActionState.READBACK_PENDING:
            break
    pending = store.get_action_v2("tenant-a", proposed.canonical_action_id)
    assert pending is not None and pending.state is ActionState.READBACK_PENDING

    restarted_readers = TrustedSourceReaderRegistry()
    flow._source_readers = restarted_readers

    flow.recover_open_actions()

    assert restarted_readers.registration_count == 1
    attempt = store.latest_connector_attempt_for_action_v2(
        "tenant-a",
        proposed.canonical_action_id,
    )
    assert attempt is not None
    decision, release_id = restarted_readers.observe_with_release(
        dict(attempt),
        action_state_version=pending.state_version,
    )
    assert release_id == "test-payment-reader@1"
    assert decision.verification_status == "readback_verified"


def test_unregistered_connector_bridge_cannot_leave_authorized_state(tmp_path):
    from yuvin.kernel.action_command_contracts import (
        ActionCommandKind,
        ActionCommandRequest,
        TrustedActionPrincipal,
    )
    from yuvin.kernel.action_command_service import (
        ActionCommandService,
        SimpleAuthorityService,
    )
    from yuvin.kernel.canonical_action_flow import (
        CanonicalActionRuntimeBinding,
    )

    flow, intake, store, runtime_registry, _executor_registry = _build_flow(tmp_path)
    evidence_handle = _admit_trusted_evidence(intake)
    executions = []

    class _UnregisteredExecutor:
        governed_dispatch_executor = True

        def __call__(self, context):
            executions.append(context)
            return {"status": "accepted"}

    runtime_registry.register(
        CanonicalActionRuntimeBinding(
            tenant_id="tenant-a",
            connector_id="test_payment",
            action_type="issue_refund",
            source_system="test_payment_ledger",
            reader_release_id="test-payment-reader@1",
            evidence_acquirer=lambda _context: (evidence_handle,),
            executor=_UnregisteredExecutor(),
            source_reader=lambda _request: None,
        )
    )
    proposed = flow.submit(_candidate(), principal=_principal())
    record = store.get_action_v2("tenant-a", proposed.canonical_action_id)
    assert record is not None and record.state.value == "PENDING_APPROVAL"
    commands = ActionCommandService(
        transition_service=flow.transition_service,
        descriptor_store=intake._descriptor_store,
        artifact_resolver=flow.artifact_registry,
        authority_service=SimpleAuthorityService(),
        post_command_hook=flow.after_action_command,
    )
    approved = commands.handle(
        ActionCommandRequest(
            action_id=record.identity.action_id,
            command=ActionCommandKind.APPROVE,
            expected_state=record.state,
            expected_state_version=record.state_version,
            command_id="approve-1",
            actor=TrustedActionPrincipal(
                tenant_id="tenant-a",
                principal_id="operator:alice",
                roles=("authority", "operator_command"),
                trust_source="test",
            ),
        )
    )
    results = flow.run_until_idle()

    final = store.get_action_v2("tenant-a", proposed.canonical_action_id)
    assert final is not None and final.state.value == "AUTHORIZED"
    assert executions == []
    assert any(result.blocked_reason == "governed_executor_not_registered" for result in results)


def test_trusted_operator_evidence_can_reach_approval_before_runtime_binding_exists(
    tmp_path,
):
    from yuvin.kernel.action_command_contracts import (
        TrustedActionPrincipal,
    )

    flow, intake, store, _runtime_registry, _executor_registry = _build_flow(
        tmp_path
    )
    accepted = flow.accept_proposal(_candidate(), principal=_principal())
    initial = flow.run_until_idle()
    assert any(
        result.blocked_reason == "runtime_binding_unavailable"
        for result in initial
    )

    handle = _admit_trusted_evidence(intake)
    admitted = intake.admit_evidence(
        accepted.canonical_action_id,
        principal=TrustedActionPrincipal(
            tenant_id="tenant-a",
            principal_id="operator:evidence",
            roles=("evidence_verifier",),
            trust_source="test",
        ),
        evidence_handles=(handle,),
    )
    assert admitted.canonical_state == "EVIDENCE_VERIFIED"

    flow.enqueue_action(
        tenant_id="tenant-a",
        action_id=accepted.canonical_action_id,
    )
    flow.run_until_idle()

    current = store.get_action_v2("tenant-a", accepted.canonical_action_id)
    assert current is not None
    assert current.state.value == "PENDING_APPROVAL"


def test_nondeterministic_dispatch_mapping_fails_before_provider_call(tmp_path):
    """A connector cannot substitute a changed request after approval."""
    from yuvin.kernel.action_command_contracts import (
        ActionCommandKind,
        ActionCommandRequest,
        TrustedActionPrincipal,
    )
    from yuvin.kernel.action_command_service import (
        ActionCommandService,
        SimpleAuthorityService,
    )
    from yuvin.kernel.action_lifecycle import ActionState
    from yuvin.kernel.canonical_action_flow import (
        CanonicalActionRuntimeBinding,
    )

    flow, intake, store, runtime_registry, executor_registry = _build_flow(tmp_path)
    evidence_handle = _admit_trusted_evidence(intake)
    executions = []
    authorized_builder_calls = 0

    class _Executor:
        governed_dispatch_executor = True

        def __call__(self, context):
            executions.append(context)
            return {"status": "accepted"}

    executor = _Executor()
    executor_registry.register(executor)

    def dispatch_request_builder(context):
        nonlocal authorized_builder_calls
        if context.state is ActionState.AUTHORIZED:
            authorized_builder_calls += 1
            return {
                "order_id": "order-123",
                "reason": "damaged",
                "attempt_variant": authorized_builder_calls,
            }
        return {"order_id": "order-123", "reason": "damaged"}

    runtime_registry.register(
        CanonicalActionRuntimeBinding(
            tenant_id="tenant-a",
            connector_id="test_payment",
            action_type="issue_refund",
            source_system="test_payment_ledger",
            reader_release_id="test-payment-reader@1",
            evidence_acquirer=lambda _context: (evidence_handle,),
            dispatch_request_builder=dispatch_request_builder,
            executor=executor,
            source_reader=lambda _request: None,
        )
    )
    proposed = flow.submit(_candidate(), principal=_principal())
    record = store.get_action_v2("tenant-a", proposed.canonical_action_id)
    assert record is not None and record.state.value == "PENDING_APPROVAL"
    commands = ActionCommandService(
        transition_service=flow.transition_service,
        descriptor_store=intake._descriptor_store,
        artifact_resolver=flow.artifact_registry,
        authority_service=SimpleAuthorityService(),
        post_command_hook=flow.after_action_command,
    )
    commands.handle(
        ActionCommandRequest(
            action_id=record.identity.action_id,
            command=ActionCommandKind.APPROVE,
            expected_state=record.state,
            expected_state_version=record.state_version,
            command_id="approve-nondeterministic-request",
            actor=TrustedActionPrincipal(
                tenant_id="tenant-a",
                principal_id="operator:alice",
                roles=("authority", "operator_command"),
                trust_source="test",
            ),
        )
    )

    results = flow.run_until_idle()

    final = store.get_action_v2("tenant-a", proposed.canonical_action_id)
    assert final is not None and final.state.value == "AUTHORIZED"
    assert executions == []
    assert any(
        result.blocked_reason == "canonical_action_flow.dispatch_request_nondeterministic"
        for result in results
    )


def test_runtime_binding_registry_is_tenant_scoped():
    from yuvin.kernel.canonical_action_flow import (
        CanonicalActionRuntimeBinding,
        CanonicalActionRuntimeRegistry,
    )

    def binding(tenant_id):
        return CanonicalActionRuntimeBinding(
            tenant_id=tenant_id,
            connector_id="test_payment",
            action_type="issue_refund",
            source_system="test_payment_ledger",
            reader_release_id="test-payment-reader@1",
            evidence_acquirer=lambda _context: (),
            executor=lambda _context: {"status": "accepted"},
            source_reader=lambda _request: None,
        )

    registry = CanonicalActionRuntimeRegistry()
    tenant_a = registry.register(binding("tenant-a"))
    tenant_b = registry.register(binding("tenant-b"))

    assert registry.resolve(
        tenant_id="tenant-a",
        connector_id="test_payment",
        action_type="issue_refund",
    ) is tenant_a
    assert registry.resolve(
        tenant_id="tenant-b",
        connector_id="test_payment",
        action_type="issue_refund",
    ) is tenant_b
    assert registry.resolve(
        tenant_id="tenant-c",
        connector_id="test_payment",
        action_type="issue_refund",
    ) is None


def test_default_semantic_lock_is_scoped_to_the_same_target_not_effect(tmp_path):
    """Concurrent distinct refund effects cannot bypass the default lock."""

    from types import SimpleNamespace

    from yuvin.kernel.action_lifecycle import ActionState
    from yuvin.kernel.canonical_action_flow import (
        CanonicalActionFlowContext,
        CanonicalActionRuntimeBinding,
    )

    flow, _intake, _store, _registry, _executor_registry = _build_flow(tmp_path)
    binding = CanonicalActionRuntimeBinding(
        tenant_id="tenant-a",
        connector_id="test_payment",
        action_type="issue_refund",
        source_system="test_payment_ledger",
        reader_release_id="test-payment-reader@1",
        evidence_acquirer=lambda _context: (),
        executor=lambda _context: {"status": "accepted"},
        source_reader=lambda _request: None,
    )

    def context(*, payment_intent_id: str, effect_id: str):
        return CanonicalActionFlowContext(
            tenant_id="tenant-a",
            action_id=f"action-{effect_id}",
            canonical_proposal_id=f"proposal-{effect_id}",
            connector_id="test_payment",
            action_type="issue_refund",
            connector_contract_hash="sha256:test-contract",
            connector_release_id="test-payment@1",
            state=ActionState.AUTHORIZED,
            state_version=3,
            effect_id=effect_id,
            operation_id="issue_refund",
            idempotency_key=f"idem-{effect_id}",
            request_hash="sha256:test-request",
            readback_plan_id="readback-test",
            source_system="test_payment_ledger",
            descriptor=SimpleNamespace(
                target={"payment_intent_id": payment_intent_id}
            ),
            action_record=None,
            proposal_envelope=None,
            connector_contract=None,
        )

    first = flow._semantic_lock_id(
        binding=binding,
        context=context(payment_intent_id="pi_same", effect_id="effect-one"),
    )
    concurrent_same_target = flow._semantic_lock_id(
        binding=binding,
        context=context(payment_intent_id="pi_same", effect_id="effect-two"),
    )
    other_target = flow._semantic_lock_id(
        binding=binding,
        context=context(payment_intent_id="pi_other", effect_id="effect-three"),
    )

    assert first == concurrent_same_target
    assert first != other_target
