from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _future_iso() -> str:
    return (
        datetime.now(timezone.utc) + timedelta(hours=1)
    ).isoformat().replace("+00:00", "Z")


def _digest(value: object) -> str:
    from yuvin.kernel.action_proposal_intake_contracts import (
        sha256_payload,
    )

    return sha256_payload(value)


def _compiled_github_issue_pack(
    *,
    tenant_id: str = "tenant-a",
    action_type: str = "create_issue",
):
    if action_type == "close_issue":
        from yuvin.kernel.connector_bundle_registry import (
            connector_bundles_from_snapshot_registry,
        )
        from yuvin.kernel.connector_contract_registry import (
            production_connector_contract_registry,
        )

        bundles = connector_bundles_from_snapshot_registry(
            production_connector_contract_registry(),
            tenant_id=tenant_id,
            environment_id="sandbox",
            qualification_tier="development",
        )
        bundle = next(item for item in bundles if item.connector_id == "github")
        return SimpleNamespace(bundle=bundle), bundle.action_contract_map[action_type]
    from yuvin.kernel.action_packs.starters import (
        load_action_pack_starter,
    )
    from yuvin.kernel.connector_definition_v2 import (
        compile_connector_definition,
    )

    starter = load_action_pack_starter("github-issue")
    compiled = compile_connector_definition(
        starter.render(),
        tenant_id=tenant_id,
        environment_id="sandbox",
        effective_from="2026-08-12T00:00:00Z",
        expires_at="2027-08-12T00:00:00Z",
    )
    return compiled, compiled.action_contract_map[action_type]


def _connection(contract: Any, tmp_path: Path, *, tenant_id: str = "tenant-a"):
    from yuvin.kernel.connector_connections import (
        ConnectionBindingV1,
        ConnectorCredentialBroker,
        ConnectorSecretRefV1,
        EncryptedDeveloperSecretProvider,
        SQLiteConnectionBindingStore,
    )

    store = SQLiteConnectionBindingStore(tmp_path / "github-runtime.sqlite3")
    secret_name = tuple(contract.secret_reference_fields)[0]
    secret_ref = ConnectorSecretRefV1(
        tenant_id=tenant_id,
        connection_id="github-sandbox",
        provider="developer_encrypted",
        name=secret_name,
        version="v1",
    )
    binding = ConnectionBindingV1.create(
        tenant_id=tenant_id,
        connection_id="github-sandbox",
        connector_id=contract.connector_id,
        connector_release_id=contract.connector_release_id,
        auth_scheme_id="github_app_installation",
        secret_refs=(secret_ref,),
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
    store.create(binding)
    provider = EncryptedDeveloperSecretProvider(tmp_path / "secrets")
    provider.put(secret_ref, "-----BEGIN PRIVATE KEY-----\nunit-test\n-----END PRIVATE KEY-----")
    return binding, ConnectorCredentialBroker(
        binding_store=store,
        secret_providers={"developer_encrypted": provider},
    )


class _EvidenceAcquirer:
    def __init__(self, handle: str = "evidence:repo-id-1") -> None:
        self.handle = handle
        self.calls: list[Any] = []

    def acquire(self, context: Any, connection_binding: Any) -> tuple[str, ...]:
        self.calls.append((context.action_id, connection_binding.binding_hash))
        return (self.handle,)


class _ServiceGraph:
    def __init__(
        self,
        executor_registry: Any,
        connector: Any,
        evidence_handle: str = "evidence:repo-id-1",
        compensation_program_registry: Any | None = None,
        readback_poll_seconds: float = 0.0,
        descriptor_store: Any | None = None,
    ) -> None:
        self.executor_registry = executor_registry
        self.compensation_program_registry = compensation_program_registry
        self.github_create_issue_evidence_acquirer = _EvidenceAcquirer(evidence_handle)
        self.github_close_issue_evidence_acquirer = _EvidenceAcquirer(evidence_handle)
        self.github_create_issue_readback_poll_seconds = readback_poll_seconds
        self.github_close_issue_readback_poll_seconds = readback_poll_seconds
        self.descriptor_store = descriptor_store
        self.github_connectors: list[dict[str, str]] = []
        self.github_token_mints: list[dict[str, str]] = []
        self._connector = connector

    def register_governed_connector_executor(self, executor: Any) -> Any:
        return self.executor_registry.register(executor)

    def github_connector_factory(self, *, token: str, repo: str) -> Any:
        self.github_connectors.append({"token": token, "repo": repo})
        return self._connector

    def github_installation_token_factory(
        self,
        *,
        app_id: str,
        installation_id: str,
        repository_id: str,
        private_key_pem: str,
        permissions: dict[str, str],
        now: Any,
    ) -> str:
        self.github_token_mints.append(
            {
                "app_id": app_id,
                "installation_id": installation_id,
                "repository_id": repository_id,
                "permissions": ",".join(f"{key}:{value}" for key, value in sorted(permissions.items())),
                "private_key_seen": str(private_key_pem.startswith("-----BEGIN PRIVATE KEY-----")),
            }
        )
        return "minted-installation-token"


def _factory_context(
    tmp_path: Path,
    *,
    service_graph: Any,
    action_type: str = "create_issue",
):
    from yuvin.kernel.action_packs.runtime_factories import (
        ActionPackRuntimeFactoryContextV1,
    )
    from yuvin.kernel.connector_consequence_profiles import (
        ConsequenceProfileV1,
    )

    compiled, contract = _compiled_github_issue_pack(action_type=action_type)
    binding, broker = _connection(contract, tmp_path)
    qualification = SimpleNamespace(
        profile=ConsequenceProfileV1.issue(
            profile_id=f"github.{action_type}@starter",
            connector_id=contract.connector_id,
            action_type=contract.action_type,
            connector_release_id=contract.connector_release_id,
            action_contract_hash=contract.contract_hash,
            implementation_build_hash=contract.connector_implementation_hash,
            provider_idempotency_semantics="PROVIDER_SCOPED_IDEMPOTENT",
            unsafe_retry_class="READBACK_BEFORE_RETRY",
            effect_identity_fields=("repository_id", "effect_token"),
            partial_effect_modes=("issue_created_response_lost",),
            response_ambiguity_modes=("timeout_after_provider",),
            source_reader_release_id="github.issue.reader@starter",
            source_readback_profile_hash=_digest("github-readback"),
            settlement_model="immediate_with_source_readback",
            reversibility_class="partially_reversible",
            compensation_program_id="github.close_issue@starter",
            authority_dimensions=("repository",),
            exposure_dimensions=("repository.issue_creates",),
            egress_policy_hash=_digest("egress"),
            credential_broker_policy_hash=_digest("credential"),
        )
    )
    return ActionPackRuntimeFactoryContextV1(
        tenant_id="tenant-a",
        environment_id="sandbox",
        bundle=compiled.bundle,
        action_contract=contract,
        connection_binding=binding,
        qualification=qualification,
        credential_broker=broker,
        service_graph=service_graph,
    )


class _FakeGitHubIssueClient:
    def __init__(self) -> None:
        self.create_calls: list[dict[str, str]] = []
        self.close_calls: list[dict[str, str]] = []
        self.issues_by_effect: dict[str, Any] = {}
        self.issues_by_number: dict[int, Any] = {}
        self.search_misses_before_visible: dict[str, int] = {}
        self.search_calls_by_effect: dict[str, int] = {}

    def create_issue(self, *, title: str, body: str, effect_token: str) -> dict[str, Any]:
        from yuvin.connectors.github.client import body_with_effect_marker

        self.create_calls.append(
            {"title": title, "body": body, "effect_token": effect_token}
        )
        issue_number = len(self.create_calls)
        issue = SimpleNamespace(
            found=True,
            id=f"issue-id-{issue_number}",
            number=issue_number,
            node_id=f"I_issue_{issue_number}",
            state="open",
            html_url=f"https://github.test/acme/sandbox/issues/{issue_number}",
            effect_token=effect_token,
            raw={
                "title": title,
                "body": body_with_effect_marker(body, effect_token),
            },
            observed_at=_now_iso(),
        )
        self.issues_by_effect[effect_token] = issue
        self.issues_by_number[issue_number] = issue
        return {
            "execution_status": "accepted",
            "accepted_write": True,
            "commit_token": issue.node_id,
            "github_issue_number": issue.number,
            "github_issue_id": issue.id,
            "github_node_id": issue.node_id,
            "effect_token": effect_token,
        }

    def search_issues_by_effect_token(self, effect_token: str) -> list[Any]:
        self.search_calls_by_effect[effect_token] = (
            self.search_calls_by_effect.get(effect_token, 0) + 1
        )
        remaining_misses = int(self.search_misses_before_visible.get(effect_token, 0))
        if remaining_misses > 0:
            self.search_misses_before_visible[effect_token] = remaining_misses - 1
            return []
        issue = self.issues_by_effect.get(effect_token)
        return [issue] if issue is not None else []

    def read_issue_by_effect_token(self, effect_token: str) -> Any:
        return self.issues_by_effect.get(
            effect_token,
            SimpleNamespace(
                found=False,
                effect_token=effect_token,
                observed_at=_now_iso(),
            ),
        )

    def read_issue(self, number: int) -> Any:
        return self.issues_by_number.get(
            int(number),
            SimpleNamespace(
                found=False,
                number=int(number),
                node_id="",
                state="",
                raw={},
                observed_at=_now_iso(),
            ),
        )

    def close_issue(
        self,
        number: int,
        *,
        expected_node_id: str = "",
        closure_reason: str = "completed",
    ) -> dict[str, Any]:
        issue = self.read_issue(number)
        if not issue.found or issue.node_id != expected_node_id:
            raise ValueError("fake_github.issue_identity_mismatch")
        self.close_calls.append(
            {
                "number": str(number),
                "expected_node_id": expected_node_id,
                "closure_reason": closure_reason,
            }
        )
        issue.state = "closed"
        issue.raw = {"state_reason": closure_reason}
        return {
            "execution_status": "accepted",
            "accepted_write": True,
            "github_issue_number": int(number),
            "github_node_id": expected_node_id,
            "state": "closed",
            "state_reason": closure_reason,
        }


def test_github_close_issue_factory_dispatches_and_reads_back_exact_issue(
    tmp_path,
):
    from yuvin.kernel.action_lifecycle import ActionState
    from yuvin.kernel.action_proposal_intake_contracts import sha256_payload
    from yuvin.kernel.canonical_action_flow import CanonicalActionFlowContext
    from yuvin.kernel.connector_worker import GovernedConnectorExecutorRegistry
    from yuvin.connectors.github import runtime_binding

    fake_github = _FakeGitHubIssueClient()
    fake_github.issues_by_number[41] = SimpleNamespace(
        found=True,
        id="issue-id-41",
        number=41,
        node_id="I_issue_41",
        state="open",
        raw={"state_reason": None},
        observed_at=_now_iso(),
    )
    descriptor = SimpleNamespace(
        target={
            "repository_id": "repo-id-1",
            "issue_number": "41",
            "issue_node_id": "I_issue_41",
        },
        parameters={
            "repository_id": "repo-id-1",
            "issue_number": "41",
            "issue_node_id": "I_issue_41",
            "closure_reason": "completed",
        },
    )
    descriptor_store = SimpleNamespace(
        get_descriptor=lambda tenant_id, action_id: (
            descriptor
            if (tenant_id, action_id) == ("tenant-a", "action-close-41")
            else None
        )
    )
    executor_registry = GovernedConnectorExecutorRegistry()
    service_graph = _ServiceGraph(
        executor_registry,
        fake_github,
        descriptor_store=descriptor_store,
    )
    context = _factory_context(
        tmp_path,
        service_graph=service_graph,
        action_type="close_issue",
    )
    factory_builder = getattr(
        runtime_binding,
        "github_close_issue_runtime_factory",
        None,
    )
    assert callable(factory_builder)
    binding = factory_builder().build(context)
    assert binding.key == ("tenant-a", "github", "close_issue")
    assert executor_registry.is_registered(binding.executor)

    flow_context = CanonicalActionFlowContext(
        tenant_id="tenant-a",
        action_id="action-close-41",
        canonical_proposal_id="proposal-close-41",
        connector_id="github",
        action_type="close_issue",
        connector_contract_hash=context.action_contract.contract_hash,
        connector_release_id=context.action_contract.connector_release_id,
        state=ActionState.AUTHORIZED,
        state_version=3,
        effect_id="effect-close-41",
        operation_id="close_issue",
        idempotency_key="idem-close-41",
        request_hash="",
        readback_plan_id="readback-close-41",
        source_system="github",
        descriptor=descriptor,
        action_record=None,
        proposal_envelope=None,
        connector_contract=context.action_contract,
    )
    dispatch_request = binding.dispatch_request_builder(flow_context)
    result = binding.executor(
        SimpleNamespace(
            tenant_id="tenant-a",
            action_id="action-close-41",
            attempt_id="attempt-close-41",
            dispatch_request=dispatch_request,
        )
    )
    decision = binding.source_reader(
        SimpleNamespace(
            tenant_id="tenant-a",
            action_id="action-close-41",
            action_state_version=5,
            attempt_id="attempt-close-41",
            connector_id="github",
            operation_id="close_issue",
            effect_id="effect-close-41",
            commit_token="idem-close-41",
            request_hash=sha256_payload(dispatch_request),
            readback_plan_id="readback-close-41",
            source_system="github",
            reader_release_id="github.issue.reader@starter",
        )
    )

    assert result["accepted_write"] is True
    assert result["github_node_id"] == "I_issue_41"
    assert fake_github.close_calls == [
        {
            "number": "41",
            "expected_node_id": "I_issue_41",
            "closure_reason": "completed",
        }
    ]
    assert decision.verification_status == "readback_verified"
    assert decision.state == {
        "state": "closed",
        "state_reason": "completed",
        "issue_number": "41",
        "issue_node_id": "I_issue_41",
    }


def test_github_create_issue_factory_builds_exact_secret_safe_binding(tmp_path):
    import inspect

    from yuvin.kernel.action_lifecycle import ActionState
    from yuvin.kernel.action_closure_runtime import (
        CompensationProgramRegistry,
    )
    from yuvin.kernel.canonical_action_flow import CanonicalActionFlowContext
    from yuvin.kernel.connector_worker import GovernedConnectorExecutorRegistry
    import yuvin.connectors.github.runtime_binding as runtime_binding
    from yuvin.connectors.github.runtime_binding import (
        GitHubCreateIssueRuntimeFactoryV1,
        github_create_issue_runtime_factory,
    )

    fake_github = _FakeGitHubIssueClient()
    executor_registry = GovernedConnectorExecutorRegistry()
    compensation_programs = CompensationProgramRegistry()
    service_graph = _ServiceGraph(
        executor_registry,
        fake_github,
        compensation_program_registry=compensation_programs,
    )
    context = _factory_context(tmp_path, service_graph=service_graph)
    factory = github_create_issue_runtime_factory()

    assert factory.key.connector_id == "github"
    assert factory.key.action_type == "create_issue"
    assert factory.key.implementation_build_hash == (
        context.action_contract.connector_implementation_hash
    )
    assert "connector.github.pilot" not in inspect.getsource(runtime_binding)

    binding = factory.build(context)
    assert isinstance(factory, GitHubCreateIssueRuntimeFactoryV1)
    assert binding.key == ("tenant-a", "github", "create_issue")
    assert binding.source_system == "github"
    assert binding.reader_release_id == "github.issue.reader@starter"
    assert executor_registry.is_registered(binding.executor)
    compensation = compensation_programs.resolve("github", "create_issue")
    assert compensation is not None
    assert compensation.program_id == "github.close_issue@starter"
    assert compensation.capability_mode == "manual"
    assert compensation.child_action_type == "close_issue"
    assert compensation.scope_id == "repository:repo-id-1"

    flow_context = CanonicalActionFlowContext(
        tenant_id="tenant-a",
        action_id="action-1",
        canonical_proposal_id="proposal-1",
        connector_id="github",
        action_type="create_issue",
        connector_contract_hash=context.action_contract.contract_hash,
        connector_release_id=context.action_contract.connector_release_id,
        state=ActionState.AUTHORIZED,
        state_version=3,
        effect_id="effect-1",
        operation_id="create_issue",
        idempotency_key="idem-1",
        request_hash="",
        readback_plan_id="readback-1",
        source_system="github",
        descriptor=SimpleNamespace(
            target={"repository_id": "repo-id-1"},
            parameters={
                "repository_id": "repo-id-1",
                "title": "Cooling pump alert",
                "body": "Check vibration trend.",
            },
        ),
        action_record=None,
        proposal_envelope=None,
        connector_contract=context.action_contract,
    )

    request = binding.dispatch_request_builder(flow_context)
    same_lock = binding.semantic_lock_factory(flow_context)
    other_lock = binding.semantic_lock_factory(
        SimpleNamespace(
            descriptor=SimpleNamespace(
                target={"repository_id": "other-repo"},
                parameters={"title": "Cooling pump alert"},
            ),
            connector_id="github",
            action_type="create_issue",
        )
    )

    assert request == {
        "repository_id": "repo-id-1",
        "title": "Cooling pump alert",
        "body": "Check vibration trend.",
        "effect_token": "effect-1",
    }
    assert same_lock != other_lock
    assert "lease-only-token" not in str(request)


def _github_candidate(contract: Any) -> dict[str, Any]:
    from yuvin.kernel.action_proposal_intake_contracts import (
        sha256_payload,
    )

    payload = {
        "provider_id": "test-agent",
        "provider_model_id": "test-model",
        "provider_request_id": "github-request-1",
        "provider_proposal_id": "github-proposal-1",
        "idempotency_key": "github-issue-ducon-pump",
        "connector_id": contract.connector_id,
        "action_type": contract.action_type,
        "target_claim": {"repository_id": "repo-id-1"},
        "parameters_claim": {
            "repository_id": "repo-id-1",
            "title": "Cooling pump alert",
            "body": "Check vibration trend.",
        },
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


def _admit_repository_evidence(intake: Any, contract: Any) -> str:
    from yuvin.kernel.action_proposal_intake_contracts import (
        sha256_payload,
    )
    from yuvin.kernel.action_trusted_evidence_sources import (
        SQLiteConnectorEvidenceIngestionWriter,
        SourceReadReceiptV1,
        TrustedEvidenceSourceSnapshotV1,
        connector_evidence_ingestion_capability,
    )

    handle = "evidence:repo-id-1"
    snapshot = TrustedEvidenceSourceSnapshotV1(
        handle=handle,
        tenant_id="tenant-a",
        scope_id="workspace-1",
        connector_id=contract.connector_id,
        action_type=contract.action_type,
        subject_kind="github_repository",
        subject_id="repo-id-1",
        category="repository_verified",
        source_system="github",
        source_snapshot_id="github:repo-id-1",
        observed_at=_now_iso(),
        expires_at=_future_iso(),
        payload={
            "repository_id": "repo-id-1",
            "repository_full_name": "acme/sandbox",
            "repository_node_id": "R_repo",
        },
        parameter_bounds={"repository_id": "repo-id-1"},
    )
    capability = connector_evidence_ingestion_capability(
        tenant_id="tenant-a",
        connector_snapshot=contract,
        source_system=snapshot.source_system,
        adapter_build_id="github.issue.repository-source@starter",
        issued_to_component_id="github.issue.repository-source",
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
        subject_id="repo-id-1",
        exact_source_identity=snapshot.exact_source_identity,
        retrieval_command_id="read:github:repo-id-1",
        source_response_hash=sha256_payload(snapshot.payload),
        observed_at=snapshot.observed_at,
        expires_at=snapshot.expires_at,
        authenticated=True,
        source_authentication_hash=sha256_payload(
            {"source": snapshot.source_system, "handle": handle}
        ),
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


def _build_github_flow(tmp_path: Path, *, fake_github: Any):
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
        CanonicalActionRuntimeRegistry,
    )
    from yuvin.kernel.connector_contract_registry import (
        InMemoryConnectorContractRegistry,
    )
    from yuvin.kernel.connector_worker import (
        GovernedConnectorExecutorRegistry,
    )

    compiled, contract = _compiled_github_issue_pack()
    db = tmp_path / "github-runtime.sqlite3"
    store = SQLiteActionStateStore(db)
    artifacts = SQLiteActionArtifactRegistry(db)
    transitions = CanonicalActionTransitionService(
        store=store,
        artifact_resolver=artifacts,
    )
    contract_registry = InMemoryConnectorContractRegistry((contract,))
    intake = CanonicalProposalIntakeService(
        action_store=store,
        transition_service=transitions,
        descriptor_store=__import__(
            "yuvin.kernel.action_descriptor_store",
            fromlist=["SQLiteActionDescriptorStore"],
        ).SQLiteActionDescriptorStore(db),
        artifact_registry=artifacts,
        contract_registry=contract_registry,
        intake_store=SQLiteProposalIntakeStore(db),
        evidence_source_resolver=SQLiteTrustedEvidenceSourceResolver(db),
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
    service_graph = _ServiceGraph(
        executor_registry,
        fake_github,
        evidence_handle=_admit_repository_evidence(intake, contract),
        descriptor_store=intake._descriptor_store,
    )
    factory_context = _factory_context(tmp_path, service_graph=service_graph)
    from yuvin.connectors.github.runtime_binding import (
        github_create_issue_runtime_factory,
    )

    runtime_registry.register(
        github_create_issue_runtime_factory().build(factory_context)
    )
    flow = CanonicalActionFlowService(
        proposal_intake_service=intake,
        transition_service=transitions,
        action_store=store,
        artifact_registry=artifacts,
        descriptor_store=intake._descriptor_store,
        contract_registry=contract_registry,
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
    )
    return flow, intake, store, contract, service_graph


def test_github_create_issue_runtime_reaches_verified_through_canonical_flow(tmp_path):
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

    fake_github = _FakeGitHubIssueClient()
    flow, intake, store, contract, service_graph = _build_github_flow(
        tmp_path,
        fake_github=fake_github,
    )

    proposed = flow.submit(_github_candidate(contract), principal=_principal())
    record = store.get_action_v2("tenant-a", proposed.canonical_action_id)
    assert record is not None and record.state.value == "PENDING_APPROVAL"

    commands = ActionCommandService(
        transition_service=flow.transition_service,
        descriptor_store=intake._descriptor_store,
        command_journal=SQLiteActionCommandJournal(
            tmp_path / "github-runtime.sqlite3"
        ),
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
            command_id="approve-github-issue-1",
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
    assert len(fake_github.create_calls) == 1
    assert fake_github.create_calls[0]["title"] == "Cooling pump alert"
    assert service_graph.github_connectors == [
        {"token": "minted-installation-token", "repo": "acme/sandbox"},
        {"token": "minted-installation-token", "repo": "acme/sandbox"},
    ]
    assert service_graph.github_token_mints == [
        {
            "app_id": "12345",
            "installation_id": "install-1",
            "repository_id": "repo-id-1",
            "permissions": "issues:write,metadata:read",
            "private_key_seen": "True",
        },
        {
            "app_id": "12345",
            "installation_id": "install-1",
            "repository_id": "repo-id-1",
            "permissions": "issues:write,metadata:read",
            "private_key_seen": "True",
        },
    ]


def test_github_source_reader_waits_for_eventual_search_visibility(tmp_path):
    from yuvin.kernel.action_lifecycle import ActionState
    from yuvin.kernel.action_proposal_intake_contracts import sha256_payload
    from yuvin.kernel.canonical_action_flow import CanonicalActionFlowContext
    from yuvin.kernel.connector_worker import GovernedConnectorExecutorRegistry
    from yuvin.connectors.github.runtime_binding import (
        github_create_issue_runtime_factory,
    )

    fake_github = _FakeGitHubIssueClient()
    executor_registry = GovernedConnectorExecutorRegistry()
    descriptor = SimpleNamespace(
        target={"repository_id": "repo-id-1"},
        parameters={
            "repository_id": "repo-id-1",
            "title": "eventual search",
            "body": "body",
        },
    )
    service_graph = _ServiceGraph(
        executor_registry,
        fake_github,
        descriptor_store=SimpleNamespace(
            get_descriptor=lambda tenant_id, action_id: descriptor
        ),
    )
    context = _factory_context(tmp_path, service_graph=service_graph)
    binding = github_create_issue_runtime_factory().build(context)
    flow_context = CanonicalActionFlowContext(
        tenant_id="tenant-a",
        action_id="action-lag",
        canonical_proposal_id="proposal-lag",
        connector_id="github",
        action_type="create_issue",
        connector_contract_hash=context.action_contract.contract_hash,
        connector_release_id=context.action_contract.connector_release_id,
        state=ActionState.AUTHORIZED,
        state_version=3,
        effect_id="effect-lag",
        operation_id="create_issue",
        idempotency_key="commit-lag",
        request_hash="request-lag",
        readback_plan_id="readback-lag",
        source_system="github",
        descriptor=descriptor,
        action_record=None,
        proposal_envelope=None,
        connector_contract=context.action_contract,
    )
    request = binding.dispatch_request_builder(flow_context)
    binding.executor(
        SimpleNamespace(
            tenant_id="tenant-a",
            action_id="action-lag",
            attempt_id="attempt-lag",
            dispatch_request=request,
            effect_id="effect-lag",
        )
    )
    fake_github.search_misses_before_visible["effect-lag"] = 1
    fake_github.search_calls_by_effect.clear()

    decision = binding.source_reader(
        SimpleNamespace(
            tenant_id="tenant-a",
            action_id="action-lag",
            action_state_version=7,
            attempt_id="attempt-lag",
            connector_id="github",
            operation_id="create_issue",
            effect_id="effect-lag",
            commit_token="commit-lag",
            request_hash=sha256_payload(request),
            readback_plan_id="readback-lag",
            source_system="github",
            reader_release_id="github.issue.reader@starter",
        )
    )

    assert decision.verification_status == "readback_verified"
    assert fake_github.search_calls_by_effect["effect-lag"] == 2
