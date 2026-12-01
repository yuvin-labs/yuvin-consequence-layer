from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_ISSUER_KEY = b"release-key-material-32-bytes!!!"
_EXECUTOR_KEY = b"executor-key-material-32-bytes!!!"
_VALIDATOR_KEY = b"validator-key-material-32-bytes!!!"
_NOW = datetime(2026, 8, 11, 12, 0, tzinfo=timezone.utc)


def _digest(value: object) -> str:
    from yuvin.kernel.action_proposal_intake_contracts import (
        sha256_payload,
    )

    return sha256_payload(value)


def _github_bundle_and_contract(
    *,
    tenant_id: str = "tenant-a",
    environment_id: str = "sandbox",
    action_type: str = "create_issue",
):
    from yuvin.kernel.connector_bundle_registry import (
        connector_bundles_from_snapshot_registry,
    )
    from yuvin.kernel.connector_contract_registry import (
        production_connector_contract_registry,
    )

    source = production_connector_contract_registry()
    bundles = connector_bundles_from_snapshot_registry(
        source,
        tenant_id=tenant_id,
        environment_id=environment_id,
        qualification_tier="development",
    )
    bundle = next(item for item in bundles if item.connector_id == "github")
    contract = bundle.action_contract_map[action_type]
    legacy = tuple(item for item in source.snapshots() if item.connector_id == "github")
    return bundle, contract, legacy


def _connection(
    contract: Any,
    *,
    tenant_id: str = "tenant-a",
    connection_id: str = "github-sandbox",
    status: str = "ready",
    scope_drift: bool = False,
):
    from yuvin.kernel.connector_connections import (
        ConnectionBindingV1,
        ConnectorSecretRefV1,
    )

    return ConnectionBindingV1.create(
        tenant_id=tenant_id,
        connection_id=connection_id,
        connector_id=contract.connector_id,
        connector_release_id=contract.connector_release_id,
        auth_scheme_id="github_app_installation",
        secret_refs=(
            ConnectorSecretRefV1(
                tenant_id=tenant_id,
                connection_id=connection_id,
                provider="developer_encrypted",
                name="github_token_ref",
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
        allowed_resources=("repo-id-1",),
        status=status,
        scope_drift=scope_drift,
        created_at="2026-08-11T00:00:00Z",
        expires_at="2027-08-11T00:00:00Z",
    )


def _profile_for(contract: Any):
    from yuvin.kernel.connector_consequence_profiles import (
        ConsequenceProfileV1,
    )

    return ConsequenceProfileV1.issue(
        profile_id="github.create_issue@1",
        connector_id=contract.connector_id,
        action_type=contract.action_type,
        connector_release_id=contract.connector_release_id,
        action_contract_hash=contract.contract_hash,
        implementation_build_hash=contract.connector_implementation_hash,
        provider_idempotency_semantics="PROVIDER_IDEMPOTENT",
        unsafe_retry_class="READBACK_BEFORE_RETRY",
        effect_identity_fields=("repository_id", "issue_key"),
        partial_effect_modes=("issue_created_response_lost",),
        response_ambiguity_modes=("timeout_after_provider",),
        source_reader_release_id="github.issue.reader@1",
        source_readback_profile_hash=_digest("github.issue.readback.profile"),
        settlement_model="immediate_with_source_readback",
        reversibility_class="reversible",
        compensation_program_id="github.issue.close@1",
        authority_dimensions=("repository",),
        exposure_dimensions=("repository.issue_creates.hour",),
        egress_policy_hash=_digest("egress-policy"),
        credential_broker_policy_hash=_digest("credential-policy"),
    )


def _qualification_matrix(*, common_bindings: dict[str, str], resolver: Any):
    from yuvin.kernel.connector_consequence_profiles import (
        QUALIFICATION_CASE_ARTIFACT_SCHEMA_VERSION,
        QUALIFICATION_MATRIX_DIMENSIONS,
        ConnectorQualificationCaseEvidenceV1,
        ConnectorQualificationMatrixV1,
        _DIMENSION_REQUIRED_ASSERTIONS,
        issue_qualification_evidence_artifact,
    )

    cases = []
    for dimension in QUALIFICATION_MATRIX_DIMENSIONS:
        nested_hash = resolver.add(f"nested evidence {dimension}")
        case_id = f"github.create_issue.{dimension}"
        source_bound_verified_count = (
            1 if dimension in {"golden_path", "compensation"} else 0
        )
        provider_effect_count = 1 if dimension == "golden_path" else 0
        artifact = issue_qualification_evidence_artifact(
            {
                "schema_version": QUALIFICATION_CASE_ARTIFACT_SCHEMA_VERSION,
                **common_bindings,
                "dimension": dimension,
                "case_id": case_id,
                "disposition": "passed",
                "source_bound_verified_count": source_bound_verified_count,
                "provider_effect_count": provider_effect_count,
                "duplicate_effect_count": 0,
                "false_verified_count": 0,
                "not_applicable_reason_code": "",
                "not_applicable_authority_hash": "",
                "assertions": {
                    assertion: True
                    for assertion in _DIMENSION_REQUIRED_ASSERTIONS[dimension]
                },
                "evidence_artifact_hashes": [nested_hash],
            },
            executor_identity_id="qa-executor",
            executor_key_id="executor-key-1",
            executor_signing_key=_EXECUTOR_KEY,
            validator_identity_id="qa-validator",
            validator_key_id="validator-key-1",
            validator_signing_key=_VALIDATOR_KEY,
        )
        evidence_hash = resolver.add(artifact)
        cases.append(
            ConnectorQualificationCaseEvidenceV1(
                dimension=dimension,
                case_id=case_id,
                disposition="passed",
                evidence_hash=evidence_hash,
                source_bound_verified_count=source_bound_verified_count,
                provider_effect_count=provider_effect_count,
                duplicate_effect_count=0,
                false_verified_count=0,
            )
        )
    return ConnectorQualificationMatrixV1.issue(cases=tuple(cases))


def _external_sandbox_record(contract: Any, binding: Any):
    from yuvin.kernel.connector_consequence_profiles import (
        QUALIFICATION_CAMPAIGN_ARTIFACT_SCHEMA_VERSION,
        QUALIFICATION_PACKAGE_ARTIFACT_SCHEMA_VERSION,
        QUALIFICATION_SOURCE_ARTIFACT_SCHEMA_VERSION,
        ConnectorActionQualificationV1,
        ConnectorQualificationActivationContextV1,
        InMemoryQualificationEvidenceResolver,
        issue_qualification_evidence_artifact,
    )

    resolver = InMemoryQualificationEvidenceResolver()
    profile = _profile_for(contract)
    source_commit = "a" * 40
    provider_account_scope_hash = _digest(
        {
            "external_authority_domain_id": binding.external_authority_domain_id,
            "allowed_resources": binding.allowed_resources,
        }
    )
    credential_scope_hash = _digest(
        {
            "required_scopes": binding.required_scopes,
            "secret_names": [ref.name for ref in binding.secret_refs],
        }
    )
    common_bindings = {
        "tenant_id": binding.tenant_id,
        "environment_id": "sandbox",
        "connector_id": contract.connector_id,
        "action_type": contract.action_type,
        "external_authority_domain_id": binding.external_authority_domain_id,
        "connector_release_id": contract.connector_release_id,
        "action_contract_hash": contract.contract_hash,
        "implementation_build_hash": contract.connector_implementation_hash,
        "tested_source_commit": source_commit,
        "connection_binding_hash": binding.binding_hash,
        "provider_account_scope_hash": provider_account_scope_hash,
        "credential_scope_hash": credential_scope_hash,
    }
    package_digest = resolver.add(b"compiled package bytes")
    package_hash = resolver.add(
        {
            "schema_version": QUALIFICATION_PACKAGE_ARTIFACT_SCHEMA_VERSION,
            **common_bindings,
            "tested_package_hash": "",
            "package_digest": package_digest,
            "built_from_clean_tree": True,
        }
    )
    full_bindings = {
        **common_bindings,
        "tested_package_hash": package_hash,
    }
    source_content_hash = resolver.add(b"source content")
    source_hash = resolver.add(
        {
            "schema_version": QUALIFICATION_SOURCE_ARTIFACT_SCHEMA_VERSION,
            **full_bindings,
            "source_path": "connector/github/create_issue_runtime.py",
            "source_content_hash": source_content_hash,
        }
    )
    matrix = _qualification_matrix(
        common_bindings=full_bindings,
        resolver=resolver,
    )
    junit_hash = resolver.add("junit manifest")
    campaign_artifact = issue_qualification_evidence_artifact(
        {
            "schema_version": QUALIFICATION_CAMPAIGN_ARTIFACT_SCHEMA_VERSION,
            **full_bindings,
            "case_evidence_hashes": [
                case.evidence_hash for case in matrix.cases
            ],
            "tested_source_hashes": [source_hash],
            "evidence_artifact_hashes": [junit_hash],
        },
        executor_identity_id="qa-executor",
        executor_key_id="executor-key-1",
        executor_signing_key=_EXECUTOR_KEY,
        validator_identity_id="qa-validator",
        validator_key_id="validator-key-1",
        validator_signing_key=_VALIDATOR_KEY,
    )
    campaign_hash = resolver.add(campaign_artifact)
    context = ConnectorQualificationActivationContextV1(
        tested_source_commit=source_commit,
        tested_package_hash=package_hash,
        connection_binding_hash=binding.binding_hash,
        provider_account_scope_hash=provider_account_scope_hash,
        credential_scope_hash=credential_scope_hash,
    )
    record = ConnectorActionQualificationV1.issue_trusted(
        tenant_id=binding.tenant_id,
        environment_id="sandbox",
        profile=profile,
        external_authority_domain_id=binding.external_authority_domain_id,
        connection_binding_hash=binding.binding_hash,
        credential_scope_hash=credential_scope_hash,
        qualification_tier="external_sandbox",
        provider_account_scope_hash=provider_account_scope_hash,
        tested_source_commit=source_commit,
        tested_package_hash=package_hash,
        tested_source_hashes=(source_hash,),
        campaign_hash=campaign_hash,
        negative_case_ids=tuple(case.case_id for case in matrix.cases),
        qualification_matrix=matrix,
        executor_identity_id="qa-executor",
        validator_identity_id="qa-validator",
        validator_key_id="validator-key-1",
        qualification_signer_identity_id="release-signer",
        issued_at="2026-08-11T00:00:00Z",
        expires_at="2027-08-11T00:00:00Z",
        issuer_key_id="release-key-1",
        signing_key=_ISSUER_KEY,
    )
    return record, resolver, context


class _Factory:
    def __init__(self, *, key: Any, wrong_action: bool = False) -> None:
        self.key = key
        self.wrong_action = wrong_action
        self.contexts = []

    def build(self, context: Any):
        from yuvin.kernel.canonical_action_flow import (
            CanonicalActionRuntimeBinding,
        )

        self.contexts.append(context)
        action_type = "wrong_action" if self.wrong_action else context.action_contract.action_type
        return CanonicalActionRuntimeBinding(
            tenant_id=context.tenant_id,
            connector_id=context.bundle.connector_id,
            action_type=action_type,
            source_system="github",
            reader_release_id=context.qualification.profile.source_reader_release_id,
            evidence_acquirer=lambda _context: (),
            executor=lambda _request: {"accepted": True},
            source_reader=lambda _receipt: {"verified": True},
        )


def _authorities(
    tmp_path: Path,
    *,
    create_connection: bool = True,
    action_type: str = "create_issue",
):
    from yuvin.kernel.action_packs.runtime_factories import (
        ActionPackRuntimeFactoryKeyV1,
        InMemoryActionPackRuntimeFactoryRegistry,
    )
    from yuvin.kernel.canonical_action_flow import (
        CanonicalActionRuntimeRegistry,
    )
    from yuvin.kernel.connector_bundle_registry import (
        SQLiteConnectorBundleRegistry,
    )
    from yuvin.kernel.connector_connections import (
        ConnectorCredentialBroker,
        EncryptedDeveloperSecretProvider,
        SQLiteConnectionBindingStore,
    )
    from yuvin.kernel.connector_consequence_profiles import (
        SQLiteConnectorActionQualificationRegistry,
    )

    bundle, contract, legacy = _github_bundle_and_contract(action_type=action_type)
    bundle_registry = SQLiteConnectorBundleRegistry(tmp_path / "actions.sqlite3")
    bundle_registry.activate(
        bundle,
        activation_principal_id="operator:one",
        legacy_authority_snapshots=legacy,
    )
    active_bundle = bundle_registry.get_active(
        tenant_id="tenant-a",
        environment_id="sandbox",
        connector_id="github",
    )
    connection_store = SQLiteConnectionBindingStore(tmp_path / "actions.sqlite3")
    binding = _connection(contract)
    if create_connection:
        connection_store.create(binding)
    record, evidence_resolver, activation_context = _external_sandbox_record(
        contract,
        binding,
    )
    qualification_registry = SQLiteConnectorActionQualificationRegistry(
        tmp_path / "actions.sqlite3",
        trusted_issuer_keys={"release-key-1": _ISSUER_KEY},
        trusted_executor_keys={"executor-key-1": _EXECUTOR_KEY},
        trusted_validator_keys={"validator-key-1": _VALIDATOR_KEY},
        evidence_resolver=evidence_resolver,
        activation_context_resolver=lambda _record: activation_context,
    )
    qualification_registry.activate(record)
    secret_provider = EncryptedDeveloperSecretProvider(tmp_path / "secrets")
    secret_provider.put(binding.secret_refs[0], "not-exposed")
    credential_broker = ConnectorCredentialBroker(
        binding_store=connection_store,
        secret_providers={"developer_encrypted": secret_provider},
    )
    factory_registry = InMemoryActionPackRuntimeFactoryRegistry()
    factory = _Factory(
        key=ActionPackRuntimeFactoryKeyV1(
            connector_id=contract.connector_id,
            action_type=contract.action_type,
            implementation_build_hash=contract.connector_implementation_hash,
        )
    )
    runtime_registry = CanonicalActionRuntimeRegistry()
    return {
        "bundle_registry": bundle_registry,
        "connection_store": connection_store,
        "qualification_registry": qualification_registry,
        "credential_broker": credential_broker,
        "factory_registry": factory_registry,
        "factory": factory,
        "runtime_registry": runtime_registry,
        "bundle": active_bundle,
        "contract": contract,
        "binding": binding,
        "qualification": record,
    }


def _assembler(parts: dict[str, Any]):
    from yuvin.kernel.action_packs.runtime_assembler import (
        ActionPackRuntimeAssembler,
    )

    return ActionPackRuntimeAssembler(
        bundle_registry=parts["bundle_registry"],
        connection_binding_store=parts["connection_store"],
        qualification_registry=parts["qualification_registry"],
        factory_registry=parts["factory_registry"],
        runtime_registry=parts["runtime_registry"],
        credential_broker=parts["credential_broker"],
        service_graph={"name": "test-service-graph"},
        minimum_qualification_tier="external_sandbox",
        now=lambda: _NOW,
    )


def _readiness_for(report: Any, *, action_type: str = "create_issue"):
    return next(item for item in report.readiness if item.action_type == action_type)


def test_runtime_assembler_derives_exact_binding_from_existing_authorities(tmp_path):
    parts = _authorities(tmp_path)
    parts["factory_registry"].register(parts["factory"])

    report = _assembler(parts).reconcile(tenant_id="tenant-a", environment_id="sandbox")
    target = _readiness_for(report)
    binding = parts["runtime_registry"].resolve(
        tenant_id="tenant-a",
        connector_id="github",
        action_type="create_issue",
    )

    assert target.ready is True
    assert target.reason_codes == ()
    assert target.bundle_hash == parts["bundle"].content_hash
    assert target.connection_binding_hash == parts["binding"].binding_hash
    assert target.qualification_hash == parts["qualification"].qualification_hash
    assert target.implementation_build_hash == parts["contract"].connector_implementation_hash
    assert binding is not None
    assert binding.key == ("tenant-a", "github", "create_issue")
    assert len(parts["factory"].contexts) == 1
    context = parts["factory"].contexts[0]
    assert context.bundle == parts["bundle"]
    assert context.action_contract == parts["contract"]
    assert context.connection_binding == parts["binding"]
    assert context.qualification == parts["qualification"]
    assert context.credential_broker is parts["credential_broker"]
    assert context.service_graph == {"name": "test-service-graph"}
    payload_text = str(target.to_dict())
    assert "not-exposed" not in payload_text
    assert "github_token_ref" not in payload_text
    assert "repo-id-1" not in payload_text


def test_runtime_assembler_builds_registered_production_close_issue_binding(
    tmp_path,
):
    from yuvin.connectors.github import runtime_binding

    parts = _authorities(tmp_path, action_type="close_issue")
    factory_builder = getattr(
        runtime_binding,
        "github_close_issue_runtime_factory",
        None,
    )
    assert callable(factory_builder)
    parts["factory_registry"].register(factory_builder())

    report = _assembler(parts).reconcile(
        tenant_id="tenant-a",
        environment_id="sandbox",
    )
    target = _readiness_for(report, action_type="close_issue")
    binding = parts["runtime_registry"].resolve(
        tenant_id="tenant-a",
        connector_id="github",
        action_type="close_issue",
    )

    assert target.ready is True
    assert target.reason_codes == ()
    assert binding is not None
    assert binding.key == ("tenant-a", "github", "close_issue")


def test_runtime_assembler_reports_missing_qualification_without_binding(tmp_path):
    parts = _authorities(tmp_path)
    parts["factory_registry"].register(parts["factory"])
    parts["qualification_registry"].revoke(
        tenant_id="tenant-a",
        environment_id="sandbox",
        connector_id="github",
        action_type="create_issue",
        reason_code="test_revoked",
        revoked_at="2026-08-11T01:00:00Z",
    )

    report = _assembler(parts).reconcile(tenant_id="tenant-a", environment_id="sandbox")
    target = _readiness_for(report)

    assert target.ready is False
    assert target.reason_codes == ("action_pack.runtime_qualification_unavailable",)
    assert parts["runtime_registry"].registration_count == 0


def test_runtime_assembler_reports_missing_connection_without_binding(tmp_path):
    parts = _authorities(tmp_path, create_connection=False)
    parts["factory_registry"].register(parts["factory"])

    report = _assembler(parts).reconcile(tenant_id="tenant-a", environment_id="sandbox")
    target = _readiness_for(report)

    assert target.ready is False
    assert target.reason_codes == ("action_pack.runtime_connection_unavailable",)
    assert parts["runtime_registry"].registration_count == 0


def test_runtime_assembler_reports_connection_drift_without_binding(tmp_path):
    parts = _authorities(tmp_path)
    parts["factory_registry"].register(parts["factory"])
    current = parts["connection_store"].get(
        tenant_id="tenant-a",
        connection_id="github-sandbox",
    )
    assert current is not None
    parts["connection_store"].set_status(
        tenant_id="tenant-a",
        connection_id="github-sandbox",
        expected_state_version=current.state_version,
        status="quarantined",
        reason_code="scope_drift_detected",
        observed_at="2026-08-11T01:00:00Z",
        scope_drift=True,
    )

    report = _assembler(parts).reconcile(tenant_id="tenant-a", environment_id="sandbox")
    target = _readiness_for(report)

    assert target.ready is False
    assert target.reason_codes == ("action_pack.runtime_connection_unavailable",)
    assert parts["runtime_registry"].registration_count == 0


def test_runtime_assembler_reports_missing_factory_without_binding(tmp_path):
    parts = _authorities(tmp_path)

    report = _assembler(parts).reconcile(tenant_id="tenant-a", environment_id="sandbox")
    target = _readiness_for(report)

    assert target.ready is False
    assert target.reason_codes == ("action_pack.runtime_factory_unavailable",)
    assert parts["runtime_registry"].registration_count == 0


def test_runtime_assembler_rejects_factory_identity_mismatch(tmp_path):
    from yuvin.kernel.action_packs.runtime_factories import (
        ActionPackRuntimeFactoryKeyV1,
    )

    parts = _authorities(tmp_path)
    bad_factory = _Factory(
        key=ActionPackRuntimeFactoryKeyV1(
            connector_id="github",
            action_type="create_issue",
            implementation_build_hash=parts["contract"].connector_implementation_hash,
        ),
        wrong_action=True,
    )
    parts["factory_registry"].register(bad_factory)

    report = _assembler(parts).reconcile(tenant_id="tenant-a", environment_id="sandbox")
    target = _readiness_for(report)

    assert target.ready is False
    assert target.reason_codes == ("action_pack.runtime_binding_identity_mismatch",)
    assert parts["runtime_registry"].registration_count == 0


def test_runtime_reconcile_scope_removes_stale_tenant_bindings(tmp_path):
    parts = _authorities(tmp_path)
    parts["factory_registry"].register(parts["factory"])
    assembler = _assembler(parts)
    assembler.reconcile(tenant_id="tenant-a", environment_id="sandbox")
    assert (
        parts["runtime_registry"].resolve(
            tenant_id="tenant-a",
            connector_id="github",
            action_type="create_issue",
        )
        is not None
    )
    parts["qualification_registry"].revoke(
        tenant_id="tenant-a",
        environment_id="sandbox",
        connector_id="github",
        action_type="create_issue",
        reason_code="test_revoked",
        revoked_at="2026-08-11T01:00:00Z",
    )

    report = assembler.reconcile(tenant_id="tenant-a", environment_id="sandbox")

    assert _readiness_for(report).ready is False
    assert (
        parts["runtime_registry"].resolve(
            tenant_id="tenant-a",
            connector_id="github",
            action_type="create_issue",
        )
        is None
    )
