from __future__ import annotations

import base64
from dataclasses import asdict
from pathlib import Path
from typing import Any

import pytest


_ISSUER_KEY = b"release-key-material-32-bytes!!!"
_EXECUTOR_KEY = b"executor-key-material-32-bytes!!!"
_VALIDATOR_KEY = b"validator-key-material-32-bytes!!!"


def _digest(value: object) -> str:
    from yuvin.kernel.action_proposal_intake_contracts import (
        sha256_payload,
    )

    return sha256_payload(value)


def _github_bundle_and_contract(*, tenant_id: str = "tenant-a", environment_id: str = "sandbox"):
    from yuvin.kernel.connector_bundle_registry import (
        connector_bundles_from_snapshot_registry,
    )
    from yuvin.kernel.connector_contract_registry import (
        production_connector_contract_registry,
    )

    source = production_connector_contract_registry()
    bundle = next(
        item
        for item in connector_bundles_from_snapshot_registry(
            source,
            tenant_id=tenant_id,
            environment_id=environment_id,
            qualification_tier="development",
        )
        if item.connector_id == "github"
    )
    return bundle, bundle.action_contract_map["create_issue"]


def _connection(contract: Any, *, tenant_id: str = "tenant-a"):
    from yuvin.kernel.connector_connections import (
        ConnectionBindingV1,
        ConnectorSecretRefV1,
    )

    return ConnectionBindingV1.create(
        tenant_id=tenant_id,
        connection_id="github-sandbox",
        connector_id=contract.connector_id,
        connector_release_id=contract.connector_release_id,
        auth_scheme_id="github_app_installation",
        secret_refs=(
            ConnectorSecretRefV1(
                tenant_id=tenant_id,
                connection_id="github-sandbox",
                provider="developer_encrypted",
                name="github_token_ref",
                version="v1",
            ),
        ),
        discovered_identity={
            "installation_id": "install-1",
            "account_login": "ducon-sandbox",
        },
        granted_scopes=("issues:write", "metadata:read"),
        required_scopes=("issues:write", "metadata:read"),
        allowed_resources=("repo-id-1",),
        status="ready",
        scope_drift=False,
        created_at="2026-08-11T00:00:00Z",
        expires_at="2027-08-11T00:00:00Z",
    )


def _case_observations(*, omit_dimension: str = ""):
    from yuvin.kernel.action_packs.qualification_runner import (
        ActionPackQualificationCaseObservationV1,
    )
    from yuvin.kernel.connector_consequence_profiles import (
        QUALIFICATION_MATRIX_DIMENSIONS,
        _DIMENSION_REQUIRED_ASSERTIONS,
    )

    observations = []
    for dimension in QUALIFICATION_MATRIX_DIMENSIONS:
        if dimension == omit_dimension:
            continue
        source_bound_verified_count = 1 if dimension in {"golden_path", "compensation"} else 0
        provider_effect_count = 0 if dimension in {"timeout_before_provider", "credential_expiry", "revocation_race"} else 1
        observations.append(
            ActionPackQualificationCaseObservationV1(
                dimension=dimension,
                case_id=f"github.create_issue.{dimension}",
                disposition="passed",
                source_bound_verified_count=source_bound_verified_count,
                provider_effect_count=provider_effect_count,
                duplicate_effect_count=0,
                false_verified_count=0,
                assertions={
                    assertion: True
                    for assertion in _DIMENSION_REQUIRED_ASSERTIONS[dimension]
                },
                evidence_payloads=(
                    {
                        "source": "test-harness",
                        "dimension": dimension,
                        "observation": "source-bound case observation",
                    },
                ),
            )
        )
    return tuple(observations)


def _runner_parts(tmp_path: Path):
    from yuvin.kernel.action_packs.qualification_runner import (
        ActionPackQualificationRunner,
    )
    from yuvin.kernel.connector_bundle_registry import (
        SQLiteConnectorBundleRegistry,
    )
    from yuvin.kernel.connector_connections import (
        SQLiteConnectionBindingStore,
    )
    from yuvin.kernel.connector_consequence_profiles import (
        InMemoryQualificationEvidenceResolver,
        SQLiteConnectorActionQualificationRegistry,
    )

    bundle, contract = _github_bundle_and_contract()
    binding = _connection(contract)
    resolver = InMemoryQualificationEvidenceResolver()
    contexts = {}
    registry = SQLiteConnectorActionQualificationRegistry(
        tmp_path / "qualification.sqlite3",
        trusted_issuer_keys={"release-key-1": _ISSUER_KEY},
        trusted_executor_keys={"executor-key-1": _EXECUTOR_KEY},
        trusted_validator_keys={"validator-key-1": _VALIDATOR_KEY},
        evidence_resolver=resolver,
        activation_context_resolver=lambda record: contexts[record.qualification_hash],
    )
    bundle_registry = SQLiteConnectorBundleRegistry(tmp_path / "qualification.sqlite3")
    bundle_registry.activate(bundle, activation_principal_id="operator:bundle")
    connection_store = SQLiteConnectionBindingStore(tmp_path / "qualification.sqlite3")
    connection_store.create(binding)
    runner = ActionPackQualificationRunner(
        bundle_registry=bundle_registry,
        connection_binding_store=connection_store,
        qualification_registry=registry,
        evidence_resolver=resolver,
        activation_context_publisher=lambda record, context: contexts.__setitem__(
            record.qualification_hash,
            context,
        ),
        issuer_key_id="release-key-1",
        issuer_signing_key=_ISSUER_KEY,
        executor_identity_id="qa-executor",
        executor_key_id="executor-key-1",
        executor_signing_key=_EXECUTOR_KEY,
        validator_identity_id="qa-validator",
        validator_key_id="validator-key-1",
        validator_signing_key=_VALIDATOR_KEY,
        qualification_signer_identity_id="release-signer",
    )
    return runner, registry, bundle, contract, binding


def _evidence_inputs(*, omit_dimension: str = ""):
    from yuvin.kernel.action_packs.qualification_runner import (
        ActionPackQualificationEvidenceInputsV1,
    )

    return ActionPackQualificationEvidenceInputsV1(
        tested_source_commit="b" * 40,
        package_bytes=b"compiled github action pack wheel bytes",
        source_files={
            "core/universal/agent_os/connector/github/runtime_binding.py": b"github runtime source"
        },
        case_observations=_case_observations(omit_dimension=omit_dimension),
    )


def _actor(*, tenant_id: str = "tenant-a"):
    from yuvin.kernel.action_command_contracts import (
        TrustedActionPrincipal,
    )

    return TrustedActionPrincipal(
        tenant_id=tenant_id,
        principal_id="operator:qualification",
        roles=("connector_admin", "operator_command"),
    )


def _bytes_payload(payload: bytes) -> dict[str, str]:
    return {
        "encoding": "base64",
        "content": base64.b64encode(payload).decode("ascii"),
    }


def _evidence_bundle(*, omit_dimension: str = "") -> dict[str, Any]:
    from yuvin.kernel.action_packs.qualification_runner import (
        ACTION_PACK_QUALIFICATION_EVIDENCE_BUNDLE_SCHEMA_VERSION,
    )

    return {
        "schema_version": ACTION_PACK_QUALIFICATION_EVIDENCE_BUNDLE_SCHEMA_VERSION,
        "tested_source_commit": "b" * 40,
        "package_artifact": _bytes_payload(b"compiled github action pack wheel bytes"),
        "source_files": [
            {
                "path": "core/universal/agent_os/connector/github/runtime_binding.py",
                **_bytes_payload(b"github runtime source"),
            }
        ],
        "case_observations": [
            asdict(observation)
            for observation in _case_observations(omit_dimension=omit_dimension)
        ],
    }


def test_selected_action_runner_activates_existing_qualification_record(tmp_path):
    from yuvin.kernel.connector_consequence_profiles import (
        ConnectorActionQualificationV1,
    )

    runner, registry, bundle, contract, binding = _runner_parts(tmp_path)

    result = runner.qualify(
        tenant_id="tenant-a",
        environment_id="sandbox",
        connector_id="github",
        action_type="create_issue",
        connection_id="github-sandbox",
        evidence=_evidence_inputs(),
    )
    resolved = registry.resolve_required(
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

    assert isinstance(result.record, ConnectorActionQualificationV1)
    assert result.activated is True
    assert resolved.qualification_hash == result.record.qualification_hash
    assert result.record.profile.connector_id == bundle.connector_id
    assert result.record.profile.action_type == "create_issue"
    assert result.record.qualification_matrix.complete is True
    assert result.record.qualification_matrix.all_required_passed is True
    assert len(result.record.qualification_matrix.cases) == 13


def test_selected_action_api_runner_requires_complete_evidence_before_activation(tmp_path):
    from yuvin.kernel.action_packs.qualification_runner import (
        ActionPackQualificationApiRunner,
    )

    runner, registry, *_ = _runner_parts(tmp_path)
    api_runner = ActionPackQualificationApiRunner(qualification_runner=runner)

    with pytest.raises(ValueError, match="evidence_bundle_required"):
        api_runner.qualify_from_api(
            {
                "connector_id": "github",
                "action_type": "create_issue",
                "connection_id": "github-sandbox",
                "environment": "sandbox",
                "resource": "repo-id-1",
                "campaign_id": "campaign-1",
                "max_effect_count": 1,
                "confirm_external_effects": True,
            },
            actor=_actor(),
        )

    assert registry.active_count() == 0


def test_selected_action_api_runner_activates_bundle_and_reconciles_runtime(tmp_path):
    from yuvin.kernel.action_packs.qualification_runner import (
        ActionPackQualificationApiRunner,
    )

    runner, registry, _bundle, contract, binding = _runner_parts(tmp_path)
    reconciliations = []
    api_runner = ActionPackQualificationApiRunner(
        qualification_runner=runner,
        runtime_reconciler=lambda **kwargs: reconciliations.append(kwargs) or {
            "ready": True,
            "reason_codes": [],
        },
    )

    result = api_runner.qualify_from_api(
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
        actor=_actor(),
    )
    resolved = registry.resolve_required(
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

    assert result["activated"] is True
    assert result["successful"] is True
    assert result["connector_invoked"] is False
    assert result["evidence_bundle_admitted"] is True
    assert result["runtime_reconciled"] is True
    assert result["runtime_binding_ready"] is True
    assert result["qualification_hash"] == resolved.qualification_hash
    assert result["secret_values"] == "<never emitted>"
    assert reconciliations == [
        {
            "tenant_id": "tenant-a",
            "environment_id": "sandbox",
            "connector_id": "github",
            "action_type": "create_issue",
        }
    ]


def test_selected_action_api_runner_rejects_resource_scope_mismatch(tmp_path):
    from yuvin.kernel.action_packs.qualification_runner import (
        ActionPackQualificationApiRunner,
    )

    runner, registry, *_ = _runner_parts(tmp_path)
    api_runner = ActionPackQualificationApiRunner(qualification_runner=runner)

    with pytest.raises(ValueError, match="resource_scope_mismatch"):
        api_runner.qualify_from_api(
            {
                "connector_id": "github",
                "action_type": "create_issue",
                "connection_id": "github-sandbox",
                "environment": "sandbox",
                "resource": "repo-id-2",
                "campaign_id": "campaign-1",
                "max_effect_count": 1,
                "confirm_external_effects": True,
                "qualification_evidence": _evidence_bundle(),
            },
            actor=_actor(),
        )

    assert registry.active_count() == 0


def test_selected_action_runner_rejects_incomplete_matrix_without_activation(tmp_path):
    runner, registry, *_ = _runner_parts(tmp_path)

    with pytest.raises(ValueError, match="qualification_matrix_incomplete"):
        runner.qualify(
            tenant_id="tenant-a",
            environment_id="sandbox",
            connector_id="github",
            action_type="create_issue",
            connection_id="github-sandbox",
            evidence=_evidence_inputs(omit_dimension="worker_crash"),
        )

    assert registry.active_count() == 0


def test_selected_action_runner_binds_package_source_connection_and_implementation(tmp_path):
    runner, registry, _bundle, contract, binding = _runner_parts(tmp_path)

    result = runner.qualify(
        tenant_id="tenant-a",
        environment_id="sandbox",
        connector_id="github",
        action_type="create_issue",
        connection_id="github-sandbox",
        evidence=_evidence_inputs(),
    )

    assert result.record.connection_binding_hash == binding.binding_hash
    assert result.record.profile.implementation_build_hash == contract.connector_implementation_hash
    assert result.record.profile.effect_identity_fields == contract.idempotency_fields
    assert "title" in result.record.profile.effect_identity_fields
    assert result.record.tested_package_hash == result.activation_context.tested_package_hash
    assert result.record.tested_source_hashes == result.tested_source_hashes
    with pytest.raises(ValueError, match="scope_mismatch:implementation_build_hash"):
        registry.resolve_required(
            tenant_id="tenant-a",
            environment_id="sandbox",
            connector_id="github",
            action_type="create_issue",
            connector_release_id=contract.connector_release_id,
            action_contract_hash=contract.contract_hash,
            implementation_build_hash=_digest("wrong implementation"),
            external_authority_domain_id=binding.external_authority_domain_id,
            connection_binding_hash=binding.binding_hash,
            required_tier="external_sandbox",
        )
