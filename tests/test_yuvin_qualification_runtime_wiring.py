from __future__ import annotations

from datetime import datetime, timezone

import pytest


_NOW = datetime(2026, 7, 28, 12, 0, tzinfo=timezone.utc)
_SIGNER_KEY = b"release-key-material-32-bytes!!!"
_EXECUTOR_KEY = b"executor-key-material-32-bytes!!"
_VALIDATOR_KEY = b"validator-key-material-32-bytes!"


def _scope_hashes(binding):
    from yuvin.kernel.action_proposal_intake_contracts import (
        sha256_payload,
    )

    return (
        sha256_payload(
            {
                "authority_domain": binding.external_authority_domain_id,
                "allowed_resources": sorted(binding.allowed_resources),
            }
        ),
        sha256_payload({"scopes": sorted(binding.granted_scopes)}),
    )


def _binding(database):
    from yuvin.kernel.connector_connections import (
        ConnectionBindingV1,
        ConnectorSecretRefV1,
        SQLiteConnectionBindingStore,
    )

    store = SQLiteConnectionBindingStore(database)
    binding = ConnectionBindingV1.create(
        tenant_id="tenant-a",
        connection_id="github-sandbox",
        connector_id="github",
        connector_release_id="github@2026-07",
        auth_scheme_id="github_app",
        secret_refs=(
            ConnectorSecretRefV1(
                tenant_id="tenant-a",
                connection_id="github-sandbox",
                provider="deployment_secret_store",
                name="github_private_key_ref",
                version="v1",
            ),
        ),
        discovered_identity={
            "installation_id_hash": "sha256:" + "1" * 64,
            "account_id_hash": "sha256:" + "2" * 64,
        },
        granted_scopes=("issues:write",),
        required_scopes=("issues:write",),
        allowed_resources=("repository:qualification-fixture",),
        status="ready",
        scope_drift=False,
        created_at="2026-07-28T00:00:00Z",
        expires_at="2027-07-28T00:00:00Z",
    )
    store.create(binding)
    return store, binding


def _external_evidence(database, binding):
    from yuvin.kernel.action_artifact_store import (
        SQLiteActionArtifactRegistry,
    )
    from yuvin.kernel.connector_consequence_profiles import (
        DurableActionArtifactQualificationEvidenceResolver,
    )
    from tests.test_connector_action_qualification_authority import (
        _external_evidence_bundle,
    )

    provider_scope_hash, credential_scope_hash = _scope_hashes(binding)
    evidence = _external_evidence_bundle(
        artifact_binding_overrides={
            "environment_id": "sandbox",
            "external_authority_domain_id": (
                binding.external_authority_domain_id
            ),
            "connection_binding_hash": binding.binding_hash,
            "provider_account_scope_hash": provider_scope_hash,
            "credential_scope_hash": credential_scope_hash,
        }
    )
    durable = DurableActionArtifactQualificationEvidenceResolver(
        SQLiteActionArtifactRegistry(database),
        tenant_id="qualification-authority",
        qualification_action_id="qualification-ingress",
    )
    for digest, raw in evidence["resolver"]._artifacts.items():
        durable.add(raw, expected_hash=digest)
    return evidence, provider_scope_hash, credential_scope_hash


def _settings(tmp_path, package_hash, *, source_commit="a" * 40):
    from yuvin.app_settings import YuvinAppSettings

    return YuvinAppSettings.resolve(
        {
            "auth_mode": "test",
            "profile_id": "governance",
            "state_root": str(tmp_path / "state"),
            "action_db_path": str(tmp_path / "actions.sqlite3"),
            "console_asset_root": str(tmp_path / "console"),
            "qualification_environment_id": "sandbox",
            "qualification_evidence_tenant_id": "qualification-authority",
            "qualification_evidence_action_id": "qualification-ingress",
            "qualification_tested_source_commit": source_commit,
            "qualification_tested_package_hash": package_hash,
            "qualification_signer_root_refs": {
                "release-key-1": "env://TEST_QUALIFICATION_SIGNER_KEY",
            },
            "qualification_executor_root_refs": {
                "executor-key-1": "env://TEST_QUALIFICATION_EXECUTOR_KEY",
            },
            "qualification_validator_root_refs": {
                "validator-key-1": "env://TEST_QUALIFICATION_VALIDATOR_KEY",
            },
        },
        environ={},
    )


def _record(evidence, binding, provider_scope_hash, credential_scope_hash):
    from yuvin.kernel.connector_consequence_profiles import (
        ConnectorActionQualificationV1,
    )

    return ConnectorActionQualificationV1.issue_trusted(
        signing_key=_SIGNER_KEY,
        tenant_id="tenant-a",
        environment_id="sandbox",
        profile=evidence["profile"],
        external_authority_domain_id=binding.external_authority_domain_id,
        connection_binding_hash=binding.binding_hash,
        credential_scope_hash=credential_scope_hash,
        qualification_tier="external_sandbox",
        provider_account_scope_hash=provider_scope_hash,
        tested_source_commit="a" * 40,
        tested_package_hash=evidence["context"].tested_package_hash,
        tested_source_hashes=evidence["source_hashes"],
        campaign_hash=evidence["campaign_hash"],
        negative_case_ids=tuple(
            case.case_id for case in evidence["matrix"].cases
        ),
        qualification_matrix=evidence["matrix"],
        executor_identity_id="qa-executor",
        validator_identity_id="qa-validator",
        validator_key_id="validator-key-1",
        qualification_signer_identity_id="release-signer",
        customer_pilot_evidence_hash="",
        independent_security_review_hash="",
        production_deployment_evidence_hash="",
        issued_at="2026-07-28T00:00:00Z",
        expires_at="2027-07-28T00:00:00Z",
        issuer_key_id="release-key-1",
    )


def _install_roots(monkeypatch):
    monkeypatch.setenv(
        "TEST_QUALIFICATION_SIGNER_KEY",
        _SIGNER_KEY.decode("utf-8"),
    )
    monkeypatch.setenv(
        "TEST_QUALIFICATION_EXECUTOR_KEY",
        _EXECUTOR_KEY.decode("utf-8"),
    )
    monkeypatch.setenv(
        "TEST_QUALIFICATION_VALIDATOR_KEY",
        _VALIDATOR_KEY.decode("utf-8"),
    )


def _resolve(container, record, binding):
    return container.connector_action_qualification_registry.resolve_required(
        tenant_id=record.tenant_id,
        environment_id=record.environment_id,
        connector_id=record.profile.connector_id,
        action_type=record.profile.action_type,
        connector_release_id=record.profile.connector_release_id,
        action_contract_hash=record.profile.action_contract_hash,
        implementation_build_hash=record.profile.implementation_build_hash,
        external_authority_domain_id=record.external_authority_domain_id,
        connection_binding_hash=binding.binding_hash,
        required_tier="external_sandbox",
        now=_NOW,
    )


def test_canonical_v2_sandbox_qualification_survives_restart_with_exact_scope(
    tmp_path,
    monkeypatch,
):
    from yuvin.service_container import (
        YuvinServiceContainer,
        YuvinServiceOverrides,
    )

    _install_roots(monkeypatch)
    database = tmp_path / "actions.sqlite3"
    _store, binding = _binding(database)
    evidence, provider_scope_hash, credential_scope_hash = _external_evidence(
        database,
        binding,
    )
    settings = _settings(tmp_path, evidence["context"].tested_package_hash)
    record = _record(
        evidence,
        binding,
        provider_scope_hash,
        credential_scope_hash,
    )

    first = YuvinServiceContainer.build(
        settings,
        overrides=YuvinServiceOverrides(clock=lambda: _NOW),
    )
    assert (
        first.connector_qualification_enforcement_mode
        == "named_scope_test_deployment"
    )
    assert (
        first.connector_action_qualification_registry.activate(record)
        == record
    )
    assert first.connector_action_qualification_registry.list_current(
        tenant_id=record.tenant_id,
        environment_id=record.environment_id,
        minimum_tier="external_sandbox",
        now=_NOW,
    ) == (record,)

    restarted = YuvinServiceContainer.build(
        settings,
        overrides=YuvinServiceOverrides(clock=lambda: _NOW),
    )
    assert _resolve(restarted, record, binding) == record
    report = restarted.ownership_report()
    assert report["connector_qualification_durable_evidence_bound"] is True
    assert report["connector_qualification_activation_context_bound"] is True
    assert report["connector_qualification_root_roles_separated"] is True


@pytest.mark.parametrize("drift", ("source_commit", "package_hash"))
def test_restart_rejects_release_identity_drift(
    tmp_path,
    monkeypatch,
    drift,
):
    from dataclasses import replace

    from yuvin.service_container import (
        YuvinServiceContainer,
        YuvinServiceOverrides,
    )

    _install_roots(monkeypatch)
    database = tmp_path / "actions.sqlite3"
    _store, binding = _binding(database)
    evidence, provider_scope_hash, credential_scope_hash = _external_evidence(
        database,
        binding,
    )
    original = _settings(tmp_path, evidence["context"].tested_package_hash)
    record = _record(
        evidence,
        binding,
        provider_scope_hash,
        credential_scope_hash,
    )
    container = YuvinServiceContainer.build(
        original,
        overrides=YuvinServiceOverrides(clock=lambda: _NOW),
    )
    container.connector_action_qualification_registry.activate(record)

    drifted = replace(
        original,
        qualification_tested_package_hash=(
            "sha256:" + "f" * 64
            if drift == "package_hash"
            else evidence["context"].tested_package_hash
        ),
        qualification_tested_source_commit=(
            "f" * 40 if drift == "source_commit" else "a" * 40
        ),
    )
    restarted = YuvinServiceContainer.build(
        drifted,
        overrides=YuvinServiceOverrides(clock=lambda: _NOW),
    )
    with pytest.raises(ValueError, match="activation_context_mismatch"):
        _resolve(restarted, record, binding)


def test_restart_rejects_connection_scope_drift_and_revocation(
    tmp_path,
    monkeypatch,
):
    from yuvin.service_container import (
        YuvinServiceContainer,
        YuvinServiceOverrides,
    )

    _install_roots(monkeypatch)
    database = tmp_path / "actions.sqlite3"
    store, binding = _binding(database)
    evidence, provider_scope_hash, credential_scope_hash = _external_evidence(
        database,
        binding,
    )
    settings = _settings(tmp_path, evidence["context"].tested_package_hash)
    record = _record(
        evidence,
        binding,
        provider_scope_hash,
        credential_scope_hash,
    )
    first = YuvinServiceContainer.build(
        settings,
        overrides=YuvinServiceOverrides(clock=lambda: _NOW),
    )
    first.connector_action_qualification_registry.activate(record)

    store.update_scope_contract(
        tenant_id=binding.tenant_id,
        connection_id=binding.connection_id,
        expected_state_version=binding.state_version,
        granted_scopes=("issues:write", "administration:write"),
        required_scopes=("issues:write",),
        observed_at="2026-07-28T12:05:00Z",
        reason_code="provider_scope_drift",
    )
    restarted = YuvinServiceContainer.build(
        settings,
        overrides=YuvinServiceOverrides(clock=lambda: _NOW),
    )
    with pytest.raises(
        ValueError,
        match="connection_binding_not_current|connection_scope",
    ):
        _resolve(restarted, record, binding)

    # Restore the original binding in an isolated database to prove revocation
    # itself, rather than scope drift, remains authoritative after restart.
    revoked_root = tmp_path / "revoked"
    revoked_database = revoked_root / "actions.sqlite3"
    _revoked_store, revoked_binding = _binding(revoked_database)
    revoked_evidence, account_hash, scope_hash = _external_evidence(
        revoked_database,
        revoked_binding,
    )
    revoked_settings = _settings(
        revoked_root,
        revoked_evidence["context"].tested_package_hash,
    )
    revoked_record = _record(
        revoked_evidence,
        revoked_binding,
        account_hash,
        scope_hash,
    )
    before = YuvinServiceContainer.build(
        revoked_settings,
        overrides=YuvinServiceOverrides(clock=lambda: _NOW),
    )
    before.connector_action_qualification_registry.activate(revoked_record)
    before.connector_action_qualification_registry.revoke(
        tenant_id=revoked_record.tenant_id,
        environment_id=revoked_record.environment_id,
        connector_id=revoked_record.profile.connector_id,
        action_type=revoked_record.profile.action_type,
        reason_code="qualification_withdrawn",
        revoked_at="2026-07-28T12:10:00Z",
    )
    after = YuvinServiceContainer.build(
        revoked_settings,
        overrides=YuvinServiceOverrides(clock=lambda: _NOW),
    )
    with pytest.raises(ValueError, match="connector_qualification.revoked"):
        _resolve(after, revoked_record, revoked_binding)


@pytest.mark.parametrize(
    "missing_field",
    (
        "qualification_signer_root_refs",
        "qualification_executor_root_refs",
        "qualification_validator_root_refs",
    ),
)
def test_external_activation_fails_closed_when_any_trust_role_is_missing(
    tmp_path,
    monkeypatch,
    missing_field,
):
    from dataclasses import replace

    from yuvin.service_container import (
        YuvinServiceContainer,
        YuvinServiceOverrides,
    )

    _install_roots(monkeypatch)
    database = tmp_path / "actions.sqlite3"
    _store, binding = _binding(database)
    evidence, provider_scope_hash, credential_scope_hash = _external_evidence(
        database,
        binding,
    )
    complete = _settings(tmp_path, evidence["context"].tested_package_hash)
    incomplete = replace(
        complete,
        **{missing_field: ()},
    )
    record = _record(
        evidence,
        binding,
        provider_scope_hash,
        credential_scope_hash,
    )

    container = YuvinServiceContainer.build(
        incomplete,
        overrides=YuvinServiceOverrides(clock=lambda: _NOW),
    )
    assert (
        container.connector_qualification_enforcement_mode
        == "blocked_missing_qualification_trust_root"
    )
    with pytest.raises(
        ValueError,
        match="issuer_not_trusted|external_evidence_authority_required",
    ):
        container.connector_action_qualification_registry.activate(record)


@pytest.mark.parametrize(
    "scope_field",
    ("provider_account_scope_hash", "credential_scope_hash"),
)
def test_external_activation_rejects_account_or_credential_scope_mismatch(
    tmp_path,
    monkeypatch,
    scope_field,
):
    from yuvin.kernel.action_proposal_intake_contracts import (
        sha256_payload,
    )
    from yuvin.service_container import (
        YuvinServiceContainer,
        YuvinServiceOverrides,
    )

    _install_roots(monkeypatch)
    database = tmp_path / "actions.sqlite3"
    _store, binding = _binding(database)
    evidence, provider_scope_hash, credential_scope_hash = _external_evidence(
        database,
        binding,
    )
    settings = _settings(tmp_path, evidence["context"].tested_package_hash)
    if scope_field == "provider_account_scope_hash":
        provider_scope_hash = sha256_payload({"wrong": "provider-account"})
    else:
        credential_scope_hash = sha256_payload({"wrong": "credential-scope"})
    record = _record(
        evidence,
        binding,
        provider_scope_hash,
        credential_scope_hash,
    )
    container = YuvinServiceContainer.build(
        settings,
        overrides=YuvinServiceOverrides(clock=lambda: _NOW),
    )
    with pytest.raises(ValueError, match="activation_context_mismatch"):
        container.connector_action_qualification_registry.activate(record)
