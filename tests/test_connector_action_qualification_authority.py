from __future__ import annotations

from datetime import datetime, timezone

import pytest


def _digest(label: str) -> str:
    from yuvin.kernel.action_proposal_intake_contracts import (
        sha256_payload,
    )

    return sha256_payload({"label": label})


_ISSUER_KEY = b"release-key-material-32-bytes!!!"
_EXECUTOR_KEY = b"executor-key-material-32-bytes!!"
_VALIDATOR_KEY = b"validator-key-material-32-bytes!"


def test_qualification_rejects_hash_looking_labels():
    from yuvin.kernel.connector_consequence_profiles import (
        ConnectorQualificationCaseEvidenceV1,
    )

    with pytest.raises(ValueError, match="evidence_hash_invalid"):
        ConnectorQualificationCaseEvidenceV1(
            dimension="golden_path",
            case_id="github.create_issue.golden_path",
            disposition="passed",
            evidence_hash="sha256:golden",
            source_bound_verified_count=1,
            provider_effect_count=1,
            duplicate_effect_count=0,
            false_verified_count=0,
        )


def test_not_applicable_requires_explicit_authority_evidence():
    from yuvin.kernel.connector_consequence_profiles import (
        ConnectorQualificationCaseEvidenceV1,
    )

    with pytest.raises(ValueError, match="not_applicable_reason_required"):
        ConnectorQualificationCaseEvidenceV1(
            dimension="webhook_replay_reorder",
            case_id="github.create_issue.webhook_replay_reorder",
            disposition="not_applicable",
            evidence_hash=_digest("n-a-case"),
            source_bound_verified_count=0,
            provider_effect_count=0,
            duplicate_effect_count=0,
            false_verified_count=0,
        )


def test_durable_qualification_evidence_survives_registry_restart(tmp_path):
    from yuvin.kernel.action_artifact_store import (
        SQLiteActionArtifactRegistry,
    )
    from yuvin.kernel.connector_consequence_profiles import (
        DurableActionArtifactQualificationEvidenceResolver,
    )

    database = tmp_path / "artifacts.sqlite3"
    first = DurableActionArtifactQualificationEvidenceResolver(
        SQLiteActionArtifactRegistry(database),
        tenant_id="tenant-a",
        qualification_action_id="qualification-action-1",
    )
    digest = first.register(
        {
            "schema_version": "test.qualification_evidence.v1",
            "result": "passed",
        }
    )

    restarted = DurableActionArtifactQualificationEvidenceResolver(
        SQLiteActionArtifactRegistry(database),
        tenant_id="tenant-a",
        qualification_action_id="qualification-action-1",
    )
    assert (
        __import__("hashlib").sha256(restarted.resolve(digest)).hexdigest()
        == digest[7:]
    )


def test_durable_qualification_evidence_detects_payload_drift(tmp_path):
    import sqlite3

    from yuvin.kernel.action_artifact_store import (
        SQLiteActionArtifactRegistry,
    )
    from yuvin.kernel.connector_consequence_profiles import (
        DurableActionArtifactQualificationEvidenceResolver,
    )

    database = tmp_path / "artifacts.sqlite3"
    resolver = DurableActionArtifactQualificationEvidenceResolver(
        SQLiteActionArtifactRegistry(database),
        tenant_id="tenant-a",
        qualification_action_id="qualification-action-1",
    )
    digest = resolver.register(
        {
            "schema_version": "test.qualification_evidence.v1",
            "result": "passed",
        }
    )
    with sqlite3.connect(database) as connection:
        connection.execute(
            """
            UPDATE action_artifacts_v1
               SET payload_json = ?
             WHERE artifact_id = ?
            """,
            (
                '{"result":"forged","schema_version":"test.qualification_evidence.v1"}',
                "qualification-evidence:" + digest[7:],
            ),
        )

    restarted = DurableActionArtifactQualificationEvidenceResolver(
        SQLiteActionArtifactRegistry(database),
        tenant_id="tenant-a",
        qualification_action_id="qualification-action-1",
    )
    with pytest.raises(ValueError, match="artifact payload hash mismatch"):
        restarted.resolve(digest)


def _qualification_matrix(evidence_hashes=None):
    from yuvin.kernel.connector_consequence_profiles import (
        QUALIFICATION_MATRIX_DIMENSIONS,
        ConnectorQualificationCaseEvidenceV1,
        ConnectorQualificationMatrixV1,
    )

    evidence_hashes = dict(evidence_hashes or {})
    return ConnectorQualificationMatrixV1.issue(
        cases=tuple(
            ConnectorQualificationCaseEvidenceV1(
                dimension=dimension,
                case_id=f"github.create_issue.{dimension}",
                disposition="passed",
                evidence_hash=evidence_hashes.get(
                    dimension,
                    _digest("case:" + dimension),
                ),
                source_bound_verified_count=(
                    1 if dimension in {"golden_path", "compensation"} else 0
                ),
                provider_effect_count=1 if dimension == "golden_path" else 0,
                duplicate_effect_count=0,
                false_verified_count=0,
            )
            for dimension in QUALIFICATION_MATRIX_DIMENSIONS
        )
    )


def _profile():
    from yuvin.kernel.connector_consequence_profiles import (
        ConsequenceProfileV1,
    )

    return ConsequenceProfileV1.issue(
        profile_id="github.create_issue@1",
        connector_id="github",
        action_type="create_issue",
        connector_release_id="github@2026-07",
        action_contract_hash=_digest("contract"),
        implementation_build_hash=_digest("implementation"),
        provider_idempotency_semantics="PROVIDER_IDEMPOTENT",
        unsafe_retry_class="READBACK_BEFORE_RETRY",
        effect_identity_fields=("repository_id", "issue_key"),
        partial_effect_modes=("issue_created_response_lost",),
        response_ambiguity_modes=("timeout_after_provider",),
        source_reader_release_id="github.issue.reader@1",
        source_readback_profile_hash=_digest("readback-profile"),
        settlement_model="immediate_with_source_readback",
        reversibility_class="reversible",
        compensation_program_id="github.issue.close@1",
        authority_dimensions=("repository",),
        exposure_dimensions=("repository.issue_creates.hour",),
        egress_policy_hash=_digest("egress-policy"),
        credential_broker_policy_hash=_digest("credential-policy"),
    )


def _external_evidence_bundle(
    *,
    forge_validator_signature: bool = False,
    package_built_from_clean_tree: bool = True,
    artifact_binding_overrides=None,
):
    from yuvin.kernel.connector_consequence_profiles import (
        QUALIFICATION_CAMPAIGN_ARTIFACT_SCHEMA_VERSION,
        QUALIFICATION_CASE_ARTIFACT_SCHEMA_VERSION,
        QUALIFICATION_MATRIX_DIMENSIONS,
        QUALIFICATION_PACKAGE_ARTIFACT_SCHEMA_VERSION,
        QUALIFICATION_SOURCE_ARTIFACT_SCHEMA_VERSION,
        ConnectorQualificationActivationContextV1,
        InMemoryQualificationEvidenceResolver,
        _DIMENSION_REQUIRED_ASSERTIONS,
        issue_qualification_evidence_artifact,
    )

    profile = _profile()
    source_commit = "a" * 40
    connection_hash = _digest("binding")
    account_hash = _digest("provider-account")
    credential_hash = _digest("credential-scope")
    resolver = InMemoryQualificationEvidenceResolver()
    common_bindings = {
        "tenant_id": "tenant-a",
        "environment_id": "production",
        "connector_id": profile.connector_id,
        "action_type": profile.action_type,
        "external_authority_domain_id": "github:sha256:account",
        "connector_release_id": profile.connector_release_id,
        "action_contract_hash": profile.action_contract_hash,
        "implementation_build_hash": profile.implementation_build_hash,
        "tested_source_commit": source_commit,
        "connection_binding_hash": connection_hash,
        "provider_account_scope_hash": account_hash,
        "credential_scope_hash": credential_hash,
    }
    common_bindings.update(dict(artifact_binding_overrides or {}))
    package_bytes_hash = resolver.add(b"tested-package-bytes")
    package_hash = resolver.add(
        {
            "schema_version": QUALIFICATION_PACKAGE_ARTIFACT_SCHEMA_VERSION,
            **common_bindings,
            "package_digest": package_bytes_hash,
            "built_from_clean_tree": package_built_from_clean_tree,
        }
    )
    full_bindings = {
        **common_bindings,
        "tested_package_hash": package_hash,
    }
    source_a_content_hash = resolver.add(b"source-a")
    source_b_content_hash = resolver.add(b"source-b")
    source_hashes = (
        resolver.add(
            {
                "schema_version": (
                    QUALIFICATION_SOURCE_ARTIFACT_SCHEMA_VERSION
                ),
                **full_bindings,
                "source_path": "connector.py",
                "source_content_hash": source_a_content_hash,
            }
        ),
        resolver.add(
            {
                "schema_version": (
                    QUALIFICATION_SOURCE_ARTIFACT_SCHEMA_VERSION
                ),
                **full_bindings,
                "source_path": "qualification.py",
                "source_content_hash": source_b_content_hash,
            }
        ),
    )
    case_hashes = {}
    for dimension in QUALIFICATION_MATRIX_DIMENSIONS:
        nested_hash = resolver.add("nested-evidence:" + dimension)
        artifact = issue_qualification_evidence_artifact(
            {
                "schema_version": QUALIFICATION_CASE_ARTIFACT_SCHEMA_VERSION,
                **full_bindings,
                "dimension": dimension,
                "case_id": f"github.create_issue.{dimension}",
                "disposition": "passed",
                "source_bound_verified_count": (
                    1
                    if dimension in {"golden_path", "compensation"}
                    else 0
                ),
                "provider_effect_count": (
                    1 if dimension == "golden_path" else 0
                ),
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
        if forge_validator_signature and dimension == "golden_path":
            artifact["validator_signature"] = _digest(
                "forged-validator-signature"
            )
        case_hashes[dimension] = resolver.add(artifact)
    matrix = _qualification_matrix(case_hashes)
    junit_hash = resolver.add("junit-manifest")
    campaign = issue_qualification_evidence_artifact(
        {
            "schema_version": QUALIFICATION_CAMPAIGN_ARTIFACT_SCHEMA_VERSION,
            **full_bindings,
            "case_evidence_hashes": [
                case.evidence_hash for case in matrix.cases
            ],
            "tested_source_hashes": list(source_hashes),
            "evidence_artifact_hashes": [junit_hash],
        },
        executor_identity_id="qa-executor",
        executor_key_id="executor-key-1",
        executor_signing_key=_EXECUTOR_KEY,
        validator_identity_id="qa-validator",
        validator_key_id="validator-key-1",
        validator_signing_key=_VALIDATOR_KEY,
    )
    campaign_hash = resolver.add(campaign)
    external_hashes = {
        "customer_pilot_evidence_hash": resolver.add("customer-pilot"),
        "independent_security_review_hash": resolver.add("security-review"),
        "production_deployment_evidence_hash": resolver.add(
            "deployment-evidence"
        ),
    }
    context = ConnectorQualificationActivationContextV1(
        tested_source_commit=source_commit,
        tested_package_hash=package_hash,
        connection_binding_hash=connection_hash,
        provider_account_scope_hash=account_hash,
        credential_scope_hash=credential_hash,
    )
    return {
        "profile": profile,
        "matrix": matrix,
        "resolver": resolver,
        "context": context,
        "package_bytes_hash": package_bytes_hash,
        "source_content_hashes": (
            source_a_content_hash,
            source_b_content_hash,
        ),
        "source_hashes": source_hashes,
        "campaign_hash": campaign_hash,
        **external_hashes,
    }


def _issue_external_record(evidence, **overrides):
    from yuvin.kernel.connector_consequence_profiles import (
        ConnectorActionQualificationV1,
    )

    payload = {
        "tenant_id": "tenant-a",
        "environment_id": "production",
        "profile": evidence["profile"],
        "external_authority_domain_id": "github:sha256:account",
        "connection_binding_hash": evidence[
            "context"
        ].connection_binding_hash,
        "credential_scope_hash": evidence["context"].credential_scope_hash,
        "qualification_tier": "production_certified_for_named_scope",
        "provider_account_scope_hash": evidence[
            "context"
        ].provider_account_scope_hash,
        "tested_source_commit": evidence["context"].tested_source_commit,
        "tested_package_hash": evidence["context"].tested_package_hash,
        "tested_source_hashes": evidence["source_hashes"],
        "campaign_hash": evidence["campaign_hash"],
        "negative_case_ids": tuple(
            case.case_id for case in evidence["matrix"].cases
        ),
        "qualification_matrix": evidence["matrix"],
        "executor_identity_id": "qa-executor",
        "validator_identity_id": "qa-validator",
        "validator_key_id": "validator-key-1",
        "qualification_signer_identity_id": "release-signer",
        "customer_pilot_evidence_hash": evidence[
            "customer_pilot_evidence_hash"
        ],
        "independent_security_review_hash": evidence[
            "independent_security_review_hash"
        ],
        "production_deployment_evidence_hash": evidence[
            "production_deployment_evidence_hash"
        ],
        "issued_at": "2026-07-28T00:00:00Z",
        "expires_at": "2027-07-28T00:00:00Z",
        "issuer_key_id": "release-key-1",
    }
    payload.update(overrides)
    return ConnectorActionQualificationV1.issue_trusted(
        **payload,
        signing_key=_ISSUER_KEY,
    )


def test_static_catalog_or_unvalidated_receipt_cannot_grant_production_authority(
    tmp_path,
):
    from yuvin.kernel.connector_consequence_profiles import (
        SQLiteConnectorActionQualificationRegistry,
    )

    registry = SQLiteConnectorActionQualificationRegistry(
        tmp_path / "qualification.sqlite3",
        trusted_issuer_keys={"release-key-1": b"release-key-material-32-bytes!!!"},
    )

    with pytest.raises(KeyError, match="qualification_not_found"):
        registry.resolve_required(
            tenant_id="tenant-a",
            environment_id="production",
            connector_id="github",
            action_type="create_issue",
            connector_release_id="github@2026-07",
            action_contract_hash="sha256:contract",
            implementation_build_hash="sha256:implementation",
            external_authority_domain_id="github:sha256:account",
            connection_binding_hash="sha256:binding",
            required_tier="production_certified_for_named_scope",
        )


def test_trusted_named_action_qualification_is_exact_and_revocable(tmp_path):
    from yuvin.kernel.connector_consequence_profiles import (
        ConnectorActionQualificationV1,
        SQLiteConnectorActionQualificationRegistry,
    )

    evidence = _external_evidence_bundle()
    issuer_key = _ISSUER_KEY
    registry = SQLiteConnectorActionQualificationRegistry(
        tmp_path / "qualification.sqlite3",
        trusted_issuer_keys={"release-key-1": issuer_key},
        trusted_executor_keys={"executor-key-1": _EXECUTOR_KEY},
        trusted_validator_keys={"validator-key-1": _VALIDATOR_KEY},
        evidence_resolver=evidence["resolver"],
        activation_context_resolver=lambda _record: evidence["context"],
    )
    record = ConnectorActionQualificationV1.issue_trusted(
        tenant_id="tenant-a",
        environment_id="production",
        profile=evidence["profile"],
        external_authority_domain_id="github:sha256:account",
        connection_binding_hash=evidence["context"].connection_binding_hash,
        credential_scope_hash=evidence["context"].credential_scope_hash,
        qualification_tier="production_certified_for_named_scope",
        provider_account_scope_hash=(
            evidence["context"].provider_account_scope_hash
        ),
        tested_source_commit=evidence["context"].tested_source_commit,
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
        customer_pilot_evidence_hash=evidence[
            "customer_pilot_evidence_hash"
        ],
        independent_security_review_hash=evidence[
            "independent_security_review_hash"
        ],
        production_deployment_evidence_hash=evidence[
            "production_deployment_evidence_hash"
        ],
        issued_at="2026-07-28T00:00:00Z",
        expires_at="2027-07-28T00:00:00Z",
        issuer_key_id="release-key-1",
        signing_key=issuer_key,
    )
    registry.activate(record)

    resolved = registry.resolve_required(
        tenant_id="tenant-a",
        environment_id="production",
        connector_id="github",
        action_type="create_issue",
        connector_release_id="github@2026-07",
        action_contract_hash=_digest("contract"),
        implementation_build_hash=_digest("implementation"),
        external_authority_domain_id="github:sha256:account",
        connection_binding_hash=evidence["context"].connection_binding_hash,
        required_tier="production_certified_for_named_scope",
        now=datetime(2026, 7, 28, 1, 0, tzinfo=timezone.utc),
    )
    assert resolved.qualification_hash == record.qualification_hash
    assert resolved.profile.unsafe_retry_class == "READBACK_BEFORE_RETRY"

    with pytest.raises(ValueError, match="external_authority_domain"):
        registry.resolve_required(
            tenant_id="tenant-a",
            environment_id="production",
            connector_id="github",
            action_type="create_issue",
            connector_release_id="github@2026-07",
            action_contract_hash=_digest("contract"),
            implementation_build_hash=_digest("implementation"),
            external_authority_domain_id="github:sha256:other-account",
            connection_binding_hash=evidence[
                "context"
            ].connection_binding_hash,
            required_tier="production_certified_for_named_scope",
        )

    registry.revoke(
        tenant_id="tenant-a",
        environment_id="production",
        connector_id="github",
        action_type="create_issue",
        reason_code="qualification_scope_withdrawn",
        revoked_at="2026-07-28T02:00:00Z",
    )
    with pytest.raises(ValueError, match="revoked"):
        registry.resolve_required(
            tenant_id="tenant-a",
            environment_id="production",
            connector_id="github",
            action_type="create_issue",
            connector_release_id="github@2026-07",
            action_contract_hash=_digest("contract"),
            implementation_build_hash=_digest("implementation"),
            external_authority_domain_id="github:sha256:account",
            connection_binding_hash=evidence[
                "context"
            ].connection_binding_hash,
            required_tier="production_certified_for_named_scope",
        )


def _external_registry(tmp_path, evidence, *, context=None):
    from yuvin.kernel.connector_consequence_profiles import (
        SQLiteConnectorActionQualificationRegistry,
    )

    return SQLiteConnectorActionQualificationRegistry(
        tmp_path / "qualification.sqlite3",
        trusted_issuer_keys={"release-key-1": _ISSUER_KEY},
        trusted_executor_keys={"executor-key-1": _EXECUTOR_KEY},
        trusted_validator_keys={"validator-key-1": _VALIDATOR_KEY},
        evidence_resolver=evidence["resolver"],
        activation_context_resolver=lambda _record: (
            context or evidence["context"]
        ),
    )


def test_external_activation_requires_dereference_authority(tmp_path):
    from yuvin.kernel.connector_consequence_profiles import (
        SQLiteConnectorActionQualificationRegistry,
    )

    evidence = _external_evidence_bundle()
    record = _issue_external_record(evidence)
    registry = SQLiteConnectorActionQualificationRegistry(
        tmp_path / "qualification.sqlite3",
        trusted_issuer_keys={"release-key-1": _ISSUER_KEY},
    )

    with pytest.raises(ValueError, match="external_evidence_authority_required"):
        registry.activate(record)


def test_external_activation_rejects_missing_case_artifact(tmp_path):
    evidence = _external_evidence_bundle()
    record = _issue_external_record(evidence)
    missing_hash = record.qualification_matrix.cases[0].evidence_hash
    del evidence["resolver"]._artifacts[missing_hash]

    with pytest.raises(ValueError, match="evidence_artifact_not_found"):
        _external_registry(tmp_path, evidence).activate(record)


def test_external_activation_rejects_forged_validator_signature(tmp_path):
    evidence = _external_evidence_bundle(forge_validator_signature=True)
    record = _issue_external_record(evidence)

    with pytest.raises(
        ValueError,
        match="validator_evidence_signature_invalid",
    ):
        _external_registry(tmp_path, evidence).activate(record)


def test_external_activation_rejects_same_executor_validator_key_material(
    tmp_path,
):
    from yuvin.kernel.connector_consequence_profiles import (
        SQLiteConnectorActionQualificationRegistry,
    )

    evidence = _external_evidence_bundle()
    record = _issue_external_record(evidence)
    registry = SQLiteConnectorActionQualificationRegistry(
        tmp_path / "qualification.sqlite3",
        trusted_issuer_keys={"release-key-1": _ISSUER_KEY},
        trusted_executor_keys={"executor-key-1": _EXECUTOR_KEY},
        trusted_validator_keys={"validator-key-1": _EXECUTOR_KEY},
        evidence_resolver=evidence["resolver"],
        activation_context_resolver=lambda _record: evidence["context"],
    )

    with pytest.raises(
        ValueError,
        match="evidence_key_material_separation_required",
    ):
        registry.activate(record)


@pytest.mark.parametrize(
    "artifact_hash_key",
    ("package_bytes_hash", "source_content_hashes"),
)
def test_external_activation_dereferences_package_and_source_content(
    tmp_path,
    artifact_hash_key,
):
    evidence = _external_evidence_bundle()
    record = _issue_external_record(evidence)
    hashes = evidence[artifact_hash_key]
    if isinstance(hashes, str):
        hashes = (hashes,)
    del evidence["resolver"]._artifacts[hashes[0]]

    with pytest.raises(ValueError, match="evidence_artifact_not_found"):
        _external_registry(tmp_path, evidence).activate(record)


@pytest.mark.parametrize(
    ("field", "replacement"),
    [
        ("tenant_id", "tenant-b"),
        ("environment_id", "sandbox"),
        ("external_authority_domain_id", "github:sha256:other"),
        ("connector_release_id", "github@forged"),
        ("action_contract_hash", _digest("forged-contract")),
        ("implementation_build_hash", _digest("forged-implementation")),
    ],
)
def test_external_activation_binds_all_governed_artifact_scope(
    tmp_path,
    field,
    replacement,
):
    evidence = _external_evidence_bundle(
        artifact_binding_overrides={field: replacement},
    )
    record = _issue_external_record(evidence)

    with pytest.raises(ValueError, match="evidence_artifact_scope_mismatch"):
        _external_registry(tmp_path, evidence).activate(record)


def test_external_activation_rejects_dirty_package_evidence(tmp_path):
    evidence = _external_evidence_bundle(
        package_built_from_clean_tree=False,
    )
    record = _issue_external_record(evidence)

    with pytest.raises(ValueError, match="package_artifact_binding_invalid"):
        _external_registry(tmp_path, evidence).activate(record)


@pytest.mark.parametrize(
    "field",
    (
        "tested_source_commit",
        "tested_package_hash",
        "connection_binding_hash",
        "provider_account_scope_hash",
        "credential_scope_hash",
    ),
)
def test_external_activation_binds_current_source_package_account_and_scope(
    tmp_path,
    field,
):
    from dataclasses import replace

    evidence = _external_evidence_bundle()
    record = _issue_external_record(evidence)
    replacement = (
        "b" * 40
        if field == "tested_source_commit"
        else _digest("different:" + field)
    )
    context = replace(evidence["context"], **{field: replacement})

    with pytest.raises(ValueError, match="activation_context_mismatch"):
        _external_registry(
            tmp_path,
            evidence,
            context=context,
        ).activate(record)


def test_executor_validator_and_qualification_signer_must_be_distinct():
    evidence = _external_evidence_bundle()

    with pytest.raises(ValueError, match="evidence_role_separation_required"):
        _issue_external_record(
            evidence,
            validator_identity_id="qa-executor",
        )


def test_not_applicable_dimension_requires_profile_authorization():
    from yuvin.kernel.connector_consequence_profiles import (
        QUALIFICATION_MATRIX_DIMENSIONS,
        ConsequenceProfileV1,
        ConnectorQualificationCaseEvidenceV1,
        ConnectorQualificationMatrixV1,
    )

    authority_hash = _digest("not-applicable-authority")
    cases = tuple(
        ConnectorQualificationCaseEvidenceV1(
            dimension=dimension,
            case_id=f"github.create_issue.{dimension}",
            disposition=(
                "not_applicable"
                if dimension == "webhook_replay_reorder"
                else "passed"
            ),
            evidence_hash=_digest("case:" + dimension),
            source_bound_verified_count=(
                1 if dimension == "golden_path" else 0
            ),
            provider_effect_count=1 if dimension == "golden_path" else 0,
            duplicate_effect_count=0,
            false_verified_count=0,
            not_applicable_reason_code=(
                "connector_has_no_webhook_surface"
                if dimension == "webhook_replay_reorder"
                else ""
            ),
            not_applicable_authority_hash=(
                authority_hash
                if dimension == "webhook_replay_reorder"
                else ""
            ),
        )
        for dimension in QUALIFICATION_MATRIX_DIMENSIONS
    )
    matrix = ConnectorQualificationMatrixV1.issue(cases=cases)
    evidence = _external_evidence_bundle()
    evidence["matrix"] = matrix

    with pytest.raises(ValueError, match="not_applicable_not_authorized"):
        _issue_external_record(evidence)

    profile_payload = _profile().to_dict()
    profile_payload.pop("content_hash")
    profile_payload.pop("schema_version")
    profile_payload["not_applicable_dimensions"] = (
        "webhook_replay_reorder",
    )
    authorized_profile = ConsequenceProfileV1.issue(**profile_payload)
    record = _issue_external_record(
        evidence,
        profile=authorized_profile,
    )
    assert (
        record.qualification_matrix.cases[
            QUALIFICATION_MATRIX_DIMENSIONS.index("webhook_replay_reorder")
        ].disposition
        == "not_applicable"
    )


def test_external_qualification_requires_the_complete_action_matrix():
    from yuvin.kernel.connector_consequence_profiles import (
        ConnectorActionQualificationV1,
        ConnectorQualificationCaseEvidenceV1,
        ConnectorQualificationMatrixV1,
    )

    issuer_key = _ISSUER_KEY
    incomplete = ConnectorQualificationMatrixV1.issue(
        cases=(
            ConnectorQualificationCaseEvidenceV1(
                dimension="golden_path",
                case_id="github.create_issue.golden_path",
                disposition="passed",
                evidence_hash=_digest("golden"),
                source_bound_verified_count=1,
                provider_effect_count=1,
                duplicate_effect_count=0,
                false_verified_count=0,
            ),
        ),
        require_complete=False,
    )

    with pytest.raises(ValueError, match="qualification_matrix_incomplete"):
        ConnectorActionQualificationV1.issue_trusted(
            tenant_id="tenant-a",
            environment_id="sandbox",
            profile=_profile(),
            external_authority_domain_id="github:sha256:account",
            connection_binding_hash=_digest("binding"),
            credential_scope_hash=_digest("credential-scope"),
            qualification_tier="external_sandbox",
            provider_account_scope_hash=_digest("provider-account"),
            tested_source_commit="a" * 40,
            tested_package_hash=_digest("package"),
            tested_source_hashes=(_digest("source-a"),),
            campaign_hash=_digest("campaign"),
            negative_case_ids=("github.create_issue.golden_path",),
            qualification_matrix=incomplete,
            executor_identity_id="qa-executor",
            validator_identity_id="qa-validator",
            validator_key_id="validator-key-1",
            qualification_signer_identity_id="release-signer",
            issued_at="2026-07-28T00:00:00Z",
            expires_at="2027-07-28T00:00:00Z",
            issuer_key_id="release-key-1",
            signing_key=issuer_key,
        )


def test_production_named_scope_requires_external_release_evidence():
    from yuvin.kernel.connector_consequence_profiles import (
        ConnectorActionQualificationV1,
    )

    issuer_key = _ISSUER_KEY
    matrix = _qualification_matrix()
    with pytest.raises(ValueError, match="production_evidence_required"):
        ConnectorActionQualificationV1.issue_trusted(
            tenant_id="tenant-a",
            environment_id="production",
            profile=_profile(),
            external_authority_domain_id="github:sha256:account",
            connection_binding_hash=_digest("binding"),
            credential_scope_hash=_digest("credential-scope"),
            qualification_tier="production_certified_for_named_scope",
            provider_account_scope_hash=_digest("provider-account"),
            tested_source_commit="a" * 40,
            tested_package_hash=_digest("package"),
            tested_source_hashes=(_digest("source-a"),),
            campaign_hash=_digest("campaign"),
            negative_case_ids=tuple(case.case_id for case in matrix.cases),
            qualification_matrix=matrix,
            executor_identity_id="qa-executor",
            validator_identity_id="qa-validator",
            validator_key_id="validator-key-1",
            qualification_signer_identity_id="release-signer",
            customer_pilot_evidence_hash=_digest("customer-pilot"),
            issued_at="2026-07-28T00:00:00Z",
            expires_at="2027-07-28T00:00:00Z",
            issuer_key_id="release-key-1",
            signing_key=issuer_key,
        )


def test_consequence_profile_derives_one_provider_domain_effect_across_tenants():
    from yuvin.kernel.connector_consequence_profiles import (
        derive_external_effect_id,
    )

    profile = _profile()
    first = derive_external_effect_id(
        profile,
        external_authority_domain_id="github:sha256:shared-account",
        target={"repository_id": "repo-1"},
        parameters={"issue_key": "incident-42", "tenant_note": "tenant-a"},
    )
    second = derive_external_effect_id(
        profile,
        external_authority_domain_id="github:sha256:shared-account",
        target={"repository_id": "repo-1"},
        parameters={"issue_key": "incident-42", "tenant_note": "tenant-b"},
    )
    other_account = derive_external_effect_id(
        profile,
        external_authority_domain_id="github:sha256:other-account",
        target={"repository_id": "repo-1"},
        parameters={"issue_key": "incident-42"},
    )

    assert first == second
    assert first != other_account
    assert first.startswith("sha256:")

    with pytest.raises(
        ValueError,
        match="effect_identity_field_missing:issue_key",
    ):
        derive_external_effect_id(
            profile,
            external_authority_domain_id="github:sha256:shared-account",
            target={"repository_id": "repo-1"},
            parameters={},
        )
