def test_productization_catalog_is_deterministic_and_fail_closed():
    from yuvin.kernel.productization_contracts import (
        catalog_index,
        default_productization_catalog,
        productization_readiness_summary,
        sha256_payload,
    )

    first = default_productization_catalog()
    second = default_productization_catalog()
    index = catalog_index(first)
    readiness = productization_readiness_summary(first)

    assert sha256_payload(first) == sha256_payload(second)
    assert index["catalog_hash"].startswith("sha256:")
    assert index["activation_allowed_count"] == 0
    assert readiness["status"] == "needs_configuration"
    assert readiness["blocking_node_count"] > 0
    assert "trusted_evidence_source_missing" in readiness["reason_codes"]


def test_productization_catalog_names_all_required_product_planes():
    from yuvin.kernel.productization_contracts import default_productization_catalog

    catalog = default_productization_catalog()

    assert {pack["pack_id"] for pack in catalog["workflow_packs"]} >= {
        "github_deployment_assurance",
        "stripe_refund_operations",
        "security_endpoint_isolation",
        "banking_fee_reversal",
        "utility_switching_assurance",
    }
    assert catalog["policies"]
    assert catalog["approval_routes"]
    assert catalog["connector_bundles"]
    assert catalog["evidence_sources"]
    assert catalog["outcome_verifications"]
    assert catalog["safety_cases"]


def _activation_pack(**overrides):
    payload = {
        "schema_version": "yuvin.workflow_pack.v1",
        "tenant_id": "tenant-a",
        "environment": "sandbox",
        "workflow_id": "stripe_refund_operations",
        "revision_id": "rev-001",
        "display_name": "Stripe Refund Operations",
        "action_kinds": ["issue_refund"],
        "guardrail_bundle": {
            "schema_version": "yuvin.guardrail_bundle.v1",
            "rules": [
                {
                    "rule_id": "refund-ceiling",
                    "kind": "amount_limit",
                    "currency": "usd",
                    "max_amount_minor": 5000,
                }
            ],
        },
        "approval_route": {
            "schema_version": "yuvin.approval_route.v1",
            "steps": [
                {
                    "step_id": "support-lead",
                    "required_role": "refund_approver",
                    "quorum": 1,
                    "self_approval_allowed": False,
                }
            ],
        },
        "connector_bundle": {
            "schema_version": "yuvin.connector_bundle.v1",
            "connector_id": "stripe",
            "release_id": "stripe-test-v1",
            "qualification_tier": "sandbox",
            "contract_hash": "sha256:connectorhash",
            "actions": ["issue_refund"],
        },
        "evidence_sources": [
            {
                "schema_version": "yuvin.evidence_source_contract.v1",
                "source_id": "stripe_api",
                "source_kind": "payment_provider",
                "freshness_seconds": 300,
                "quality": "authoritative",
            }
        ],
        "outcome_verification": {
            "schema_version": "yuvin.outcome_verification_contract.v1",
            "source_id": "stripe_api",
            "identity_bindings": ["payment_intent", "refund_id"],
            "partial_effect_policy": "settlement_pending",
        },
        "dependencies": [
            {"kind": "connector", "id": "stripe", "hash": "sha256:connectorhash"},
            {"kind": "identity_provider", "id": "local-test", "hash": "sha256:idphash"},
        ],
    }
    payload.update(overrides)
    return payload


def _activation_deps():
    return {
        "connector:stripe": "sha256:connectorhash",
        "identity_provider:local-test": "sha256:idphash",
    }


def test_workflow_pack_activation_rejects_stale_dependencies_and_rolls_back_recorded_revision(tmp_path):
    import pytest

    from yuvin.kernel.productization_contracts import (
        ProductizationContractError,
        SQLiteProductizationRegistry,
        YuvinProductizationService,
    )

    service = YuvinProductizationService(SQLiteProductizationRegistry(tmp_path / "productization.sqlite3"))

    with pytest.raises(ProductizationContractError, match="stale_dependency"):
        service.compile_workflow_pack(
            _activation_pack(),
            dependency_hashes={
                "connector:stripe": "sha256:changed",
                "identity_provider:local-test": "sha256:idphash",
            },
        )

    first = service.activate_workflow_pack(
        _activation_pack(),
        actor_id="operator:one",
        dependency_hashes=_activation_deps(),
    )
    second = service.activate_workflow_pack(
        _activation_pack(revision_id="rev-002", display_name="Stripe Refund Operations v2"),
        actor_id="operator:two",
        dependency_hashes=_activation_deps(),
    )
    rollback = service.rollback_workflow_pack(
        tenant_id="tenant-a",
        environment="sandbox",
        workflow_id="stripe_refund_operations",
        target_revision_id="rev-001",
        actor_id="operator:rollback",
    )
    active = service.get_workflow_pack(
        tenant_id="tenant-a",
        environment="sandbox",
        workflow_id="stripe_refund_operations",
    )

    assert first.pack_hash != second.pack_hash
    assert rollback.superseded_revision_id == "rev-002"
    assert active is not None
    assert active.revision_id == "rev-001"

    with pytest.raises(ProductizationContractError, match="rollback_revision_not_found"):
        service.rollback_workflow_pack(
            tenant_id="tenant-a",
            environment="sandbox",
            workflow_id="stripe_refund_operations",
            target_revision_id="rev-missing",
            actor_id="operator:rollback",
        )
