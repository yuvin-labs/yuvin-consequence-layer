from __future__ import annotations

import pytest


def _policy_payload(**overrides):
    payload = {
        "schema_version": "yuvin.policy_ir.v1",
        "tenant_id": "tenant-a",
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
                "max_amount_minor": 5000,
                "currency": "usd",
                "on_violation": "deny",
            },
            {
                "rule_id": "refund-proof",
                "kind": "evidence_required",
                "category": "refund_proof",
                "source_id": "stripe_api",
                "max_age_seconds": 300,
                "on_missing": "require_evidence",
            },
        ],
    }
    payload.update(overrides)
    return payload


def _approval_payload(**overrides):
    payload = {
        "schema_version": "yuvin.approval_route.v1",
        "tenant_id": "tenant-a",
        "environment": "sandbox",
        "workflow_id": "stripe_refund_operations",
        "route_id": "refund-route",
        "revision_id": "rev-001",
        "steps": [
            {
                "step_id": "support-lead",
                "required_roles": ["refund_approver"],
                "quorum": 1,
                "self_approval_allowed": False,
                "expires_in_seconds": 300,
            }
        ],
    }
    payload.update(overrides)
    return payload


def test_policy_ir_compiles_deterministically_and_fails_closed_on_ambiguous_allow():
    from yuvin.kernel.product_trust_contracts import (
        ProductTrustContractError,
        compile_policy_ir_v1,
    )

    first = compile_policy_ir_v1(_policy_payload())
    second = compile_policy_ir_v1(_policy_payload())

    assert first.content_hash == second.content_hash
    assert first.to_dict()["activation_allowed"] is False
    assert first.to_dict()["draft_only"] is True

    with pytest.raises(ProductTrustContractError, match="ambiguous_allow"):
        compile_policy_ir_v1(_policy_payload(default_decision="allow_to_attempt", rules=[]))

    with pytest.raises(ProductTrustContractError, match="missing_numeric_bound"):
        compile_policy_ir_v1(
            _policy_payload(
                rules=[
                    {
                        "rule_id": "bad",
                        "kind": "amount_limit",
                        "currency": "usd",
                    }
                ]
            )
        )


def test_policy_decision_and_counterfactual_simulator_are_read_only():
    from yuvin.kernel.product_trust_contracts import (
        compile_policy_ir_v1,
        evaluate_policy_v1,
        simulate_policy_change_v1,
    )

    policy = compile_policy_ir_v1(_policy_payload())
    allowed = evaluate_policy_v1(
        policy,
        {
            "tenant_id": "tenant-a",
            "workflow_id": "stripe_refund_operations",
            "parameters": {"amount_minor": 2500, "currency": "usd"},
            "evidence_categories": ["refund_proof"],
        },
    )
    denied = evaluate_policy_v1(
        policy,
        {
            "tenant_id": "tenant-a",
            "workflow_id": "stripe_refund_operations",
            "parameters": {"amount_minor": 7000, "currency": "usd"},
            "evidence_categories": ["refund_proof"],
        },
    )
    missing_evidence = evaluate_policy_v1(
        policy,
        {
            "tenant_id": "tenant-a",
            "workflow_id": "stripe_refund_operations",
            "parameters": {"amount_minor": 2500, "currency": "usd"},
            "evidence_categories": [],
        },
    )
    simulation = simulate_policy_change_v1(
        old_policy=policy,
        new_policy=compile_policy_ir_v1(_policy_payload(revision_id="rev-002", default_decision="deny")),
        historical_actions=(allowed.input_snapshot, denied.input_snapshot),
    )

    assert allowed.decision == "require_approval"
    assert denied.decision == "deny"
    assert "amount_limit_exceeded" in denied.reason_codes
    assert missing_evidence.decision == "require_evidence"
    assert simulation["mutation_allowed"] is False
    assert simulation["historical_action_count"] == 2
    assert simulation["simulation_hash"].startswith("sha256:")


def test_approval_route_enforces_maker_checker_quorum_and_expiry():
    from yuvin.kernel.product_trust_contracts import (
        ProductTrustContractError,
        compile_approval_route_v1,
        evaluate_approval_route_v1,
    )

    route = compile_approval_route_v1(_approval_payload())

    with pytest.raises(ProductTrustContractError, match="self_approval_blocked"):
        evaluate_approval_route_v1(
            route,
            requester_principal_id="user:maker",
            approvals=[
                {
                    "step_id": "support-lead",
                    "principal_id": "user:maker",
                    "tenant_id": "tenant-a",
                    "roles": ["refund_approver"],
                    "approved_at": "2026-07-25T00:00:00Z",
                }
            ],
            now="2026-07-25T00:01:00Z",
        )

    approved = evaluate_approval_route_v1(
        route,
        requester_principal_id="user:maker",
        approvals=[
            {
                "step_id": "support-lead",
                "principal_id": "user:checker",
                "tenant_id": "tenant-a",
                "roles": ["refund_approver"],
                "approved_at": "2026-07-25T00:00:00Z",
            }
        ],
        now="2026-07-25T00:01:00Z",
    )

    assert approved.status == "approved"
    assert approved.receipt_hash.startswith("sha256:")

    with pytest.raises(ProductTrustContractError, match="approval_expired"):
        evaluate_approval_route_v1(
            route,
            requester_principal_id="user:maker",
            approvals=[
                {
                    "step_id": "support-lead",
                    "principal_id": "user:checker",
                    "tenant_id": "tenant-a",
                    "roles": ["refund_approver"],
                    "approved_at": "2026-07-25T00:00:00Z",
                }
            ],
            now="2026-07-25T00:10:01Z",
        )


def test_identity_evidence_and_outcome_contracts_fail_closed_until_ready():
    from yuvin.kernel.product_trust_contracts import (
        ProductTrustContractError,
        compile_evidence_source_contract_v1,
        compile_identity_provider_contract_v1,
        compile_outcome_verification_contract_v1,
        identity_provider_readiness_v1,
    )

    identity = compile_identity_provider_contract_v1(
        {
            "schema_version": "yuvin.identity_provider.v1",
            "tenant_id": "tenant-a",
            "environment": "sandbox",
            "provider_id": "corp-oidc",
            "revision_id": "rev-001",
            "mode": "oidc_jwks",
            "issuer": "https://issuer.example",
            "audience": "yuvin",
            "jwks_uri": "https://issuer.example/.well-known/jwks.json",
            "group_role_mapping": {"refund-team": ["refund_approver"]},
        }
    )
    readiness = identity_provider_readiness_v1(identity, jwks_reachable=False)

    assert readiness["ready"] is False
    assert "jwks_reachability_unproven" in readiness["reason_codes"]

    with pytest.raises(ProductTrustContractError, match="proposal_owned_evidence_forbidden"):
        compile_evidence_source_contract_v1(
            {
                "schema_version": "yuvin.evidence_source_contract.v1",
                "tenant_id": "tenant-a",
                "environment": "sandbox",
                "workflow_id": "stripe_refund_operations",
                "source_id": "stripe_api",
                "revision_id": "rev-001",
                "connector_id": "stripe",
                "adapter_build_id": "proposal-client",
                "source_system": "stripe",
                "retrieval_operation": "proposal_supplied",
                "freshness_seconds": 300,
                "quality": "authoritative",
                "allowed_categories": ["refund_proof"],
            }
        )

    evidence = compile_evidence_source_contract_v1(
        {
            "schema_version": "yuvin.evidence_source_contract.v1",
            "tenant_id": "tenant-a",
            "environment": "sandbox",
            "workflow_id": "stripe_refund_operations",
            "source_id": "stripe_api",
            "revision_id": "rev-001",
            "connector_id": "stripe",
            "adapter_build_id": "stripe-source-adapter@1",
            "source_system": "stripe",
            "retrieval_operation": "retrieve_refund",
            "freshness_seconds": 300,
            "quality": "authoritative",
            "allowed_categories": ["refund_proof"],
        }
    )
    outcome = compile_outcome_verification_contract_v1(
        {
            "schema_version": "yuvin.outcome_verification_contract.v1",
            "tenant_id": "tenant-a",
            "environment": "sandbox",
            "workflow_id": "stripe_refund_operations",
            "verification_id": "stripe-refund-readback",
            "revision_id": "rev-001",
            "source_id": "stripe_api",
            "expected_effect_identity_fields": ["refund_id", "payment_intent"],
            "freshness_seconds": 300,
            "partial_effect_policy": "settlement_pending",
            "verified_state_predicate": {"refund.status": "succeeded"},
        }
    )

    assert evidence.content_hash.startswith("sha256:")
    assert outcome.to_dict()["verified_state_output"] == "VERIFIED"

    with pytest.raises(ProductTrustContractError, match="partial_effect_cannot_verify"):
        compile_outcome_verification_contract_v1(
            {
                "schema_version": "yuvin.outcome_verification_contract.v1",
                "tenant_id": "tenant-a",
                "environment": "sandbox",
                "workflow_id": "stripe_refund_operations",
                "verification_id": "bad-readback",
                "revision_id": "rev-001",
                "source_id": "stripe_api",
                "expected_effect_identity_fields": ["refund_id"],
                "freshness_seconds": 300,
                "partial_effect_policy": "verified",
                "verified_state_predicate": {"refund.status": "pending"},
            }
        )


def test_product_trust_registry_is_immutable_tenant_scoped_and_rejects_duplicate_active(tmp_path):
    from yuvin.kernel.product_trust_contracts import (
        ProductTrustContractError,
        SQLiteProductTrustRegistry,
        YuvinProductTrustService,
    )

    service = YuvinProductTrustService(SQLiteProductTrustRegistry(tmp_path / "trust.sqlite3"))
    receipt = service.activate_policy(_policy_payload(), actor_id="operator:one")

    assert receipt.content_hash.startswith("sha256:")
    assert receipt.canonical_action_state_mutated is False
    assert service.list_contracts(tenant_id="tenant-a", environment="sandbox", contract_kind="policy")[0].content_hash == receipt.content_hash
    assert service.list_contracts(tenant_id="tenant-b", environment="sandbox", contract_kind="policy") == []

    with pytest.raises(ProductTrustContractError, match="duplicate_active_contract"):
        service.activate_policy(_policy_payload(), actor_id="operator:one")

    second = service.activate_policy(_policy_payload(revision_id="rev-002"), actor_id="operator:two")
    assert second.previous_active_content_hash == receipt.content_hash


def test_product_trust_registry_can_retire_direct_activation_for_production_graph(tmp_path):
    from yuvin.kernel.product_trust_contracts import (
        ProductTrustContractError,
        SQLiteProductTrustRegistry,
        compile_policy_ir_v1,
    )

    registry = SQLiteProductTrustRegistry(
        tmp_path / "trust.sqlite3",
        allow_direct_activation=False,
    )

    with pytest.raises(ProductTrustContractError, match="direct_product_trust_activation_retired"):
        registry.activate(compile_policy_ir_v1(_policy_payload()), actor_id="operator:one")
