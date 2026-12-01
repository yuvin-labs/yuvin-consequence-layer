from __future__ import annotations

import json

from fastapi import FastAPI
from fastapi.testclient import TestClient

from tests.test_yuvin_actions_v1_api import _headers, _services, _trusted_principal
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


def _approval_route_payload(**overrides):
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


def _connector_connection_payload(**overrides):
    payload = {
        "schema_version": "yuvin.connector_connection_candidate.v1",
        "tenant_id": "tenant-1",
        "environment_id": "development",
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


def _client(tmp_path, *, action_pack_qualification_runner=None):
    from yuvin.kernel.governed_configuration_mutations import (
        GovernedConfigurationRuntime,
        TenantGovernanceConstitutionV1,
    )
    from yuvin.operator.routes.actions_v2 import router as actions_v2_router
    from yuvin.operator.routes.productization_v2 import router as product_router
    from yuvin.operator.product_control_command_descriptors import (
        ProductControlCommandDescriptorIssuer,
    )
    from yuvin.operator.services import (
        YuvinOperatorProductControlPlane,
        YuvinOperatorServices,
        YuvinProductControlDependencies,
    )
    from yuvin.kernel.product_trust_contracts import (
        YuvinProductTrustService,
    )

    app = FastAPI()
    runtime = GovernedConfigurationRuntime.build_for_tests(
        tmp_path / "product_control.sqlite3",
        constitution_signing_key=b"c" * 32,
        authority_signing_key=b"a" * 32,
    )
    runtime.constitution_store.bootstrap(
        TenantGovernanceConstitutionV1.issue(
            tenant_id="tenant-1",
            environment="development",
            constitution_id="tenant-root",
            revision_id="constitution-rev-1",
            required_roles=("governance_admin",),
            quorum=1,
            self_approval_allowed=False,
            approval_ttl_seconds=300,
            deployment_key_id="deployment-root-1",
            recovery_share_hashes=(
                "sha256:" + "2" * 64,
                "sha256:" + "3" * 64,
            ),
            signing_key=runtime.constitution_signing_key,
        ),
        bootstrap_principal_id="installer:root",
        bootstrap_proof_hash="sha256:" + "4" * 64,
    )
    trusted = _trusted_principal(
        roles=(
            "authority",
            "operator_command",
            "policy_author",
            "policy_approver",
            "governance_admin",
        )
    )
    product_trust_service = YuvinProductTrustService(runtime.product_trust_registry)
    product_control_plane = YuvinOperatorProductControlPlane(
        runtime.product_control_plane.store
    )
    product_control_plane.bind_operator_dependencies(
        YuvinProductControlDependencies(
            productization_service=None,
            connector_bundle_registry=None,
            connector_action_qualification_registry=None,
            action_pack_qualification_runner=action_pack_qualification_runner,
            governed_configuration_mutation_service=runtime.mutation_service,
            product_trust_service=product_trust_service,
            tenant_governance_constitution_store=runtime.constitution_store,
            command_descriptor_issuer=ProductControlCommandDescriptorIssuer(
                secret=b"test-product-control-descriptor-key-32-bytes",
                key_id="test:product-control-descriptor",
            ),
            stripe_webhook_ingress=None,
            stripe_webhook_binding_provider=None,
        )
    )
    app.state.yuvin_operator_services = YuvinOperatorServices(
        action_services=_services(),
        proposal_intake_service=None,
        canonical_action_flow_service=None,
        product_control_plane=product_control_plane,
        consequence_passport_service=None,
        principal_provider=lambda _request: trusted,
    )
    app.state.yuvin_trusted_principal = trusted
    app.state.yuvin_test_governed_configuration_runtime = runtime
    app.state.yuvin_container_ownership = {
        "trusted_principal_provider": {
            "auth_mode": "test",
            "ready": True,
            "resolver_configured": True,
        }
    }
    app.include_router(actions_v2_router)
    app.include_router(product_router)
    return TestClient(app)


def _approve_meta_action(client: TestClient, result: dict):
    from yuvin.kernel.action_command_contracts import (
        ActionCommandRequest,
        TrustedActionPrincipal,
    )

    runtime = client.app.state.yuvin_test_governed_configuration_runtime
    return runtime.action_command_service.handle(
        ActionCommandRequest(
            action_id=result["meta_action_id"],
            command="approve",
            expected_state=result["canonical_action_state"],
            expected_state_version=result["canonical_action_state_version"],
            command_id=f"approve:{result['meta_action_id']}",
            actor=TrustedActionPrincipal(
                tenant_id="tenant-1",
                principal_id="operator:constitution-checker",
                roles=("authority", "operator_command", "governance_admin"),
            ),
            note="constitution-bound approval",
        )
    )


def test_api_v2_exposes_full_product_control_planes(tmp_path):
    client = _client(tmp_path)

    endpoints = {
        "/api/v2/identity": "identity_providers",
        "/api/v2/workers": "worker_leases",
        "/api/v2/readiness": "readiness",
        "/api/v2/onboarding": "steps",
        "/api/v2/sdk": "sdk_conformance",
        "/api/v2/workflow-qualifications": "workflow_qualifications",
        "/api/v2/release-qualification": "release_qualification",
        "/api/v2/outcome-verifications": "outcome_verifications",
    }

    for path, expected_key in endpoints.items():
        response = client.get(path, headers=_headers(f"read-{path.rsplit('/', 1)[-1]}"))
        assert response.status_code == 200, response.text
        assert expected_key in response.json()["data"]

    release = client.get("/api/v2/release-qualification", headers=_headers("release")).json()["data"][
        "release_qualification"
    ]
    assert release["local_productization_complete"] is True
    assert release["production_certification_complete"] is False
    assert "external_stripe_testmode_qualification_missing" in release["external_blockers"]

    retired = client.get(
        "/api/v2/console-migration",
        headers=_headers("retired-console-migration"),
    )
    assert retired.status_code == 404


def test_api_v2_readiness_exposes_secret_safe_action_pack_status(tmp_path):
    client = _client(tmp_path)
    client.app.state.yuvin_container_ownership = {
        **client.app.state.yuvin_container_ownership,
        "action_pack_runtime_factory_count": 2,
        "action_pack_runtime_ready_count": 0,
        "action_pack_runtime_readiness": [
            {
                "tenant_id": "tenant-1",
                "environment_id": "development",
                "connector_id": "github",
                "action_type": "create_issue",
                "ready": False,
                "reason_codes": ["action_pack.runtime_qualification_unavailable"],
                "bundle_hash": "sha256:" + "1" * 64,
                "connection_binding_hash": "sha256:" + "2" * 64,
                "qualification_hash": "",
                "implementation_build_hash": "sha256:" + "3" * 64,
            }
        ],
    }

    response = client.get(
        "/api/v2/readiness?environment=development",
        headers=_headers("readiness-action-pack"),
    )

    assert response.status_code == 200, response.text
    readiness = response.json()["data"]["readiness"]
    assert readiness["action_pack_runtime_factory_count"] == 2
    assert readiness["action_pack_runtime_ready_count"] == 0
    assert readiness["action_pack_runtime_readiness"][0] == {
        "tenant_id": "tenant-1",
        "environment_id": "development",
        "connector_id": "github",
        "action_type": "create_issue",
        "ready": False,
        "reason_codes": ["action_pack.runtime_qualification_unavailable"],
        "bundle_hash": "sha256:" + "1" * 64,
        "connection_binding_hash": "sha256:" + "2" * 64,
        "qualification_hash": "",
        "implementation_build_hash": "sha256:" + "3" * 64,
    }
    assert "secret" not in json.dumps(readiness["action_pack_runtime_readiness"]).lower()


def test_api_v2_command_requires_descriptor_and_delegates_to_canonical_writer(tmp_path):
    client = _client(tmp_path)

    missing = client.post(
        "/api/v2/action-cases/action-1/commands/approve",
        headers=_headers("v2-cmd-missing"),
        json={"expected_state": "PENDING_APPROVAL", "expected_state_version": 3},
    )
    assert missing.status_code == 400
    assert missing.json()["detail"]["executed"] is False

    browser_assembled = client.post(
        "/api/v2/action-cases/action-1/commands/approve",
        headers=_headers("v2-cmd-mismatch"),
        json={
            "command_descriptor": {
                "action_id": "action-2",
                "command": "approve",
                "idempotency_key": "v2-cmd-mismatch",
                "expected_state": "PENDING_APPROVAL",
                "expected_state_version": 3,
            }
        },
    )
    assert browser_assembled.status_code == 409
    assert browser_assembled.json()["detail"]["error"] == "command_descriptor_untrusted"

    descriptor_rows = client.get(
        "/api/v2/action-cases/action-1/commands",
        headers=_headers("v2-cmd-descriptors"),
    ).json()["data"]["command_descriptors"]
    descriptor = next(row["command_descriptor"] for row in descriptor_rows if row["command"] == "approve")

    accepted = client.post(
        "/api/v2/action-cases/action-1/commands/approve",
        headers=_headers(descriptor["idempotency_key"]),
        json={
            "command_descriptor": descriptor,
            "note": "approved through v2 envelope",
        },
    )
    assert accepted.status_code == 202, accepted.text
    body = accepted.json()["data"]
    assert body["writer"] == "canonical_action_command_service"
    assert body["api_v2_created_second_writer"] is False
    assert body["canonical_command_result"]["action"]["state"] == "AUTHORIZED"


def test_api_v2_product_control_policy_activation_requires_server_descriptor(tmp_path):
    client = _client(tmp_path)
    candidate = _policy_payload(tenant_id="tenant-1", environment="development")

    missing = client.post(
        "/api/v2/product-control/policy/commands/activate",
        headers=_headers("policy-missing"),
        json={"candidate": candidate},
    )
    assert missing.status_code == 400
    assert missing.json()["detail"]["error"] == "product_control_descriptor_required"

    descriptor_response = client.post(
        "/api/v2/product-control/policy/commands/activate/descriptor",
        headers=_headers("policy-activate-command"),
        json={"candidate": candidate},
    )
    assert descriptor_response.status_code == 200, descriptor_response.text
    descriptor = descriptor_response.json()["data"]["command_descriptor"]
    assert descriptor["candidate_hash"].startswith("sha256:")
    assert descriptor["canonical_action_state_mutated"] is False

    before = client.get("/api/v2/guardrails", headers=_headers("guardrails-before")).json()["data"]
    assert before["active_policies"] == []

    forged_receipt = client.post(
        "/api/v2/product-control/policy/commands/activate",
        headers=_headers(descriptor["idempotency_key"]),
        json={
            "candidate": candidate,
            "command_descriptor": descriptor,
            "approval_receipt_hash": "sha256:" + "f" * 64,
        },
    )
    assert forged_receipt.status_code == 400
    assert forged_receipt.json()["detail"]["error"] == "direct_authority_receipt_forbidden"

    accepted = client.post(
        "/api/v2/product-control/policy/commands/activate",
        headers=_headers(descriptor["idempotency_key"]),
        json={"candidate": candidate, "command_descriptor": descriptor},
    )
    assert accepted.status_code == 202, accepted.text
    result = accepted.json()["data"]["product_control_command_result"]
    assert result["writer"] == "governed_configuration_mutation_service"
    assert result["canonical_action_state"] == "PENDING_APPROVAL"
    assert result["canonical_action_state_mutated"] is True
    assert result["source_readback_verified"] is False
    assert client.get(
        "/api/v2/guardrails",
        headers=_headers("guardrails-still-inactive"),
    ).json()["data"]["active_policies"] == []

    approved = _approve_meta_action(client, result)
    assert approved.view.record.state.value == "AUTHORIZED"

    replay = client.post(
        "/api/v2/product-control/policy/commands/activate",
        headers=_headers(descriptor["idempotency_key"]),
        json={"candidate": candidate, "command_descriptor": descriptor},
    )
    assert replay.status_code == 202, replay.text
    replay_result = replay.json()["data"]["product_control_command_result"]
    assert replay_result["canonical_action_state"] == "VERIFIED"
    assert replay_result["source_readback_verified"] is True

    status = client.get(
        f"/api/v2/product-control/commands/{descriptor['idempotency_key']}?environment=development",
        headers=_headers("policy-status"),
    )
    assert status.status_code == 200
    status_command = status.json()["data"]["command"]
    assert status_command["recovery_available"] is True
    assert status_command["canonical_action_state"] == "VERIFIED"
    assert status_command["status"] == "verified"
    assert status_command["registry_commit_observed"] is True

    reconciliation = client.get(
        "/api/v2/governance/registry-reconciliation?environment=development",
        headers=_headers("registry-reconciliation"),
    )
    assert reconciliation.status_code == 200
    reconciliation_data = reconciliation.json()["data"]
    assert reconciliation_data["blocking_report_count"] == 0
    assert reconciliation_data["runtime_authorization_allowed"] is True
    assert reconciliation_data["reports"][0]["status"] == "aligned"

    after = client.get("/api/v2/guardrails", headers=_headers("guardrails-after")).json()["data"]
    assert len(after["active_policies"]) == 1
    assert after["active_policies"][0]["record_id"] == "refund-policy"


def test_api_v2_product_control_connector_connection_activation_is_descriptor_bound(tmp_path):
    client = _client(tmp_path)
    runtime = client.app.state.yuvin_test_governed_configuration_runtime
    candidate = _connector_connection_payload()
    runtime.connector_secret_provider.put(
        runtime.connection_activation_service.secret_ref_from_candidate(
            candidate,
            candidate["secret_refs"][0],
        ),
        "lease-only-secret",
    )

    descriptor_response = client.post(
        "/api/v2/product-control/connector_connection/commands/activate/descriptor",
        headers=_headers("connector-connection-descriptor"),
        json={"candidate": candidate},
    )
    assert descriptor_response.status_code == 200, descriptor_response.text
    descriptor = descriptor_response.json()["data"]["command_descriptor"]
    assert descriptor["resource_type"] == "connector_connection"
    assert descriptor["candidate_hash"].startswith("sha256:")
    assert descriptor["canonical_action_state_mutated"] is False

    accepted = client.post(
        "/api/v2/product-control/connector_connection/commands/activate",
        headers=_headers(descriptor["idempotency_key"]),
        json={"candidate": candidate, "command_descriptor": descriptor},
    )
    assert accepted.status_code == 202, accepted.text
    result = accepted.json()["data"]["product_control_command_result"]
    assert result["writer"] == "governed_configuration_mutation_service"
    assert result["canonical_action_state"] == "PENDING_APPROVAL"

    approved = _approve_meta_action(client, result)
    assert approved.view.record.state.value == "AUTHORIZED"

    replay = client.post(
        "/api/v2/product-control/connector_connection/commands/activate",
        headers=_headers(descriptor["idempotency_key"]),
        json={"candidate": candidate, "command_descriptor": descriptor},
    )
    assert replay.status_code == 202, replay.text
    replay_result = replay.json()["data"]["product_control_command_result"]
    active = runtime.connector_connection_store.get(
        tenant_id="tenant-1",
        connection_id="github-sandbox",
    )

    assert replay_result["canonical_action_state"] == "VERIFIED"
    assert replay_result["source_readback_verified"] is True
    assert active is not None
    assert active.binding_hash == replay_result["active_content_hash"]


def test_api_v2_selected_action_qualification_runner_is_guarded(tmp_path):
    client = _client(tmp_path)
    request = {
        "connection_id": "github-sandbox",
        "environment": "sandbox",
        "resource": "repo-id-1",
        "campaign_id": "campaign-1",
        "max_effect_count": 1,
        "cleanup_policy": "manual_cleanup_required",
        "confirm_external_effects": True,
    }

    unavailable = client.post(
        "/api/v2/connectors/github/actions/create_issue/qualification-campaigns",
        headers=_headers("qualification-runner-missing"),
        json=request,
    )

    assert unavailable.status_code == 501
    assert unavailable.json()["detail"]["error"] == "selected_action_qualification_runner_unavailable"

    calls = []

    class Runner:
        def qualify_from_api(self, payload, *, actor):
            calls.append((payload, actor))
            return {
                "schema_version": "yuvin.selected_action_qualification_result.v1",
                "qualification_started": True,
                "qualification_hash": "sha256:" + "5" * 64,
                "successful": False,
                "reason_code": "qualification_pending_approval",
                "secret_values": "<never emitted>",
            }

    runner_client = _client(
        tmp_path / "runner",
        action_pack_qualification_runner=Runner(),
    )
    accepted = runner_client.post(
        "/api/v2/connectors/github/actions/create_issue/qualification-campaigns",
        headers=_headers("qualification-runner"),
        json=request,
    )
    production = runner_client.post(
        "/api/v2/connectors/github/actions/create_issue/qualification-campaigns",
        headers=_headers("qualification-production"),
        json={**request, "environment": "production"},
    )

    assert accepted.status_code == 202, accepted.text
    data = accepted.json()["data"]
    assert data["connector_id"] == "github"
    assert data["action_type"] == "create_issue"
    assert data["qualification_result"]["qualification_started"] is True
    assert data["secret_values"] == "<never emitted>"
    assert calls[0][0]["max_effect_count"] == 1
    assert calls[0][0]["confirm_external_effects"] is True
    assert calls[0][1].tenant_id == "tenant-1"
    assert production.status_code == 400
    assert production.json()["detail"]["error"] == "external_qualification_sandbox_required"


def test_api_v2_product_control_rejects_candidate_drift_and_command_conflict(tmp_path):
    client = _client(tmp_path)
    candidate = _policy_payload(tenant_id="tenant-1", environment="development")
    descriptor = client.post(
        "/api/v2/product-control/policy/commands/activate/descriptor",
        headers=_headers("policy-drift-read"),
        json={"candidate": candidate},
    ).json()["data"]["command_descriptor"]

    drifted = _policy_payload(tenant_id="tenant-1", environment="development", revision_id="rev-002")
    rejected = client.post(
        "/api/v2/product-control/policy/commands/activate",
        headers=_headers(descriptor["idempotency_key"]),
        json={"candidate": drifted, "command_descriptor": descriptor},
    )
    assert rejected.status_code == 409
    assert rejected.json()["detail"]["error"] == "product_control_descriptor_mismatch"

    accepted = client.post(
        "/api/v2/product-control/policy/commands/activate",
        headers=_headers(descriptor["idempotency_key"]),
        json={"candidate": candidate, "command_descriptor": descriptor},
    )
    assert accepted.status_code == 202

    second_descriptor = client.post(
        "/api/v2/product-control/approval_route/commands/compile/descriptor",
        headers=_headers("approval-conflict-read"),
        json={
            "candidate": _approval_route_payload(tenant_id="tenant-1", environment="development"),
        },
    ).json()["data"]["command_descriptor"]
    conflict = client.post(
        "/api/v2/product-control/approval_route/commands/compile",
        headers=_headers(descriptor["idempotency_key"]),
        json={
            "candidate": _approval_route_payload(tenant_id="tenant-1", environment="development"),
            "command_descriptor": second_descriptor,
        },
    )
    assert conflict.status_code == 409
    assert conflict.json()["detail"]["error"] == "product_control_command_id_conflict"
