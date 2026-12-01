from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest

from tests.test_yuvin_actions_v1_api import _headers, _services, _trusted_principal


def _policy_payload(**overrides):
    payload = {
        "schema_version": "yuvin.policy_ir.v1",
        "tenant_id": "tenant-1",
        "environment": "development",
        "workflow_id": "stripe_refund_operations",
        "policy_id": "refund-policy",
        "revision_id": "rev-001",
        "rules": [
            {
                "rule_id": "refund-ceiling",
                "kind": "amount_limit",
                "effect": "require_approval",
                "currency": "usd",
                "max_amount_minor": 5000,
                "roles": ["refund_approver"],
            }
        ],
        "test_report": {"passed": True, "case_count": 3},
        "activation_approval_receipt_hash": "sha256:" + "a" * 64,
    }
    payload.update(overrides)
    return payload


def _client(
    tmp_path,
    *,
    roles=("policy_author", "policy_approver", "release_operator"),
    connector_bundle_registry=None,
):
    from yuvin.kernel.product_control_plane import (
        SQLiteProductControlPlaneStore,
    )
    from yuvin.operator.product_control_command_descriptors import (
        ProductControlCommandDescriptorIssuer,
    )
    from yuvin.operator.routes.productization_v2 import router
    from yuvin.operator.services import (
        YuvinOperatorProductControlPlane,
        YuvinOperatorServices,
        YuvinProductControlDependencies,
    )

    app = FastAPI()
    trusted = _trusted_principal(roles=roles)
    product_control_plane = YuvinOperatorProductControlPlane(
        SQLiteProductControlPlaneStore(tmp_path / "product-control.sqlite3")
    )
    product_control_plane.bind_operator_dependencies(
        YuvinProductControlDependencies(
            productization_service=None,
            connector_bundle_registry=connector_bundle_registry,
            connector_action_qualification_registry=None,
            action_pack_qualification_runner=None,
            governed_configuration_mutation_service=None,
            product_trust_service=None,
            tenant_governance_constitution_store=None,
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
    app.state.yuvin_container_ownership = {
        "trusted_principal_provider": {"auth_mode": "test", "ready": True},
        "product_control_plane_container_owned": True,
    }
    app.include_router(router)
    return TestClient(app)


def test_product_control_descriptor_signer_fails_closed_without_deployment_key(monkeypatch):
    from yuvin.operator.product_control_command_descriptors import (
        ProductControlCommandDescriptorError,
        ProductControlCommandDescriptorIssuer,
    )

    monkeypatch.delenv("YUVIN_PRODUCT_CONTROL_COMMAND_DESCRIPTOR_SECRET", raising=False)
    monkeypatch.delenv("YUVIN_PRODUCT_CONTROL_COMMAND_DESCRIPTOR_KEY_ID", raising=False)
    with pytest.raises(
        ProductControlCommandDescriptorError,
        match="deployment-backed",
    ):
        ProductControlCommandDescriptorIssuer(allow_local_fallback=False)


def test_resource_specific_product_control_compatibility_routes_are_not_mounted(tmp_path):
    client = _client(tmp_path)

    descriptor = client.get(
        "/api/v2/product-control/policy/refund-policy/commands?command=compile",
        headers=_headers("removed-resource-descriptor"),
    )
    command = client.post(
        "/api/v2/product-control/policy/refund-policy/commands/compile",
        headers=_headers("removed-resource-command"),
        json={"candidate": _policy_payload()},
    )

    assert descriptor.status_code == 404
    assert command.status_code == 404


def test_retired_product_control_route_is_absent_from_source_and_openapi(tmp_path):
    from yuvin.operator.routes import productization_v2

    client = _client(tmp_path)
    source = Path(productization_v2.__file__).read_text(encoding="utf-8")
    openapi = json.dumps(client.app.openapi(), sort_keys=True)
    retired_error = "legacy_product_control_" + "mutation_retired"

    assert retired_error not in source
    assert "/api/v2/product-control/{resource_type}/{resource_id}/commands" not in openapi
    assert retired_error not in openapi


def test_candidate_bound_product_control_descriptor_command_and_status_remain(tmp_path):
    client = _client(tmp_path)
    candidate = _policy_payload()

    issued = client.post(
        "/api/v2/product-control/policy/commands/compile/descriptor",
        headers=_headers("candidate-bound-descriptor"),
        json={"candidate": candidate},
    )
    assert issued.status_code == 200, issued.text
    descriptor = issued.json()["data"]["command_descriptor"]

    accepted = client.post(
        "/api/v2/product-control/policy/commands/compile",
        headers=_headers(descriptor["idempotency_key"]),
        json={"candidate": candidate, "command_descriptor": descriptor},
    )
    recovered = client.get(
        f"/api/v2/product-control/commands/{descriptor['idempotency_key']}",
        headers=_headers("candidate-bound-status"),
    )

    assert accepted.status_code == 202, accepted.text
    assert accepted.json()["data"]["api_v2_created_second_writer"] is False
    assert recovered.status_code == 200, recovered.text
    assert recovered.json()["data"]["command"]["command_id"] == descriptor["idempotency_key"]


def test_candidate_bound_product_control_routes_require_trusted_principal():
    from yuvin.operator.routes.productization_v2 import router

    app = FastAPI()
    app.include_router(router)
    client = TestClient(app)
    candidate = _policy_payload()

    responses = (
        client.post(
            "/api/v2/product-control/policy/commands/compile/descriptor",
            headers={"Idempotency-Key": "anonymous-descriptor"},
            json={"candidate": candidate},
        ),
        client.post(
            "/api/v2/product-control/policy/commands/compile",
            headers={"Idempotency-Key": "anonymous-command"},
            json={"candidate": candidate, "command_descriptor": {}},
        ),
        client.get("/api/v2/product-control/commands/anonymous-status"),
    )

    assert [response.status_code for response in responses] == [401, 401, 401]
    assert {
        response.json()["detail"]["error"]
        for response in responses
    } == {"trusted_principal_required"}


def test_connector_bundle_qualify_descriptor_does_not_activate_bundle(tmp_path):
    from yuvin.kernel.connector_bundle_registry import (
        SQLiteConnectorBundleRegistry,
        connector_bundles_from_snapshot_registry,
    )
    from yuvin.kernel.connector_contract_registry import (
        production_connector_contract_registry,
    )

    registry = SQLiteConnectorBundleRegistry(tmp_path / "connector-bundles.sqlite3")
    client = _client(
        tmp_path,
        roles=("connector_admin", "governance_admin"),
        connector_bundle_registry=registry,
    )
    bundle = next(
        item
        for item in connector_bundles_from_snapshot_registry(
            production_connector_contract_registry(),
            tenant_id="tenant-1",
            environment_id="development",
            qualification_tier="development",
        )
        if item.connector_id == "github"
    )
    candidate = bundle.to_dict()

    descriptor_response = client.post(
        "/api/v2/product-control/connector_bundle/commands/qualify/descriptor",
        headers=_headers("connector-bundle-qualify-descriptor"),
        json={"candidate": candidate},
    )
    assert descriptor_response.status_code == 200, descriptor_response.text
    descriptor = descriptor_response.json()["data"]["command_descriptor"]

    accepted = client.post(
        "/api/v2/product-control/connector_bundle/commands/qualify",
        headers=_headers(descriptor["idempotency_key"]),
        json={"candidate": candidate, "command_descriptor": descriptor},
    )

    assert accepted.status_code == 202, accepted.text
    result = accepted.json()["data"]["product_control_command_result"]
    assert result["command"] == "qualify"
    assert result["mutation_target"] == "none_qualification_preflight"
    assert result["canonical_action_state_mutated"] is False
    assert result["state_successful"] is False
    with pytest.raises(KeyError, match="connector_bundle.not_found"):
        registry.get_active(
            tenant_id="tenant-1",
            environment_id="development",
            connector_id="github",
        )


def test_governed_activation_fingerprint_is_stable_across_descriptor_reissue(
    tmp_path,
):
    from yuvin.kernel.action_command_contracts import (
        TrustedActionPrincipal,
    )
    from yuvin.kernel.connector_bundle_registry import (
        connector_bundles_from_snapshot_registry,
    )
    from yuvin.kernel.connector_contract_registry import (
        production_connector_contract_registry,
    )
    from yuvin.operator.product_control_command_descriptors import (
        ProductControlCommandDescriptorIssuer,
        product_control_command_fingerprint,
    )

    bundle = next(
        item
        for item in connector_bundles_from_snapshot_registry(
            production_connector_contract_registry(),
            tenant_id="tenant-1",
            environment_id="development",
            qualification_tier="development",
        )
        if item.connector_id == "github"
    )
    candidate = bundle.to_dict()
    actor = _trusted_principal(roles=("connector_admin", "operator_command"))
    issuer = ProductControlCommandDescriptorIssuer(
        secret=b"test-product-control-descriptor-secret-32",
        key_id="test-product-control-key",
    )
    context = issuer.command_context(
        record_type="connector_bundle",
        command="activate",
        candidate=candidate,
        product_control_plane=None,
        productization_service=None,
        connector_bundle_registry=None,
    )
    issued_at = datetime(2026, 8, 12, 0, 0, tzinfo=timezone.utc)
    first = issuer.issue(
        actor=actor,
        context=context,
        idempotency_key="github-install-1",
        issued_at=issued_at,
    )
    second = issuer.issue(
        actor=actor,
        context=context,
        idempotency_key="github-install-1",
        issued_at=issued_at + timedelta(seconds=10),
    )
    other_actor = TrustedActionPrincipal(
        tenant_id=actor.tenant_id,
        principal_id="operator:other",
        roles=actor.roles,
    )
    other_principal = issuer.issue(
        actor=other_actor,
        context=context,
        idempotency_key="github-install-1",
        issued_at=issued_at,
    )

    assert first["descriptor_hash"] != second["descriptor_hash"]
    assert product_control_command_fingerprint(
        descriptor=first,
        candidate=candidate,
        dependency_hashes={},
    ) == product_control_command_fingerprint(
        descriptor=second,
        candidate=candidate,
        dependency_hashes={},
    )
    assert product_control_command_fingerprint(
        descriptor=first,
        candidate=candidate,
        dependency_hashes={},
    ) != product_control_command_fingerprint(
        descriptor=other_principal,
        candidate=candidate,
        dependency_hashes={},
    )
    assert product_control_command_fingerprint(
        descriptor=first,
        candidate=candidate,
        dependency_hashes={},
    ) != product_control_command_fingerprint(
        descriptor=first,
        candidate={**candidate, "qualification_tier": "external_sandbox"},
        dependency_hashes={},
    )
