from fastapi import FastAPI
from fastapi.testclient import TestClient
from types import SimpleNamespace

from tests.test_yuvin_actions_v1_api import _headers, _services, _trusted_principal


def _product_control_plane(**overrides):
    dependencies = {
        "productization_service": None,
        "connector_bundle_registry": None,
        "connector_action_qualification_registry": None,
        "action_pack_qualification_runner": None,
        "governed_configuration_mutation_service": None,
        "product_trust_service": None,
        "tenant_governance_constitution_store": None,
        "command_descriptor_issuer": None,
        "stripe_webhook_ingress": None,
        "stripe_webhook_binding_provider": None,
    }
    dependencies.update(overrides)
    empty_rows = {
        "policies": [],
        "approval_routes": [],
        "identity_providers": [],
        "evidence_sources": [],
        "outcome_verifications": [],
        "worker_topologies": [],
        "workflow_qualifications": [],
    }
    store = SimpleNamespace(
        list_active=lambda **_kwargs: (),
        list_worker_leases=lambda **_kwargs: [],
    )
    return SimpleNamespace(
        operator_dependencies=SimpleNamespace(**dependencies),
        store=store,
        active_by_type=lambda **_kwargs: {
            key: list(value) for key, value in empty_rows.items()
        },
        sdk_conformance=lambda: {},
    )


def _client(
    *,
    principal=None,
    product_trust_service=None,
    qualification_registry=None,
    qualification_environment_id="development",
    runtime_bindings=(),
):
    from yuvin.operator.routes.actions_v2 import router as actions_v2_router
    from yuvin.operator.routes.productization_v2 import router
    from yuvin.operator.services import YuvinOperatorServices

    app = FastAPI()
    trusted = principal or _trusted_principal()
    app.state.yuvin_operator_services = YuvinOperatorServices(
        action_services=_services(),
        proposal_intake_service=None,
        canonical_action_flow_service=None,
        product_control_plane=_product_control_plane(
            product_trust_service=product_trust_service,
            connector_action_qualification_registry=qualification_registry,
        ),
        consequence_passport_service=None,
        principal_provider=lambda _request: trusted,
    )
    app.state.yuvin_trusted_principal = trusted
    app.state.yuvin_settings = type(
        "Settings",
        (),
        {
            "profile_id": "governance",
            "surface_mode": "canonical",
            "reader_mode": "required",
            "dev_api_docs_enabled": False,
            "qualification_environment_id": qualification_environment_id,
        },
    )()
    app.state.yuvin_container_ownership = {
        "effect_commit_ready": True,
        "duplicate_action_service_graph_count": 0,
        "service_ownership_hash": "sha256:test",
        "canonical_action_runtime_bindings": list(runtime_bindings),
    }
    app.state.yuvin_route_inventory = {
        "route_inventory_hash": "sha256:routes",
        "unclassified_route_count": 0,
        "duplicate_route_count": 0,
    }
    app.include_router(actions_v2_router)
    app.include_router(router)
    return TestClient(app)


def test_product_api_v2_session_home_and_work_queue_are_read_only():
    client = _client()

    session = client.get("/api/v2/session", headers=_headers("v2-session"))
    home = client.get("/api/v2/home", headers=_headers("v2-home"))
    queue = client.get("/api/v2/work-queue", headers=_headers("v2-queue"))

    assert session.status_code == 200
    assert session.json()["data"]["console"]["browser_path"] == "/console"
    assert "console_next" not in session.json()["data"]
    assert "compatibility_path" not in session.json()["data"]["console"]
    assert (
        session.json()["data"]["console"]["product_control_command_boundary"]
        == "/api/v2/product-control/{record_type}/commands/{command}"
    )
    assert home.status_code == 200
    assert home.json()["data"]["metrics"]["action_case_count"] == 1
    assert home.json()["data"]["metrics"]["false_success_projection_count"] == 0
    assert queue.status_code == 200
    assert queue.json()["data"]["intervention_cases"][0]["action_case"]["canonical"]["state"] == "PENDING_APPROVAL"


def test_product_api_v2_action_cases_and_interventions_are_read_only_product_projections():
    client = _client()

    listed_before = client.get("/api/v2/action-cases", headers=_headers("v2-action-cases"))
    detail = client.get("/api/v2/action-cases/action-1", headers=_headers("v2-action-case-detail"))
    interventions = client.get("/api/v2/intervention-cases", headers=_headers("v2-interventions"))
    reason_codes = client.get("/api/v2/reason-codes", headers=_headers("v2-reason-codes"))
    listed_after = client.get("/api/v2/action-cases", headers=_headers("v2-action-cases-after"))

    assert listed_before.status_code == 200
    before_case = listed_before.json()["data"]["action_cases"][0]
    assert before_case["schema_version"] == "yuvin.action_case_projection.v1"
    assert before_case["business_status"] == "needs_approval"
    assert before_case["canonical"]["state"] == "PENDING_APPROVAL"
    assert before_case["canonical"]["state_successful"] is False
    assert listed_before.json()["data"]["read_only"] is True
    assert listed_before.json()["data"]["safe_command_boundary"] == "/api/v1/actions/{action_id}/commands/{command}"

    assert detail.status_code == 200
    detail_case = detail.json()["data"]["action_case"]
    assert detail_case["action_id"] == "action-1"
    assert detail_case["safe_command_controls"][0]["command"] == "approve"
    assert detail_case["safe_command_controls"][0]["requires_expected_state"] == "PENDING_APPROVAL"
    assert detail_case["safe_command_controls"][0]["requires_expected_state_version"] == 3

    assert interventions.status_code == 200
    assert interventions.json()["data"]["read_only"] is True
    assert interventions.json()["data"]["intervention_cases"][0]["intervention_type"] == "approval"

    assert reason_codes.status_code == 200
    catalog = reason_codes.json()["data"]["reason_code_catalog"]
    assert catalog["business_statuses"]["VERIFIED"]["successful"] is True
    assert catalog["business_statuses"]["AUTHORIZED"]["successful"] is False

    after_case = listed_after.json()["data"]["action_cases"][0]
    assert after_case["canonical"]["state"] == before_case["canonical"]["state"]
    assert after_case["canonical"]["state_version"] == before_case["canonical"]["state_version"]


def test_product_api_v2_exposes_all_product_planes_fail_closed():
    client = _client()
    endpoints = {
        "/api/v2/action-cases": "action_cases",
        "/api/v2/intervention-cases": "intervention_cases",
        "/api/v2/reason-codes": "reason_code_catalog",
        "/api/v2/workflow-packs": "workflow_packs",
        "/api/v2/guardrails": "policies",
        "/api/v2/approval-routes": "approval_routes",
        "/api/v2/integrations": "connector_bundles",
        "/api/v2/connectors": "connector_bundles",
        "/api/v2/evidence-sources": "evidence_sources",
        "/api/v2/safety-cases": "safety_cases",
        "/api/v2/audit": "route_inventory_hash",
        "/api/v2/operations": "mandatory_drills",
        "/api/v2/developer": "proposal_sdk",
    }

    for path, key in endpoints.items():
        response = client.get(path, headers=_headers(f"read-{path.rsplit('/', 1)[-1]}"))
        assert response.status_code == 200, response.text
        data = response.json()["data"]
        assert key in data

    packs = client.get("/api/v2/workflow-packs", headers=_headers("read-packs")).json()["data"]
    assert packs["activation_allowed_count"] == 0
    assert packs["blocked_pack_count"] >= 1


def test_product_api_v2_router_exposes_governed_mutations_and_one_root_ceremony():
    from yuvin.operator.routes.productization_v2 import router

    mutating = []
    for route in router.routes:
        methods = set(getattr(route, "methods", ()) or ())
        if methods - {"GET", "HEAD", "OPTIONS"}:
            mutating.append((getattr(route, "path", ""), sorted(methods)))

    assert mutating == [
        ("/api/v2/governance/constitution/bootstrap", ["POST"]),
        ("/api/v2/product-control/{record_type}/commands/{command}/descriptor", ["POST"]),
        ("/api/v2/product-control/{record_type}/commands/{command}", ["POST"]),
        ("/api/v2/connectors/{connector_id}/actions/{action_type}/qualification-campaigns", ["POST"]),
    ]


def test_product_api_v2_is_tenant_scoped_through_trusted_principal():
    client = _client(principal=_trusted_principal(tenant_id="tenant-2", roles=("viewer",)))

    home = client.get("/api/v2/home", headers=_headers("tenant-2-home"))
    queue = client.get("/api/v2/work-queue", headers=_headers("tenant-2-queue"))

    assert home.status_code == 200
    assert home.json()["data"]["metrics"]["action_case_count"] == 0
    assert queue.status_code == 200
    queue_data = queue.json()["data"]
    assert queue_data["tenant_id"] == "tenant-2"
    assert queue_data["intervention_cases"] == []
    assert queue_data["empty_state"] == {
        "empty": True,
        "title": "No interventions for tenant tenant-2",
        "plain_reason": (
            "No canonical action interventions are visible to the trusted tenant "
            "tenant-2. This does not assert that other tenants have no interventions."
        ),
    }
    action_cases = client.get("/api/v2/action-cases", headers=_headers("tenant-2-cases"))
    interventions = client.get("/api/v2/intervention-cases", headers=_headers("tenant-2-interventions"))
    missing_detail = client.get("/api/v2/action-cases/action-1", headers=_headers("tenant-2-case-detail"))
    assert action_cases.status_code == 200
    assert action_cases.json()["data"]["action_cases"] == []
    assert interventions.status_code == 200
    assert interventions.json()["data"]["intervention_cases"] == []
    assert missing_detail.status_code == 404


def test_product_api_v2_exposes_tenant_scoped_durable_connector_bundles(tmp_path):
    from yuvin.kernel.connector_bundle_registry import (
        SQLiteConnectorBundleRegistry,
        connector_bundles_from_snapshot_registry,
    )
    from yuvin.kernel.connector_contract_registry import (
        production_connector_contract_registry,
    )
    from yuvin.operator.routes.productization_v2 import router
    from yuvin.operator.services import YuvinOperatorServices

    source = production_connector_contract_registry()
    bundle = next(
        item
        for item in connector_bundles_from_snapshot_registry(
            source,
            tenant_id="tenant-1",
            environment_id="sandbox",
        )
        if item.connector_id == "github"
    )
    registry = SQLiteConnectorBundleRegistry(tmp_path / "connectors.sqlite3")
    registry.activate(
        bundle,
        activation_principal_id="operator:one",
        legacy_authority_snapshots=tuple(item for item in source.snapshots() if item.connector_id == "github"),
    )

    app = FastAPI()
    app.state.yuvin_trusted_principal = _trusted_principal(tenant_id="tenant-1")
    app.state.yuvin_operator_services = YuvinOperatorServices(
        action_services=_services(),
        proposal_intake_service=None,
        canonical_action_flow_service=None,
        product_control_plane=_product_control_plane(
            connector_bundle_registry=registry,
        ),
        consequence_passport_service=None,
        principal_provider=lambda request: request.app.state.yuvin_trusted_principal,
    )
    app.include_router(router)
    client = TestClient(app)

    listed = client.get("/api/v2/connectors?environment=sandbox", headers=_headers("read-connectors"))
    detail = client.get("/api/v2/connectors/github?environment=sandbox", headers=_headers("read-connector"))

    assert listed.status_code == 200
    assert listed.json()["data"]["durable_authority_configured"] is True
    assert listed.json()["data"]["active_connector_bundles"][0]["connector_id"] == "github"
    assert detail.status_code == 200
    assert detail.json()["data"]["active_connector_bundle"]["content_hash"] == bundle.content_hash

    app.state.yuvin_trusted_principal = _trusted_principal(tenant_id="tenant-2")
    cross_tenant = client.get("/api/v2/connectors?environment=sandbox", headers=_headers("read-connectors-2"))
    assert cross_tenant.status_code == 200
    assert cross_tenant.json()["data"]["active_connector_bundles"] == []


def test_product_api_v2_exposes_tenant_scoped_product_trust_contracts(tmp_path):
    from yuvin.kernel.product_trust_contracts import (
        SQLiteProductTrustRegistry,
        YuvinProductTrustService,
    )

    service = YuvinProductTrustService(SQLiteProductTrustRegistry(tmp_path / "trust.sqlite3"))
    service.activate_policy(
        {
            "schema_version": "yuvin.policy_ir.v1",
            "tenant_id": "tenant-1",
            "environment": "development",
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
                },
                {
                    "rule_id": "refund-proof",
                    "kind": "evidence_required",
                    "category": "refund_proof",
                    "source_id": "stripe_api",
                    "max_age_seconds": 300,
                },
            ],
        },
        actor_id="operator:one",
    )
    service.activate_approval_route(
        {
            "schema_version": "yuvin.approval_route.v1",
            "tenant_id": "tenant-1",
            "environment": "development",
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
        },
        actor_id="operator:one",
    )
    service.activate_identity_provider(
        {
            "schema_version": "yuvin.identity_provider.v1",
            "tenant_id": "tenant-1",
            "environment": "development",
            "provider_id": "corp-oidc",
            "revision_id": "rev-001",
            "mode": "oidc_jwks",
            "issuer": "https://issuer.example",
            "audience": "yuvin",
            "jwks_uri": "https://issuer.example/.well-known/jwks.json",
            "group_role_mapping": {"refund-team": ["refund_approver"]},
        },
        actor_id="operator:one",
    )
    service.activate_evidence_source(
        {
            "schema_version": "yuvin.evidence_source_contract.v1",
            "tenant_id": "tenant-1",
            "environment": "development",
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
        },
        actor_id="operator:one",
    )
    service.activate_outcome_verification(
        {
            "schema_version": "yuvin.outcome_verification_contract.v1",
            "tenant_id": "tenant-1",
            "environment": "development",
            "workflow_id": "stripe_refund_operations",
            "verification_id": "stripe-refund-readback",
            "revision_id": "rev-001",
            "source_id": "stripe_api",
            "expected_effect_identity_fields": ["refund_id", "payment_intent"],
            "freshness_seconds": 300,
            "partial_effect_policy": "settlement_pending",
            "verified_state_predicate": {"refund.status": "succeeded"},
        },
        actor_id="operator:one",
    )

    client = _client(product_trust_service=service)

    guardrails = client.get("/api/v2/guardrails", headers=_headers("trust-guardrails")).json()["data"]
    approvals = client.get("/api/v2/approval-routes", headers=_headers("trust-approvals")).json()["data"]
    identity = client.get("/api/v2/identity", headers=_headers("trust-identity")).json()["data"]
    evidence = client.get("/api/v2/evidence-sources", headers=_headers("trust-evidence")).json()["data"]
    readiness = client.get("/api/v2/readiness", headers=_headers("trust-readiness")).json()["data"]["readiness"]

    assert guardrails["active_policies"][0]["authority"] == "product_trust_registry"
    assert guardrails["active_policies"][0]["canonical_action_state_mutated"] is False
    assert approvals["active_approval_routes"][0]["record_id"] == "refund-route"
    assert identity["identity_providers"][0]["record_id"] == "corp-oidc"
    assert "jwks_reachability_unproven" in identity["identity_provider_readiness"][0]["reason_codes"]
    assert evidence["active_evidence_sources"][0]["record_id"] == "stripe_api"
    assert evidence["active_outcome_verifications"][0]["payload"]["verified_state_output"] == "VERIFIED"
    assert readiness["product_trust_registry_configured"] is True
    assert readiness["blocking_node_ids"] == [
        "authority_closure",
        "closure_workers",
        "configuration_registry",
        "workers",
    ]
    assert readiness["real_readback_closure_owner"] is False
    assert readiness["real_compensation_closure_owner"] is False
    assert readiness["trusted_source_reader_count"] == 0
    assert readiness["compensation_program_count"] == 0
    assert readiness["full_matrix_qualified_action_count"] == 0
    assert readiness["enterprise_production_certified"] is False
    scope_readiness = {
        item["scope_id"]: item for item in readiness["scope_readiness"]
    }
    assert scope_readiness["NAMED_CONNECTOR_ACTION_READY"]["ready"] is False
    assert scope_readiness["ENTERPRISE_MULTI_INSTANCE_READY"]["ready"] is False

    cross_tenant = _client(
        principal=_trusted_principal(tenant_id="tenant-2"),
        product_trust_service=service,
    )
    hidden = cross_tenant.get("/api/v2/guardrails", headers=_headers("trust-cross-tenant"))
    assert hidden.json()["data"]["active_policies"] == []


def test_product_readiness_counts_live_tenant_qualified_actions_not_catalog_claims():
    class Trust:
        def list_contracts(self, *, tenant_id, environment):
            return []

    class Registry:
        def list_current(self, *, tenant_id, environment_id, minimum_tier):
            assert tenant_id == "tenant-1"
            assert environment_id == "development"
            assert minimum_tier == "external_sandbox"
            return (
                type(
                    "Qualification",
                    (),
                    {
                        "profile": type(
                            "Profile",
                            (),
                            {
                                "connector_id": "github",
                                "action_type": "issue.create",
                            },
                        )(),
                        "qualification_hash": "sha256:qualified",
                        "qualification_tier": "external_sandbox",
                    },
                )(),
            )

    client = _client(
        product_trust_service=Trust(),
        qualification_registry=Registry(),
        runtime_bindings=(
            {
                "tenant_id": "tenant-1",
                "connector_id": "github",
                "action_type": "issue.create",
            },
        ),
    )

    readiness = client.get(
        "/api/v2/readiness",
        headers=_headers("live-qualification-readiness"),
    ).json()["data"]["readiness"]
    scopes = {item["scope_id"]: item for item in readiness["scope_readiness"]}

    assert readiness["full_matrix_qualified_action_count"] == 1
    assert readiness["qualified_connector_actions"] == [
        {
            "action_type": "issue.create",
            "connector_id": "github",
            "qualification_hash": "sha256:qualified",
            "qualification_tier": "external_sandbox",
        }
    ]
    assert scopes["NAMED_CONNECTOR_ACTION_READY"]["ready"] is True
    assert scopes["BOUNDED_PILOT_READY"]["ready"] is False


def test_product_readiness_does_not_treat_an_unbound_qualified_action_as_runnable():
    class Trust:
        def list_contracts(self, *, tenant_id, environment):
            return []

    class Registry:
        def list_current(self, *, tenant_id, environment_id, minimum_tier):
            return (
                type(
                    "Qualification",
                    (),
                    {
                        "profile": type(
                            "Profile",
                            (),
                            {
                                "connector_id": "github",
                                "action_type": "issue.create",
                            },
                        )(),
                        "qualification_hash": "sha256:qualified",
                        "qualification_tier": "external_sandbox",
                    },
                )(),
            )

    readiness = _client(
        product_trust_service=Trust(),
        qualification_registry=Registry(),
        runtime_bindings=(
            {
                "tenant_id": "another-tenant",
                "connector_id": "github",
                "action_type": "issue.create",
            },
        ),
    ).get(
        "/api/v2/readiness",
        headers=_headers("unbound-qualified-readiness"),
    ).json()["data"]["readiness"]
    scopes = {item["scope_id"]: item for item in readiness["scope_readiness"]}

    assert readiness["full_matrix_qualified_action_count"] == 1
    assert readiness["runnable_qualified_action_count"] == 0
    assert readiness["runnable_qualified_connector_actions"] == []
    assert scopes["NAMED_CONNECTOR_ACTION_READY"]["ready"] is False
    assert scopes["NAMED_CONNECTOR_ACTION_READY"]["blocking_reason_codes"] == [
        "no_fully_qualified_active_runtime_binding"
    ]


def test_product_readiness_defaults_to_the_configured_qualification_environment():
    class Trust:
        def list_contracts(self, *, tenant_id, environment):
            return []

    client = _client(
        product_trust_service=Trust(),
        qualification_environment_id="sandbox",
    )

    payload = client.get(
        "/api/v2/readiness",
        headers=_headers("configured-readiness-environment"),
    ).json()["data"]

    assert payload["environment"] == "sandbox"
    assert payload["readiness"]["environment"] == "sandbox"
