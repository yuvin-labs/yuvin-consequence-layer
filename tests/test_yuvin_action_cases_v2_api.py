from fastapi import FastAPI
from fastapi.testclient import TestClient

from tests.test_yuvin_actions_v1_api import _headers, _services, _trusted_principal


def _client(*, principal=None):
    from yuvin.operator.routes.actions_v2 import router
    from yuvin.operator.services import YuvinOperatorServices

    app = FastAPI()
    trusted = principal or _trusted_principal()
    app.state.yuvin_operator_services = YuvinOperatorServices(
        action_services=_services(),
        proposal_intake_service=None,
        canonical_action_flow_service=None,
        product_control_plane=None,
        consequence_passport_service=None,
        principal_provider=lambda _request: trusted,
    )
    app.state.yuvin_trusted_principal = trusted
    app.include_router(router)
    return TestClient(app)


def test_v2_action_cases_list_is_read_only_product_projection():
    client = _client()

    response = client.get("/api/v2/action-cases", headers=_headers("cmd-read"))

    assert response.status_code == 200
    payload = response.json()
    assert payload["schema_version"] == "yuvin.api.v2.action_cases.v1"
    case = payload["data"]["action_cases"][0]
    assert case["schema_version"] == "yuvin.action_case_projection.v1"
    assert case["business_status"] == "needs_approval"
    assert case["canonical"]["state"] == "PENDING_APPROVAL"
    assert "approve" in [control["command"] for control in case["safe_command_controls"]]
    assert "legacy_action_compatibility" not in case


def test_v2_action_cases_detail_and_interventions_are_tenant_scoped():
    client = _client(principal=_trusted_principal(tenant_id="tenant-2", roles=("viewer",)))

    detail = client.get("/api/v2/action-cases/action-1", headers=_headers("cmd-read"))
    interventions = client.get("/api/v2/intervention-cases", headers=_headers("cmd-read"))

    assert detail.status_code == 404
    assert interventions.status_code == 200
    assert interventions.json()["data"]["intervention_cases"] == []


def test_v2_empty_action_case_projection_names_the_trusted_tenant():
    client = _client(
        principal=_trusted_principal(tenant_id="tenant-empty", roles=("viewer",))
    )

    response = client.get("/api/v2/action-cases", headers=_headers("cmd-read"))

    assert response.status_code == 200
    data = response.json()["data"]
    assert data["tenant_id"] == "tenant-empty"
    assert data["action_cases"] == []
    assert data["empty_state"] == {
        "empty": True,
        "title": "No action cases for tenant tenant-empty",
        "plain_reason": (
            "No canonical actions are visible to the trusted tenant tenant-empty. "
            "This does not assert that other tenants have no actions."
        ),
    }


def test_v2_action_case_projection_hides_commands_the_principal_cannot_issue():
    client = _client(
        principal=_trusted_principal(
            tenant_id="tenant-1",
            roles=("operator_command", "evidence_verifier"),
        )
    )

    response = client.get("/api/v2/action-cases", headers=_headers("cmd-read"))

    assert response.status_code == 200
    commands = [
        item["command"]
        for item in response.json()["data"]["action_cases"][0][
            "safe_command_controls"
        ]
    ]
    assert "approve" not in commands
    assert {"deny", "cancel", "request_proof"}.issubset(commands)


def test_v2_action_case_proof_graph_fails_closed_on_missing_authority_and_reality():
    client = _client()

    response = client.get(
        "/api/v2/action-cases/action-1/proof-graph",
        headers=_headers("cmd-proof-graph"),
    )

    assert response.status_code == 200
    graph = response.json()["data"]["proof_graph"]
    assert graph["action_id"] == "action-1"
    assert graph["canonical_state"] == "PENDING_APPROVAL"
    assert graph["successful"] is False
    assert graph["dispatch_ready"] is False
    assert graph["closure_ready"] is False
    assert graph["nodes"]["policy_decision"]["status"] == "missing"
    assert graph["nodes"]["authorization_lease"]["status"] == "missing"
    assert graph["nodes"]["source_observation"]["status"] == "missing"
    assert graph["proof_graph_hash"].startswith("sha256:")


def test_v2_action_cases_router_exposes_only_guarded_canonical_command_envelope():
    from yuvin.operator.routes.actions_v2 import router

    mutating = []
    for route in router.routes:
        methods = set(getattr(route, "methods", ()) or ())
        if methods - {"GET", "HEAD", "OPTIONS"}:
            mutating.append((getattr(route, "path", ""), sorted(methods)))

    assert mutating == [("/api/v2/action-cases/{action_id}/commands/{command}", ["POST"])]


def test_v2_action_case_command_canary_delegates_to_canonical_command_service_and_replays():
    client = _client()
    descriptors = client.get("/api/v2/action-cases/action-1/commands", headers=_headers("cmd-descriptor-read"))
    assert descriptors.status_code == 200
    descriptor = next(
        item["command_descriptor"]
        for item in descriptors.json()["data"]["command_descriptors"]
        if item["command"] == "approve"
    )
    command_id = descriptor["idempotency_key"]

    first = client.post(
        "/api/v2/action-cases/action-1/commands/approve",
        headers=_headers(command_id),
        json={"command_descriptor": descriptor},
    )
    replay = client.post(
        "/api/v2/action-cases/action-1/commands/approve",
        headers=_headers(command_id),
        json={"command_descriptor": descriptor},
    )
    mismatch = client.post(
        "/api/v2/action-cases/action-1/commands/approve",
        headers=_headers("cmd-v2-mismatch"),
        json={
            "command_descriptor": {
                **descriptor,
                "idempotency_key": "different-idempotency-key",
            }
        },
    )
    detail = client.get("/api/v2/action-cases/action-1", headers=_headers("cmd-v2-readback"))

    assert first.status_code == 202, first.text
    first_data = first.json()["data"]
    assert first_data["writer"] == "canonical_action_command_service"
    assert first_data["api_v2_created_second_writer"] is False
    assert first_data["canonical_command_result"]["action"]["state"] == "AUTHORIZED"
    assert first_data["canonical_command_result"]["action"]["state_successful"] is False
    assert replay.status_code == 202
    assert replay.json()["data"]["canonical_command_result"]["idempotent_replay"] is True
    assert mismatch.status_code == 409
    assert mismatch.json()["detail"]["executed"] is False
    assert detail.json()["data"]["action_case"]["canonical"]["state"] == "AUTHORIZED"

    status = client.get(f"/api/v2/commands/{command_id}", headers=_headers("cmd-status-read"))
    assert status.status_code == 200
    assert status.json()["data"]["command"]["command_id"] == command_id
    assert status.json()["data"]["command"]["recovery_available"] is True


def test_v2_action_case_command_rejects_browser_assembled_descriptor():
    client = _client()
    old_browser_descriptor = {
        "action_id": "action-1",
        "command": "approve",
        "idempotency_key": "cmd-v2-browser-forged",
        "expected_state": "PENDING_APPROVAL",
        "expected_state_version": 3,
    }

    response = client.post(
        "/api/v2/action-cases/action-1/commands/approve",
        headers=_headers("cmd-v2-browser-forged"),
        json={"command_descriptor": old_browser_descriptor},
    )

    assert response.status_code == 409
    assert response.json()["detail"]["executed"] is False
    assert response.json()["detail"]["error"] == "command_descriptor_untrusted"


def test_v2_action_case_command_rejects_copied_or_mutated_server_descriptor():
    client = _client()
    descriptor = next(
        item["command_descriptor"]
        for item in client.get("/api/v2/action-cases/action-1/commands", headers=_headers("cmd-descriptor-read")).json()["data"][
            "command_descriptors"
        ]
        if item["command"] == "approve"
    )

    copied_key = client.post(
        "/api/v2/action-cases/action-1/commands/approve",
        headers=_headers("cmd-v2-copied-key"),
        json={"command_descriptor": descriptor},
    )
    mutated_state = client.post(
        "/api/v2/action-cases/action-1/commands/approve",
        headers=_headers(descriptor["idempotency_key"]),
        json={"command_descriptor": {**descriptor, "expected_state_version": 99}},
    )

    assert copied_key.status_code == 409
    assert copied_key.json()["detail"]["error"] == "command_descriptor_mismatch"
    assert copied_key.json()["detail"]["executed"] is False
    assert mutated_state.status_code == 409
    assert mutated_state.json()["detail"]["error"] == "command_descriptor_hash_mismatch"
    assert mutated_state.json()["detail"]["executed"] is False


def test_v2_action_case_command_rejects_descriptor_from_different_principal():
    from yuvin.kernel.action_command_contracts import TrustedActionPrincipal

    issuer_client = _client()
    descriptor = next(
        item["command_descriptor"]
        for item in issuer_client.get("/api/v2/action-cases/action-1/commands", headers=_headers("cmd-descriptor-read")).json()["data"][
            "command_descriptors"
        ]
        if item["command"] == "approve"
    )
    viewer_client = _client(
        principal=TrustedActionPrincipal(
            tenant_id="tenant-1",
            principal_id="operator:other",
            roles=("authority", "operator_command"),
        )
    )

    response = viewer_client.post(
        "/api/v2/action-cases/action-1/commands/approve",
        headers=_headers(descriptor["idempotency_key"]),
        json={"command_descriptor": descriptor},
    )

    assert response.status_code == 403
    assert response.json()["detail"]["error"] == "command_descriptor_principal_mismatch"
    assert response.json()["detail"]["executed"] is False


def test_v2_evidence_verifier_admits_trusted_handle_then_flow_requests_approval(
    tmp_path,
):
    from yuvin.kernel.action_command_journal import (
        SQLiteActionCommandJournal,
    )
    from yuvin.kernel.action_command_service import ActionCommandService
    from yuvin.kernel.action_proof_holds import InMemoryProofHoldStore
    from yuvin.kernel.action_query_service import ActionQueryService
    from yuvin.kernel.action_reader_policy import ActionReaderPolicy
    from yuvin.operator.action_service import YuvinActionServices
    from tests.test_canonical_action_flow import (
        _admit_trusted_evidence,
        _build_flow,
        _candidate,
        _principal,
    )

    flow, intake, store, _runtime_registry, _executor_registry = _build_flow(
        tmp_path
    )
    accepted = flow.accept_proposal(_candidate(), principal=_principal())
    flow.run_until_idle()
    handle = _admit_trusted_evidence(intake)
    holds = InMemoryProofHoldStore()
    command = ActionCommandService(
        transition_service=flow.transition_service,
        descriptor_store=intake._descriptor_store,
        proof_hold_store=holds,
        command_journal=SQLiteActionCommandJournal(
            tmp_path / "canonical-flow.sqlite3"
        ),
        artifact_resolver=flow.artifact_registry,
        evidence_admission_service=intake,
        post_command_hook=flow.after_action_command,
    )
    from yuvin.operator.console_command_descriptors import (
        ConsoleCommandDescriptorIssuer,
    )

    services = YuvinActionServices(
        query=ActionQueryService(
            store=store,
            descriptor_store=intake._descriptor_store,
            proof_hold_store=holds,
        ),
        command=command,
        reader_policy=ActionReaderPolicy("required"),
        descriptor_store=intake._descriptor_store,
        proof_hold_store=holds,
        action_store=store,
        command_descriptor_issuer=ConsoleCommandDescriptorIssuer(
            secret=b"v2-evidence-test-descriptor-key-32-bytes"
        ),
    )

    from yuvin.operator.routes.actions_v2 import router
    from yuvin.operator.services import YuvinOperatorServices
    from yuvin.kernel.action_command_contracts import TrustedActionPrincipal

    app = FastAPI()
    trusted = TrustedActionPrincipal(
        tenant_id="tenant-a",
        principal_id="operator:evidence",
        roles=("evidence_verifier",),
        trust_source="test",
    )
    app.state.yuvin_operator_services = YuvinOperatorServices(
        action_services=services,
        proposal_intake_service=intake,
        canonical_action_flow_service=flow,
        product_control_plane=None,
        consequence_passport_service=None,
        principal_provider=lambda _request: trusted,
    )
    app.state.yuvin_trusted_principal = trusted
    app.include_router(router)
    client = TestClient(app)

    descriptor_response = client.get(
        f"/api/v2/action-cases/{accepted.canonical_action_id}/commands"
    )
    row = next(
        item
        for item in descriptor_response.json()["data"]["command_descriptors"]
        if item["command"] == "admit_evidence"
    )
    response = client.post(
        row["path"],
        headers={"Idempotency-Key": row["idempotency_key"]},
        json={
            "command_descriptor": row["command_descriptor"],
            "evidence_refs": [handle],
        },
    )
    flow.run_until_idle()

    assert response.status_code == 202, response.text
    result = response.json()["data"]["canonical_command_result"]
    assert result["status"] == "evidence_admitted"
    assert result["action"]["state"] == "EVIDENCE_VERIFIED"
    assert result["action"]["state_successful"] is False
    current = store.get_action_v2("tenant-a", accepted.canonical_action_id)
    assert current is not None
    assert current.state.value == "PENDING_APPROVAL"
