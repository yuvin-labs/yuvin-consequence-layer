from fastapi import FastAPI
from fastapi.testclient import TestClient


def _target():
    return {"repo": "acme/widgets"}


def _parameters():
    return {"title": "Fix widget", "body": "Source-bound"}


def _identity(action_id="action-1"):
    from yuvin.kernel.action_lifecycle import ActionIdentity
    from yuvin.kernel.action_read_models import canonical_payload_hash

    return ActionIdentity(
        tenant_id="tenant-1",
        action_id=action_id,
        process_id="process-1",
        proposal_id=f"proposal-{action_id}",
        action_type="create_github_issue",
        requested_by_principal_id="user:requester",
        scope_id="workspace-1",
        target_hash=canonical_payload_hash(_target()),
        parameters_hash=canonical_payload_hash(_parameters()),
        intent_fingerprint=f"intent-{action_id}",
    )


def _component(role):
    from yuvin.kernel.action_lifecycle import ComponentPrincipalContext

    return ComponentPrincipalContext(
        tenant_id="tenant-1",
        principal_id=f"kernel:{role}",
        component_class="test",
        allowed_transition_roles=(role,),
    )


def _artifact(kind, artifact_id, action_id="action-1"):
    from yuvin.kernel.action_lifecycle import ArtifactRef

    return ArtifactRef(
        tenant_id="tenant-1",
        kind=kind,
        artifact_id=artifact_id,
        subject_action_id=action_id,
        content_sha256=f"sha256:{artifact_id}",
    )


def _evidence(*refs):
    from yuvin.kernel.action_lifecycle import TransitionEvidence

    return TransitionEvidence(refs=tuple(refs))


def _services():
    from yuvin.kernel.action_descriptor_store import InMemoryActionDescriptorStore
    from yuvin.kernel.action_lifecycle import ActionState, ArtifactKind
    from yuvin.kernel.action_proof_holds import InMemoryProofHoldStore
    from yuvin.kernel.action_query_service import ActionQueryService
    from yuvin.kernel.action_reader_policy import ActionReaderPolicy
    from yuvin.kernel.action_transition_artifacts import InMemoryArtifactResolver
    from yuvin.kernel.action_transition_service import (
        CanonicalActionTransitionService,
        CreateActionCommand,
        InMemoryActionStateStore,
        TransitionActionCommand,
    )
    from yuvin.kernel.action_command_service import ActionCommandService
    from yuvin.operator.action_service import YuvinActionServices
    from yuvin.operator.console_command_descriptors import (
        ConsoleCommandDescriptorIssuer,
    )

    store = InMemoryActionStateStore()
    resolver = InMemoryArtifactResolver()
    transition = CanonicalActionTransitionService(store=store, artifact_resolver=resolver)
    identity = _identity()
    transition.create(
        CreateActionCommand(identity=identity, command_id="cmd-create", reason_code="proposal_admitted"),
        principal=_component("create_action"),
    )
    evidence = _artifact(ArtifactKind.EVIDENCE_DECISION, "evidence-1")
    approval = _artifact(ArtifactKind.APPROVAL_REQUEST, "approval-request-1")
    resolver.add(evidence)
    resolver.add(approval)
    transition.transition(
        TransitionActionCommand(
            tenant_id="tenant-1",
            action_id="action-1",
            expected_state=ActionState.PROPOSED,
            expected_state_version=1,
            to_state=ActionState.EVIDENCE_VERIFIED,
            command_id="cmd-evidence",
            reason_code="evidence_admitted",
            evidence=_evidence(evidence),
        ),
        principal=_component("evidence_verifier"),
    )
    transition.transition(
        TransitionActionCommand(
            tenant_id="tenant-1",
            action_id="action-1",
            expected_state=ActionState.EVIDENCE_VERIFIED,
            expected_state_version=2,
            to_state=ActionState.PENDING_APPROVAL,
            command_id="cmd-pending",
            reason_code="approval_required",
            evidence=_evidence(evidence, approval),
        ),
        principal=_component("action_kernel"),
    )
    descriptors = InMemoryActionDescriptorStore()
    descriptors.bind_descriptor(identity, target=_target(), parameters=_parameters())
    holds = InMemoryProofHoldStore()
    return YuvinActionServices(
        query=ActionQueryService(
            store=store,
            descriptor_store=descriptors,
            proof_hold_store=holds,
            reader_policy=ActionReaderPolicy("required"),
        ),
        command=ActionCommandService(
            transition_service=transition,
            descriptor_store=descriptors,
            proof_hold_store=holds,
            artifact_resolver=resolver,
        ),
        reader_policy=ActionReaderPolicy("required"),
        descriptor_store=descriptors,
        proof_hold_store=holds,
        command_descriptor_issuer=ConsoleCommandDescriptorIssuer(
            secret=b"test-console-command-descriptor-secret"
        ),
    )


def _trusted_principal(*, tenant_id="tenant-1", roles=("authority", "operator_command")):
    from yuvin.kernel.action_command_contracts import TrustedActionPrincipal

    return TrustedActionPrincipal(
        tenant_id=tenant_id,
        principal_id=f"operator:{tenant_id}",
        roles=tuple(roles),
    )


def _client(*, principal=None):
    from yuvin.operator.routes.actions_v1 import router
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


def _headers(command_id="cmd-approve"):
    return {
        "x-yuvin-tenant": "tenant-1",
        "x-yuvin-principal": "operator:1",
        "x-yuvin-roles": "authority,operator_command",
        "idempotency-key": command_id,
    }


def test_v1_actions_list_and_detail_use_canonical_state():
    client = _client()

    listed = client.get("/api/v1/actions", headers=_headers()).json()["data"]
    detail = client.get("/api/v1/actions/action-1", headers=_headers()).json()["data"]

    assert listed["actions"][0]["state"] == "PENDING_APPROVAL"
    assert listed["actions"][0]["state_source"] == "canonical"
    assert detail["state_successful"] is False
    assert detail["descriptor_status"] == "hash_valid"
    assert "approve" in detail["available_commands"]


def test_v1_command_requires_idempotency_and_expected_version():
    client = _client()

    no_key = client.post(
        "/api/v1/actions/action-1/approve",
        headers={k: v for k, v in _headers().items() if k != "idempotency-key"},
        json={"expected_state": "PENDING_APPROVAL", "expected_state_version": 3},
    )
    missing_version = client.post(
        "/api/v1/actions/action-1/approve",
        headers=_headers("cmd-missing-version"),
        json={"expected_state": "PENDING_APPROVAL"},
    )

    assert no_key.status_code == 400
    assert missing_version.status_code == 400


def test_v1_command_rejects_forged_completion_payload():
    client = _client()

    response = client.post(
        "/api/v1/actions/action-1/approve",
        headers=_headers("cmd-forged"),
        json={
            "expected_state": "PENDING_APPROVAL",
            "expected_state_version": 3,
            "nested": {"state": "VERIFIED", "effect_token": "forged"},
        },
    )

    assert response.status_code == 400
    assert response.json()["detail"]["executed"] is False


def test_v1_approve_transitions_through_command_service_and_replays():
    client = _client()
    payload = {"expected_state": "PENDING_APPROVAL", "expected_state_version": 3}

    first = client.post("/api/v1/actions/action-1/approve", headers=_headers("cmd-approve"), json=payload)
    replay = client.post("/api/v1/actions/action-1/approve", headers=_headers("cmd-approve"), json=payload)
    detail = client.get("/api/v1/actions/action-1", headers=_headers("cmd-read")).json()["data"]

    assert first.status_code == 202, first.text
    assert first.json()["data"]["action"]["state"] == "AUTHORIZED"
    assert replay.status_code == 202
    assert replay.json()["data"]["idempotent_replay"] is True
    assert detail["state"] == "AUTHORIZED"
    assert detail["state_successful"] is False


def test_v1_cross_tenant_read_is_not_found():
    client = _client(principal=_trusted_principal(tenant_id="tenant-2", roles=("authority",)))

    response = client.get(
        "/api/v1/actions/action-1",
        headers={
            "x-yuvin-tenant": "tenant-2",
            "x-yuvin-principal": "operator:1",
            "x-yuvin-roles": "authority",
        },
    )

    assert response.status_code == 404
