from fastapi import FastAPI
from fastapi.testclient import TestClient

from tests.test_yuvin_actions_v1_api import _client, _headers, _trusted_principal


def test_v1_command_rejects_recursive_identity_and_effect_overrides():
    client = _client()

    response = client.post(
        "/api/v1/actions/action-1/approve",
        headers=_headers("cmd-forged-recursive"),
        json={
            "expected_state": "PENDING_APPROVAL",
            "expected_state_version": 3,
            "tenant_id": "attacker",
            "evidence_refs": [{"effect_token": "forged"}],
        },
    )

    assert response.status_code == 400
    assert response.json()["detail"]["executed"] is False
    assert "forbidden command payload" in response.json()["detail"]["plain_reason"]


def test_v1_trusted_tenant_cannot_be_overridden_by_body():
    client = _client()

    response = client.post(
        "/api/v1/actions/action-1/deny",
        headers={
            "x-yuvin-tenant": "tenant-2",
            "x-yuvin-principal": "operator:2",
            "x-yuvin-roles": "authority,operator_command",
            "idempotency-key": "cmd-cross-tenant",
        },
        json={
            "expected_state": "PENDING_APPROVAL",
            "expected_state_version": 3,
            "tenant": "tenant-1",
        },
    )

    assert response.status_code == 400
    assert response.json()["detail"]["executed"] is False


def test_v1_stale_command_error_does_not_echo_secret_note():
    client = _client()

    first = client.post(
        "/api/v1/actions/action-1/approve",
        headers=_headers("cmd-first"),
        json={"expected_state": "PENDING_APPROVAL", "expected_state_version": 3},
    )
    stale = client.post(
        "/api/v1/actions/action-1/deny",
        headers=_headers("cmd-stale"),
        json={
            "expected_state": "PENDING_APPROVAL",
            "expected_state_version": 3,
            "note": "Bearer SENTINEL_SECRET_SHOULD_NOT_ECHO",
        },
    )

    assert first.status_code == 202
    assert stale.status_code == 409
    assert stale.json()["detail"]["executed"] is False
    assert "SENTINEL_SECRET_SHOULD_NOT_ECHO" not in stale.text


def test_v1_header_spoofed_authority_cannot_authorize_without_trusted_principal():
    from yuvin.operator.routes.actions_v1 import router

    app = FastAPI()
    app.include_router(router)
    client = TestClient(app)

    response = client.post(
        "/api/v1/actions/action-1/approve",
        headers={
            "x-yuvin-tenant": "tenant-1",
            "x-yuvin-principal": "attacker",
            "x-yuvin-roles": "authority,operator_command",
            "idempotency-key": "cmd-spoof",
        },
        json={"expected_state": "PENDING_APPROVAL", "expected_state_version": 3},
    )

    assert response.status_code == 401
    assert response.json()["detail"]["executed"] is False


def test_v1_spoofed_authority_headers_do_not_override_trusted_viewer():
    client = _client(principal=_trusted_principal(roles=("viewer",)))

    response = client.post(
        "/api/v1/actions/action-1/approve",
        headers={
            "x-yuvin-tenant": "tenant-1",
            "x-yuvin-principal": "attacker",
            "x-yuvin-roles": "authority,operator_command",
            "idempotency-key": "cmd-viewer-spoof",
        },
        json={"expected_state": "PENDING_APPROVAL", "expected_state_version": 3},
    )

    assert response.status_code == 400
    assert response.json()["detail"]["error"] == "operator_command_required"
    assert response.json()["detail"]["executed"] is False
