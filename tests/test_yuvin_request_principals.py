from fastapi import FastAPI, Request
from fastapi.testclient import TestClient


def test_trusted_principal_requires_headers_for_canonical_commands():
    from yuvin.operator.routes.actions_v1 import router

    app = FastAPI()
    app.include_router(router)
    client = TestClient(app)

    response = client.get("/api/v1/actions")

    assert response.status_code == 401
    assert response.json()["detail"]["error"] == "trusted_principal_required"


def test_caller_supplied_identity_headers_are_not_trusted():
    from yuvin.operator.routes.actions_v1 import router

    app = FastAPI()
    app.include_router(router)
    client = TestClient(app)

    response = client.get(
        "/api/v1/actions",
        headers={
            "x-yuvin-tenant": "tenant-1",
            "x-yuvin-principal": "attacker",
            "x-yuvin-roles": "authority,operator_command",
        },
    )

    assert response.status_code == 401
    assert response.json()["detail"]["error"] == "trusted_principal_required"


def test_request_body_operator_cannot_create_trusted_principal():
    from yuvin.operator.action_service import trusted_principal_from_request

    app = FastAPI()

    @app.post("/probe")
    def probe(request: Request):
        return trusted_principal_from_request(request).to_dict()

    client = TestClient(app)
    response = client.post("/probe", json={"operator": "admin", "roles": ["authority"], "tenant_id": "tenant-1"})

    assert response.status_code == 401


def test_trusted_principal_uses_server_resolved_identity_not_body_or_header_role():
    from yuvin.kernel.action_command_contracts import TrustedActionPrincipal
    from yuvin.operator.action_service import trusted_principal_from_request

    app = FastAPI()
    app.state.yuvin_trusted_principal = TrustedActionPrincipal(
        tenant_id="tenant-1",
        principal_id="operator:1",
        roles=("operator_command",),
    )

    @app.post("/probe")
    def probe(request: Request, payload: dict):
        return trusted_principal_from_request(request).to_dict()

    client = TestClient(app)
    response = client.post(
        "/probe",
        headers={
            "x-yuvin-tenant": "attacker-tenant",
            "x-yuvin-principal": "attacker",
            "x-yuvin-roles": "authority",
        },
        json={
            "tenant_id": "attacker-tenant",
            "role": "authority",
        },
    )

    assert response.status_code == 200
    assert response.json()["tenant_id"] == "tenant-1"
    assert response.json()["roles"] == ["operator_command"]


def test_operator_token_middleware_resolves_trusted_browser_identity(monkeypatch):
    from yuvin.operator.action_service import install_trusted_principal_middleware, trusted_principal_from_request

    monkeypatch.setenv("YUVIN_TRUSTED_OPERATOR_TOKEN", "operator-secret")
    monkeypatch.setenv("YUVIN_TRUSTED_OPERATOR_ROLES", "authority,operator_command")
    monkeypatch.setenv("YUVIN_TRUSTED_TENANT", "tenant-1")
    monkeypatch.setenv("YUVIN_TRUSTED_PRINCIPAL", "local:authority")

    app = FastAPI()
    install_trusted_principal_middleware(app)

    @app.post("/probe")
    def probe(request: Request):
        return trusted_principal_from_request(request).to_dict()

    client = TestClient(app)
    response = client.post("/probe", headers={"x-yuvin-operator-token": "operator-secret"})

    assert response.status_code == 200
    assert response.json()["tenant_id"] == "tenant-1"
    assert response.json()["principal_id"] == "local:authority"
    assert response.json()["roles"] == ["authority", "operator_command"]


def test_local_operator_default_can_admit_pretrusted_evidence_but_not_approve(monkeypatch):
    from yuvin.operator.action_service import (
        install_trusted_principal_middleware,
        trusted_principal_from_request,
    )

    monkeypatch.setenv("YUVIN_TRUSTED_OPERATOR_TOKEN", "operator-secret")
    monkeypatch.setenv("YUVIN_TENANT_ID", "tenant-1")
    monkeypatch.delenv("YUVIN_TRUSTED_OPERATOR_ROLES", raising=False)

    app = FastAPI()
    install_trusted_principal_middleware(app)

    @app.post("/probe")
    def probe(request: Request):
        return trusted_principal_from_request(request).to_dict()

    response = TestClient(app).post(
        "/probe",
        headers={"x-yuvin-operator-token": "operator-secret"},
    )

    assert response.status_code == 200
    assert response.json()["roles"] == ["operator_command", "evidence_verifier"]
    assert "authority" not in response.json()["roles"]
