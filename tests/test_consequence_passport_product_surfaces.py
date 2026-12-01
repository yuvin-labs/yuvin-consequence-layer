from __future__ import annotations

import json
import sqlite3
import threading
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner


def _settings(tmp_path):
    from yuvin.app_settings import YuvinAppSettings

    console_dir = tmp_path / "console"
    console_dir.mkdir(parents=True)
    (console_dir / "index.html").write_text("<html>console</html>", encoding="utf-8")
    return YuvinAppSettings.resolve(
        {
            "state_root": str(tmp_path / "state"),
            "action_db_path": str(tmp_path / "state" / "actions.sqlite3"),
            "console_asset_root": str(console_dir),
            "profile_id": "governance",
        },
        environ={},
    )


def _app(tmp_path):
    from yuvin.app import create_yuvin_app

    app = create_yuvin_app(settings=_settings(tmp_path))
    app.state.yuvin_allow_header_principal_for_tests = True
    return app


def _headers(*, tenant="tenant-a", roles="passport_operator"):
    return {
        "x-yuvin-tenant": tenant,
        "x-yuvin-principal": "operator:passport",
        "x-yuvin-roles": roles,
    }


def test_passport_request_accepts_only_selectors_and_requires_operator_role(tmp_path):
    app = _app(tmp_path)
    client = TestClient(app)

    rejected_role = client.post(
        "/api/v2/consequence-passports/issuance",
        headers=_headers(roles="viewer"),
        json={
            "action_id": "action-1",
            "expected_state_version": 4,
            "command_id": "passport-request-1",
        },
    )
    assert rejected_role.status_code == 403

    rejected_shape = client.post(
        "/api/v2/consequence-passports/issuance",
        headers=_headers(),
        json={
            "action_id": "action-1",
            "expected_state_version": 4,
            "command_id": "passport-request-1",
            "payload": {"forged": True},
        },
    )
    assert rejected_shape.status_code == 400
    assert rejected_shape.json()["detail"]["error"] == "passport_request_fields_invalid"

    accepted_shape = client.post(
        "/api/v2/consequence-passports/issuance",
        headers=_headers(),
        json={
            "action_id": "action-1",
            "expected_state_version": 4,
            "command_id": "passport-request-1",
        },
    )
    assert accepted_shape.status_code == 400
    assert "payload" not in accepted_shape.json()["detail"]["plain_reason"].lower()


def test_passport_status_download_and_trust_are_tenant_scoped_and_secret_free(tmp_path, monkeypatch):
    app = _app(tmp_path)
    service = app.state.yuvin_operator_services.consequence_passport_service

    def status(*, tenant_id, intent_id):
        if tenant_id != "tenant-a":
            raise ValueError("consequence_passport_operator.intent_not_found")
        return {
            "intent_id": intent_id,
            "tenant_id": tenant_id,
            "assurance": {"level": "development", "managed": False},
            "private_key": "must-not-leak",
        }

    monkeypatch.setattr(service, "status", status)
    monkeypatch.setattr(
        service,
        "download",
        lambda *, tenant_id, intent_id: {"envelope_id": "env-1", "tenant_id": tenant_id},
    )
    monkeypatch.setattr(
        service,
        "trust_bundle_status",
        lambda *, tenant_id: {
            "tenant_id": tenant_id,
            "assurance": {"level": "development", "managed": False},
            "private_key": "must-not-leak",
        },
    )

    client = TestClient(app)
    status = client.get("/api/v2/consequence-passports/intent-1", headers=_headers())
    assert status.status_code == 200
    assert status.json()["data"]["assurance"]["level"] == "development"
    assert status.json()["data"]["assurance"]["managed"] is False
    assert "private_key" not in json.dumps(status.json()).lower()

    cross_tenant = client.get(
        "/api/v2/consequence-passports/intent-1",
        headers=_headers(tenant="tenant-b"),
    )
    assert cross_tenant.status_code == 404

    download = client.get(
        "/api/v2/consequence-passports/intent-1/download",
        headers=_headers(),
    )
    assert download.status_code == 200
    assert download.headers["cache-control"] == "private, no-store"
    assert download.headers["content-disposition"].startswith("attachment;")
    assert download.json()["envelope_id"] == "env-1"

    trust = client.get("/api/v2/consequence-passports/trust-bundle", headers=_headers())
    assert trust.status_code == 200
    assert "private_key" not in json.dumps(trust.json()).lower()


def test_passport_action_projection_and_operations_are_tenant_scoped_and_read_only(tmp_path, monkeypatch):
    """The console projection may read one canonical action but never alter it."""

    app = _app(tmp_path)
    service = app.state.yuvin_operator_services.consequence_passport_service
    calls = []

    class _Query:
        def get_action(self, *, tenant_id, action_id):
            calls.append((tenant_id, action_id))
            if tenant_id != "tenant-a":
                from yuvin.kernel.action_query_service import ActionQueryError

                raise ActionQueryError("action not found")
            return SimpleNamespace(
                record=SimpleNamespace(state="VERIFIED", state_version=8),
                state_source="canonical",
            )

    import yuvin.operator.routes.consequence_passports_v2 as passport_routes

    monkeypatch.setattr(
        passport_routes,
        "get_action_services",
        lambda _request: SimpleNamespace(query=_Query()),
        raising=False,
    )
    monkeypatch.setattr(
        service,
        "action_passport_status",
        lambda **kwargs: {
            "availability": "available",
            "intent": {
                "intent_id": "intent-1",
                "status": "ENVELOPE_RECORDED",
                "assurance_profile_hash": "sha256:" + "a" * 64,
                "assurance_profile_binding_hash": "sha256:" + "b" * 64,
            },
            "envelope": {"available": True, "self_verified_at": "2026-08-04T00:00:00Z", "key_status": "development_key"},
            "assurance": {"level": "development", "managed": False},
            "action_transitioned": False,
            **kwargs,
        },
        raising=False,
    )
    monkeypatch.setattr(
        service,
        "operations",
        lambda **kwargs: {
            "tenant_id": kwargs["tenant_id"],
            "status_counts": {"QUEUED": 1, "RETRY_SCHEDULED": 1},
            "oldest_pending": {"created_at": "2026-08-04T00:00:00Z", "age_seconds": 0},
            "envelope_count": 1,
            "retry_count": 1,
            "intervention_count": 0,
            "reason_code_counts": {"passport.signer.transient": 1},
            "alerts": ["development_assurance_only", "unpublished_trust_bundle", "issuance_retry"],
            "action_transitioned": False,
            "executed": False,
        },
        raising=False,
    )
    client = TestClient(app)

    action = client.get(
        "/api/v2/action-cases/action-1/consequence-passport",
        headers=_headers(roles="passport_viewer"),
    )
    assert action.status_code == 200
    action_data = action.json()["data"]
    assert action_data["canonical"] == {"state": "VERIFIED", "state_version": 8}
    assert action_data["passport"]["intent"]["intent_id"] == "intent-1"
    assert action_data["passport"]["assurance"]["level"] == "development"
    assert action_data["passport"]["action_transitioned"] is False
    assert calls == [("tenant-a", "action-1")]
    assert "private" not in json.dumps(action_data).lower()

    operations = client.get(
        "/api/v2/consequence-passports/operations",
        headers=_headers(roles="passport_viewer"),
    )
    assert operations.status_code == 200
    assert operations.json()["data"]["alerts"] == [
        "development_assurance_only",
        "unpublished_trust_bundle",
        "issuance_retry",
    ]
    assert operations.json()["data"]["action_transitioned"] is False

    assert client.get(
        "/api/v2/action-cases/action-1/consequence-passport",
        headers=_headers(tenant="tenant-b", roles="passport_viewer"),
    ).status_code == 404
    assert client.get(
        "/api/v2/consequence-passports/operations",
        headers=_headers(roles="viewer"),
    ).status_code == 403

    from dataclasses import replace

    app.state.yuvin_operator_services = replace(
        app.state.yuvin_operator_services,
        consequence_passport_service=None,
    )
    unavailable = client.get(
        "/api/v2/consequence-passports/operations",
        headers=_headers(roles="passport_viewer"),
    )
    assert unavailable.status_code == 503
    assert unavailable.json()["detail"]["error"] == "passport_service_unavailable"


def test_passport_reader_projections_exclude_worker_leases_and_control_fields(tmp_path, monkeypatch):
    """Lease ownership is worker control state, never viewer evidence."""

    service = _app(tmp_path).state.yuvin_operator_services.consequence_passport_service

    class _Intent:
        intent_id = "intent-1"

        def to_dict(self):
            return {
                "intent_id": self.intent_id,
                "action_id": "action-1",
                "expected_verified_state_version": 8,
                "assurance_profile_hash": "sha256:" + "a" * 64,
                "assurance_profile_binding_hash": "sha256:" + "b" * 64,
                "canonical_snapshot_hash": "sha256:" + "c" * 64,
                "canonical_payload_hash": "sha256:" + "d" * 64,
                "status": "CLAIMED",
                "worker_id": "worker-private",
                "lease_id": "lease-private",
                "lease_epoch": 7,
                "lease_expires_at": "2026-08-04T00:01:00Z",
                "attempt_count": 1,
                "next_attempt_at": "2026-08-04T00:01:00Z",
                "completed_at": "",
                "intervention_reason_code": "",
                "created_at": "2026-08-04T00:00:00Z",
                "updated_at": "2026-08-04T00:00:00Z",
            }

    intent = _Intent()
    monkeypatch.setattr(service._issuance_ledger, "intent_for_action_version", lambda **_kwargs: intent)
    monkeypatch.setattr(service._issuance_ledger, "intent_for_tenant", lambda **_kwargs: intent)
    monkeypatch.setattr(service, "_envelope_or_none", lambda **_kwargs: None)
    monkeypatch.setattr(
        service._issuance_ledger,
        "operations_for_tenant",
        lambda **_kwargs: {
            "status_counts": {"QUEUED": 0, "CLAIMED": 1, "RETRY_SCHEDULED": 0, "ENVELOPE_RECORDED": 0, "INTERVENTION_REQUIRED": 0},
            "oldest_pending": {"created_at": "2026-08-04T00:00:00Z", "age_seconds": 1},
            "envelope_count": 0,
            "retry_count": 0,
            "intervention_count": 0,
            "reason_code_counts": {},
            "worker_id": "worker-private",
            "lease_id": "lease-private",
            "lease_epoch": 7,
        },
    )

    action_projection = service.action_passport_status(
        tenant_id="tenant-a",
        action_id="action-1",
        canonical_state="VERIFIED",
        canonical_state_version=8,
    )
    status_projection = service.status(tenant_id="tenant-a", intent_id="intent-1")
    operations_projection = service.operations(tenant_id="tenant-a")

    for projection in (action_projection, status_projection, operations_projection):
        rendered = json.dumps(projection, sort_keys=True)
        assert "worker_id" not in rendered
        assert "lease_id" not in rendered
        assert "lease_epoch" not in rendered
        assert "lease_expires_at" not in rendered


def test_passport_request_replay_does_not_republish_legacy_worker_lease_fields(tmp_path, monkeypatch):
    service = _app(tmp_path).state.yuvin_operator_services.consequence_passport_service
    replay = SimpleNamespace(
        result={
            "schema_version": "yuvin.consequence_passport_request_result.v1",
            "command_id": "request-1",
            "issuance_intent": {
                "intent_id": "intent-1",
                "action_id": "action-1",
                "status": "CLAIMED",
                "worker_id": "worker-private",
                "lease_id": "lease-private",
                "lease_epoch": 7,
                "lease_expires_at": "2026-08-04T00:01:00Z",
            },
            "executed": False,
            "action_transitioned": False,
        }
    )
    monkeypatch.setattr(service._command_journal, "reserve", lambda **_kwargs: (replay, False))

    result = service.request(
        tenant_id="tenant-a",
        action_id="action-1",
        expected_state_version=8,
        command_id="request-1",
    )

    rendered = json.dumps(result, sort_keys=True)
    assert "worker_id" not in rendered
    assert "lease_id" not in rendered
    assert "lease_epoch" not in rendered
    assert "lease_expires_at" not in rendered


@pytest.mark.parametrize("reader_mode", ("preferred", "shadow"))
def test_passport_rejects_an_unknown_noncanonical_action(
    tmp_path, monkeypatch, reader_mode
):
    """An absent canonical action can never become Passport-eligible state."""

    app = _app(tmp_path)
    service = app.state.yuvin_operator_services.consequence_passport_service

    from yuvin.kernel.action_query_service import ActionQueryService
    from yuvin.kernel.action_query_store import InMemoryActionQueryStore
    from yuvin.kernel.action_reader_policy import ActionReaderPolicy

    query = ActionQueryService(
        store=InMemoryActionQueryStore(),
        reader_policy=ActionReaderPolicy(reader_mode),
    )

    import yuvin.operator.routes.consequence_passports_v2 as passport_routes

    monkeypatch.setattr(
        passport_routes,
        "get_action_services",
        lambda _request: SimpleNamespace(query=query),
        raising=False,
    )
    passport_calls = []
    monkeypatch.setattr(
        service,
        "action_passport_status",
        lambda **kwargs: passport_calls.append(kwargs) or {"availability": "available"},
    )

    response = TestClient(app).get(
        "/api/v2/action-cases/unknown-action/consequence-passport",
        headers=_headers(roles="passport_viewer"),
    )

    assert response.status_code == 404
    assert response.json()["detail"] == {
        "error": "action_query_error",
        "plain_reason": "canonical action not found",
        "executed": False,
    }
    assert passport_calls == []


def test_passport_container_uses_canonical_sqlite_domain_without_transition_authority(tmp_path):
    from yuvin.service_container import YuvinServiceContainer

    container = YuvinServiceContainer.build(_settings(tmp_path))
    report = container.ownership_report()

    assert container.consequence_passport_service is not None
    assert report["consequence_passport_service_container_owned"] is True
    assert report["consequence_passport_sqlite_domain_shared"] is True
    assert report["consequence_passport_action_transition_authority"] is False
    assert report["duplicate_action_service_graph_count"] == 0


def test_postgresql_configuration_disables_passport_without_sqlite_sidecar(tmp_path, monkeypatch):
    from yuvin.kernel.action_persistence_bundle import YuvinPersistenceBundle
    from yuvin.kernel.action_command_contracts import TrustedActionPrincipal
    from yuvin.app import create_yuvin_app
    from yuvin.app_settings import YuvinAppSettings
    import yuvin.service_container as container_module
    from yuvin.service_container import YuvinServiceContainer, YuvinServiceOverrides
    from yuvin.mcp_server import YuvinMCPServer, YuvinMCPService

    settings = YuvinAppSettings.resolve(
        {
            "state_root": str(tmp_path / "state"),
            "action_db_path": str(tmp_path / "sidecar-must-not-exist.sqlite3"),
            "console_asset_root": str(tmp_path / "console"),
            "profile_id": "governance",
            "auth_mode": "test",
            "storage_backend": "postgresql",
            "postgres_dsn": "postgresql://unused:test@127.0.0.1:1/unused",
        },
        environ={},
    )
    (tmp_path / "console").mkdir()
    (tmp_path / "console" / "index.html").write_text("<html>console</html>", encoding="utf-8")
    bundle = YuvinPersistenceBundle.sqlite(tmp_path / "canonical-test.sqlite3")
    monkeypatch.setattr(
        container_module,
        "SQLiteConsequencePassportIssuanceLedger",
        lambda *_args, **_kwargs: pytest.fail("PostgreSQL must not construct a Passport SQLite ledger"),
    )
    container = YuvinServiceContainer.build(
        settings,
        overrides=YuvinServiceOverrides(persistence_bundle=bundle),
    )

    assert container.consequence_passport_service is None
    report = container.ownership_report()
    assert report["consequence_passport_available"] is False
    assert report["consequence_passport_unavailable_reason"] == "postgresql_parity_unavailable"
    with sqlite3.connect(tmp_path / "sidecar-must-not-exist.sqlite3") as connection:
        tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    assert "consequence_passport_issuance_intents_v1" not in tables

    app = create_yuvin_app(settings=settings, container=container)
    app.state.yuvin_allow_header_principal_for_tests = True
    client = TestClient(app)
    for method, path, body in (
        ("post", "/api/v2/consequence-passports/issuance", {"action_id": "action-1", "expected_state_version": 4, "command_id": "pg-request"}),
        ("get", "/api/v2/action-cases/action-1/consequence-passport", None),
        ("get", "/api/v2/consequence-passports/intent-1", None),
        ("get", "/api/v2/consequence-passports/intent-1/download", None),
        ("get", "/api/v2/consequence-passports/trust-bundle", None),
    ):
        request_kwargs = {"headers": _headers()}
        if body is not None:
            request_kwargs["json"] = body
        response = getattr(client, method)(path, **request_kwargs)
        assert response.status_code == 503
        assert response.json()["detail"]["error"] == "passport_service_unavailable"

    ready = client.get("/api/ready")
    assert ready.status_code == 200
    passport_readiness = ready.json()["yuvin"]["consequence_passport"]
    assert passport_readiness == {
        "available": False,
        "ready": False,
        "reason_code": "postgresql_parity_unavailable",
        "assurance_level": "development",
        "managed": False,
        "issuance_permitted": False,
    }

    mcp_service = YuvinMCPService(
        container=container,
        principal=TrustedActionPrincipal(
            tenant_id="tenant-a", principal_id="mcp:reader", roles=("proposal_submitter", "passport_viewer")
        ),
    )
    with pytest.raises(ValueError, match="passport_service_unavailable"):
        mcp_service.get_consequence_passport_status({})
    mcp_server = YuvinMCPServer(mcp_service)
    mcp_server.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}})
    mcp_response = mcp_server.handle(
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "yuvin_get_consequence_passport_status", "arguments": {}}}
    )
    assert mcp_response["result"]["isError"] is True
    assert mcp_response["result"]["structuredContent"]["error"] == "mcp.passport_service_unavailable"


def test_passport_request_binds_command_identity_without_transitioning_actions(tmp_path, monkeypatch):
    service = _app(tmp_path).state.yuvin_operator_services.consequence_passport_service
    calls = []

    class _Intent:
        def to_dict(self):
            return {"intent_id": "intent-1", "action_id": "action-1"}

    def request_issuance(**kwargs):
        calls.append(kwargs)
        return _Intent()

    monkeypatch.setattr(service._issuance_service, "request_issuance", request_issuance)
    first = service.request(
        tenant_id="tenant-a", action_id="action-1", expected_state_version=4, command_id="request-1"
    )
    replay = service.request(
        tenant_id="tenant-a", action_id="action-1", expected_state_version=4, command_id="request-1"
    )

    assert first == replay
    assert len(calls) == 1
    assert first["action_transitioned"] is False
    with pytest.raises(ValueError, match="command_id_conflict"):
        service.request(
            tenant_id="tenant-a", action_id="action-2", expected_state_version=4, command_id="request-1"
        )


def test_passport_command_reservation_blocks_conflicting_enqueue_before_issuance(tmp_path, monkeypatch):
    service = _app(tmp_path).state.yuvin_operator_services.consequence_passport_service
    issuance_started = threading.Event()
    release_issuance = threading.Event()
    calls = []
    first_result = []

    class _Intent:
        def to_dict(self):
            return {"intent_id": "intent-1", "action_id": "action-1"}

    def request_issuance(**kwargs):
        calls.append(kwargs)
        issuance_started.set()
        release_issuance.wait(timeout=5)
        return _Intent()

    monkeypatch.setattr(service._issuance_service, "request_issuance", request_issuance)

    thread = threading.Thread(
        target=lambda: first_result.append(
            service.request(
                tenant_id="tenant-a", action_id="action-1", expected_state_version=4, command_id="shared-request"
            )
        )
    )
    thread.start()
    assert issuance_started.wait(timeout=2)
    with pytest.raises(ValueError, match="command_id_conflict|command_in_progress"):
        service.request(
            tenant_id="tenant-a", action_id="action-2", expected_state_version=4, command_id="shared-request"
        )
    assert len(calls) == 1
    release_issuance.set()
    thread.join(timeout=5)
    assert len(first_result) == 1


def test_mcp_exposes_only_read_only_passport_status_not_issuance_or_signing(tmp_path):
    from yuvin.kernel.action_command_contracts import TrustedActionPrincipal
    from yuvin.mcp_server import YuvinMCPServer, YuvinMCPService
    from yuvin.service_container import YuvinServiceContainer

    container = YuvinServiceContainer.build(_settings(tmp_path))
    service = YuvinMCPService(
        container=container,
        principal=TrustedActionPrincipal(
            tenant_id="tenant-a", principal_id="mcp:reader", roles=("proposal_submitter",)
        ),
    )
    tools = {tool["name"]: tool for tool in YuvinMCPServer(service).tools()}

    assert "yuvin_get_consequence_passport_status" in tools
    assert tools["yuvin_get_consequence_passport_status"]["annotations"]["readOnlyHint"] is True
    assert "issue" not in " ".join(tools)
    assert "sign" not in " ".join(tools)
    with pytest.raises(ValueError, match="passport_role_required"):
        service.get_consequence_passport_status({})
    passport_reader = YuvinMCPService(
        container=container,
        principal=TrustedActionPrincipal(
            tenant_id="tenant-a",
            principal_id="mcp:passport-reader",
            roles=("proposal_submitter", "passport_viewer"),
        ),
    )
    assert passport_reader.get_consequence_passport_status({})["executed"] is False


def test_cli_passport_commands_are_selector_only_and_do_not_emit_key_material(tmp_path, monkeypatch):
    from yuvin.cli import app
    import yuvin.cli as cli_module

    monkeypatch.setenv("YUVIN_TRUSTED_OPERATOR_TOKEN", "local-test-token")
    monkeypatch.setattr(cli_module, "_container_from_state_root", lambda *_args: pytest.fail("Passport CLI must use API auth"))
    monkeypatch.setattr(
        cli_module,
        "passport_request_api",
        lambda **kwargs: {"command_id": kwargs["command_id"], "private_key": "must-not-leak"},
    )
    monkeypatch.setattr(cli_module, "passport_status_api", lambda *_args, **_kwargs: {"private_key": "must-not-leak"})
    monkeypatch.setattr(cli_module, "passport_export_api", lambda *_args, **_kwargs: {"private_key": "must-not-leak"})
    monkeypatch.setattr(cli_module, "passport_key_status_api", lambda **_kwargs: {"private_key": "must-not-leak"})
    runner = CliRunner()

    request = runner.invoke(
        app,
        ["passports", "request", "--action-id", "action-1", "--expected-state-version", "4", "--command-id", "request-1"],
    )
    assert request.exit_code == 0
    assert json.loads(request.output)["command_id"] == "request-1"

    caller_tenant = runner.invoke(
        app,
        ["passports", "status", "--intent-id", "intent-1", "--tenant", "tenant-forged"],
    )
    assert caller_tenant.exit_code != 0

    status = runner.invoke(app, ["passports", "status", "--intent-id", "intent-1"])
    exported = runner.invoke(app, ["passports", "export", "--intent-id", "intent-1"])
    key_status = runner.invoke(app, ["passports", "key-status"])
    assert status.exit_code == exported.exit_code == key_status.exit_code == 0
    assert "private_key" not in (status.output + exported.output + key_status.output).lower()


def test_passport_cli_api_client_uses_only_operator_token_not_caller_identity(monkeypatch):
    import yuvin.passport_api as passport_api

    class _Response:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def read(self):
            return b'{"data":{"accepted":true}}'

    captured = {}

    def urlopen(request, timeout):
        captured["headers"] = dict(request.header_items())
        captured["body"] = json.loads(request.data.decode("utf-8"))
        captured["url"] = request.full_url
        return _Response()

    monkeypatch.setenv("YUVIN_TRUSTED_OPERATOR_TOKEN", "local-test-token")
    monkeypatch.setattr(passport_api, "urlopen", urlopen)
    passport_api.passport_request_api(
        action_id="action-1", expected_state_version=4, command_id="request-1", base_url="http://testserver"
    )

    assert captured["url"] == "http://testserver/api/v2/consequence-passports/issuance"
    assert captured["headers"]["X-yuvin-operator-token"] == "local-test-token"
    assert not {"X-yuvin-tenant", "X-yuvin-principal", "X-yuvin-roles"} & set(captured["headers"])
    assert captured["body"] == {"action_id": "action-1", "expected_state_version": 4, "command_id": "request-1"}
