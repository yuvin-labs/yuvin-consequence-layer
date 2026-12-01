from __future__ import annotations

from pathlib import Path

import pytest


def _candidate(**overrides):
    payload = {
        "schema_version": "yuvin.connector_connection_candidate.v1",
        "tenant_id": "tenant-1",
        "environment_id": "sandbox",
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


def test_connection_candidate_rejects_raw_secret_values_and_scope_drift():
    from yuvin.kernel.action_packs.connection_activation import (
        compile_connector_connection_candidate_v1,
    )

    with pytest.raises(ValueError, match="raw_secret_forbidden"):
        compile_connector_connection_candidate_v1(
            _candidate(secret_refs=[{"provider": "developer_encrypted", "name": "github_token_ref", "version": "v1", "secret_value": "do-not-store"}])
        )

    with pytest.raises(ValueError, match="scope_drift"):
        compile_connector_connection_candidate_v1(
            _candidate(granted_scopes=["issues:write", "metadata:read", "admin:org"])
        )


def test_connection_candidate_compiles_secret_safe_ready_binding():
    from yuvin.kernel.action_packs.connection_activation import (
        compile_connector_connection_candidate_v1,
    )

    compiled = compile_connector_connection_candidate_v1(_candidate())
    payload_text = str(compiled.to_dict())

    assert compiled.record_type == "connector_connection"
    assert compiled.record_id == "github-sandbox"
    assert compiled.tenant_id == "tenant-1"
    assert compiled.environment == "sandbox"
    assert compiled.content_hash.startswith("sha256:")
    assert compiled.payload["binding_hash"] == compiled.content_hash
    assert compiled.payload["status"] == "ready"
    assert compiled.payload["scope_drift"] is False
    assert "github_token_ref" in payload_text
    assert "do-not-store" not in payload_text
    assert "secret_value" not in payload_text


def test_connection_activation_service_creates_binding_and_is_idempotent(tmp_path: Path):
    from yuvin.kernel.action_packs.connection_activation import (
        ActionPackConnectionActivationService,
        compile_connector_connection_candidate_v1,
    )
    from yuvin.kernel.connector_connections import (
        EncryptedDeveloperSecretProvider,
        SQLiteConnectionBindingStore,
    )

    store = SQLiteConnectionBindingStore(tmp_path / "actions.sqlite3")
    provider = EncryptedDeveloperSecretProvider(tmp_path / "secrets")
    compiled = compile_connector_connection_candidate_v1(_candidate())
    service = ActionPackConnectionActivationService(
        connection_binding_store=store,
        secret_providers={"developer_encrypted": provider},
    )
    ref = compiled.payload["secret_refs"][0]
    provider.put(
        service.secret_ref_from_payload(compiled.payload, ref),
        "lease-only-secret",
    )

    first = service.activate(_candidate(), actor_id="operator:connector-admin")
    second = service.activate(_candidate(), actor_id="operator:connector-admin")
    stored = store.get(tenant_id="tenant-1", connection_id="github-sandbox")

    assert first.binding_hash == compiled.content_hash
    assert second.idempotent is True
    assert stored is not None
    assert stored.binding_hash == compiled.content_hash
