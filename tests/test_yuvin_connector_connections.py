from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest


def _binding(*, status: str = "ready", scope_drift: bool = False):
    from yuvin.kernel.connector_connections import (
        ConnectionBindingV1,
        ConnectorSecretRefV1,
    )

    return ConnectionBindingV1.create(
        tenant_id="tenant-a",
        connection_id="conn-github-a",
        connector_id="github",
        connector_release_id="github@2026-07",
        auth_scheme_id="github_app_installation",
        secret_refs=(
            ConnectorSecretRefV1(
                tenant_id="tenant-a",
                connection_id="conn-github-a",
                provider="developer_encrypted",
                name="github_token_ref",
                version="v1",
            ),
        ),
        discovered_identity={
            "installation_id": "install-1",
            "account_login": "acme",
        },
        granted_scopes=("issues:write", "metadata:read"),
        required_scopes=("issues:write", "metadata:read"),
        allowed_resources=("repo-id-1",),
        status=status,
        scope_drift=scope_drift,
        created_at="2026-07-26T00:00:00Z",
        expires_at="2027-07-26T00:00:00Z",
    )


def test_connection_binding_store_is_durable_versioned_and_tenant_isolated(tmp_path: Path):
    from yuvin.kernel.connector_connections import (
        SQLiteConnectionBindingStore,
    )

    db = tmp_path / "connections.sqlite3"
    store = SQLiteConnectionBindingStore(db)
    created = store.create(_binding())
    assert created.state_version == 1
    assert store.get(tenant_id="tenant-a", connection_id="conn-github-a") == created
    assert store.get(tenant_id="tenant-b", connection_id="conn-github-a") is None

    revoked = store.set_status(
        tenant_id="tenant-a",
        connection_id="conn-github-a",
        expected_state_version=1,
        status="revoked",
        reason_code="operator_revoked",
        observed_at="2026-07-26T01:00:00Z",
    )
    assert revoked.state_version == 2
    assert revoked.status == "revoked"
    with pytest.raises(ValueError, match="state_version"):
        store.set_status(
            tenant_id="tenant-a",
            connection_id="conn-github-a",
            expected_state_version=1,
            status="ready",
            reason_code="stale",
            observed_at="2026-07-26T02:00:00Z",
        )


def test_connection_scope_expansion_is_versioned_and_fail_closed(tmp_path: Path):
    from yuvin.kernel.connector_connections import (
        SQLiteConnectionBindingStore,
    )

    store = SQLiteConnectionBindingStore(tmp_path / "connections.sqlite3")
    store.create(_binding())
    expanded = store.update_scope_contract(
        tenant_id="tenant-a",
        connection_id="conn-github-a",
        expected_state_version=1,
        required_scopes=(
            "actions:write",
            "administration:write",
            "contents:write",
            "deployments:write",
            "issues:write",
            "metadata:read",
            "pull_requests:write",
            "secrets:write",
            "workflows:write",
        ),
        granted_scopes=(
            "actions:write",
            "administration:write",
            "contents:write",
            "deployments:write",
            "issues:write",
            "metadata:read",
            "pull_requests:write",
            "secrets:write",
            "workflows:write",
        ),
        reason_code="operator_accepted_github_app_permission_expansion",
        observed_at="2026-07-26T02:00:00Z",
    )

    assert expanded.state_version == 2
    assert expanded.scope_drift is False
    assert expanded.status == "ready"
    with pytest.raises(ValueError, match="state_version"):
        store.update_scope_contract(
            tenant_id="tenant-a",
            connection_id="conn-github-a",
            expected_state_version=1,
            required_scopes=("metadata:read",),
            granted_scopes=("metadata:read",),
            reason_code="stale",
            observed_at="2026-07-26T03:00:00Z",
        )


def test_encrypted_developer_provider_never_writes_plaintext(tmp_path: Path):
    from yuvin.kernel.connector_connections import (
        ConnectorSecretRefV1,
        EncryptedDeveloperSecretProvider,
    )

    provider = EncryptedDeveloperSecretProvider(tmp_path / "secrets")
    ref = ConnectorSecretRefV1(
        tenant_id="tenant-a",
        connection_id="conn-1",
        provider="developer_encrypted",
        name="token_ref",
        version="v1",
    )
    raw = "unit-test-secret-value-never-persist-plain"
    provider.put(ref, raw)
    assert provider.resolve(ref) == raw
    persisted = b"".join(path.read_bytes() for path in (tmp_path / "secrets").rglob("*") if path.is_file())
    assert raw.encode() not in persisted
    assert raw not in repr(ref)
    assert "value" not in ref.to_dict()


def test_encrypted_developer_provider_preserves_exact_multiline_secret(
    tmp_path: Path,
):
    from yuvin.kernel.connector_connections import (
        ConnectorSecretRefV1,
        EncryptedDeveloperSecretProvider,
    )

    provider = EncryptedDeveloperSecretProvider(tmp_path / "secrets")
    ref = ConnectorSecretRefV1(
        tenant_id="tenant-a",
        connection_id="conn-github-app",
        provider="developer_encrypted",
        name="github_app_private_key_ref",
        version="v1",
    )
    raw = (
        "-----BEGIN PRIVATE KEY-----\r\n"
        "test-multiline-material\r\n"
        "-----END PRIVATE KEY-----\r\n"
    )

    provider.put(ref, raw)

    assert provider.resolve(ref) == raw


def test_encrypted_developer_provider_cannot_escape_root_with_tenant_ids(
    tmp_path: Path,
):
    from yuvin.kernel.connector_connections import (
        ConnectorSecretRefV1,
        EncryptedDeveloperSecretProvider,
    )

    root = tmp_path / "secrets"
    provider = EncryptedDeveloperSecretProvider(root)
    ref = ConnectorSecretRefV1(
        tenant_id="../../outside",
        connection_id="conn-1",
        provider="developer_encrypted",
        name="token_ref",
        version="v1",
    )
    provider.put(ref, "contained")
    files = [path.resolve() for path in root.rglob("*") if path.is_file()]
    assert len(files) == 1
    assert files[0].is_relative_to(root.resolve())
    assert provider.resolve(ref) == "contained"


def test_broker_issues_short_lived_exactly_bound_redacted_lease(tmp_path: Path):
    from yuvin.kernel.connector_connections import (
        ConnectorCredentialBroker,
        EncryptedDeveloperSecretProvider,
        SQLiteConnectionBindingStore,
    )

    binding_store = SQLiteConnectionBindingStore(tmp_path / "bindings.sqlite3")
    binding = binding_store.create(_binding())
    secret_provider = EncryptedDeveloperSecretProvider(tmp_path / "secrets")
    secret_provider.put(binding.secret_refs[0], "lease-only-value")
    broker = ConnectorCredentialBroker(
        binding_store=binding_store,
        secret_providers={"developer_encrypted": secret_provider},
        max_lease_seconds=300,
    )
    now = datetime(2026, 7, 26, 3, 0, tzinfo=timezone.utc)
    lease = broker.issue_lease(
        tenant_id="tenant-a",
        connection_id="conn-github-a",
        connector_id="github",
        connector_release_id="github@2026-07",
        deployment_id="deploy-1",
        worker_id="worker-1",
        action_id="action-1",
        attempt_id="attempt-1",
        required_secret_names=("github_token_ref",),
        required_scopes=("issues:write",),
        target_resource="repo-id-1",
        ttl_seconds=120,
        now=now,
    )
    public = lease.to_dict()
    assert public["worker_id"] == "worker-1"
    assert public["action_id"] == "action-1"
    assert public["secret_names"] == ["github_token_ref"]
    assert "lease-only-value" not in repr(lease)
    assert "lease-only-value" not in str(public)
    assert lease.resolve_for_worker(
        worker_id="worker-1",
        action_id="action-1",
        attempt_id="attempt-1",
        now=now + timedelta(seconds=1),
    ) == {"github_token_ref": "lease-only-value"}
    with pytest.raises(ValueError, match="binding"):
        lease.resolve_for_worker(
            worker_id="worker-other",
            action_id="action-1",
            attempt_id="attempt-1",
            now=now,
        )
    with pytest.raises(ValueError, match="expired"):
        lease.resolve_for_worker(
            worker_id="worker-1",
            action_id="action-1",
            attempt_id="attempt-1",
            now=now + timedelta(seconds=121),
        )


@pytest.mark.parametrize(
    ("binding", "reason"),
    [
        (_binding(status="revoked"), "not_ready"),
        (_binding(scope_drift=True), "scope_drift"),
    ],
)
def test_broker_fails_closed_for_revocation_and_scope_drift(
    tmp_path: Path, binding, reason: str
):
    from yuvin.kernel.connector_connections import (
        ConnectorCredentialBroker,
        EncryptedDeveloperSecretProvider,
        SQLiteConnectionBindingStore,
    )

    store = SQLiteConnectionBindingStore(tmp_path / f"{reason}.sqlite3")
    stored = store.create(binding)
    provider = EncryptedDeveloperSecretProvider(tmp_path / f"{reason}-secrets")
    provider.put(stored.secret_refs[0], "unused-secret")
    broker = ConnectorCredentialBroker(
        binding_store=store,
        secret_providers={"developer_encrypted": provider},
    )
    with pytest.raises(ValueError, match=reason):
        broker.issue_lease(
            tenant_id="tenant-a",
            connection_id="conn-github-a",
            connector_id="github",
            connector_release_id="github@2026-07",
            deployment_id="deploy-1",
            worker_id="worker-1",
            action_id="action-1",
            attempt_id="attempt-1",
            required_secret_names=("github_token_ref",),
            required_scopes=("issues:write",),
            target_resource="repo-id-1",
            ttl_seconds=60,
            now=datetime(2026, 7, 26, tzinfo=timezone.utc),
        )
