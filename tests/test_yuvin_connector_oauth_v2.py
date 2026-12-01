from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest


def _coordinator(tmp_path: Path):
    from yuvin.kernel.connector_connections import (
        EncryptedDeveloperSecretProvider,
    )
    from yuvin.kernel.connector_oauth_v2 import (
        OAuthPkceCoordinator,
        SQLiteOAuthTransactionStore,
    )

    provider = EncryptedDeveloperSecretProvider(tmp_path / "secrets")
    return (
        OAuthPkceCoordinator(
            transaction_store=SQLiteOAuthTransactionStore(tmp_path / "oauth.sqlite3"),
            secret_provider=provider,
            state_ttl_seconds=600,
        ),
        provider,
    )


def test_pkce_start_persists_only_hashes_and_encrypted_verifier(tmp_path: Path):
    coordinator, _provider = _coordinator(tmp_path)
    now = datetime(2026, 7, 26, 6, 0, tzinfo=timezone.utc)
    started = coordinator.start(
        tenant_id="tenant-a",
        connection_id="conn-github-a",
        connector_id="github",
        authorization_endpoint="https://github.com/login/oauth/authorize",
        token_endpoint="https://github.com/login/oauth/access_token",
        redirect_uri="https://yuvin.example/api/v1/connectors/oauth/callback",
        client_id="public-client-id",
        scopes=("repo",),
        resource_selectors=("repo-id-1",),
        now=now,
    )
    query = parse_qs(urlsplit(started.authorization_url).query)
    assert query["code_challenge_method"] == ["S256"]
    assert query["state"] == [started.state]
    assert "code_verifier" not in query
    assert "code_challenge" in query
    public = started.to_dict()
    assert "code_verifier" not in str(public)
    assert public["state"] == "<browser-bound>"

    database_bytes = (tmp_path / "oauth.sqlite3").read_bytes()
    assert started.state.encode() not in database_bytes
    assert b"public-client-id" not in database_bytes
    secret_bytes = b"".join(
        path.read_bytes()
        for path in (tmp_path / "secrets").rglob("*")
        if path.is_file()
    )
    assert started.code_verifier.encode() not in secret_bytes


def test_pkce_callback_is_exact_one_time_and_stores_only_token_refs(tmp_path: Path):
    coordinator, provider = _coordinator(tmp_path)
    now = datetime(2026, 7, 26, 6, 0, tzinfo=timezone.utc)
    started = coordinator.start(
        tenant_id="tenant-a",
        connection_id="conn-github-a",
        connector_id="github",
        authorization_endpoint="https://github.com/login/oauth/authorize",
        token_endpoint="https://github.com/login/oauth/access_token",
        redirect_uri="https://yuvin.example/api/v1/connectors/oauth/callback",
        client_id="public-client-id",
        scopes=("repo",),
        resource_selectors=("repo-id-1",),
        now=now,
    )
    calls = []

    def exchange(request):
        calls.append(request)
        assert request.code_verifier == started.code_verifier
        return {
            "access_token": "access-token-never-serialize",
            "refresh_token": "refresh-token-never-serialize",
            "expires_in": 3600,
            "scope": "repo",
            "token_type": "bearer",
        }

    result = coordinator.complete(
        tenant_id="tenant-a",
        connection_id="conn-github-a",
        connector_id="github",
        state=started.state,
        code="single-use-code",
        redirect_uri="https://yuvin.example/api/v1/connectors/oauth/callback",
        token_exchanger=exchange,
        now=now + timedelta(seconds=10),
    )
    assert result.status == "completed"
    assert result.granted_scopes == ("repo",)
    assert "access-token-never-serialize" not in str(result.to_dict())
    assert "refresh-token-never-serialize" not in repr(result)
    assert provider.resolve(result.access_token_ref) == "access-token-never-serialize"
    assert provider.resolve(result.refresh_token_ref) == "refresh-token-never-serialize"
    assert len(calls) == 1

    with pytest.raises(ValueError, match="already_consumed"):
        coordinator.complete(
            tenant_id="tenant-a",
            connection_id="conn-github-a",
            connector_id="github",
            state=started.state,
            code="single-use-code",
            redirect_uri="https://yuvin.example/api/v1/connectors/oauth/callback",
            token_exchanger=exchange,
            now=now + timedelta(seconds=11),
        )
    assert len(calls) == 1

    persisted = (tmp_path / "oauth.sqlite3").read_bytes()
    assert b"access-token-never-serialize" not in persisted
    assert b"refresh-token-never-serialize" not in persisted
    assert b"single-use-code" not in persisted


@pytest.mark.parametrize(
    ("tenant_id", "redirect_uri", "advance", "reason"),
    [
        (
            "tenant-other",
            "https://yuvin.example/api/v1/connectors/oauth/callback",
            10,
            "binding_mismatch",
        ),
        (
            "tenant-a",
            "https://attacker.example/callback",
            10,
            "binding_mismatch",
        ),
        (
            "tenant-a",
            "https://yuvin.example/api/v1/connectors/oauth/callback",
            601,
            "expired",
        ),
    ],
)
def test_pkce_callback_mismatch_or_expiry_never_calls_token_endpoint(
    tmp_path: Path, tenant_id, redirect_uri, advance, reason
):
    coordinator, _provider = _coordinator(tmp_path)
    now = datetime(2026, 7, 26, 6, 0, tzinfo=timezone.utc)
    started = coordinator.start(
        tenant_id="tenant-a",
        connection_id="conn-github-a",
        connector_id="github",
        authorization_endpoint="https://github.com/login/oauth/authorize",
        token_endpoint="https://github.com/login/oauth/access_token",
        redirect_uri="https://yuvin.example/api/v1/connectors/oauth/callback",
        client_id="public-client-id",
        scopes=("repo",),
        resource_selectors=("repo-id-1",),
        now=now,
    )
    calls = []
    with pytest.raises(ValueError, match=reason):
        coordinator.complete(
            tenant_id=tenant_id,
            connection_id="conn-github-a",
            connector_id="github",
            state=started.state,
            code="code",
            redirect_uri=redirect_uri,
            token_exchanger=lambda request: calls.append(request),
            now=now + timedelta(seconds=advance),
        )
    assert calls == []


def test_unknown_token_exchange_outcome_is_quarantined_not_retried(tmp_path: Path):
    coordinator, _provider = _coordinator(tmp_path)
    now = datetime(2026, 7, 26, 6, 0, tzinfo=timezone.utc)
    started = coordinator.start(
        tenant_id="tenant-a",
        connection_id="conn-1",
        connector_id="github",
        authorization_endpoint="https://github.com/login/oauth/authorize",
        token_endpoint="https://github.com/login/oauth/access_token",
        redirect_uri="https://yuvin.example/callback",
        client_id="client",
        scopes=("repo",),
        resource_selectors=("repo-id-1",),
        now=now,
    )
    calls = []

    def ambiguous(_request):
        calls.append(1)
        raise TimeoutError("timeout after token endpoint dispatch")

    with pytest.raises(TimeoutError):
        coordinator.complete(
            tenant_id="tenant-a",
            connection_id="conn-1",
            connector_id="github",
            state=started.state,
            code="code",
            redirect_uri="https://yuvin.example/callback",
            token_exchanger=ambiguous,
            now=now + timedelta(seconds=1),
        )
    with pytest.raises(ValueError, match="exchange_unknown"):
        coordinator.complete(
            tenant_id="tenant-a",
            connection_id="conn-1",
            connector_id="github",
            state=started.state,
            code="code",
            redirect_uri="https://yuvin.example/callback",
            token_exchanger=ambiguous,
            now=now + timedelta(seconds=2),
        )
    assert calls == [1]
