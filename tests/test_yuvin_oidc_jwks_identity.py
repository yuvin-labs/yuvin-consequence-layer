from __future__ import annotations

import base64
import json
import time
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives import hashes
from fastapi.testclient import TestClient


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _jwk_int(value: int) -> str:
    size = max(1, (value.bit_length() + 7) // 8)
    return _b64url(value.to_bytes(size, "big"))


def _keypair(kid: str = "kid-1"):
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = private.public_key().public_numbers()
    jwks = {
        "keys": [
            {
                "kty": "RSA",
                "kid": kid,
                "alg": "RS256",
                "use": "sig",
                "n": _jwk_int(numbers.n),
                "e": _jwk_int(numbers.e),
            }
        ]
    }
    return private, jwks


def _token(private, *, kid: str = "kid-1", alg: str = "RS256", claims: dict[str, Any] | None = None) -> str:
    header = {"typ": "JWT", "alg": alg, "kid": kid}
    payload = {
        "iss": "https://issuer.example",
        "aud": "yuvin-console",
        "sub": "user-123",
        "tenant_id": "tenant-1",
        "groups": ["ops-admin"],
        "exp": int(time.time()) + 300,
        "nbf": int(time.time()) - 30,
        "jti": "session-1",
    }
    payload.update(claims or {})
    signing_input = ".".join(
        [
            _b64url(json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")),
            _b64url(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")),
        ]
    ).encode("ascii")
    if alg == "none":
        return signing_input.decode("ascii") + "."
    signature = private.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return signing_input.decode("ascii") + "." + _b64url(signature)


def _write_jwks(tmp_path: Path, jwks: dict[str, Any]) -> Path:
    path = tmp_path / "jwks.json"
    path.write_text(json.dumps(jwks, sort_keys=True), encoding="utf-8")
    return path


def _oidc_env(jwks_path: Path) -> dict[str, str]:
    return {
        "YUVIN_OIDC_ISSUER": "https://issuer.example",
        "YUVIN_OIDC_AUDIENCE": "yuvin-console",
        "YUVIN_OIDC_JWKS_FILE": str(jwks_path),
        "YUVIN_OIDC_TENANT_CLAIM": "tenant_id",
        "YUVIN_OIDC_PRINCIPAL_CLAIM": "sub",
        "YUVIN_OIDC_ROLE_CLAIM": "groups",
        "YUVIN_OIDC_ROLE_MAP": json.dumps({"ops-admin": ["authority", "operator_command"]}),
        "YUVIN_AUTHORITY_ATTESTATION_SIGNING_KEY": "test-authority-key-material-32-bytes",
        "YUVIN_AUTHORITY_SIGNING_KEY_ID": "test-authority-key",
        "YUVIN_DISPATCH_CAPABILITY_SIGNING_KEY": "test-dispatch-key-material-32-bytes",
        "YUVIN_DISPATCH_CAPABILITY_KEY_ID": "test-dispatch-key",
        "YUVIN_CONNECTOR_QUALIFICATION_ISSUER_KEY": "test-qualification-key-material-32-bytes",
        "YUVIN_CONNECTOR_QUALIFICATION_KEY_ID": "test-qualification-key",
        "YUVIN_GOVERNANCE_CONSTITUTION_SIGNING_KEY": "test-constitution-key-material-32-bytes",
        "YUVIN_GOVERNANCE_CONSTITUTION_KEY_ID": "test-constitution-key",
        "YUVIN_PRODUCT_CONTROL_COMMAND_DESCRIPTOR_SECRET": "test-product-control-key-material-32-bytes",
        "YUVIN_PRODUCT_CONTROL_COMMAND_DESCRIPTOR_KEY_ID": "test-product-control-key",
        "YUVIN_CONSOLE_COMMAND_DESCRIPTOR_SECRET": "test-console-command-key-material-32-bytes",
    }


class _Request:
    def __init__(self, token: str):
        self.headers = {"authorization": f"Bearer {token}"}


def test_oidc_jwks_resolver_validates_signed_bearer_token(tmp_path):
    from yuvin.oidc_identity import OIDCJWKSPrincipalResolver, OIDCJWKSSettings

    private, jwks = _keypair()
    settings = OIDCJWKSSettings.from_env(_oidc_env(_write_jwks(tmp_path, jwks)))

    principal = OIDCJWKSPrincipalResolver(settings).resolve(_Request(_token(private)))

    assert principal is not None
    assert principal.tenant_id == "tenant-1"
    assert principal.principal_id == "oidc:user-123"
    assert principal.roles == ("authority", "operator_command")


@pytest.mark.parametrize(
    ("claims", "alg"),
    [
        ({}, "none"),
        ({"aud": "other-audience"}, "RS256"),
        ({"iss": "https://evil.example"}, "RS256"),
        ({"tenant_id": ""}, "RS256"),
        ({"groups": ["unknown-group"]}, "RS256"),
        ({"exp": int(time.time()) - 60}, "RS256"),
    ],
)
def test_oidc_jwks_resolver_fails_closed_for_invalid_or_unmapped_tokens(tmp_path, claims, alg):
    from yuvin.oidc_identity import OIDCJWKSPrincipalResolver, OIDCJWKSSettings

    private, jwks = _keypair()
    settings = OIDCJWKSSettings.from_env(_oidc_env(_write_jwks(tmp_path, jwks)))

    assert OIDCJWKSPrincipalResolver(settings).resolve(_Request(_token(private, claims=claims, alg=alg))) is None


def test_oidc_jwks_resolver_rejects_revoked_session_jti(tmp_path):
    from yuvin.oidc_identity import OIDCJWKSPrincipalResolver, OIDCJWKSSettings

    private, jwks = _keypair()
    revocations = tmp_path / "revoked.txt"
    revocations.write_text("session-1\n", encoding="utf-8")
    env = {**_oidc_env(_write_jwks(tmp_path, jwks)), "YUVIN_OIDC_REVOKED_JTI_FILE": str(revocations)}
    settings = OIDCJWKSSettings.from_env(env)

    assert OIDCJWKSPrincipalResolver(settings).resolve(_Request(_token(private))) is None


def test_oidc_jwks_resolver_refreshes_cached_keys_during_rotation(tmp_path):
    from yuvin.oidc_identity import OIDCJWKSPrincipalResolver, OIDCJWKSSettings

    first_private, first_jwks = _keypair("kid-1")
    jwks_path = _write_jwks(tmp_path, first_jwks)
    settings = OIDCJWKSSettings.from_env(_oidc_env(jwks_path))
    resolver = OIDCJWKSPrincipalResolver(settings)

    assert resolver.resolve(_Request(_token(first_private, kid="kid-1"))) is not None

    second_private, second_jwks = _keypair("kid-2")
    jwks_path.write_text(json.dumps(second_jwks, sort_keys=True), encoding="utf-8")

    rotated = resolver.resolve(_Request(_token(second_private, kid="kid-2")))
    assert rotated is not None
    assert rotated.principal_id == "oidc:user-123"


def test_oidc_settings_expose_bounded_jwks_refresh_controls(tmp_path):
    from yuvin.oidc_identity import OIDCJWKSSettings

    _private, jwks = _keypair()
    env = {
        **_oidc_env(_write_jwks(tmp_path, jwks)),
        "YUVIN_OIDC_JWKS_CACHE_TTL_SECONDS": "120",
        "YUVIN_OIDC_JWKS_REFRESH_MIN_INTERVAL_SECONDS": "3",
    }

    settings = OIDCJWKSSettings.from_env(env)

    assert settings.jwks_cache_ttl_seconds == 120
    assert settings.jwks_refresh_min_interval_seconds == 3
    diagnostics = settings.diagnostics()
    assert diagnostics["jwks_cache_ttl_seconds"] == 120
    assert diagnostics["jwks_refresh_min_interval_seconds"] == 3


def test_service_container_builds_packaged_oidc_provider_without_trusted_proxy_override(tmp_path, monkeypatch):
    from yuvin.app_settings import YuvinAppSettings
    from yuvin.service_container import YuvinServiceContainer

    _private, jwks = _keypair()
    for key, value in _oidc_env(_write_jwks(tmp_path, jwks)).items():
        monkeypatch.setenv(key, value)

    settings = YuvinAppSettings.resolve(
        {
            "host": "0.0.0.0",
            "auth_mode": "oidc_jwks",
            "state_root": str(tmp_path / "state"),
            "action_db_path": str(tmp_path / "state" / "actions.sqlite3"),
            "console_asset_root": str(tmp_path / "console"),
        },
        environ={**_oidc_env(tmp_path / "jwks.json")},
    )
    container = YuvinServiceContainer.build(settings)

    provider = container.ownership_report()["trusted_principal_provider"]
    assert provider["auth_mode"] == "oidc_jwks"
    assert provider["resolver_configured"] is True
    assert provider["secret_values"] == "<never emitted>"


def test_create_yuvin_app_whoami_uses_oidc_jwks_principal_not_caller_headers(tmp_path, monkeypatch):
    from yuvin.app import create_yuvin_app
    from yuvin.app_settings import YuvinAppSettings

    private, jwks = _keypair()
    env = _oidc_env(_write_jwks(tmp_path, jwks))
    for key, value in env.items():
        monkeypatch.setenv(key, value)

    settings = YuvinAppSettings.resolve(
        {
            "auth_mode": "oidc_jwks",
            "state_root": str(tmp_path / "state"),
            "action_db_path": str(tmp_path / "state" / "actions.sqlite3"),
            "console_asset_root": str(tmp_path / "console"),
        },
        environ={**env},
    )
    client = TestClient(create_yuvin_app(settings))
    response = client.get(
        "/api/v2/whoami",
        headers={
            "authorization": f"Bearer {_token(private)}",
            "x-yuvin-tenant": "attacker",
            "x-yuvin-principal": "attacker",
            "x-yuvin-roles": "authority",
        },
    )

    assert response.status_code == 200, response.text
    data = response.json()["data"]
    assert data["principal"]["tenant_id"] == "tenant-1"
    assert data["principal"]["principal_id"] == "oidc:user-123"
    assert data["principal"]["roles"] == ["authority", "operator_command"]
    assert data["trusted_principal_provider"]["auth_mode"] == "oidc_jwks"
