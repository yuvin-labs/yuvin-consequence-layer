from __future__ import annotations

import base64
import json
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def _decode(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def test_github_app_jwt_is_short_lived_signed_and_redacted():
    from yuvin.kernel.connector_provider_auth import mint_github_app_jwt

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    now = datetime(2026, 7, 26, 7, 0, tzinfo=timezone.utc)
    credential = mint_github_app_jwt(app_id="123456", private_key_pem=pem, now=now)
    header_s, payload_s, signature_s = credential.value.split(".")
    payload = json.loads(_decode(payload_s))
    assert payload["iss"] == "123456"
    assert payload["exp"] - payload["iat"] <= 600
    private_key.public_key().verify(
        _decode(signature_s),
        f"{header_s}.{payload_s}".encode("ascii"),
        padding.PKCS1v15(),
        hashes.SHA256(),
    )
    assert credential.value not in repr(credential)
    assert credential.value not in str(credential.to_dict())


def test_github_installation_token_minter_uses_exact_endpoint_and_redacts_token():
    from yuvin.kernel.connector_provider_auth import (
        GitHubInstallationTokenMinter,
        mint_github_app_jwt,
    )
    from yuvin.kernel.connector_transport import (
        ConnectorNetworkPolicyV1,
        HardenedConnectorTransport,
        RawHttpResponseV1,
    )

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    now = datetime(2026, 7, 26, 7, 0, tzinfo=timezone.utc)
    app_jwt = mint_github_app_jwt(app_id="123456", private_key_pem=pem, now=now)
    calls = []

    def sender(request, address):
        calls.append((request, address))
        return RawHttpResponseV1(
            status_code=201,
            headers={},
            body=json.dumps(
                {
                    "token": "installation-token-never-serialize",
                    "expires_at": "2026-07-26T08:00:00Z",
                    "permissions": {"issues": "write", "metadata": "read"},
                    "repository_selection": "selected",
                }
            ).encode(),
        )

    transport = HardenedConnectorTransport(
        policy=ConnectorNetworkPolicyV1(
            policy_id="github.network.default",
            allowed_hosts=("api.github.com",),
        ),
        resolver=lambda host, port: ("140.82.112.6",),
        sender=sender,
    )
    credential = GitHubInstallationTokenMinter(transport=transport).mint(
        app_jwt=app_jwt,
        installation_id="987654",
        repository_ids=("111",),
        permissions={"issues": "write", "metadata": "read"},
        now=now,
    )
    assert len(calls) == 1
    request = calls[0][0]
    assert request.url == "https://api.github.com/app/installations/987654/access_tokens"
    assert request.method == "POST"
    assert request.headers["Authorization"].startswith("Bearer ")
    assert json.loads(request.body)["repository_ids"] == [111]
    assert credential.value == "installation-token-never-serialize"
    assert credential.value not in repr(credential)
    assert credential.value not in str(credential.to_dict())
    assert credential.permissions == {"issues": "write", "metadata": "read"}


def test_installation_token_minter_rejects_scope_expansion():
    from yuvin.kernel.connector_provider_auth import (
        GitHubInstallationTokenMinter,
        mint_github_app_jwt,
    )
    from yuvin.kernel.connector_transport import (
        ConnectorNetworkPolicyV1,
        HardenedConnectorTransport,
        RawHttpResponseV1,
    )

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    now = datetime(2026, 7, 26, 7, 0, tzinfo=timezone.utc)
    calls = []
    transport = HardenedConnectorTransport(
        policy=ConnectorNetworkPolicyV1(
            policy_id="github.network.default",
            allowed_hosts=("api.github.com",),
        ),
        resolver=lambda host, port: ("140.82.112.6",),
        sender=lambda request, address: calls.append(request)
        or RawHttpResponseV1(
            status_code=201,
            headers={},
            body=json.dumps(
                {
                    "token": "token",
                    "expires_at": "2026-07-26T08:00:00Z",
                    "permissions": {
                        "issues": "write",
                        "metadata": "read",
                        "administration": "write"
                    },
                    "repository_selection": "all"
                }
            ).encode(),
        ),
    )
    minter = GitHubInstallationTokenMinter(transport=transport)
    credential = mint_github_app_jwt(
        app_id="123456", private_key_pem=pem, now=now
    )
    import pytest

    with pytest.raises(ValueError, match="permission_scope_mismatch"):
        minter.mint(
            app_jwt=credential,
            installation_id="987654",
            repository_ids=("111",),
            permissions={"issues": "write", "metadata": "read"},
            now=now,
        )
    assert len(calls) == 1
