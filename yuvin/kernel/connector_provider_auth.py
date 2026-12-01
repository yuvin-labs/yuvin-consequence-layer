"""Provider-specific short-lived connector credential minting."""
from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from yuvin.kernel.action_proposal_intake_contracts import (
    canonical_json,
    sha256_payload,
)
from yuvin.kernel.connector_transport import (
    HardenedConnectorTransport,
    HardenedHttpRequestV1,
)


GITHUB_APP_JWT_SCHEMA_VERSION = "yuvin.github_app_jwt.v1"
DYNAMIC_PROVIDER_CREDENTIAL_SCHEMA_VERSION = (
    "yuvin.dynamic_provider_credential.v1"
)


def _b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _utc(value: datetime | str) -> datetime:
    if isinstance(value, datetime):
        parsed = value
    else:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _iso(value: datetime | str) -> str:
    return _utc(value).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True, repr=False)
class GitHubAppJwtV1:
    app_id: str
    issued_at: str
    expires_at: str
    value: str = field(repr=False, compare=False)
    schema_version: str = GITHUB_APP_JWT_SCHEMA_VERSION

    def __repr__(self) -> str:
        return (
            "GitHubAppJwtV1("
            f"app_id={self.app_id!r}, issued_at={self.issued_at!r}, "
            f"expires_at={self.expires_at!r}, value=<redacted>)"
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "app_id": self.app_id,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "credential_hash": sha256_payload({"jwt": self.value}),
            "value": "<redacted>",
            "schema_version": self.schema_version,
        }


@dataclass(frozen=True, repr=False)
class DynamicProviderCredentialV1:
    provider: str
    credential_kind: str
    source_identity: Mapping[str, str]
    permissions: Mapping[str, str]
    issued_at: str
    expires_at: str
    value: str = field(repr=False, compare=False)
    schema_version: str = DYNAMIC_PROVIDER_CREDENTIAL_SCHEMA_VERSION

    def __repr__(self) -> str:
        return (
            "DynamicProviderCredentialV1("
            f"provider={self.provider!r}, credential_kind={self.credential_kind!r}, "
            f"expires_at={self.expires_at!r}, value=<redacted>)"
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "credential_kind": self.credential_kind,
            "source_identity": dict(self.source_identity),
            "permissions": dict(self.permissions),
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "credential_hash": sha256_payload({"credential": self.value}),
            "value": "<redacted>",
            "schema_version": self.schema_version,
        }


def mint_github_app_jwt(
    *,
    app_id: str,
    private_key_pem: bytes,
    now: datetime,
) -> GitHubAppJwtV1:
    normalized_app_id = str(app_id or "").strip()
    if not normalized_app_id.isdecimal():
        raise ValueError("connector_provider_auth.github_app_id_invalid")
    if not isinstance(private_key_pem, bytes) or not private_key_pem:
        raise ValueError("connector_provider_auth.private_key_required")
    try:
        private_key = serialization.load_pem_private_key(
            private_key_pem, password=None
        )
    except Exception as exc:
        raise ValueError("connector_provider_auth.private_key_invalid") from exc
    if not isinstance(private_key, rsa.RSAPrivateKey):
        raise ValueError("connector_provider_auth.github_rsa_key_required")
    current = int(_utc(now).timestamp())
    issued = current - 60
    expires = current + 540
    header = _b64(
        canonical_json({"alg": "RS256", "typ": "JWT"}).encode("utf-8")
    )
    payload = _b64(
        canonical_json(
            {"iat": issued, "exp": expires, "iss": normalized_app_id}
        ).encode("utf-8")
    )
    signing_input = f"{header}.{payload}".encode("ascii")
    signature = private_key.sign(
        signing_input,
        padding.PKCS1v15(),
        hashes.SHA256(),
    )
    return GitHubAppJwtV1(
        app_id=normalized_app_id,
        issued_at=_iso(datetime.fromtimestamp(issued, tz=timezone.utc)),
        expires_at=_iso(datetime.fromtimestamp(expires, tz=timezone.utc)),
        value=f"{header}.{payload}.{_b64(signature)}",
    )


class GitHubInstallationTokenMinter:
    def __init__(self, *, transport: HardenedConnectorTransport) -> None:
        self.transport = transport

    def mint(
        self,
        *,
        app_jwt: GitHubAppJwtV1,
        installation_id: str,
        repository_ids: tuple[str, ...],
        permissions: Mapping[str, str],
        now: datetime,
    ) -> DynamicProviderCredentialV1:
        installation = str(installation_id or "").strip()
        if not installation.isdecimal():
            raise ValueError(
                "connector_provider_auth.github_installation_id_invalid"
            )
        normalized_repository_ids: list[int] = []
        for item in repository_ids:
            text = str(item or "").strip()
            if not text.isdecimal():
                raise ValueError(
                    "connector_provider_auth.github_repository_id_invalid"
                )
            normalized_repository_ids.append(int(text))
        if not normalized_repository_ids:
            raise ValueError(
                "connector_provider_auth.github_repository_ids_required"
            )
        if len(normalized_repository_ids) != len(set(normalized_repository_ids)):
            raise ValueError(
                "connector_provider_auth.github_repository_id_duplicate"
            )
        normalized_permissions = {
            str(key): str(value)
            for key, value in sorted(permissions.items())
            if str(key).strip() and str(value).strip()
        }
        if not normalized_permissions:
            raise ValueError(
                "connector_provider_auth.github_permissions_required"
            )
        body = canonical_json(
            {
                "repository_ids": normalized_repository_ids,
                "permissions": normalized_permissions,
            }
        ).encode("utf-8")
        response = self.transport.send(
            HardenedHttpRequestV1(
                method="POST",
                url=(
                    "https://api.github.com/app/installations/"
                    f"{installation}/access_tokens"
                ),
                headers={
                    "Accept": "application/vnd.github+json",
                    "Authorization": f"Bearer {app_jwt.value}",
                    "Content-Type": "application/json",
                    "User-Agent": "yuvin-connector-worker/2",
                    "X-GitHub-Api-Version": "2022-11-28",
                },
                body=body,
            )
        )
        if response.status_code != 201:
            raise ValueError(
                "connector_provider_auth.github_token_mint_rejected"
            )
        try:
            payload = json.loads(response.body.decode("utf-8"))
        except Exception as exc:
            raise ValueError(
                "connector_provider_auth.github_token_response_invalid"
            ) from exc
        if not isinstance(payload, Mapping):
            raise ValueError(
                "connector_provider_auth.github_token_response_invalid"
            )
        token = str(payload.get("token") or "").strip()
        expires_at = str(payload.get("expires_at") or "").strip()
        if not token or not expires_at:
            raise ValueError(
                "connector_provider_auth.github_token_response_incomplete"
            )
        provider_permissions = {
            str(key): str(value)
            for key, value in sorted(
                dict(payload.get("permissions") or {}).items()
            )
        }
        if canonical_json(provider_permissions) != canonical_json(
            normalized_permissions
        ):
            raise ValueError(
                "connector_provider_auth.permission_scope_mismatch"
            )
        if str(payload.get("repository_selection") or "") != "selected":
            raise ValueError(
                "connector_provider_auth.repository_scope_mismatch"
            )
        current = _utc(now)
        expiry = _utc(expires_at)
        if expiry <= current or expiry > current + timedelta(minutes=65):
            raise ValueError(
                "connector_provider_auth.github_token_expiry_invalid"
            )
        return DynamicProviderCredentialV1(
            provider="github",
            credential_kind="github_app_installation_token",
            source_identity={
                "app_id": app_jwt.app_id,
                "installation_id": installation,
                "repository_ids_hash": sha256_payload(
                    {"repository_ids": normalized_repository_ids}
                ),
            },
            permissions=provider_permissions,
            issued_at=_iso(current),
            expires_at=_iso(expiry),
            value=token,
        )


__all__ = [
    "DYNAMIC_PROVIDER_CREDENTIAL_SCHEMA_VERSION",
    "GITHUB_APP_JWT_SCHEMA_VERSION",
    "DynamicProviderCredentialV1",
    "GitHubAppJwtV1",
    "GitHubInstallationTokenMinter",
    "mint_github_app_jwt",
]
