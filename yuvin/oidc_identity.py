"""Packaged OIDC/JWKS trusted-principal resolver for Yuvin.

This module validates bearer JWTs directly against a configured JWKS source.
It is a production identity adapter, not an authorization shortcut: routes
still require the canonical command service to validate tenant, role, state,
state version, descriptor, and idempotency before any command can mutate state.
"""
from __future__ import annotations

import base64
import json
import os
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from yuvin.kernel.action_command_contracts import TrustedActionPrincipal
from yuvin.kernel.action_read_models import canonical_payload_hash


OIDC_JWKS_AUTH_MODE = "oidc_jwks"
OIDC_SETTINGS_SCHEMA_VERSION = "yuvin.oidc_jwks_settings.v1"


@dataclass(frozen=True)
class OIDCJWKSSettings:
    issuer: str
    audiences: tuple[str, ...]
    jwks_file: Path | None = None
    jwks_url: str = ""
    provider_id: str = "oidc_jwks"
    tenant_claim: str = "tenant_id"
    principal_claim: str = "sub"
    role_claim: str = "roles"
    display_name_claim: str = "name"
    role_map: dict[str, tuple[str, ...]] = field(default_factory=dict)
    leeway_seconds: int = 60
    jwks_cache_ttl_seconds: int = 300
    jwks_refresh_min_interval_seconds: int = 5
    revoked_jti_file: Path | None = None
    schema_version: str = OIDC_SETTINGS_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "issuer", _text(self.issuer).rstrip("/"))
        object.__setattr__(self, "audiences", tuple(_text(item) for item in self.audiences if _text(item)))
        object.__setattr__(self, "jwks_url", _text(self.jwks_url))
        object.__setattr__(self, "provider_id", _text(self.provider_id) or "oidc_jwks")
        object.__setattr__(self, "tenant_claim", _text(self.tenant_claim) or "tenant_id")
        object.__setattr__(self, "principal_claim", _text(self.principal_claim) or "sub")
        object.__setattr__(self, "role_claim", _text(self.role_claim) or "roles")
        object.__setattr__(self, "display_name_claim", _text(self.display_name_claim) or "name")
        object.__setattr__(self, "leeway_seconds", max(0, int(self.leeway_seconds)))
        object.__setattr__(
            self,
            "jwks_cache_ttl_seconds",
            max(1, int(self.jwks_cache_ttl_seconds)),
        )
        object.__setattr__(
            self,
            "jwks_refresh_min_interval_seconds",
            max(0, int(self.jwks_refresh_min_interval_seconds)),
        )
        if self.jwks_file is not None:
            object.__setattr__(self, "jwks_file", Path(self.jwks_file).expanduser())
        if self.revoked_jti_file is not None:
            object.__setattr__(self, "revoked_jti_file", Path(self.revoked_jti_file).expanduser())
        normalized_map: dict[str, tuple[str, ...]] = {}
        for source, roles in dict(self.role_map or {}).items():
            key = _text(source)
            mapped = tuple(_text(role) for role in roles if _text(role))
            if key and mapped:
                normalized_map[key] = mapped
        object.__setattr__(self, "role_map", normalized_map)
        if not self.issuer:
            raise ValueError("OIDC issuer is required")
        if not self.audiences:
            raise ValueError("OIDC audience is required")
        if self.jwks_file is None and not self.jwks_url:
            raise ValueError("OIDC JWKS file or URL is required")
        if self.jwks_url and not self.jwks_url.startswith("https://"):
            raise ValueError("OIDC JWKS URL must use https")

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "OIDCJWKSSettings":
        source = os.environ if env is None else env
        jwks_file = _text(source.get("YUVIN_OIDC_JWKS_FILE"))
        revoked_file = _text(source.get("YUVIN_OIDC_REVOKED_JTI_FILE"))
        return cls(
            issuer=_text(source.get("YUVIN_OIDC_ISSUER")),
            audiences=tuple(_csv(source.get("YUVIN_OIDC_AUDIENCE"))),
            jwks_file=Path(jwks_file) if jwks_file else None,
            jwks_url=_text(source.get("YUVIN_OIDC_JWKS_URL")),
            provider_id=_text(source.get("YUVIN_OIDC_PROVIDER_ID")) or "oidc_jwks",
            tenant_claim=_text(source.get("YUVIN_OIDC_TENANT_CLAIM")) or "tenant_id",
            principal_claim=_text(source.get("YUVIN_OIDC_PRINCIPAL_CLAIM")) or "sub",
            role_claim=_text(source.get("YUVIN_OIDC_ROLE_CLAIM")) or "roles",
            display_name_claim=_text(source.get("YUVIN_OIDC_DISPLAY_NAME_CLAIM")) or "name",
            role_map=_parse_role_map(source.get("YUVIN_OIDC_ROLE_MAP")),
            leeway_seconds=int(_text(source.get("YUVIN_OIDC_LEEWAY_SECONDS")) or "60"),
            jwks_cache_ttl_seconds=int(
                _text(source.get("YUVIN_OIDC_JWKS_CACHE_TTL_SECONDS")) or "300"
            ),
            jwks_refresh_min_interval_seconds=int(
                _text(
                    source.get("YUVIN_OIDC_JWKS_REFRESH_MIN_INTERVAL_SECONDS")
                )
                or "5"
            ),
            revoked_jti_file=Path(revoked_file) if revoked_file else None,
        )

    def diagnostics(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "auth_mode": OIDC_JWKS_AUTH_MODE,
            "provider_id": self.provider_id,
            "issuer_configured": bool(self.issuer),
            "audience_count": len(self.audiences),
            "jwks_file_configured": self.jwks_file is not None,
            "jwks_url_configured": bool(self.jwks_url),
            "jwks_cache_ttl_seconds": self.jwks_cache_ttl_seconds,
            "jwks_refresh_min_interval_seconds": (
                self.jwks_refresh_min_interval_seconds
            ),
            "role_mapping_configured": bool(self.role_map),
            "revocation_file_configured": self.revoked_jti_file is not None,
            "secret_values": "<never emitted>",
        }


class OIDCJWKSPrincipalResolver:
    def __init__(self, settings: OIDCJWKSSettings):
        self.settings = settings
        self._jwks_cache: dict[str, Any] | None = None
        self._jwks_cache_loaded_at = 0.0
        self._last_unknown_kid_refresh_at = 0.0
        self._jwks_cache_lock = threading.Lock()

    def resolve(self, request: Any) -> TrustedActionPrincipal | None:
        token = _bearer_token(getattr(request, "headers", {}) or {})
        if not token:
            return None
        try:
            claims = self._verified_claims(token)
            return self._principal_from_claims(claims)
        except Exception:
            return None

    def _verified_claims(self, token: str) -> dict[str, Any]:
        parts = token.split(".")
        if len(parts) != 3 or not all(part != "" for part in parts[:2]):
            raise ValueError("malformed_jwt")
        header = _json_b64(parts[0])
        payload = _json_b64(parts[1])
        if str(header.get("alg") or "") != "RS256":
            raise ValueError("unsupported_jwt_alg")
        kid = _text(header.get("kid"))
        if not kid:
            raise ValueError("jwt_kid_required")
        jwk = self._jwk_for_kid(kid)
        signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
        signature = _b64url_decode(parts[2])
        try:
            _rsa_public_key(jwk).verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
        except InvalidSignature as exc:
            raise ValueError("jwt_signature_invalid") from exc
        self._validate_claims(payload)
        return payload

    def _jwk_for_kid(self, kid: str) -> dict[str, Any]:
        cached_before_lookup = self._jwks_cache is not None
        jwks = self._load_jwks()
        matches = [item for item in list(jwks.get("keys") or []) if _text(item.get("kid")) == kid]
        if len(matches) != 1 and cached_before_lookup:
            now = time.monotonic()
            if (
                now - self._last_unknown_kid_refresh_at
                >= self.settings.jwks_refresh_min_interval_seconds
            ):
                self._last_unknown_kid_refresh_at = now
                jwks = self._load_jwks(force_refresh=True)
                matches = [
                    item
                    for item in list(jwks.get("keys") or [])
                    if _text(item.get("kid")) == kid
                ]
        if len(matches) != 1:
            raise ValueError("jwks_kid_missing_or_ambiguous")
        jwk = dict(matches[0])
        if jwk.get("kty") != "RSA":
            raise ValueError("jwks_key_type_unsupported")
        if _text(jwk.get("alg")) not in {"", "RS256"}:
            raise ValueError("jwks_key_algorithm_unsupported")
        if _text(jwk.get("use")) not in {"", "sig"}:
            raise ValueError("jwks_key_use_unsupported")
        return jwk

    def _load_jwks(self, *, force_refresh: bool = False) -> dict[str, Any]:
        with self._jwks_cache_lock:
            now = time.monotonic()
            if (
                self._jwks_cache is not None
                and not force_refresh
                and now - self._jwks_cache_loaded_at
                < self.settings.jwks_cache_ttl_seconds
            ):
                return self._jwks_cache
            if self.settings.jwks_file is not None:
                payload = json.loads(
                    self.settings.jwks_file.read_text(encoding="utf-8")
                )
            else:
                response = requests.get(self.settings.jwks_url, timeout=5)
                response.raise_for_status()
                payload = response.json()
            if not isinstance(payload, dict) or not isinstance(payload.get("keys"), list):
                raise ValueError("jwks_keys_required")
            self._jwks_cache = payload
            self._jwks_cache_loaded_at = now
            return payload

    def _validate_claims(self, payload: dict[str, Any]) -> None:
        if _text(payload.get("iss")).rstrip("/") != self.settings.issuer:
            raise ValueError("issuer_mismatch")
        audiences = payload.get("aud")
        if isinstance(audiences, str):
            audience_values = {audiences}
        elif isinstance(audiences, list):
            audience_values = {_text(item) for item in audiences if _text(item)}
        else:
            audience_values = set()
        if not audience_values.intersection(self.settings.audiences):
            raise ValueError("audience_mismatch")
        now = int(time.time())
        leeway = self.settings.leeway_seconds
        exp = int(payload.get("exp") or 0)
        if exp <= now - leeway:
            raise ValueError("token_expired")
        nbf = payload.get("nbf")
        if nbf is not None and int(nbf) > now + leeway:
            raise ValueError("token_not_yet_valid")
        iat = payload.get("iat")
        if iat is not None and int(iat) > now + leeway:
            raise ValueError("token_issued_in_future")
        jti = _text(payload.get("jti"))
        if jti and jti in _revoked_jtis(self.settings.revoked_jti_file):
            raise ValueError("token_revoked")

    def _principal_from_claims(self, claims: dict[str, Any]) -> TrustedActionPrincipal:
        tenant_id = _text(claims.get(self.settings.tenant_claim))
        subject = _text(claims.get(self.settings.principal_claim))
        roles = self._mapped_roles(claims.get(self.settings.role_claim))
        if not tenant_id:
            raise ValueError("tenant_claim_required")
        if not subject:
            raise ValueError("principal_claim_required")
        if not roles:
            raise ValueError("role_claim_required")
        return TrustedActionPrincipal(
            tenant_id=tenant_id,
            principal_id=f"oidc:{subject}",
            roles=roles,
            display_name=_text(claims.get(self.settings.display_name_claim)),
            identity_provider_id=self.settings.provider_id,
            identity_session_hash=canonical_payload_hash(
                {
                    "issuer": self.settings.issuer,
                    "subject": subject,
                    "session": _text(claims.get("sid") or claims.get("jti")),
                }
            ),
            identity_jti_hash=canonical_payload_hash(
                {
                    "issuer": self.settings.issuer,
                    "jti": _text(claims.get("jti")),
                }
            ),
            acr=_text(claims.get("acr")) or "oidc",
            amr=tuple(_claim_values(claims.get("amr"))) or ("oidc",),
            auth_time=_claim_time(claims.get("auth_time") or claims.get("iat")),
            trust_source="verified_oidc_jwks",
        )

    def _mapped_roles(self, raw: Any) -> tuple[str, ...]:
        values = list(_claim_values(raw))
        roles: list[str] = []
        if self.settings.role_map:
            for value in values:
                roles.extend(self.settings.role_map.get(value, ()))
        else:
            roles.extend(values)
        deduped: list[str] = []
        seen = set()
        for role in roles:
            cleaned = _text(role)
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                deduped.append(cleaned)
        return tuple(deduped)


def build_oidc_jwks_principal_provider_from_env(env: Mapping[str, str] | None = None) -> Any:
    from yuvin.service_container import TrustedPrincipalProvider

    settings = OIDCJWKSSettings.from_env(env)
    resolver = OIDCJWKSPrincipalResolver(settings)
    return TrustedPrincipalProvider(
        auth_mode=OIDC_JWKS_AUTH_MODE,
        provider_id=settings.provider_id,
        ready=True,
        principal_resolver=resolver.resolve,
    )


def _text(value: Any) -> str:
    return str(value or "").strip()


def _claim_time(value: Any) -> str:
    timestamp = int(value or 0)
    if timestamp <= 0:
        return ""
    return datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat().replace("+00:00", "Z")


def _csv(value: Any) -> tuple[str, ...]:
    return tuple(part.strip() for part in _text(value).replace(";", ",").split(",") if part.strip())


def _parse_role_map(value: Any) -> dict[str, tuple[str, ...]]:
    text = _text(value)
    if not text:
        return {}
    raw = json.loads(text)
    if not isinstance(raw, dict):
        raise ValueError("OIDC role map must be a JSON object")
    result: dict[str, tuple[str, ...]] = {}
    for key, roles in raw.items():
        if isinstance(roles, str):
            mapped = _csv(roles)
        elif isinstance(roles, list):
            mapped = tuple(_text(item) for item in roles if _text(item))
        else:
            mapped = ()
        if _text(key) and mapped:
            result[_text(key)] = mapped
    return result


def _bearer_token(headers: Any) -> str:
    getter = getattr(headers, "get", None)
    if not callable(getter):
        return ""
    header = _text(getter("authorization") or getter("Authorization"))
    if not header.lower().startswith("bearer "):
        return ""
    return header[7:].strip()


def _json_b64(value: str) -> dict[str, Any]:
    decoded = _b64url_decode(value)
    payload = json.loads(decoded.decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("jwt_json_object_required")
    return payload


def _b64url_decode(value: str) -> bytes:
    padding_length = (-len(value)) % 4
    return base64.urlsafe_b64decode((value + ("=" * padding_length)).encode("ascii"))


def _rsa_public_key(jwk: dict[str, Any]) -> Any:
    n = int.from_bytes(_b64url_decode(_text(jwk.get("n"))), "big")
    e = int.from_bytes(_b64url_decode(_text(jwk.get("e"))), "big")
    return rsa.RSAPublicNumbers(e=e, n=n).public_key()


def _claim_values(raw: Any) -> tuple[str, ...]:
    if isinstance(raw, str):
        return _csv(raw)
    if isinstance(raw, list):
        return tuple(_text(item) for item in raw if _text(item))
    return ()


def _revoked_jtis(path: Path | None) -> set[str]:
    if path is None or not path.exists():
        return set()
    text = path.read_text(encoding="utf-8").strip()
    if not text:
        return set()
    if text.startswith("["):
        raw = json.loads(text)
        if isinstance(raw, list):
            return {_text(item) for item in raw if _text(item)}
    return {line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith("#")}


__all__ = [
    "OIDC_JWKS_AUTH_MODE",
    "OIDCJWKSPrincipalResolver",
    "OIDCJWKSSettings",
    "build_oidc_jwks_principal_provider_from_env",
]
