"""Secret-safe Action Pack connection activation contracts."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from yuvin.kernel.connector_connections import (
    ConnectionBindingV1,
    ConnectorSecretProvider,
    ConnectorSecretRefV1,
    SQLiteConnectionBindingStore,
)
from yuvin.kernel.product_control_plane import (
    CompiledProductRecordV1,
)


CONNECTOR_CONNECTION_CANDIDATE_SCHEMA_VERSION = (
    "yuvin.connector_connection_candidate.v1"
)

_RAW_SECRET_KEYS = {
    "access_token",
    "api_key",
    "authorization",
    "bearer",
    "client_secret",
    "password",
    "private_key",
    "refresh_token",
    "secret",
    "secret_value",
    "token",
}


def _text(value: object, field_name: str) -> str:
    text = str(value or "").strip()
    if not text:
        raise ValueError(f"connector_connection.{field_name}_required")
    return text


def _string_tuple(value: Any, field_name: str) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)):
        raise ValueError(f"connector_connection.{field_name}_invalid")
    result = tuple(_text(item, field_name) for item in value)
    if len(result) != len(set(result)):
        raise ValueError(f"connector_connection.{field_name}_duplicate")
    return result


def _mapping(value: Any, field_name: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"connector_connection.{field_name}_invalid")
    return dict(value)


def _reject_raw_secrets(value: Any) -> None:
    if isinstance(value, Mapping):
        for key, nested in value.items():
            normalized_key = str(key or "").strip().casefold()
            if normalized_key in _RAW_SECRET_KEYS:
                raise ValueError("connector_connection.raw_secret_forbidden")
            _reject_raw_secrets(nested)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _reject_raw_secrets(item)


def _secret_ref_from_candidate(
    candidate: Mapping[str, Any],
    ref_payload: Mapping[str, Any],
) -> ConnectorSecretRefV1:
    return ConnectorSecretRefV1(
        tenant_id=_text(candidate.get("tenant_id"), "tenant_id"),
        connection_id=_text(candidate.get("connection_id"), "connection_id"),
        provider=_text(ref_payload.get("provider"), "secret_ref.provider"),
        name=_text(ref_payload.get("name"), "secret_ref.name"),
        version=_text(ref_payload.get("version"), "secret_ref.version"),
    )


def _binding_from_candidate(candidate: Mapping[str, Any]) -> ConnectionBindingV1:
    payload = _mapping(candidate, "candidate")
    _reject_raw_secrets(payload)
    if (
        _text(payload.get("schema_version"), "schema_version")
        != CONNECTOR_CONNECTION_CANDIDATE_SCHEMA_VERSION
    ):
        raise ValueError("connector_connection.candidate_schema_mismatch")
    refs = tuple(
        _secret_ref_from_candidate(payload, _mapping(item, "secret_ref"))
        for item in payload.get("secret_refs") or ()
    )
    required_scopes = _string_tuple(
        payload.get("required_scopes") or (),
        "required_scopes",
    )
    granted_scopes = _string_tuple(
        payload.get("granted_scopes") or (),
        "granted_scopes",
    )
    if set(required_scopes) != set(granted_scopes):
        raise ValueError("connector_connection.scope_drift")
    binding = ConnectionBindingV1.create(
        tenant_id=_text(payload.get("tenant_id"), "tenant_id"),
        connection_id=_text(payload.get("connection_id"), "connection_id"),
        connector_id=_text(payload.get("connector_id"), "connector_id"),
        connector_release_id=_text(
            payload.get("connector_release_id"),
            "connector_release_id",
        ),
        auth_scheme_id=_text(payload.get("auth_scheme_id"), "auth_scheme_id"),
        secret_refs=refs,
        discovered_identity=_mapping(
            payload.get("discovered_identity") or {},
            "discovered_identity",
        ),
        granted_scopes=granted_scopes,
        required_scopes=required_scopes,
        allowed_resources=_string_tuple(
            payload.get("allowed_resources") or (),
            "allowed_resources",
        ),
        status="ready",
        scope_drift=False,
        created_at=_text(payload.get("created_at"), "created_at"),
        expires_at=_text(payload.get("expires_at"), "expires_at"),
    )
    expected_domain = str(payload.get("expected_external_authority_domain_id") or "").strip()
    if expected_domain and expected_domain != binding.external_authority_domain_id:
        raise ValueError("connector_connection.external_authority_domain_mismatch")
    return binding


def compile_connector_connection_candidate_v1(
    candidate: Mapping[str, Any],
) -> CompiledProductRecordV1:
    binding = _binding_from_candidate(candidate)
    environment = _text(candidate.get("environment_id"), "environment_id")
    payload = {
        **binding.to_dict(),
        "environment_id": environment,
        "external_authority_domain_id": binding.external_authority_domain_id,
    }
    return CompiledProductRecordV1(
        schema_version=CONNECTOR_CONNECTION_CANDIDATE_SCHEMA_VERSION,
        tenant_id=binding.tenant_id,
        environment=environment,
        record_type="connector_connection",
        record_id=binding.connection_id,
        revision_id=str(binding.state_version),
        content_hash=binding.binding_hash,
        payload=payload,
    )


@dataclass(frozen=True)
class ActionPackConnectionActivationResult:
    tenant_id: str
    environment_id: str
    connection_id: str
    connector_id: str
    binding_hash: str
    actor_id: str
    idempotent: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "yuvin.connector_connection_activation_result.v1",
            "tenant_id": self.tenant_id,
            "environment_id": self.environment_id,
            "connection_id": self.connection_id,
            "connector_id": self.connector_id,
            "binding_hash": self.binding_hash,
            "actor_id": self.actor_id,
            "idempotent": self.idempotent,
        }


class ActionPackConnectionActivationService:
    def __init__(
        self,
        *,
        connection_binding_store: SQLiteConnectionBindingStore,
        secret_providers: Mapping[str, ConnectorSecretProvider],
    ) -> None:
        self.connection_binding_store = connection_binding_store
        self.secret_providers = dict(secret_providers)

    @staticmethod
    def secret_ref_from_candidate(
        candidate: Mapping[str, Any],
        ref_payload: Mapping[str, Any],
    ) -> ConnectorSecretRefV1:
        return _secret_ref_from_candidate(candidate, ref_payload)

    @staticmethod
    def secret_ref_from_payload(
        payload: Mapping[str, Any],
        ref_payload: Mapping[str, Any],
    ) -> ConnectorSecretRefV1:
        return ConnectorSecretRefV1.from_dict(ref_payload)

    def activate(
        self,
        candidate: Mapping[str, Any],
        *,
        actor_id: str,
    ) -> ActionPackConnectionActivationResult:
        compiled = compile_connector_connection_candidate_v1(candidate)
        binding = ConnectionBindingV1.from_dict(compiled.payload)
        self._require_secret_refs(binding)
        existing = self.connection_binding_store.get(
            tenant_id=binding.tenant_id,
            connection_id=binding.connection_id,
        )
        if existing is not None:
            if existing.binding_hash != binding.binding_hash:
                raise ValueError("connector_connection.identity_drift")
            return self._result(
                compiled=compiled,
                binding=binding,
                actor_id=actor_id,
                idempotent=True,
            )
        self.connection_binding_store.create(binding)
        return self._result(
            compiled=compiled,
            binding=binding,
            actor_id=actor_id,
            idempotent=False,
        )

    def _require_secret_refs(self, binding: ConnectionBindingV1) -> None:
        for ref in binding.secret_refs:
            provider = self.secret_providers.get(ref.provider)
            if provider is None:
                raise ValueError("connector_connection.secret_provider_missing")
            provider.resolve(ref)

    @staticmethod
    def _result(
        *,
        compiled: CompiledProductRecordV1,
        binding: ConnectionBindingV1,
        actor_id: str,
        idempotent: bool,
    ) -> ActionPackConnectionActivationResult:
        return ActionPackConnectionActivationResult(
            tenant_id=binding.tenant_id,
            environment_id=compiled.environment,
            connection_id=binding.connection_id,
            connector_id=binding.connector_id,
            binding_hash=binding.binding_hash,
            actor_id=_text(actor_id, "actor_id"),
            idempotent=idempotent,
        )


__all__ = [
    "ActionPackConnectionActivationResult",
    "ActionPackConnectionActivationService",
    "CONNECTOR_CONNECTION_CANDIDATE_SCHEMA_VERSION",
    "compile_connector_connection_candidate_v1",
]
