"""Server-issued descriptors for API v2 product-control commands.

The browser may request a short-lived descriptor, but it cannot mint command
authority.  This module signs the exact product-control command facts that the
route layer later validates before delegating to the owning product-control
service.
"""
from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping

from yuvin.kernel.action_command_contracts import TrustedActionPrincipal
from yuvin.kernel.connector_bundle_registry import ConnectorBundleV1
from yuvin.kernel.action_packs.connection_activation import (
    compile_connector_connection_candidate_v1,
)
from yuvin.kernel.product_control_plane import (
    CompiledProductRecordV1,
    ProductControlPlaneError,
    YuvinProductControlPlaneService,
    sha256_payload,
)
from yuvin.kernel.product_trust_contracts import (
    ProductTrustContractError,
    compile_approval_route_v1,
    compile_evidence_source_contract_v1,
    compile_identity_provider_contract_v1,
    compile_outcome_verification_contract_v1,
    compile_policy_ir_v1,
)
from yuvin.kernel.productization_contracts import CompiledWorkflowPackV1, ProductizationContractError
from yuvin.kernel.stable_identity import stable_id


PRODUCT_CONTROL_COMMAND_DESCRIPTOR_SCHEMA_VERSION = "yuvin.product_control_command_descriptor.v1"
PRODUCT_CONTROL_COMMAND_RESULT_SCHEMA_VERSION = "yuvin.product_control_command_result.v1"
DEFAULT_PRODUCT_CONTROL_DESCRIPTOR_TTL_SECONDS = 300

_ID_FIELDS = {
    "policy": "policy_id",
    "approval_route": "approval_route_id",
    "identity_provider": "identity_provider_id",
    "evidence_source": "evidence_source_id",
    "outcome_verification": "outcome_verification_id",
    "workflow_qualification": "workflow_qualification_id",
    "worker_topology": "worker_topology_id",
    "workflow_pack": "workflow_id",
    "connector_bundle": "connector_id",
    "connector_connection": "connection_id",
}

_COMMANDS_BY_RESOURCE = {
    "policy": ("compile", "validate", "test", "simulate", "activate"),
    "approval_route": ("compile", "validate", "test", "simulate", "activate"),
    "identity_provider": ("compile", "validate", "test", "simulate", "activate"),
    "evidence_source": ("compile", "validate", "test", "simulate", "activate"),
    "outcome_verification": ("compile", "validate", "test", "simulate", "activate"),
    "worker_topology": ("compile", "validate", "test", "simulate", "activate"),
    "workflow_qualification": ("compile", "validate", "test", "simulate", "activate"),
    "workflow_pack": ("compile", "test", "activate", "rollback"),
    "connector_bundle": ("validate", "qualify", "activate"),
    "connector_connection": ("validate", "activate"),
}

SUPPORTED_PRODUCT_CONTROL_COMMANDS = tuple(
    sorted({command for commands in _COMMANDS_BY_RESOURCE.values() for command in commands})
)

_SERVICE_OWNER_BY_RESOURCE = {
    "workflow_pack": "yuvin_productization_service",
    "connector_bundle": "yuvin_connector_bundle_registry",
    "connector_connection": "yuvin_connector_connection_store",
}

_AUTHOR_ROLE_BY_RESOURCE = {
    "policy": "policy_author",
    "approval_route": "governance_admin",
    "identity_provider": "governance_admin",
    "evidence_source": "governance_admin",
    "outcome_verification": "governance_admin",
    "worker_topology": "governance_admin",
    "workflow_qualification": "governance_admin",
    "workflow_pack": "workflow_pack_author",
    "connector_bundle": "connector_admin",
    "connector_connection": "connector_admin",
}

_APPROVER_ROLE_BY_RESOURCE = {
    "policy": "policy_approver",
    "approval_route": "governance_admin",
    "identity_provider": "governance_admin",
    "evidence_source": "governance_admin",
    "outcome_verification": "governance_admin",
    "worker_topology": "governance_admin",
    "workflow_qualification": "governance_admin",
    "workflow_pack": "workflow_pack_admin",
    "connector_bundle": "connector_admin",
    "connector_connection": "connector_admin",
}

_MUTATING_COMMANDS = {"activate", "revoke", "rollback", "pause", "resume", "release"}


class ProductControlCommandDescriptorError(RuntimeError):
    def __init__(self, code: str, message: str, *, status_code: int = 409) -> None:
        super().__init__(message)
        self.code = code
        self.status_code = int(status_code)
        self.executed = False


@dataclass(frozen=True)
class ProductControlCommandContext:
    record_type: str
    command: str
    tenant_id: str
    environment: str
    record_id: str
    revision_id: str
    candidate_hash: str
    compiled_content_hash: str
    candidate: dict[str, Any]
    dependency_hashes: dict[str, str]
    expected_active_revision_id: str
    expected_active_content_hash: str
    compiled_record: Any


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_iso(value: Any) -> datetime:
    text = str(value or "").strip()
    if not text:
        raise ValueError("timestamp is required")
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _configured_secret() -> bytes:
    configured = os.environ.get("YUVIN_PRODUCT_CONTROL_COMMAND_DESCRIPTOR_SECRET")
    return configured.encode("utf-8") if configured else b""


def _signature(secret: bytes, descriptor_hash: str) -> str:
    return "sha256:" + hmac.new(secret, descriptor_hash.encode("utf-8"), hashlib.sha256).hexdigest()


def _without_integrity(payload: Mapping[str, Any]) -> dict[str, Any]:
    return {str(key): value for key, value in payload.items() if key not in {"descriptor_hash", "signature"}}


def _expected_hash(payload: Mapping[str, Any]) -> str:
    return sha256_payload(_without_integrity(payload))


def _text(value: Any) -> str:
    return str(value or "").strip()


def _resource_type(value: str) -> str:
    normalized = _text(value)
    if normalized not in _COMMANDS_BY_RESOURCE:
        raise ProductControlCommandDescriptorError(
            "product_control_record_type_unsupported",
            f"Unsupported product-control record type: {value}",
            status_code=404,
        )
    return normalized


def _command_for_resource(resource_type: str, command: str) -> str:
    resource = _resource_type(resource_type)
    normalized = _text(command)
    if normalized not in _COMMANDS_BY_RESOURCE[resource]:
        raise ProductControlCommandDescriptorError(
            "product_control_command_unsupported",
            f"Unsupported product-control command for {resource}: {command}",
            status_code=404,
        )
    return normalized


def _required_role(resource_type: str, command: str) -> str:
    resource = _resource_type(resource_type)
    normalized_command = _command_for_resource(resource, command)
    if normalized_command in _MUTATING_COMMANDS:
        return _APPROVER_ROLE_BY_RESOURCE[resource]
    return _AUTHOR_ROLE_BY_RESOURCE[resource]


def _actor_has_required_role(actor: TrustedActionPrincipal, required_role: str, command: str) -> bool:
    if actor.has_role(required_role):
        return True
    if actor.has_role("governance_admin"):
        return True
    if _text(command) in _MUTATING_COMMANDS and actor.has_role("authority"):
        return True
    if _text(command) not in _MUTATING_COMMANDS and actor.has_role("operator_command"):
        return True
    return False


def _service_owner(resource_type: str) -> str:
    return _SERVICE_OWNER_BY_RESOURCE.get(_resource_type(resource_type), "yuvin_product_control_plane")


def _candidate_identity(record_type: str, candidate: Mapping[str, Any]) -> tuple[str, str, str]:
    normalized = _resource_type(record_type)
    tenant_id = _text(candidate.get("tenant_id"))
    environment = _text(candidate.get("environment_id" if normalized in {"connector_bundle", "connector_connection"} else "environment"))
    if normalized in {"connector_bundle", "connector_connection"} and not environment:
        environment = _text(candidate.get("environment"))
    record_id = _text(candidate.get(_ID_FIELDS[normalized]))
    if normalized == "approval_route" and not record_id:
        record_id = _text(candidate.get("route_id"))
    if normalized == "identity_provider" and not record_id:
        record_id = _text(candidate.get("provider_id"))
    if normalized == "evidence_source" and not record_id:
        record_id = _text(candidate.get("source_id"))
    if normalized == "outcome_verification" and not record_id:
        record_id = _text(candidate.get("verification_id"))
    if not tenant_id:
        raise ProductControlCommandDescriptorError("product_control_tenant_required", "tenant_id is required.", status_code=400)
    if not environment:
        raise ProductControlCommandDescriptorError("product_control_environment_required", "environment is required.", status_code=400)
    if not record_id:
        raise ProductControlCommandDescriptorError("product_control_record_id_required", "record id is required.", status_code=400)
    return tenant_id, environment, record_id


def _compile(
    *,
    record_type: str,
    candidate: Mapping[str, Any],
    product_control_plane: YuvinProductControlPlaneService | None,
    productization_service: Any | None,
    connector_bundle_registry: Any | None,
    dependency_hashes: Mapping[str, str],
) -> Any:
    if record_type == "policy":
        try:
            if not bool(dict(candidate.get("test_report") or {}).get("passed")):
                raise ProductControlCommandDescriptorError(
                    "policy_tests_required",
                    "Policy revision cannot activate without passing tests.",
                    status_code=400,
                )
            contract = compile_policy_ir_v1(candidate)
        except ProductTrustContractError as exc:
            raise ProductControlCommandDescriptorError(
                exc.code,
                str(exc),
                status_code=400,
            ) from exc
        return CompiledProductRecordV1(
            schema_version=contract.schema_version,
            tenant_id=contract.tenant_id,
            environment=contract.environment,
            record_type="policy",
            record_id=contract.policy_id,
            revision_id=contract.revision_id,
            content_hash=contract.content_hash,
            payload=contract.to_dict(),
        )
    if record_type == "approval_route":
        try:
            contract = compile_approval_route_v1(candidate)
        except ProductTrustContractError as exc:
            raise ProductControlCommandDescriptorError(
                exc.code,
                str(exc),
                status_code=400,
            ) from exc
        return CompiledProductRecordV1(
            schema_version=contract.schema_version,
            tenant_id=contract.tenant_id,
            environment=contract.environment,
            record_type="approval_route",
            record_id=contract.route_id,
            revision_id=contract.revision_id,
            content_hash=contract.content_hash,
            payload=contract.to_dict(),
        )
    canonical_compilers = {
        "identity_provider": (
            compile_identity_provider_contract_v1,
            "provider_id",
        ),
        "evidence_source": (
            compile_evidence_source_contract_v1,
            "source_id",
        ),
        "outcome_verification": (
            compile_outcome_verification_contract_v1,
            "verification_id",
        ),
    }
    canonical_compiler = canonical_compilers.get(record_type)
    if canonical_compiler is not None:
        compiler, id_field = canonical_compiler
        try:
            contract = compiler(candidate)
        except ProductTrustContractError as exc:
            raise ProductControlCommandDescriptorError(
                exc.code,
                str(exc),
                status_code=400,
            ) from exc
        contract_payload = contract.to_dict()
        return CompiledProductRecordV1(
            schema_version=contract.schema_version,
            tenant_id=contract.tenant_id,
            environment=contract.environment,
            record_type=record_type,
            record_id=str(contract_payload[id_field]),
            revision_id=contract.revision_id,
            content_hash=contract.content_hash,
            payload=contract_payload,
        )
    if record_type == "workflow_pack":
        if productization_service is None:
            raise ProductControlCommandDescriptorError(
                "productization_service_unavailable",
                "Workflow-pack service is unavailable.",
                status_code=503,
            )
        try:
            return productization_service.compile_workflow_pack(candidate, dependency_hashes=dependency_hashes)
        except ProductizationContractError as exc:
            raise ProductControlCommandDescriptorError(exc.code, str(exc), status_code=400) from exc
    if record_type == "connector_bundle":
        try:
            return ConnectorBundleV1.from_mapping(candidate)
        except Exception as exc:
            raise ProductControlCommandDescriptorError("connector_bundle_invalid", str(exc), status_code=400) from exc
    if record_type == "connector_connection":
        try:
            return compile_connector_connection_candidate_v1(candidate)
        except Exception as exc:
            raise ProductControlCommandDescriptorError("connector_connection_invalid", str(exc), status_code=400) from exc
    if product_control_plane is None:
        raise ProductControlCommandDescriptorError(
            "product_control_plane_unavailable",
            "Product control plane is unavailable.",
            status_code=503,
        )
    method_name = {
        "workflow_qualification": "compile_workflow_qualification",
        "worker_topology": "compile_worker_topology",
    }[record_type]
    try:
        return getattr(product_control_plane, method_name)(candidate)
    except ProductControlPlaneError as exc:
        raise ProductControlCommandDescriptorError(exc.code, str(exc), status_code=400) from exc


def _revision_id(compiled: Any, candidate: Mapping[str, Any]) -> str:
    if isinstance(compiled, (CompiledProductRecordV1, CompiledWorkflowPackV1)):
        return compiled.revision_id
    return _text(candidate.get("revision_id")) or _content_hash(compiled)


def _content_hash(compiled: Any) -> str:
    if isinstance(compiled, CompiledWorkflowPackV1):
        return compiled.pack_hash
    if isinstance(compiled, CompiledProductRecordV1):
        return compiled.content_hash
    if isinstance(compiled, ConnectorBundleV1):
        return compiled.content_hash
    return sha256_payload(compiled)


def _to_dict(value: Any) -> dict[str, Any]:
    if hasattr(value, "to_dict"):
        converted = value.to_dict()
        if isinstance(converted, Mapping):
            return dict(converted)
    if isinstance(value, Mapping):
        return dict(value)
    return {"value": str(value)}


def _active_revision(
    *,
    record_type: str,
    tenant_id: str,
    environment: str,
    record_id: str,
    product_control_plane: YuvinProductControlPlaneService | None,
    productization_service: Any | None,
    connector_bundle_registry: Any | None,
) -> tuple[str, str]:
    if record_type == "workflow_pack":
        active = (
            productization_service.get_workflow_pack(
                tenant_id=tenant_id,
                environment=environment,
                workflow_id=record_id,
            )
            if productization_service
            else None
        )
        return (active.revision_id, active.pack_hash) if active else ("", "")
    if record_type == "connector_bundle":
        if product_control_plane is not None:
            canonical = product_control_plane.store.get_active(
                tenant_id=tenant_id,
                environment=environment,
                record_type="connector_bundle",
                record_id=record_id,
            )
            if canonical is not None:
                return canonical.revision_id, canonical.content_hash
        if connector_bundle_registry is None:
            return "", ""
        try:
            active = connector_bundle_registry.get_active(
                tenant_id=tenant_id,
                environment_id=environment,
                connector_id=record_id,
            )
        except KeyError:
            return "", ""
        return (_revision_id(active, {}), active.content_hash)
    if product_control_plane is None:
        return "", ""
    active_record = product_control_plane.store.get_active(
        tenant_id=tenant_id,
        environment=environment,
        record_type=record_type,
        record_id=record_id,
    )
    return (active_record.revision_id, active_record.content_hash) if active_record else ("", "")


class ProductControlCommandDescriptorIssuer:
    def __init__(
        self,
        *,
        secret: bytes | None = None,
        key_id: str = "",
        allow_local_fallback: bool = True,
        ttl_seconds: int = DEFAULT_PRODUCT_CONTROL_DESCRIPTOR_TTL_SECONDS,
    ) -> None:
        configured = secret if secret is not None else _configured_secret()
        self._local_fallback = False
        if not configured:
            if not allow_local_fallback:
                raise ProductControlCommandDescriptorError(
                    "product_control_descriptor_trust_root_missing",
                    "A deployment-backed product-control descriptor signing key is required.",
                    status_code=503,
                )
            configured = b"yuvin-local-product-control-command-descriptor-secret"
            self._local_fallback = True
        if not isinstance(configured, bytes) or len(configured) < 32:
            raise ProductControlCommandDescriptorError(
                "product_control_descriptor_signing_key_invalid",
                "The product-control descriptor signing key must contain at least 32 bytes.",
                status_code=503,
            )
        configured_key_id = _text(key_id) or _text(
            os.environ.get("YUVIN_PRODUCT_CONTROL_COMMAND_DESCRIPTOR_KEY_ID")
        )
        if not configured_key_id:
            if not self._local_fallback:
                raise ProductControlCommandDescriptorError(
                    "product_control_descriptor_key_id_missing",
                    "A deployment product-control descriptor key ID is required.",
                    status_code=503,
                )
            configured_key_id = "yuvin-loopback-local-product-control-key"
        self._secret = configured
        self._key_id = configured_key_id
        self._ttl_seconds = max(30, int(ttl_seconds or DEFAULT_PRODUCT_CONTROL_DESCRIPTOR_TTL_SECONDS))

    def commands_for(self, resource_type: str) -> tuple[str, ...]:
        return _COMMANDS_BY_RESOURCE[_resource_type(resource_type)]

    def command_context(
        self,
        *,
        record_type: str,
        command: str,
        candidate: Mapping[str, Any],
        product_control_plane: YuvinProductControlPlaneService | None,
        productization_service: Any | None,
        connector_bundle_registry: Any | None,
        dependency_hashes: Mapping[str, str] | None = None,
    ) -> ProductControlCommandContext:
        normalized_record_type = _resource_type(record_type)
        normalized_command = _command_for_resource(normalized_record_type, command)
        tenant_id, environment, record_id = _candidate_identity(normalized_record_type, candidate)
        deps = {str(key): str(value) for key, value in dict(dependency_hashes or {}).items()}
        compiled = _compile(
            record_type=normalized_record_type,
            candidate=candidate,
            product_control_plane=product_control_plane,
            productization_service=productization_service,
            connector_bundle_registry=connector_bundle_registry,
            dependency_hashes=deps,
        )
        active_revision, active_hash = _active_revision(
            record_type=normalized_record_type,
            tenant_id=tenant_id,
            environment=environment,
            record_id=record_id,
            product_control_plane=product_control_plane,
            productization_service=productization_service,
            connector_bundle_registry=connector_bundle_registry,
        )
        return ProductControlCommandContext(
            record_type=normalized_record_type,
            command=normalized_command,
            tenant_id=tenant_id,
            environment=environment,
            record_id=record_id,
            revision_id=_revision_id(compiled, candidate),
            candidate_hash=sha256_payload(candidate),
            compiled_content_hash=_content_hash(compiled),
            candidate=dict(candidate),
            dependency_hashes=deps,
            expected_active_revision_id=active_revision,
            expected_active_content_hash=active_hash,
            compiled_record=compiled,
        )

    def issue(
        self,
        *,
        actor: TrustedActionPrincipal,
        context: ProductControlCommandContext | None = None,
        environment: str = "",
        resource_type: str = "",
        resource_id: str = "",
        command: str = "",
        idempotency_key: str = "",
        candidate_hash: str = "",
        expected_active_revision: str = "",
        issued_at: datetime | None = None,
    ) -> dict[str, Any]:
        if context is not None:
            resource = context.record_type
            resource_identity = context.record_id
            environment_id = context.environment
            command_name = context.command
            candidate_identity_hash = context.candidate_hash
            compiled_content_hash = context.compiled_content_hash
            revision_id = context.revision_id
            expected_revision = context.expected_active_revision_id
            expected_content_hash = context.expected_active_content_hash
            tenant_id = context.tenant_id
        else:
            resource = _resource_type(resource_type)
            resource_identity = _text(resource_id)
            environment_id = _text(environment) or "development"
            command_name = _command_for_resource(resource, command)
            candidate_identity_hash = _text(candidate_hash)
            compiled_content_hash = ""
            revision_id = ""
            expected_revision = _text(expected_active_revision)
            expected_content_hash = ""
            tenant_id = actor.tenant_id
            if not resource_identity:
                raise ProductControlCommandDescriptorError(
                    "product_control_record_id_required",
                    "record id is required.",
                    status_code=400,
                )

        required_role = _required_role(resource, command_name)
        if context is None and command_name in _MUTATING_COMMANDS and not candidate_identity_hash:
            raise ProductControlCommandDescriptorError(
                "product_control_candidate_hash_required",
                "Mutating compatibility descriptors require an exact compiled candidate hash.",
            )
        if actor.tenant_id != tenant_id:
            raise ProductControlCommandDescriptorError(
                "product_control_descriptor_tenant_mismatch",
                "Trusted principal tenant does not match the product-control tenant.",
                status_code=403,
            )
        if not _actor_has_required_role(actor, required_role, command_name):
            raise ProductControlCommandDescriptorError(
                "product_control_descriptor_role_required",
                f"Product-control command requires role: {required_role}.",
                status_code=403,
            )

        issued = issued_at or _now()
        command_id = _text(idempotency_key) or stable_id(
            "product_control_cmd",
            {
                "tenant_id": actor.tenant_id,
                "principal_id": actor.principal_id,
                "environment": environment_id,
                "resource_type": resource,
                "resource_id": resource_identity,
                "revision_id": revision_id,
                "candidate_hash": candidate_identity_hash,
                "command": command_name,
                "issued_at": _iso(issued),
            },
            n=24,
        )
        payload = {
            "schema_version": PRODUCT_CONTROL_COMMAND_DESCRIPTOR_SCHEMA_VERSION,
            "descriptor_id": stable_id(
                "product_control_descriptor",
                {
                    "command_id": command_id,
                    "resource_type": resource,
                    "resource_id": resource_identity,
                    "command": command_name,
                    "candidate_hash": candidate_identity_hash,
                },
                n=24,
            ),
            "tenant_id": tenant_id,
            "environment": environment_id,
            "record_type": resource,
            "record_id": resource_identity,
            "resource_type": resource,
            "resource_id": resource_identity,
            "revision_id": revision_id,
            "command": command_name,
            "candidate_hash": candidate_identity_hash,
            "compiled_content_hash": compiled_content_hash,
            "expected_active_revision_id": expected_revision,
            "expected_active_content_hash": expected_content_hash,
            "expected_active_revision": expected_revision,
            "principal_id": actor.principal_id,
            "required_role": required_role,
            "service_owner": _service_owner(resource),
            "allowed_input_schema": {
                "type": "object",
                "additional_properties": False,
                "allowed_keys": [
                    "candidate",
                    "dependency_hashes",
                    "command_descriptor",
                    "note",
                    "reason",
                ],
            },
            "canonical_meta_action_approval_required": command_name in _MUTATING_COMMANDS,
            "direct_approval_or_step_up_receipt_accepted": False,
            "issued_at": _iso(issued),
            "expires_at": _iso(issued + timedelta(seconds=self._ttl_seconds)),
            "single_use_or_replay_semantics": "idempotent_replay_by_product_control_command_id",
            "idempotency_key": command_id,
            "canonical_action_state_mutated": False,
            "issued_by": "yuvin_product_control_command_descriptor_issuer",
            "signing_key_id": self._key_id,
            "loopback_local_fallback_key": self._local_fallback,
        }
        descriptor_hash = _expected_hash(payload)
        payload["descriptor_hash"] = descriptor_hash
        payload["signature"] = _signature(self._secret, descriptor_hash)
        return payload

    def validate(
        self,
        *,
        descriptor: Any,
        actor: TrustedActionPrincipal,
        context: ProductControlCommandContext | None = None,
        environment: str = "",
        resource_type: str = "",
        resource_id: str = "",
        command: str = "",
        idempotency_key: str,
        replay_entry_exists: bool = False,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        if not isinstance(descriptor, Mapping):
            raise ProductControlCommandDescriptorError(
                "product_control_descriptor_required",
                "API v2 product-control commands require a server-issued command_descriptor.",
                status_code=400,
            )
        if descriptor.get("schema_version") != PRODUCT_CONTROL_COMMAND_DESCRIPTOR_SCHEMA_VERSION:
            raise ProductControlCommandDescriptorError(
                "product_control_descriptor_untrusted",
                "The product-control descriptor was not issued by this server.",
            )
        descriptor_hash = _text(descriptor.get("descriptor_hash"))
        signature = _text(descriptor.get("signature"))
        if not descriptor_hash or not signature:
            raise ProductControlCommandDescriptorError(
                "product_control_descriptor_untrusted",
                "The product-control descriptor is missing server integrity fields.",
            )
        if descriptor_hash != _expected_hash(descriptor):
            raise ProductControlCommandDescriptorError(
                "product_control_descriptor_hash_mismatch",
                "The product-control descriptor hash does not match its payload.",
            )
        if not hmac.compare_digest(signature, _signature(self._secret, descriptor_hash)):
            raise ProductControlCommandDescriptorError(
                "product_control_descriptor_signature_mismatch",
                "The product-control descriptor signature is invalid.",
            )
        if _text(descriptor.get("signing_key_id")) != self._key_id:
            raise ProductControlCommandDescriptorError(
                "product_control_descriptor_key_id_mismatch",
                "The product-control descriptor was signed by a different deployment key.",
            )
        if bool(descriptor.get("loopback_local_fallback_key")) != self._local_fallback:
            raise ProductControlCommandDescriptorError(
                "product_control_descriptor_trust_mode_mismatch",
                "The product-control descriptor trust mode does not match this deployment.",
            )

        if context is not None:
            expected = {
                "tenant_id": context.tenant_id,
                "environment": context.environment,
                "record_type": context.record_type,
                "record_id": context.record_id,
                "revision_id": context.revision_id,
                "command": context.command,
                "candidate_hash": context.candidate_hash,
                "compiled_content_hash": context.compiled_content_hash,
                "idempotency_key": _text(idempotency_key),
            }
            expected_revision = context.expected_active_revision_id
            expected_content_hash = context.expected_active_content_hash
        else:
            resource = _resource_type(resource_type)
            command_name = _command_for_resource(resource, command)
            expected = {
                "tenant_id": actor.tenant_id,
                "environment": _text(environment) or "development",
                "resource_type": resource,
                "resource_id": _text(resource_id),
                "command": command_name,
                "idempotency_key": _text(idempotency_key),
            }
            expected_revision = _text(descriptor.get("expected_active_revision"))
            expected_content_hash = _text(descriptor.get("expected_active_content_hash"))

        if any(_text(descriptor.get(field)) != _text(value) for field, value in expected.items()):
            raise ProductControlCommandDescriptorError(
                "product_control_descriptor_mismatch",
                "The product-control descriptor does not match the command request.",
            )
        if _text(descriptor.get("principal_id")) != actor.principal_id:
            raise ProductControlCommandDescriptorError(
                "product_control_descriptor_principal_mismatch",
                "The product-control descriptor was issued to a different trusted principal.",
                status_code=403,
            )
        required_role = _text(descriptor.get("required_role"))
        if not required_role or not _actor_has_required_role(actor, required_role, _text(descriptor.get("command"))):
            raise ProductControlCommandDescriptorError(
                "product_control_descriptor_role_required",
                "The trusted principal no longer has the descriptor role.",
                status_code=403,
            )
        if (now or _now()) > _parse_iso(descriptor.get("expires_at")):
            raise ProductControlCommandDescriptorError(
                "product_control_descriptor_expired",
                "The product-control descriptor expired before submission.",
            )
        if context is not None and not replay_entry_exists and (
            _text(descriptor.get("expected_active_revision_id")) != expected_revision
            or _text(descriptor.get("expected_active_content_hash")) != expected_content_hash
        ):
            raise ProductControlCommandDescriptorError(
                "product_control_descriptor_stale",
                "The active product-control revision changed after descriptor issuance.",
            )
        return dict(descriptor)


def product_control_command_fingerprint(
    *,
    descriptor: Mapping[str, Any],
    candidate: Mapping[str, Any],
    dependency_hashes: Mapping[str, str],
) -> str:
    stable_descriptor_facts = {
        field: descriptor.get(field)
        for field in (
            "tenant_id",
            "environment",
            "record_type",
            "record_id",
            "revision_id",
            "command",
            "candidate_hash",
            "compiled_content_hash",
            "idempotency_key",
            "principal_id",
            "required_role",
            "service_owner",
            "canonical_meta_action_approval_required",
        )
    }
    return sha256_payload(
        {
            "descriptor": stable_descriptor_facts,
            "candidate_hash": sha256_payload(candidate),
            "dependency_hashes": dict(dependency_hashes),
        }
    )


def execute_product_control_command(
    *,
    context: ProductControlCommandContext,
    descriptor: Mapping[str, Any],
    actor: TrustedActionPrincipal,
    product_control_plane: YuvinProductControlPlaneService | None,
    productization_service: Any | None,
    connector_bundle_registry: Any | None,
) -> dict[str, Any]:
    if context.command == "compile":
        result_payload = _to_dict(context.compiled_record)
        mutation_target = "none_compile_only"
    elif context.record_type == "connector_connection":
        result_payload = _to_dict(context.compiled_record)
        mutation_target = "none_validate_only"
    elif context.record_type == "workflow_pack":
        if productization_service is None:
            raise ProductControlCommandDescriptorError(
                "productization_service_unavailable",
                "Workflow-pack service is unavailable.",
                status_code=503,
            )
        try:
            result_payload = productization_service.activate_workflow_pack(
                context.candidate,
                actor_id=actor.principal_id,
                dependency_hashes=context.dependency_hashes,
            ).to_dict()
        except ProductizationContractError as exc:
            raise ProductControlCommandDescriptorError(exc.code, str(exc), status_code=400) from exc
        mutation_target = "workflow_pack_active_revision"
    elif context.record_type == "connector_bundle":
        if context.command in {"validate", "qualify"}:
            result_payload = _to_dict(context.compiled_record)
            mutation_target = (
                "none_qualification_preflight"
                if context.command == "qualify"
                else "none_validate_only"
            )
        else:
            if connector_bundle_registry is None:
                raise ProductControlCommandDescriptorError(
                    "connector_bundle_registry_unavailable",
                    "Connector registry is unavailable.",
                    status_code=503,
                )
            try:
                result_payload = connector_bundle_registry.activate(
                    context.compiled_record,
                    activation_principal_id=actor.principal_id,
                    replace_active=False,
                ).to_dict()
            except Exception as exc:
                raise ProductControlCommandDescriptorError("connector_bundle_activation_failed", str(exc), status_code=400) from exc
            mutation_target = "connector_bundle_active_revision"
    else:
        if product_control_plane is None:
            raise ProductControlCommandDescriptorError(
                "product_control_plane_unavailable",
                "Product control plane is unavailable.",
                status_code=503,
            )
        method_name = {
            "policy": "activate_policy",
            "approval_route": "activate_approval_route",
            "identity_provider": "activate_identity_provider",
            "evidence_source": "activate_evidence_source",
            "outcome_verification": "activate_outcome_verification",
            "workflow_qualification": "activate_workflow_qualification",
            "worker_topology": "activate_worker_topology",
        }[context.record_type]
        try:
            result_payload = getattr(product_control_plane, method_name)(context.candidate, actor_id=actor.principal_id)
        except ProductControlPlaneError as exc:
            raise ProductControlCommandDescriptorError(exc.code, str(exc), status_code=400) from exc
        mutation_target = "product_control_plane_active_revision"
    return {
        "schema_version": PRODUCT_CONTROL_COMMAND_RESULT_SCHEMA_VERSION,
        "tenant_id": context.tenant_id,
        "environment": context.environment,
        "record_type": context.record_type,
        "record_id": context.record_id,
        "revision_id": context.revision_id,
        "command": context.command,
        "status": "accepted",
        "compiled_content_hash": context.compiled_content_hash,
        "candidate_hash": context.candidate_hash,
        "descriptor_hash": descriptor.get("descriptor_hash"),
        "writer": "productization_service"
        if context.record_type == "workflow_pack"
        else "connector_bundle_registry"
        if mutation_target == "connector_bundle_active_revision"
        else "product_control_plane",
        "mutation_target": mutation_target,
        "canonical_action_state_mutated": False,
        "state_successful": False,
        "result": result_payload,
    }


def supported_product_control_commands() -> dict[str, list[str]]:
    return {resource: list(commands) for resource, commands in sorted(_COMMANDS_BY_RESOURCE.items())}


def product_control_descriptor_http_error(exc: ProductControlCommandDescriptorError) -> dict[str, Any]:
    return {"error": exc.code, "plain_reason": str(exc), "executed": False}


__all__ = [
    "PRODUCT_CONTROL_COMMAND_DESCRIPTOR_SCHEMA_VERSION",
    "PRODUCT_CONTROL_COMMAND_RESULT_SCHEMA_VERSION",
    "ProductControlCommandContext",
    "ProductControlCommandDescriptorError",
    "ProductControlCommandDescriptorIssuer",
    "SUPPORTED_PRODUCT_CONTROL_COMMANDS",
    "execute_product_control_command",
    "product_control_command_fingerprint",
    "product_control_descriptor_http_error",
    "supported_product_control_commands",
]
