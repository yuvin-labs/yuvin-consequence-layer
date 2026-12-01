"""Derived runtime readiness for packaged Yuvin Action Packs.

Runtime activation is not a separate durable authority.  This module derives
callable runtime bindings from existing durable/code authorities: active
connector bundle, active action qualification, current connection binding,
credential broker, and an exact code-owned runtime factory.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from yuvin.kernel.canonical_action_flow import (
    CanonicalActionRuntimeBinding,
    CanonicalActionRuntimeRegistry,
)
from yuvin.kernel.action_packs.runtime_factories import (
    ActionPackRuntimeFactoryContextV1,
    InMemoryActionPackRuntimeFactoryRegistry,
)


def _text(value: object, field_name: str) -> str:
    text = str(value or "").strip()
    if not text:
        raise ValueError(f"action_pack.runtime_assembler.{field_name}_required")
    return text


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _failure_reason(exc: BaseException, *, fallback: str) -> str:
    text = str(exc)
    if "runtime_factory_unavailable" in text:
        return "action_pack.runtime_factory_unavailable"
    if "qualification_not_found" in text or "revoked" in text:
        return "action_pack.runtime_qualification_unavailable"
    if "expired" in text:
        return "action_pack.runtime_qualification_expired"
    if "tier_insufficient" in text:
        return "action_pack.runtime_qualification_tier_insufficient"
    if "scope_mismatch" in text:
        return "action_pack.runtime_qualification_scope_mismatch"
    if "binding_hash_not_found" in text or "binding_hash_ambiguous" in text:
        return "action_pack.runtime_connection_unavailable"
    return fallback


@dataclass(frozen=True)
class ActionPackRuntimeReadinessV1:
    tenant_id: str
    environment_id: str
    connector_id: str
    action_type: str
    ready: bool
    reason_codes: tuple[str, ...]
    bundle_hash: str
    connection_binding_hash: str
    qualification_hash: str
    implementation_build_hash: str

    def __post_init__(self) -> None:
        for field_name in (
            "tenant_id",
            "environment_id",
            "connector_id",
            "action_type",
            "implementation_build_hash",
        ):
            object.__setattr__(self, field_name, _text(getattr(self, field_name), field_name))
        object.__setattr__(
            self,
            "reason_codes",
            tuple(str(item).strip() for item in self.reason_codes if str(item).strip()),
        )
        object.__setattr__(self, "bundle_hash", str(self.bundle_hash or "").strip())
        object.__setattr__(
            self,
            "connection_binding_hash",
            str(self.connection_binding_hash or "").strip(),
        )
        object.__setattr__(
            self,
            "qualification_hash",
            str(self.qualification_hash or "").strip(),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "environment_id": self.environment_id,
            "connector_id": self.connector_id,
            "action_type": self.action_type,
            "ready": self.ready,
            "reason_codes": list(self.reason_codes),
            "bundle_hash": self.bundle_hash,
            "connection_binding_hash": self.connection_binding_hash,
            "qualification_hash": self.qualification_hash,
            "implementation_build_hash": self.implementation_build_hash,
        }


@dataclass(frozen=True)
class ActionPackRuntimeAssemblyReportV1:
    tenant_id: str
    environment_id: str
    readiness: tuple[ActionPackRuntimeReadinessV1, ...]

    @property
    def ready_count(self) -> int:
        return sum(1 for item in self.readiness if item.ready)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "environment_id": self.environment_id,
            "ready_count": self.ready_count,
            "readiness": [item.to_dict() for item in self.readiness],
        }


class ActionPackRuntimeAssembler:
    """Fail-closed runtime binding join over existing Action Pack authorities."""

    def __init__(
        self,
        *,
        bundle_registry: Any,
        connection_binding_store: Any,
        qualification_registry: Any,
        factory_registry: InMemoryActionPackRuntimeFactoryRegistry,
        runtime_registry: CanonicalActionRuntimeRegistry,
        credential_broker: Any,
        service_graph: object,
        minimum_qualification_tier: str = "external_sandbox",
        now: Callable[[], datetime] | None = None,
    ) -> None:
        self.bundle_registry = bundle_registry
        self.connection_binding_store = connection_binding_store
        self.qualification_registry = qualification_registry
        self.factory_registry = factory_registry
        self.runtime_registry = runtime_registry
        self.credential_broker = credential_broker
        self.service_graph = service_graph
        self.minimum_qualification_tier = _text(
            minimum_qualification_tier,
            "minimum_qualification_tier",
        )
        self._now = now or _now_utc

    def reconcile(
        self,
        *,
        tenant_id: str,
        environment_id: str,
    ) -> ActionPackRuntimeAssemblyReportV1:
        tenant = _text(tenant_id, "tenant_id")
        environment = _text(environment_id, "environment_id")
        current = self._now().astimezone(timezone.utc)
        bundles = tuple(
            self.bundle_registry.list_active(
                tenant_id=tenant,
                environment_id=environment,
            )
        )
        qualifications = self._current_qualification_map(
            tenant_id=tenant,
            environment_id=environment,
            now=current,
        )
        readiness: list[ActionPackRuntimeReadinessV1] = []
        bindings: list[CanonicalActionRuntimeBinding] = []

        for bundle in sorted(
            bundles,
            key=lambda item: (item.connector_id, item.environment_id, item.content_hash),
        ):
            for contract in sorted(bundle.action_contracts, key=lambda item: item.action_type):
                projection, binding = self._assemble_one(
                    tenant_id=tenant,
                    environment_id=environment,
                    bundle=bundle,
                    contract=contract,
                    qualifications=qualifications,
                    now=current,
                )
                readiness.append(projection)
                if binding is not None:
                    bindings.append(binding)

        self.runtime_registry.reconcile_scope(
            tenant_id=tenant,
            bindings=tuple(bindings),
        )
        return ActionPackRuntimeAssemblyReportV1(
            tenant_id=tenant,
            environment_id=environment,
            readiness=tuple(readiness),
        )

    def _current_qualification_map(
        self,
        *,
        tenant_id: str,
        environment_id: str,
        now: datetime,
    ) -> dict[tuple[str, str], Any]:
        try:
            current = self.qualification_registry.list_current(
                tenant_id=tenant_id,
                environment_id=environment_id,
                minimum_tier=self.minimum_qualification_tier,
                now=now,
            )
        except (KeyError, ValueError):
            return {}
        return {
            (record.profile.connector_id, record.profile.action_type): record
            for record in current
        }

    def _assemble_one(
        self,
        *,
        tenant_id: str,
        environment_id: str,
        bundle: Any,
        contract: Any,
        qualifications: Mapping[tuple[str, str], Any],
        now: datetime,
    ) -> tuple[ActionPackRuntimeReadinessV1, CanonicalActionRuntimeBinding | None]:
        implementation_hash = str(contract.connector_implementation_hash)
        base = {
            "tenant_id": tenant_id,
            "environment_id": environment_id,
            "connector_id": bundle.connector_id,
            "action_type": contract.action_type,
            "bundle_hash": bundle.content_hash,
            "implementation_build_hash": implementation_hash,
        }
        record = qualifications.get((bundle.connector_id, contract.action_type))
        if record is None:
            return (
                self._not_ready(
                    **base,
                    reason="action_pack.runtime_qualification_unavailable",
                ),
                None,
            )

        connection_hash = record.connection_binding_hash
        qualification_hash = record.qualification_hash
        try:
            binding = self.connection_binding_store.get_by_binding_hash(
                tenant_id=tenant_id,
                binding_hash=connection_hash,
            )
        except (KeyError, ValueError) as exc:
            return (
                self._not_ready(
                    **base,
                    connection_binding_hash=connection_hash,
                    qualification_hash=qualification_hash,
                    reason=_failure_reason(
                        exc,
                        fallback="action_pack.runtime_connection_unavailable",
                    ),
                ),
                None,
            )

        connection_reason = self._connection_reason(
            bundle=bundle,
            contract=contract,
            connection=binding,
            qualification=record,
        )
        if connection_reason:
            return (
                self._not_ready(
                    **base,
                    connection_binding_hash=binding.binding_hash,
                    qualification_hash=qualification_hash,
                    reason=connection_reason,
                ),
                None,
            )

        try:
            record = self.qualification_registry.resolve_required(
                tenant_id=tenant_id,
                environment_id=environment_id,
                connector_id=bundle.connector_id,
                action_type=contract.action_type,
                connector_release_id=contract.connector_release_id,
                action_contract_hash=contract.contract_hash,
                implementation_build_hash=implementation_hash,
                external_authority_domain_id=binding.external_authority_domain_id,
                connection_binding_hash=binding.binding_hash,
                required_tier=self.minimum_qualification_tier,
                now=now,
            )
        except (KeyError, ValueError) as exc:
            return (
                self._not_ready(
                    **base,
                    connection_binding_hash=binding.binding_hash,
                    qualification_hash=qualification_hash,
                    reason=_failure_reason(
                        exc,
                        fallback="action_pack.runtime_qualification_unavailable",
                    ),
                ),
                None,
            )

        try:
            factory = self.factory_registry.resolve_required(
                connector_id=bundle.connector_id,
                action_type=contract.action_type,
                implementation_build_hash=implementation_hash,
            )
        except ValueError as exc:
            return (
                self._not_ready(
                    **base,
                    connection_binding_hash=binding.binding_hash,
                    qualification_hash=record.qualification_hash,
                    reason=_failure_reason(
                        exc,
                        fallback="action_pack.runtime_factory_unavailable",
                    ),
                ),
                None,
            )

        try:
            runtime_binding = factory.build(
                ActionPackRuntimeFactoryContextV1(
                    tenant_id=tenant_id,
                    environment_id=environment_id,
                    bundle=bundle,
                    action_contract=contract,
                    connection_binding=binding,
                    qualification=record,
                    credential_broker=self.credential_broker,
                    service_graph=self.service_graph,
                )
            )
        except Exception:
            return (
                self._not_ready(
                    **base,
                    connection_binding_hash=binding.binding_hash,
                    qualification_hash=record.qualification_hash,
                    reason="action_pack.runtime_factory_build_failed",
                ),
                None,
            )
        if runtime_binding.key != (tenant_id, bundle.connector_id, contract.action_type):
            return (
                self._not_ready(
                    **base,
                    connection_binding_hash=binding.binding_hash,
                    qualification_hash=record.qualification_hash,
                    reason="action_pack.runtime_binding_identity_mismatch",
                ),
                None,
            )

        return (
            ActionPackRuntimeReadinessV1(
                **base,
                ready=True,
                reason_codes=(),
                connection_binding_hash=binding.binding_hash,
                qualification_hash=record.qualification_hash,
            ),
            runtime_binding,
        )

    def _connection_reason(
        self,
        *,
        bundle: Any,
        contract: Any,
        connection: Any,
        qualification: Any,
    ) -> str:
        if connection.connector_id != bundle.connector_id:
            return "action_pack.runtime_connection_connector_mismatch"
        if connection.connector_release_id != contract.connector_release_id:
            return "action_pack.runtime_connection_connector_mismatch"
        if connection.status != "ready":
            return "action_pack.runtime_connection_not_ready"
        if connection.scope_drift or set(connection.required_scopes) != set(connection.granted_scopes):
            return "action_pack.runtime_connection_scope_drift"
        if not connection.allowed_resources:
            return "action_pack.runtime_connection_resource_scope_missing"
        available_secrets = {ref.name for ref in connection.secret_refs}
        if set(contract.secret_reference_fields) - available_secrets:
            return "action_pack.runtime_connection_secret_ref_missing"
        try:
            authority_domain = connection.external_authority_domain_id
        except ValueError:
            return "action_pack.runtime_connection_authority_domain_missing"
        if authority_domain != qualification.external_authority_domain_id:
            return "action_pack.runtime_connection_authority_domain_mismatch"
        return ""

    @staticmethod
    def _not_ready(
        *,
        tenant_id: str,
        environment_id: str,
        connector_id: str,
        action_type: str,
        bundle_hash: str,
        implementation_build_hash: str,
        reason: str,
        connection_binding_hash: str = "",
        qualification_hash: str = "",
    ) -> ActionPackRuntimeReadinessV1:
        return ActionPackRuntimeReadinessV1(
            tenant_id=tenant_id,
            environment_id=environment_id,
            connector_id=connector_id,
            action_type=action_type,
            ready=False,
            reason_codes=(reason,),
            bundle_hash=bundle_hash,
            connection_binding_hash=connection_binding_hash,
            qualification_hash=qualification_hash,
            implementation_build_hash=implementation_build_hash,
        )


__all__ = [
    "ActionPackRuntimeAssembler",
    "ActionPackRuntimeAssemblyReportV1",
    "ActionPackRuntimeReadinessV1",
]
