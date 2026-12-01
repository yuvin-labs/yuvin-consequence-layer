"""Exact runtime factory contracts for packaged Yuvin Action Packs."""
from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol

from yuvin.kernel.canonical_action_flow import (
    CanonicalActionRuntimeBinding,
)

if TYPE_CHECKING:
    from yuvin.kernel.connector_bundle_registry import ConnectorBundleV1
    from yuvin.kernel.connector_connections import (
        ConnectionBindingV1,
        ConnectorCredentialBroker,
    )
    from yuvin.kernel.connector_consequence_profiles import (
        ConnectorActionQualificationV1,
    )
    from yuvin.kernel.connector_definition_v2 import ConnectorActionContractV2


def _text(value: object, field_name: str) -> str:
    text = str(value or "").strip()
    if not text:
        raise ValueError(f"action_pack.runtime_factory.{field_name}_required")
    if text == "*":
        raise ValueError(f"action_pack.runtime_factory.{field_name}_wildcard_forbidden")
    return text


@dataclass(frozen=True)
class ActionPackRuntimeFactoryKeyV1:
    connector_id: str
    action_type: str
    implementation_build_hash: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "connector_id", _text(self.connector_id, "connector_id"))
        object.__setattr__(self, "action_type", _text(self.action_type, "action_type"))
        object.__setattr__(
            self,
            "implementation_build_hash",
            _text(self.implementation_build_hash, "implementation_build_hash"),
        )

    def to_dict(self) -> dict[str, str]:
        return {
            "connector_id": self.connector_id,
            "action_type": self.action_type,
            "implementation_build_hash": self.implementation_build_hash,
        }


@dataclass(frozen=True)
class ActionPackRuntimeFactoryContextV1:
    tenant_id: str
    environment_id: str
    bundle: "ConnectorBundleV1"
    action_contract: "ConnectorActionContractV2"
    connection_binding: "ConnectionBindingV1"
    qualification: "ConnectorActionQualificationV1"
    credential_broker: "ConnectorCredentialBroker"
    service_graph: object

    def __post_init__(self) -> None:
        object.__setattr__(self, "tenant_id", _text(self.tenant_id, "tenant_id"))
        object.__setattr__(self, "environment_id", _text(self.environment_id, "environment_id"))


class ActionPackRuntimeFactoryV1(Protocol):
    key: ActionPackRuntimeFactoryKeyV1

    def build(
        self,
        context: ActionPackRuntimeFactoryContextV1,
    ) -> CanonicalActionRuntimeBinding: ...


class InMemoryActionPackRuntimeFactoryRegistry:
    """Exact factory registry; no connector, action, tenant, or hash fallback."""

    def __init__(self) -> None:
        self._factories: dict[ActionPackRuntimeFactoryKeyV1, ActionPackRuntimeFactoryV1] = {}

    def register(
        self,
        factory: ActionPackRuntimeFactoryV1,
    ) -> ActionPackRuntimeFactoryV1:
        key = getattr(factory, "key", None)
        if not isinstance(key, ActionPackRuntimeFactoryKeyV1):
            raise TypeError("action_pack.runtime_factory.key_required")
        existing = self._factories.get(key)
        if existing is not None and existing is not factory:
            raise ValueError(
                "action_pack.runtime_factory_identity_drift:"
                f"{key.connector_id}:{key.action_type}:{key.implementation_build_hash}"
            )
        self._factories[key] = factory
        return factory

    def resolve_required(
        self,
        *,
        connector_id: str,
        action_type: str,
        implementation_build_hash: str,
    ) -> ActionPackRuntimeFactoryV1:
        key = ActionPackRuntimeFactoryKeyV1(
            connector_id=connector_id,
            action_type=action_type,
            implementation_build_hash=implementation_build_hash,
        )
        factory = self._factories.get(key)
        if factory is None:
            raise ValueError(
                "action_pack.runtime_factory_unavailable:"
                f"{key.connector_id}:{key.action_type}:{key.implementation_build_hash}"
            )
        return factory

    def factories(self) -> tuple[ActionPackRuntimeFactoryKeyV1, ...]:
        return tuple(
            self._factories[key].key
            for key in sorted(
                self._factories,
                key=lambda item: (
                    item.connector_id,
                    item.action_type,
                    item.implementation_build_hash,
                ),
            )
        )


__all__ = [
    "ActionPackRuntimeFactoryContextV1",
    "ActionPackRuntimeFactoryKeyV1",
    "ActionPackRuntimeFactoryV1",
    "InMemoryActionPackRuntimeFactoryRegistry",
]
