"""Explicit service boundary owned by the Yuvin operator surface."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from fastapi import Request

from yuvin.consequence_passport_operator import ConsequencePassportOperatorService
from yuvin.kernel.action_command_contracts import TrustedActionPrincipal
from yuvin.kernel.action_proposal_intake import CanonicalProposalIntakeService
from yuvin.kernel.canonical_action_flow import CanonicalActionFlowService
from yuvin.kernel.product_control_plane import YuvinProductControlPlaneService
from yuvin.operator.action_service import YuvinActionServices


@dataclass(frozen=True)
class YuvinProductControlDependencies:
    """Mutation-capable collaborators owned behind product control."""

    productization_service: Any
    connector_bundle_registry: Any
    connector_action_qualification_registry: Any
    action_pack_qualification_runner: Any
    governed_configuration_mutation_service: Any
    product_trust_service: Any
    tenant_governance_constitution_store: Any
    command_descriptor_issuer: Any
    stripe_webhook_ingress: Any
    stripe_webhook_binding_provider: Any


class YuvinOperatorProductControlPlane(YuvinProductControlPlaneService):
    """Product-control service with one single-assignment operator boundary."""

    def __init__(self, store: Any) -> None:
        super().__init__(store)
        self._operator_dependencies: YuvinProductControlDependencies | None = None

    def bind_operator_dependencies(
        self,
        dependencies: YuvinProductControlDependencies,
    ) -> None:
        if self._operator_dependencies is not None:
            raise RuntimeError("yuvin.product_control_dependencies_already_bound")
        self._operator_dependencies = dependencies

    @property
    def operator_dependencies(self) -> YuvinProductControlDependencies:
        if self._operator_dependencies is None:
            raise RuntimeError("yuvin.product_control_dependencies_not_bound")
        return self._operator_dependencies


@dataclass(frozen=True)
class YuvinOperatorServices:
    """The complete authority available to canonical operator routes."""

    action_services: YuvinActionServices
    proposal_intake_service: CanonicalProposalIntakeService
    canonical_action_flow_service: CanonicalActionFlowService
    product_control_plane: YuvinProductControlPlaneService
    consequence_passport_service: ConsequencePassportOperatorService
    principal_provider: Callable[[Request], TrustedActionPrincipal]


def operator_services_from_request(request: Request) -> YuvinOperatorServices:
    services = getattr(request.app.state, "yuvin_operator_services", None)
    if not isinstance(services, YuvinOperatorServices):
        raise RuntimeError("yuvin.operator_services_not_configured")
    return services


__all__ = [
    "YuvinOperatorProductControlPlane",
    "YuvinOperatorServices",
    "YuvinProductControlDependencies",
    "operator_services_from_request",
]
