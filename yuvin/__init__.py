"""Public Consequence Layer facade."""
from __future__ import annotations

from yuvin.kernel.action_lifecycle import ActionRecord, ActionState


__all__ = [
    "ActionRecord",
    "ActionState",
    "YuvinRuntime",
]

_LAZY_SURFACE_EXPORTS = {
    "YuvinRuntime": ("yuvin.runtime", "YuvinRuntime"),
    "CanonicalProposalEnvelopeV1": ("yuvin.proposals", "CanonicalProposalEnvelopeV1"),
    "CanonicalProposalIntakeService": ("yuvin.proposals", "CanonicalProposalIntakeService"),
    "ConnectorActionContractSnapshotV2": ("yuvin.proposals", "ConnectorActionContractSnapshotV2"),
    "UntrustedActionProposalCandidateV1": ("yuvin.proposals", "UntrustedActionProposalCandidateV1"),
    "YuvinAppSettings": ("yuvin.app_settings", "YuvinAppSettings"),
    "YuvinServiceContainer": ("yuvin.service_container", "YuvinServiceContainer"),
    "create_yuvin_app": ("yuvin.app", "create_yuvin_app"),
    "submit_action_proposal": ("yuvin.proposals", "submit_action_proposal"),
}


def __getattr__(name: str):
    if name not in _LAZY_SURFACE_EXPORTS:
        raise AttributeError(f"module 'yuvin' has no attribute {name!r}")
    module_name, attr_name = _LAZY_SURFACE_EXPORTS[name]
    from importlib import import_module

    value = getattr(import_module(module_name), attr_name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(__all__) | set(_LAZY_SURFACE_EXPORTS))
