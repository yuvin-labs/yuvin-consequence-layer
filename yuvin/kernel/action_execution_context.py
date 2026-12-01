"""Typed canonical consequence execution context."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from yuvin.kernel.action_writer_policy import ActionWriterPolicy


CANONICAL_EXECUTION_CONTEXT_SCHEMA_VERSION = "yuvin.canonical_execution_context.v1"
CANONICAL_EXECUTION_CONTEXT_VALIDATION_SCHEMA_VERSION = "yuvin.canonical_execution_context.validation.v1"


@dataclass(frozen=True)
class CanonicalExecutionContextValidation:
    valid: bool
    reason_codes: tuple[str, ...] = field(default_factory=tuple)
    schema_version: str = CANONICAL_EXECUTION_CONTEXT_VALIDATION_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "reason_codes",
            tuple(str(code or "").strip() for code in self.reason_codes if str(code or "").strip()),
        )

    @property
    def primary_reason(self) -> str:
        return self.reason_codes[0] if self.reason_codes else ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "valid": bool(self.valid),
            "reason_codes": list(self.reason_codes),
        }


@dataclass(frozen=True)
class CanonicalExecutionContext:
    tenant_id: str
    action_state_store: Any = field(compare=False, repr=False)
    transition_service: Any = field(compare=False, repr=False)
    reservation_service: Any = field(compare=False, repr=False)
    execution_service: Any = field(compare=False, repr=False)
    readback_owner: Any = field(compare=False, repr=False)
    writer_policy: ActionWriterPolicy | Any = field(compare=False, repr=False)
    compensation_owner: Any = field(default=None, compare=False, repr=False)
    service_ownership_hash: str = ""
    owner_id: str = "canonical_consequence_gateway"
    direct_executor_allowed: bool = False
    dispatch_executor_guard: Any = field(default=None, compare=False, repr=False)
    supervisor_bridge: Any = field(default=None, compare=False, repr=False)
    schema_version: str = CANONICAL_EXECUTION_CONTEXT_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "tenant_id", str(self.tenant_id or "").strip())
        object.__setattr__(self, "service_ownership_hash", str(self.service_ownership_hash or "").strip())
        object.__setattr__(
            self,
            "owner_id",
            str(self.owner_id or "canonical_consequence_gateway").strip() or "canonical_consequence_gateway",
        )

    def validate(
        self,
        *,
        expected_store: Any | None = None,
        expected_tenant_id: str = "",
    ) -> CanonicalExecutionContextValidation:
        return validate_canonical_execution_context(
            self,
            expected_store=expected_store,
            expected_tenant_id=expected_tenant_id,
        )

    def to_diagnostics(self) -> dict[str, Any]:
        validation = self.validate()
        return {
            "schema_version": self.schema_version,
            "validation": validation.to_dict(),
            "tenant_bound": bool(self.tenant_id),
            "owner_id": self.owner_id,
            "service_ownership_hash": self.service_ownership_hash,
            "direct_executor_allowed": bool(self.direct_executor_allowed),
            "dispatch_executor_guard_configured": self.dispatch_executor_guard
            is not None,
            "writer_policy": (
                self.writer_policy.to_diagnostics()
                if hasattr(self.writer_policy, "to_diagnostics")
                else {"configured": self.writer_policy is not None}
            ),
            "store_configured": self.action_state_store is not None,
            "transition_service_configured": self.transition_service is not None,
            "reservation_service_configured": self.reservation_service is not None,
            "execution_service_configured": self.execution_service is not None,
            "readback_owner_configured": self.readback_owner is not None,
            "compensation_owner_configured": self.compensation_owner is not None,
            "secret_values": "<never emitted>",
        }


def validate_canonical_execution_context(
    context: Any,
    *,
    expected_store: Any | None = None,
    expected_tenant_id: str = "",
) -> CanonicalExecutionContextValidation:
    if not isinstance(context, CanonicalExecutionContext):
        return CanonicalExecutionContextValidation(False, ("canonical_execution_context_required",))

    reasons: list[str] = []
    tenant = str(expected_tenant_id or "").strip()
    if not context.tenant_id:
        reasons.append("missing_tenant_id")
    elif tenant and context.tenant_id != tenant:
        reasons.append("tenant_id_mismatch")

    store = context.action_state_store
    if store is None or not callable(getattr(store, "get_action_v2", None)):
        reasons.append("missing_action_state_store")
    elif expected_store is not None and store is not expected_store:
        reasons.append("action_state_store_mismatch")

    writer_policy = context.writer_policy
    if writer_policy is None:
        reasons.append("missing_writer_policy")
    elif not bool(getattr(writer_policy, "enforced", False)):
        reasons.append("canonical_writer_policy_not_enforced")

    _require_service(
        reasons,
        context.transition_service,
        "missing_transition_service",
        ("create", "transition", "get_action"),
        store=store,
        store_reason="transition_service_store_mismatch",
    )
    _require_service(
        reasons,
        context.reservation_service,
        "missing_reservation_owner",
        ("reserve_after_authorization",),
        store=store,
        store_reason="reservation_owner_store_mismatch",
    )
    _require_service(
        reasons,
        context.execution_service,
        "missing_execution_membrane",
        ("execute_reserved",),
        store=store,
        store_reason="execution_membrane_store_mismatch",
    )
    _require_owner(
        reasons,
        context.readback_owner,
        "missing_readback_owner",
        ("request_retry", "get_by_command"),
    )
    _require_owner(
        reasons,
        context.compensation_owner,
        "missing_compensation_owner",
        ("start", "get_by_command"),
    )

    return CanonicalExecutionContextValidation(not reasons, tuple(dict.fromkeys(reasons)))


def _require_service(
    reasons: list[str],
    service: Any,
    missing_reason: str,
    methods: tuple[str, ...],
    *,
    store: Any,
    store_reason: str,
) -> None:
    if service is None:
        reasons.append(missing_reason)
        return
    for method in methods:
        if not callable(getattr(service, method, None)):
            reasons.append(missing_reason)
            return
    if store is not None and getattr(service, "_store", store) is not store:
        reasons.append(store_reason)


def _require_owner(
    reasons: list[str],
    owner: Any,
    missing_reason: str,
    methods: tuple[str, ...],
) -> None:
    if owner is None:
        reasons.append(missing_reason)
        return
    for method in methods:
        if not callable(getattr(owner, method, None)):
            reasons.append(missing_reason)
            return


__all__ = [
    "CANONICAL_EXECUTION_CONTEXT_SCHEMA_VERSION",
    "CANONICAL_EXECUTION_CONTEXT_VALIDATION_SCHEMA_VERSION",
    "CanonicalExecutionContext",
    "CanonicalExecutionContextValidation",
    "validate_canonical_execution_context",
]
