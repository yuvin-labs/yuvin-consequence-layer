"""Phase 3 consequence reservation ownership.

This module keeps reservation ownership behind the canonical writer. It does
not invoke connectors and does not use the legacy in-memory effect ledger.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from typing import Any

from yuvin.kernel.action_lifecycle import (
    ActionState,
    ArtifactKind,
    ArtifactRef,
    ComponentPrincipalContext,
    TransitionEvidence,
    validate_transition_evidence_v2,
)
from yuvin.kernel.action_transition_artifacts import (
    ArtifactResolver,
    InMemoryArtifactResolver,
    TransactionMaterializingArtifactResolver,
    resolve_transition_evidence,
)
from yuvin.kernel.action_proposal_intake_contracts import sha256_payload
from yuvin.kernel.action_transition_service import (
    TRANSITION_POLICY,
    TransitionActionCommand,
    TransitionActionResult,
    transition_command_fingerprint,
)
from yuvin.kernel.stable_identity import stable_id


ACTION_RESERVATION_SCHEMA_VERSION = "yuvin.action_reservation.v1"


@dataclass(frozen=True)
class ExposureReservationRequirementV1:
    dimension_id: str
    amount_minor: int
    limit_amount_minor: int
    currency: str
    window_seconds: int

    def __post_init__(self) -> None:
        for field_name in ("dimension_id", "currency"):
            value = str(getattr(self, field_name) or "").strip().lower()
            if not value:
                raise ValueError(f"exposure {field_name} is required")
            object.__setattr__(self, field_name, value)
        for field_name in ("amount_minor", "limit_amount_minor", "window_seconds"):
            value = int(getattr(self, field_name))
            if value <= 0:
                raise ValueError(f"exposure {field_name} must be positive")
            object.__setattr__(self, field_name, value)
        if self.amount_minor > self.limit_amount_minor:
            raise ValueError("exposure amount exceeds configured limit")

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "ExposureReservationRequirementV1":
        return cls(**dict(value))

    def to_dict(self) -> dict[str, Any]:
        return {
            "dimension_id": self.dimension_id,
            "amount_minor": self.amount_minor,
            "limit_amount_minor": self.limit_amount_minor,
            "currency": self.currency,
            "window_seconds": self.window_seconds,
        }


@dataclass(frozen=True)
class ConsequenceReservationCommand:
    tenant_id: str
    action_id: str
    expected_state_version: int
    command_id: str
    effect_id: str
    external_authority_domain_id: str = ""
    semantic_lock_id: str = ""
    mandate_use_id: str = ""
    exposure_requirements: tuple[ExposureReservationRequirementV1 | Mapping[str, Any], ...] = ()
    source_system: str = "consequence_gateway"
    schema_version: str = ACTION_RESERVATION_SCHEMA_VERSION

    def __post_init__(self) -> None:
        for field_name in ("tenant_id", "action_id", "command_id", "effect_id"):
            value = str(getattr(self, field_name) or "").strip()
            if not value:
                raise ValueError(f"{field_name} is required")
            object.__setattr__(self, field_name, value)
        if int(self.expected_state_version) < 1:
            raise ValueError("expected_state_version must be positive")
        object.__setattr__(self, "expected_state_version", int(self.expected_state_version))
        object.__setattr__(self, "semantic_lock_id", str(self.semantic_lock_id or "").strip())
        object.__setattr__(
            self,
            "external_authority_domain_id",
            str(self.external_authority_domain_id or "").strip(),
        )
        object.__setattr__(self, "mandate_use_id", str(self.mandate_use_id or "").strip())
        object.__setattr__(self, "source_system", str(self.source_system or "consequence_gateway").strip())
        object.__setattr__(
            self,
            "exposure_requirements",
            tuple(
                value
                if isinstance(value, ExposureReservationRequirementV1)
                else ExposureReservationRequirementV1.from_mapping(value)
                for value in self.exposure_requirements or ()
            ),
        )
        dimensions = [item.dimension_id for item in self.exposure_requirements]
        if len(dimensions) != len(set(dimensions)):
            raise ValueError("duplicate exposure dimension")

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "action_id": self.action_id,
            "expected_state_version": self.expected_state_version,
            "command_id": self.command_id,
            "effect_id": self.effect_id,
            "external_authority_domain_id": self.external_authority_domain_id,
            "semantic_lock_id": self.semantic_lock_id,
            "mandate_use_id": self.mandate_use_id,
            "exposure_requirements": [
                item.to_dict() for item in self.exposure_requirements
            ],
            "source_system": self.source_system,
            "schema_version": self.schema_version,
        }

    def with_exposure(
        self,
        *requirements: Mapping[str, Any] | ExposureReservationRequirementV1,
    ) -> "ConsequenceReservationCommand":
        return replace(self, exposure_requirements=tuple(requirements))


@dataclass(frozen=True)
class ConsequenceReservationResult:
    record: Any
    transition: Any
    reservation: Mapping[str, Any]
    event_id: str
    receipt_id: str
    duplicate_blocked: bool = False
    idempotent_replay: bool = False
    schema_version: str = ACTION_RESERVATION_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "record": self.record.to_dict() if hasattr(self.record, "to_dict") else self.record,
            "transition": self.transition.to_dict() if hasattr(self.transition, "to_dict") else self.transition,
            "reservation": dict(self.reservation),
            "event_id": self.event_id,
            "receipt_id": self.receipt_id,
            "duplicate_blocked": self.duplicate_blocked,
            "idempotent_replay": self.idempotent_replay,
            "schema_version": self.schema_version,
        }


class CanonicalConsequenceReservationService:
    """Reserve durable consequence ownership after `AUTHORIZED`."""

    def __init__(
        self,
        *,
        store: Any,
        artifact_resolver: ArtifactResolver | None = None,
        authorization_liveness_validator: Any | None = None,
        external_authority_domain_resolver: Any | None = None,
    ) -> None:
        self._store = store
        self._artifact_resolver = artifact_resolver or InMemoryArtifactResolver(())
        self._authorization_liveness_validator = authorization_liveness_validator
        self._external_authority_domain_resolver = (
            external_authority_domain_resolver
        )

    def reserve_after_authorization(
        self,
        command: ConsequenceReservationCommand,
        *,
        principal: ComponentPrincipalContext | None = None,
    ) -> ConsequenceReservationResult:
        reserve_atomically = getattr(self._store, "reserve_consequence_and_transition_v2", None)
        if not callable(reserve_atomically):
            raise ValueError("durable consequence reservation store required")
        validate_authority = getattr(
            self._authorization_liveness_validator,
            "validate_reservation_authority",
            None,
        )
        live_lease = None
        if callable(validate_authority):
            live_lease = validate_authority(
                tenant_id=command.tenant_id,
                action_id=command.action_id,
                expected_state_version=command.expected_state_version,
                effect_id=command.effect_id,
                mandate_use_id=command.mandate_use_id,
                exposure_requirements=tuple(
                    item.to_dict() for item in command.exposure_requirements
                ),
            )
        external_domain = str(
            command.external_authority_domain_id or ""
        ).strip()
        resolve_domain = getattr(
            self._external_authority_domain_resolver,
            "resolve_external_authority_domain",
            None,
        )
        if live_lease is not None and callable(resolve_domain):
            try:
                external_domain = str(
                    resolve_domain(
                        tenant_id=command.tenant_id,
                        connection_binding_hash=(
                            live_lease.connection_binding_hash
                        ),
                    )
                    or ""
                ).strip()
            except ValueError:
                if str(live_lease.connector_id).startswith("yuvin."):
                    external_domain = (
                        f"internal:{live_lease.connector_id}"
                    )
                else:
                    raise
        if (
            live_lease is not None
            and callable(resolve_domain)
            and not external_domain
        ):
            raise ValueError("trusted external authority domain is required")
        lease_external_domain = str(
            getattr(
                live_lease,
                "external_authority_domain_id",
                "",
            )
            or ""
        ).strip()
        if (
            live_lease is not None
            and lease_external_domain
            and external_domain != lease_external_domain
        ):
            raise ValueError(
                "reservation external authority domain does not match "
                "authorization lease"
            )
        if not external_domain:
            external_domain = f"tenant:{command.tenant_id}"
        command = replace(
            command,
            external_authority_domain_id=external_domain,
        )
        actor = principal or _principal(command)
        transition_command = _transition_command_for_reservation(command)
        materializations = _reservation_artifact_materializations(
            command,
            transition_command,
            store=self._store,
            resolver=self._artifact_resolver,
        )
        resolved = _resolve_and_validate(
            transition_command,
            actor,
            resolver=(
                TransactionMaterializingArtifactResolver(
                    self._artifact_resolver,
                    materializations,
                )
                if materializations
                else self._artifact_resolver
            ),
        )
        transition_ids = _transition_ids(transition_command)
        fingerprint = transition_command_fingerprint(
            transition_command,
            principal=actor,
            evidence=resolved.evidence,
        )
        try:
            result = reserve_atomically(
                transition_command,
                principal=actor,
                command_fingerprint=fingerprint,
                resolved_evidence=resolved.evidence,
                transition_id=transition_ids["transition_id"],
                event_id=transition_ids["event_id"],
                receipt_id=transition_ids["receipt_id"],
                effect_id=command.effect_id,
                external_authority_domain_id=(
                    command.external_authority_domain_id
                ),
                semantic_lock_id=command.semantic_lock_id,
                mandate_use_id=command.mandate_use_id,
                exposure_requirements=tuple(
                    item.to_dict() for item in command.exposure_requirements
                ),
                artifact_materializations=materializations,
                artifact_registry=self._artifact_resolver if materializations else None,
            )
            return ConsequenceReservationResult(
                record=result.record,
                transition=result.transition,
                reservation={
                    **command.to_dict(),
                    "idempotent_replay": bool(getattr(result, "idempotent_replay", False)),
                },
                event_id=result.event_id,
                receipt_id=result.receipt_id,
                idempotent_replay=bool(getattr(result, "idempotent_replay", False)),
            )
        except ValueError as exc:
            duplicate_reason = _duplicate_reason_code(str(exc))
            if not duplicate_reason:
                raise
            duplicate = self._transition_duplicate_blocked(command, actor, duplicate_reason)
            return ConsequenceReservationResult(
                record=duplicate.record,
                transition=duplicate.transition,
                reservation={**command.to_dict(), "duplicate_reason": duplicate_reason},
                event_id=duplicate.event_id,
                receipt_id=duplicate.receipt_id,
                duplicate_blocked=True,
                idempotent_replay=bool(getattr(duplicate, "idempotent_replay", False)),
            )

    def _transition_duplicate_blocked(
        self,
        command: ConsequenceReservationCommand,
        principal: ComponentPrincipalContext,
        reason_code: str,
    ) -> TransitionActionResult:
        duplicate_command = _transition_command_for_duplicate(command, reason_code)
        materializations = _reservation_artifact_materializations(
            command,
            duplicate_command,
            store=self._store,
            resolver=self._artifact_resolver,
        )
        from yuvin.kernel.action_transition_service import CanonicalActionTransitionService

        return CanonicalActionTransitionService(
            store=self._store,
            artifact_resolver=self._artifact_resolver,
        ).transition(
            duplicate_command,
            principal=principal,
            artifact_materializations=materializations,
        )


def _principal(command: ConsequenceReservationCommand) -> ComponentPrincipalContext:
    return ComponentPrincipalContext(
        tenant_id=command.tenant_id,
        principal_id="kernel:consequence_gateway",
        component_class="consequence_gateway",
        allowed_transition_roles=("consequence_gateway",),
    )


def _artifact(
    command: ConsequenceReservationCommand,
    kind: ArtifactKind,
    artifact_id: str,
) -> ArtifactRef:
    payload = _reservation_artifact_payload(command, kind=kind, artifact_id=artifact_id)
    return ArtifactRef(
        tenant_id=command.tenant_id,
        kind=kind,
        artifact_id=artifact_id,
        subject_action_id=command.action_id,
        subject_effect_id=command.effect_id,
        source_system=command.source_system,
        content_sha256=sha256_payload(payload),
    )


def _reservation_artifact_payload(
    command: ConsequenceReservationCommand,
    *,
    kind: ArtifactKind,
    artifact_id: str,
) -> dict[str, Any]:
    """Secret-free normalized reservation facts committed with ownership."""

    return {
        "schema_version": ACTION_RESERVATION_SCHEMA_VERSION,
        "artifact_kind": kind.value,
        "artifact_id": artifact_id,
        "tenant_id": command.tenant_id,
        "action_id": command.action_id,
        "effect_id": command.effect_id,
        "source_system": command.source_system,
        "command_id": command.command_id,
        "external_authority_domain_id": command.external_authority_domain_id,
        "semantic_lock_id": command.semantic_lock_id,
        "mandate_use_id": command.mandate_use_id,
        "exposure_requirements": [item.to_dict() for item in command.exposure_requirements],
    }


def _reservation_artifact_materializations(
    command: ConsequenceReservationCommand,
    transition_command: TransitionActionCommand,
    *,
    store: Any,
    resolver: ArtifactResolver,
) -> tuple[tuple[ArtifactRef, dict[str, Any]], ...]:
    if not _supports_atomic_materialization(store, resolver):
        raise ValueError("same_domain_artifact_materialization_required")
    materializations = tuple(
        (
            ref,
            _reservation_artifact_payload(command, kind=ref.kind, artifact_id=ref.artifact_id),
        )
        for ref in transition_command.evidence.refs
    )
    if any(sha256_payload(payload) != ref.content_sha256 for ref, payload in materializations):
        raise ValueError("reservation artifact materialization hash mismatch")
    return materializations


def _supports_atomic_materialization(store: Any, resolver: ArtifactResolver) -> bool:
    store_domain = getattr(store, "transaction_domain_id", None)
    resolver_domain = getattr(resolver, "transaction_domain_id", None)
    return bool(
        store_domain is not None
        and resolver_domain is not None
        and str(store_domain) == str(resolver_domain)
        and callable(getattr(resolver, "register_artifact_on_connection", None))
    )


def _transition_command_for_reservation(command: ConsequenceReservationCommand) -> TransitionActionCommand:
    refs = [
        _artifact(command, ArtifactKind.EFFECT_RESERVATION, f"effect-reservation:{command.effect_id}"),
        _artifact(command, ArtifactKind.SEMANTIC_LOCK_RESERVATION, f"semantic-lock:{command.semantic_lock_id or command.effect_id}"),
    ]
    if command.mandate_use_id:
        refs.append(_artifact(command, ArtifactKind.MANDATE_USE_RESERVATION, f"mandate-use:{command.mandate_use_id}"))
    for requirement in command.exposure_requirements:
        refs.append(
            _artifact(
                command,
                ArtifactKind.EXPOSURE_RESERVATION,
                "exposure:" + stable_id(
                    "exposure_reservation",
                    requirement.to_dict(),
                    n=24,
                ),
            )
        )
    return TransitionActionCommand(
        tenant_id=command.tenant_id,
        action_id=command.action_id,
        expected_state=ActionState.AUTHORIZED,
        expected_state_version=command.expected_state_version,
        to_state=ActionState.RESERVED,
        command_id=command.command_id,
        reason_code="business_effect_reserved",
        evidence=TransitionEvidence(refs=tuple(refs), operation_id=command.effect_id),
    )


def _transition_command_for_duplicate(
    command: ConsequenceReservationCommand,
    reason_code: str,
) -> TransitionActionCommand:
    duplicate_ref = _artifact(
        command,
        ArtifactKind.DUPLICATE_EFFECT_OWNER,
        stable_id(
            "duplicate_effect_owner",
            {
                "tenant_id": command.tenant_id,
                "action_id": command.action_id,
                "effect_id": command.effect_id,
                "semantic_lock_id": command.semantic_lock_id,
                "reason_code": reason_code,
            },
            n=18,
        ),
    )
    return TransitionActionCommand(
        tenant_id=command.tenant_id,
        action_id=command.action_id,
        expected_state=ActionState.AUTHORIZED,
        expected_state_version=command.expected_state_version,
        to_state=ActionState.DUPLICATE_BLOCKED,
        command_id=stable_id("duplicate_block_command", command.to_dict(), n=18),
        reason_code=reason_code,
        evidence=TransitionEvidence(refs=(duplicate_ref,), operation_id=command.effect_id),
    )


def _resolve_and_validate(
    command: TransitionActionCommand,
    principal: ComponentPrincipalContext,
    *,
    resolver: ArtifactResolver,
) -> Any:
    roles, reason_codes = TRANSITION_POLICY[(command.expected_state, command.to_state)]
    if roles.isdisjoint(principal.allowed_transition_roles):
        raise ValueError("principal role cannot reserve consequence ownership")
    if command.reason_code not in reason_codes:
        raise ValueError(f"reason_code not allowed for reservation: {command.reason_code}")
    resolved = resolve_transition_evidence(
        command.evidence,
        resolver=resolver,
        tenant_id=command.tenant_id,
        action_id=command.action_id,
    )
    validate_transition_evidence_v2(
        command.expected_state,
        command.to_state,
        resolved.evidence,
        tenant_id=command.tenant_id,
        action_id=command.action_id,
    )
    return resolved


def _transition_ids(command: TransitionActionCommand) -> dict[str, str]:
    state_version = command.expected_state_version + 1
    transition_id = stable_id(
        "action_state_transition",
        {
            "tenant_id": command.tenant_id,
            "action_id": command.action_id,
            "from_state": command.expected_state.value,
            "to_state": command.to_state.value,
            "expected_state_version": command.expected_state_version,
            "state_version": state_version,
            "command_id": command.command_id,
        },
        n=18,
    )
    event_id = stable_id(
        "action_state_transition_event",
        {"tenant_id": command.tenant_id, "transition_id": transition_id},
        n=24,
    )
    receipt_id = stable_id(
        "action_state_transition_receipt",
        {"tenant_id": command.tenant_id, "event_id": event_id, "transition_id": transition_id},
        n=24,
    )
    return {"transition_id": transition_id, "event_id": event_id, "receipt_id": receipt_id}


def _duplicate_reason_code(error: str) -> str:
    normalized = str(error or "").strip().lower()
    if "duplicate effect" in normalized:
        return "duplicate_effect_reserved"
    if "duplicate semantic lock" in normalized:
        return "semantic_lock_conflict"
    if "duplicate mandate" in normalized:
        return "duplicate_effect_reserved"
    return ""


__all__ = [
    "ACTION_RESERVATION_SCHEMA_VERSION",
    "CanonicalConsequenceReservationService",
    "ConsequenceReservationCommand",
    "ConsequenceReservationResult",
    "ExposureReservationRequirementV1",
]
