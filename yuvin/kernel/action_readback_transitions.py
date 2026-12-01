"""Phase 3 canonical readback-owned action transitions."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from yuvin.kernel.action_lifecycle import (
    ActionState,
    ArtifactKind,
    ArtifactRef,
    ComponentPrincipalContext,
    ConnectorAttemptStatus,
    TransitionEvidence,
    validate_transition_evidence_v2,
)
from yuvin.kernel.action_transition_artifacts import (
    ArtifactResolver,
    InMemoryArtifactResolver,
    resolve_transition_evidence,
)
from yuvin.kernel.action_transition_service import (
    CanonicalActionTransitionService,
    TRANSITION_POLICY,
    TransitionActionCommand,
)
from yuvin.kernel.action_proposal_intake_contracts import sha256_payload
from yuvin.kernel.readback import ReadbackDecision
from yuvin.kernel.stable_identity import stable_id


ACTION_READBACK_TRANSITION_SCHEMA_VERSION = "yuvin.action_readback_transition.v1"


def _plain(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, datetime):
        return value.isoformat()
    if hasattr(value, "to_dict"):
        return _plain(value.to_dict())
    if isinstance(value, Mapping):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_plain(item) for item in value]
    return str(value)


def _mapping(value: Any) -> dict[str, Any]:
    if isinstance(value, Mapping):
        return dict(value)
    to_dict = getattr(value, "to_dict", None)
    if callable(to_dict):
        converted = to_dict()
        if isinstance(converted, Mapping):
            return dict(converted)
    return {}


@dataclass(frozen=True)
class ReadbackTransitionCommand:
    tenant_id: str
    action_id: str
    expected_state_version: int
    effect_id: str
    operation_id: str
    commit_token: str
    readback_plan_id: str
    source_system: str
    decision: ReadbackDecision
    attempt_id: str = ""
    trusted_source_systems: tuple[str, ...] = ()
    command_id: str = ""
    schema_version: str = ACTION_READBACK_TRANSITION_SCHEMA_VERSION

    def __post_init__(self) -> None:
        for field_name in (
            "tenant_id",
            "action_id",
            "effect_id",
            "operation_id",
            "commit_token",
            "readback_plan_id",
            "source_system",
        ):
            value = str(getattr(self, field_name) or "").strip()
            if not value:
                raise ValueError(f"{field_name} is required")
            object.__setattr__(self, field_name, value)
        if int(self.expected_state_version) < 1:
            raise ValueError("expected_state_version must be positive")
        object.__setattr__(self, "expected_state_version", int(self.expected_state_version))
        object.__setattr__(self, "attempt_id", str(self.attempt_id or "").strip())
        object.__setattr__(
            self,
            "trusted_source_systems",
            tuple(str(item or "").strip() for item in self.trusted_source_systems if str(item or "").strip()),
        )
        if not isinstance(self.decision, ReadbackDecision):
            raise TypeError("decision must be ReadbackDecision")
        command_id = str(self.command_id or "").strip()
        if not command_id:
            command_id = stable_id(
                "readback_transition_command",
                {
                    "tenant_id": self.tenant_id,
                    "action_id": self.action_id,
                    "expected_state_version": self.expected_state_version,
                    "decision_id": self.decision.decision_id,
                    "verification_status": self.decision.verification_status,
                    "consistency_status": self.decision.consistency_status,
                },
                n=18,
            )
        object.__setattr__(self, "command_id", command_id)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "action_id": self.action_id,
            "expected_state_version": self.expected_state_version,
            "effect_id": self.effect_id,
            "operation_id": self.operation_id,
            "commit_token": self.commit_token,
            "readback_plan_id": self.readback_plan_id,
            "source_system": self.source_system,
            "decision": self.decision.to_dict(),
            "attempt_id": self.attempt_id,
            "trusted_source_systems": list(self.trusted_source_systems),
            "command_id": self.command_id,
            "schema_version": self.schema_version,
        }


@dataclass(frozen=True)
class ReadbackTransitionResult:
    record: Any
    transition: Any | None
    decision: ReadbackDecision
    applied: bool
    pending_reason: str = ""
    event_id: str = ""
    receipt_id: str = ""
    idempotent_replay: bool = False
    schema_version: str = ACTION_READBACK_TRANSITION_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "record": self.record.to_dict() if hasattr(self.record, "to_dict") else self.record,
            "transition": (
                self.transition.to_dict()
                if self.transition is not None and hasattr(self.transition, "to_dict")
                else self.transition
            ),
            "decision": self.decision.to_dict(),
            "applied": self.applied,
            "pending_reason": self.pending_reason,
            "event_id": self.event_id,
            "receipt_id": self.receipt_id,
            "idempotent_replay": self.idempotent_replay,
            "schema_version": self.schema_version,
        }


class CanonicalActionReadbackTransitionService:
    """Own canonical action transitions driven by source-bound readback."""

    def __init__(
        self,
        *,
        store: Any,
        artifact_resolver: ArtifactResolver | None = None,
    ) -> None:
        self._store = store
        self._artifact_resolver = artifact_resolver or InMemoryArtifactResolver(())

    def apply(
        self,
        command: ReadbackTransitionCommand,
        *,
        principal: ComponentPrincipalContext | None = None,
    ) -> ReadbackTransitionResult:
        pending_reason = _binding_gap(command)
        if pending_reason:
            return ReadbackTransitionResult(
                record=_current_record(self._store, command),
                transition=None,
                decision=command.decision,
                applied=False,
                pending_reason=pending_reason,
            )

        target = _target_for_decision(command.decision)
        if target is None:
            return ReadbackTransitionResult(
                record=_current_record(self._store, command),
                transition=None,
                decision=command.decision,
                applied=False,
                pending_reason="readback_decision_unresolved",
            )

        actor = principal or _principal(command)
        transition_command = _transition_command(command, target_state=target[0], reason_code=target[1])
        materializations = _readback_artifact_materializations(
            command,
            transition_command,
            target_state=target[0],
            reason_code=target[1],
            store=self._store,
            resolver=self._artifact_resolver,
        )
        attempt_resolution = None
        if command.attempt_id:
            attempt_resolution = {
                "attempt_id": command.attempt_id,
                "expected_status": ConnectorAttemptStatus.READBACK_REQUIRED,
                "to_status": ConnectorAttemptStatus.READBACK_RESOLVED,
                "observation": {
                    "status": "readback_resolved",
                    "readback_decision_id": command.decision.decision_id,
                    "action_state": target[0].value,
                },
            }
        result = CanonicalActionTransitionService(
            store=self._store,
            artifact_resolver=self._artifact_resolver,
        ).transition(
            transition_command,
            principal=actor,
            artifact_materializations=materializations,
            attempt_resolution=attempt_resolution,
        )
        return ReadbackTransitionResult(
            record=result.record,
            transition=result.transition,
            decision=command.decision,
            applied=True,
            event_id=result.event_id,
            receipt_id=result.receipt_id,
            idempotent_replay=result.idempotent_replay,
        )


def _current_record(store: Any, command: ReadbackTransitionCommand) -> Any:
    get_action = getattr(store, "get_action_v2", None)
    if not callable(get_action):
        raise ValueError("readback transition store must expose get_action_v2")
    record = get_action(command.tenant_id, command.action_id)
    if record is None:
        raise ValueError(f"unknown action_id: {command.action_id}")
    if int(getattr(record, "state_version", 0) or 0) != command.expected_state_version:
        raise ValueError(
            "stale action state_version: "
            f"expected {command.expected_state_version}, got {getattr(record, 'state_version', 0)}"
        )
    return record


def _principal(command: ReadbackTransitionCommand) -> ComponentPrincipalContext:
    return ComponentPrincipalContext(
        tenant_id=command.tenant_id,
        principal_id="kernel:readback_kernel",
        component_class="readback_kernel",
        allowed_transition_roles=("readback_kernel",),
    )


def _binding_gap(command: ReadbackTransitionCommand) -> str:
    decision = command.decision
    trusted = command.trusted_source_systems or (command.source_system,)
    if decision.source_system not in trusted or decision.source_system != command.source_system:
        return "untrusted_readback_source"
    if decision.plan_id != command.readback_plan_id:
        return "readback_plan_mismatch"
    metadata = _mapping(decision.metadata)
    binding = _mapping(metadata.get("source_binding") or {})
    required = {
        "action_id": command.action_id,
        "effect_id": command.effect_id,
        "operation_id": command.operation_id,
        "commit_token": command.commit_token,
        "readback_plan_id": command.readback_plan_id,
        "source_system": command.source_system,
    }
    if any(str(binding.get(key) or "").strip() != value for key, value in required.items()):
        return "source_identity_binding_required"
    return ""


def _target_for_decision(decision: ReadbackDecision) -> tuple[ActionState, str] | None:
    status = str(decision.verification_status or "").strip().lower()
    consistency = str(decision.consistency_status or "").strip().lower()
    if status in {"readback_verified", "verified", "source_of_truth_verified"}:
        if decision.observed and decision.commit_token_observed and consistency == "consistent":
            return (ActionState.VERIFIED, "source_of_truth_verified")
        return None
    if status in {"pending_settlement", "settlement_pending"} or consistency in {
        "source_lagging",
        "awaiting_second_witness",
    }:
        return (ActionState.SETTLEMENT_PENDING, "source_lag")
    if status in {"needs_compensation", "compensation_required"} or consistency == "diverged":
        return (ActionState.COMPENSATION_REQUIRED, "source_diverged")
    return None


def _artifact(
    command: ReadbackTransitionCommand,
    kind: ArtifactKind,
    artifact_id: str,
    payload: Mapping[str, Any],
) -> ArtifactRef:
    return ArtifactRef(
        tenant_id=command.tenant_id,
        kind=kind,
        artifact_id=artifact_id,
        subject_action_id=command.action_id,
        subject_effect_id=command.effect_id,
        source_system=command.source_system,
        content_sha256=sha256_payload(_plain(payload)),
    )


def _transition_command(
    command: ReadbackTransitionCommand,
    *,
    target_state: ActionState,
    reason_code: str,
) -> TransitionActionCommand:
    refs = [
        _artifact(
            command,
            ArtifactKind.READBACK_DECISION,
            f"readback-decision:{command.decision.decision_id}",
            _readback_decision_artifact_payload(command),
        )
    ]
    if target_state == ActionState.SETTLEMENT_PENDING:
        refs.append(
            _artifact(
                command,
                ArtifactKind.OBLIGATION,
                stable_id("readback-obligation", command.to_dict(), n=18),
                _readback_auxiliary_artifact_payload(
                    command,
                    kind=ArtifactKind.OBLIGATION,
                    artifact_id=stable_id("readback-obligation", command.to_dict(), n=18),
                    reason_code=reason_code,
                ),
            )
        )
    if target_state == ActionState.COMPENSATION_REQUIRED:
        refs.append(
            _artifact(
                command,
                ArtifactKind.COMPENSATION_PLAN,
                stable_id("readback-compensation-plan", command.to_dict(), n=18),
                _readback_auxiliary_artifact_payload(
                    command,
                    kind=ArtifactKind.COMPENSATION_PLAN,
                    artifact_id=stable_id("readback-compensation-plan", command.to_dict(), n=18),
                    reason_code=reason_code,
                ),
            )
        )
    return TransitionActionCommand(
        tenant_id=command.tenant_id,
        action_id=command.action_id,
        expected_state=ActionState.READBACK_PENDING,
        expected_state_version=command.expected_state_version,
        to_state=target_state,
        command_id=command.command_id,
        reason_code=reason_code,
        evidence=TransitionEvidence(
            refs=tuple(refs),
            observed_state_hash=stable_id("readback-observed-state", command.decision.state, n=32),
            operation_id=command.operation_id,
            commit_token=command.commit_token,
        ),
    )


def _readback_decision_artifact_payload(command: ReadbackTransitionCommand) -> dict[str, Any]:
    """Persist a secret-free trusted decision binding, not source response data."""

    decision = command.decision
    return {
        "schema_version": ACTION_READBACK_TRANSITION_SCHEMA_VERSION,
        "artifact_kind": ArtifactKind.READBACK_DECISION.value,
        "decision_id": decision.decision_id,
        "plan_id": decision.plan_id,
        "contract_id": decision.contract_id,
        "source_system": decision.source_system,
        "observed": bool(decision.observed),
        "commit_token_observed": bool(decision.commit_token_observed),
        "consistency_status": decision.consistency_status,
        "verification_status": decision.verification_status,
        "reason": decision.reason,
        "needs_compensation": bool(decision.needs_compensation),
        "state_hash": sha256_payload(_plain(decision.state)),
        "tenant_id": command.tenant_id,
        "action_id": command.action_id,
        "effect_id": command.effect_id,
        "operation_id": command.operation_id,
        "commit_token_hash": sha256_payload({"commit_token": command.commit_token}),
        "readback_plan_id": command.readback_plan_id,
        "attempt_id": command.attempt_id,
    }


def _readback_auxiliary_artifact_payload(
    command: ReadbackTransitionCommand,
    *,
    kind: ArtifactKind,
    artifact_id: str,
    reason_code: str,
) -> dict[str, Any]:
    return {
        "schema_version": ACTION_READBACK_TRANSITION_SCHEMA_VERSION,
        "artifact_kind": kind.value,
        "artifact_id": artifact_id,
        "tenant_id": command.tenant_id,
        "action_id": command.action_id,
        "effect_id": command.effect_id,
        "operation_id": command.operation_id,
        "readback_plan_id": command.readback_plan_id,
        "decision_id": command.decision.decision_id,
        "reason_code": reason_code,
    }


def _readback_artifact_materializations(
    command: ReadbackTransitionCommand,
    transition_command: TransitionActionCommand,
    *,
    target_state: ActionState,
    reason_code: str,
    store: Any,
    resolver: ArtifactResolver,
) -> tuple[tuple[ArtifactRef, dict[str, Any]], ...]:
    if not _supports_atomic_materialization(store, resolver):
        raise ValueError("same_domain_artifact_materialization_required")
    materializations = tuple(
        (
            ref,
            (
                _readback_decision_artifact_payload(command)
                if ref.kind is ArtifactKind.READBACK_DECISION
                else _readback_auxiliary_artifact_payload(
                    command,
                    kind=ref.kind,
                    artifact_id=ref.artifact_id,
                    reason_code=reason_code,
                )
            ),
        )
        for ref in transition_command.evidence.refs
    )
    if any(sha256_payload(payload) != ref.content_sha256 for ref, payload in materializations):
        raise ValueError("readback artifact materialization hash mismatch")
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


def _resolve_and_validate(
    command: TransitionActionCommand,
    principal: ComponentPrincipalContext,
    *,
    resolver: ArtifactResolver,
) -> Any:
    roles, reason_codes = TRANSITION_POLICY[(command.expected_state, command.to_state)]
    if roles.isdisjoint(principal.allowed_transition_roles):
        raise ValueError("principal role cannot perform readback transition")
    if command.reason_code not in reason_codes:
        raise ValueError(f"reason_code not allowed for readback: {command.reason_code}")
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


__all__ = [
    "ACTION_READBACK_TRANSITION_SCHEMA_VERSION",
    "CanonicalActionReadbackTransitionService",
    "ReadbackTransitionCommand",
    "ReadbackTransitionResult",
]
