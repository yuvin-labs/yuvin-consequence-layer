"""Canonical Yuvin action lifecycle contracts.

This module is deliberately independent from retired product surfaces and
organs. It defines action state only; task, process, proof, connector, and
obligation domains keep their own typed state machines.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, fields
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from yuvin.kernel.stable_identity import stable_id


ACTION_LIFECYCLE_SCHEMA_VERSION = "yuvin.action_lifecycle.v1"
ACTION_LIFECYCLE_V2_SCHEMA_VERSION = "yuvin.action_lifecycle.v2"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _plain(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, Enum):
        return value.value
    if hasattr(value, "to_dict"):
        return _plain(value.to_dict())
    if isinstance(value, Mapping):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_plain(item) for item in value]
    return str(value)


def _dataclass_dict(value: Any) -> dict[str, Any]:
    return {item.name: _plain(getattr(value, item.name)) for item in fields(value)}


class ActionState(str, Enum):
    PROPOSED = "PROPOSED"
    EVIDENCE_VERIFIED = "EVIDENCE_VERIFIED"
    PENDING_APPROVAL = "PENDING_APPROVAL"
    AUTHORIZED = "AUTHORIZED"
    RESERVED = "RESERVED"
    EXECUTING = "EXECUTING"
    READBACK_PENDING = "READBACK_PENDING"
    SETTLEMENT_PENDING = "SETTLEMENT_PENDING"
    COMPENSATION_REQUIRED = "COMPENSATION_REQUIRED"
    VERIFIED = "VERIFIED"
    REJECTED = "REJECTED"
    DENIED = "DENIED"
    DUPLICATE_BLOCKED = "DUPLICATE_BLOCKED"
    EXPIRED = "EXPIRED"
    REVOKED = "REVOKED"
    CANCELLED = "CANCELLED"
    EXECUTION_FAILED = "EXECUTION_FAILED"
    COMPENSATED = "COMPENSATED"
    COMPENSATION_FAILED = "COMPENSATION_FAILED"


class ArtifactKind(str, Enum):
    EVIDENCE_DECISION = "evidence_decision"
    PROPOSAL_QUARANTINE = "proposal_quarantine"
    CANCELLATION_COMMAND = "cancellation_command"
    APPROVAL_REQUEST = "approval_request"
    AUTHORITY_DECISION = "authority_decision"
    POLICY_SNAPSHOT = "policy_snapshot"
    EXPIRATION_PROOF = "expiration_proof"
    REVOCATION_DECISION = "revocation_decision"
    EFFECT_RESERVATION = "effect_reservation"
    SEMANTIC_LOCK_RESERVATION = "semantic_lock_reservation"
    MANDATE_USE_RESERVATION = "mandate_use_reservation"
    EXPOSURE_RESERVATION = "exposure_reservation"
    DUPLICATE_EFFECT_OWNER = "duplicate_effect_owner"
    CONNECTOR_ATTEMPT = "connector_attempt"
    CONNECTOR_OBSERVATION = "connector_observation"
    READBACK_PLAN = "readback_plan"
    NO_EFFECT_PROOF = "no_effect_proof"
    READBACK_DECISION = "readback_decision"
    OBLIGATION = "obligation"
    COMPENSATION_PLAN = "compensation_plan"
    COMPENSATION_CHILD_ACTION = "compensation_child_action"
    COMPENSATION_READBACK = "compensation_readback"
    COMPENSATION_FAILURE = "compensation_failure"


class ConnectorAttemptStatus(str, Enum):
    PREPARED = "PREPARED"
    DISPATCH_STARTED = "DISPATCH_STARTED"
    DISPATCH_ACKNOWLEDGED = "DISPATCH_ACKNOWLEDGED"
    RESPONSE_OBSERVED = "RESPONSE_OBSERVED"
    READBACK_REQUIRED = "READBACK_REQUIRED"
    READBACK_RESOLVED = "READBACK_RESOLVED"
    NO_DISPATCH_PROVEN = "NO_DISPATCH_PROVEN"
    NO_EFFECT_PROVEN = "NO_EFFECT_PROVEN"


TERMINAL_ACTION_STATES: frozenset[ActionState] = frozenset(
    {
        ActionState.VERIFIED,
        ActionState.REJECTED,
        ActionState.DENIED,
        ActionState.DUPLICATE_BLOCKED,
        ActionState.EXPIRED,
        ActionState.REVOKED,
        ActionState.CANCELLED,
        ActionState.EXECUTION_FAILED,
        ActionState.COMPENSATED,
        ActionState.COMPENSATION_FAILED,
    }
)

SUCCESSFUL_TERMINAL_ACTION_STATES: frozenset[ActionState] = frozenset({ActionState.VERIFIED})


ALLOWED_ACTION_TRANSITIONS: dict[ActionState, frozenset[ActionState]] = {
    ActionState.PROPOSED: frozenset(
        {
            ActionState.EVIDENCE_VERIFIED,
            ActionState.REJECTED,
            ActionState.DUPLICATE_BLOCKED,
            ActionState.EXPIRED,
            ActionState.REVOKED,
        }
    ),
    ActionState.EVIDENCE_VERIFIED: frozenset(
        {
            ActionState.PENDING_APPROVAL,
            ActionState.REJECTED,
            ActionState.DUPLICATE_BLOCKED,
            ActionState.EXPIRED,
            ActionState.REVOKED,
        }
    ),
    ActionState.PENDING_APPROVAL: frozenset(
        {
            ActionState.AUTHORIZED,
            ActionState.DENIED,
            ActionState.EXPIRED,
            ActionState.REVOKED,
        }
    ),
    ActionState.AUTHORIZED: frozenset(
        {
            ActionState.RESERVED,
            ActionState.REVOKED,
            ActionState.EXPIRED,
            ActionState.DENIED,
        }
    ),
    ActionState.RESERVED: frozenset(
        {
            ActionState.EXECUTING,
            ActionState.DUPLICATE_BLOCKED,
            ActionState.REVOKED,
        }
    ),
    ActionState.EXECUTING: frozenset(
        {
            ActionState.READBACK_PENDING,
            ActionState.EXECUTION_FAILED,
        }
    ),
    ActionState.READBACK_PENDING: frozenset(
        {
            ActionState.VERIFIED,
            ActionState.SETTLEMENT_PENDING,
            ActionState.COMPENSATION_REQUIRED,
        }
    ),
    ActionState.SETTLEMENT_PENDING: frozenset(
        {
            ActionState.VERIFIED,
            ActionState.COMPENSATION_REQUIRED,
            ActionState.COMPENSATION_FAILED,
        }
    ),
    ActionState.COMPENSATION_REQUIRED: frozenset(
        {
            ActionState.COMPENSATED,
            ActionState.COMPENSATION_FAILED,
        }
    ),
}


ALLOWED_ACTION_TRANSITIONS_V2: dict[ActionState, frozenset[ActionState]] = {
    ActionState.PROPOSED: frozenset(
        {
            ActionState.EVIDENCE_VERIFIED,
            ActionState.REJECTED,
            ActionState.CANCELLED,
        }
    ),
    ActionState.EVIDENCE_VERIFIED: frozenset(
        {
            ActionState.PENDING_APPROVAL,
            ActionState.REJECTED,
            ActionState.CANCELLED,
        }
    ),
    ActionState.PENDING_APPROVAL: frozenset(
        {
            ActionState.AUTHORIZED,
            ActionState.DENIED,
            ActionState.EXPIRED,
            ActionState.REVOKED,
            ActionState.CANCELLED,
        }
    ),
    ActionState.AUTHORIZED: frozenset(
        {
            ActionState.RESERVED,
            ActionState.DUPLICATE_BLOCKED,
            ActionState.EXPIRED,
            ActionState.REVOKED,
        }
    ),
    ActionState.RESERVED: frozenset({ActionState.EXECUTING, ActionState.REVOKED}),
    ActionState.EXECUTING: frozenset({ActionState.READBACK_PENDING, ActionState.EXECUTION_FAILED}),
    ActionState.READBACK_PENDING: frozenset(
        {
            ActionState.VERIFIED,
            ActionState.SETTLEMENT_PENDING,
            ActionState.COMPENSATION_REQUIRED,
        }
    ),
    ActionState.SETTLEMENT_PENDING: frozenset(
        {
            ActionState.VERIFIED,
            ActionState.COMPENSATION_REQUIRED,
        }
    ),
    ActionState.COMPENSATION_REQUIRED: frozenset(
        {
            ActionState.COMPENSATED,
            ActionState.COMPENSATION_FAILED,
        }
    ),
}


ALLOWED_CONNECTOR_ATTEMPT_TRANSITIONS: dict[ConnectorAttemptStatus, frozenset[ConnectorAttemptStatus]] = {
    ConnectorAttemptStatus.PREPARED: frozenset(
        {
            ConnectorAttemptStatus.DISPATCH_STARTED,
            ConnectorAttemptStatus.NO_DISPATCH_PROVEN,
        }
    ),
    ConnectorAttemptStatus.DISPATCH_STARTED: frozenset(
        {
            ConnectorAttemptStatus.DISPATCH_ACKNOWLEDGED,
            ConnectorAttemptStatus.RESPONSE_OBSERVED,
            ConnectorAttemptStatus.READBACK_REQUIRED,
            ConnectorAttemptStatus.NO_DISPATCH_PROVEN,
            ConnectorAttemptStatus.NO_EFFECT_PROVEN,
        }
    ),
    ConnectorAttemptStatus.DISPATCH_ACKNOWLEDGED: frozenset(
        {
            ConnectorAttemptStatus.RESPONSE_OBSERVED,
            ConnectorAttemptStatus.READBACK_REQUIRED,
            ConnectorAttemptStatus.NO_EFFECT_PROVEN,
        }
    ),
    ConnectorAttemptStatus.RESPONSE_OBSERVED: frozenset(
        {
            ConnectorAttemptStatus.READBACK_REQUIRED,
            ConnectorAttemptStatus.NO_EFFECT_PROVEN,
        }
    ),
    ConnectorAttemptStatus.READBACK_REQUIRED: frozenset({ConnectorAttemptStatus.READBACK_RESOLVED}),
}


_REQUIRED_ARTIFACT_KINDS_V2: dict[tuple[ActionState, ActionState], frozenset[ArtifactKind]] = {
    (ActionState.PROPOSED, ActionState.EVIDENCE_VERIFIED): frozenset({ArtifactKind.EVIDENCE_DECISION}),
    (ActionState.PROPOSED, ActionState.REJECTED): frozenset({ArtifactKind.PROPOSAL_QUARANTINE}),
    (ActionState.PROPOSED, ActionState.CANCELLED): frozenset({ArtifactKind.CANCELLATION_COMMAND}),
    (ActionState.EVIDENCE_VERIFIED, ActionState.PENDING_APPROVAL): frozenset(
        {ArtifactKind.APPROVAL_REQUEST, ArtifactKind.EVIDENCE_DECISION}
    ),
    (ActionState.EVIDENCE_VERIFIED, ActionState.REJECTED): frozenset({ArtifactKind.PROPOSAL_QUARANTINE}),
    (ActionState.EVIDENCE_VERIFIED, ActionState.CANCELLED): frozenset({ArtifactKind.CANCELLATION_COMMAND}),
    (ActionState.PENDING_APPROVAL, ActionState.AUTHORIZED): frozenset(
        {ArtifactKind.AUTHORITY_DECISION, ArtifactKind.POLICY_SNAPSHOT}
    ),
    (ActionState.PENDING_APPROVAL, ActionState.DENIED): frozenset({ArtifactKind.AUTHORITY_DECISION}),
    (ActionState.PENDING_APPROVAL, ActionState.EXPIRED): frozenset({ArtifactKind.EXPIRATION_PROOF}),
    (ActionState.PENDING_APPROVAL, ActionState.REVOKED): frozenset({ArtifactKind.REVOCATION_DECISION}),
    (ActionState.PENDING_APPROVAL, ActionState.CANCELLED): frozenset({ArtifactKind.CANCELLATION_COMMAND}),
    (ActionState.AUTHORIZED, ActionState.RESERVED): frozenset(
        {ArtifactKind.EFFECT_RESERVATION, ArtifactKind.SEMANTIC_LOCK_RESERVATION}
    ),
    (ActionState.AUTHORIZED, ActionState.DUPLICATE_BLOCKED): frozenset({ArtifactKind.DUPLICATE_EFFECT_OWNER}),
    (ActionState.AUTHORIZED, ActionState.EXPIRED): frozenset({ArtifactKind.EXPIRATION_PROOF}),
    (ActionState.AUTHORIZED, ActionState.REVOKED): frozenset({ArtifactKind.REVOCATION_DECISION}),
    (ActionState.RESERVED, ActionState.EXECUTING): frozenset({ArtifactKind.CONNECTOR_ATTEMPT}),
    (ActionState.RESERVED, ActionState.REVOKED): frozenset({ArtifactKind.REVOCATION_DECISION}),
    (ActionState.EXECUTING, ActionState.READBACK_PENDING): frozenset(
        {ArtifactKind.CONNECTOR_OBSERVATION, ArtifactKind.READBACK_PLAN}
    ),
    (ActionState.EXECUTING, ActionState.EXECUTION_FAILED): frozenset({ArtifactKind.NO_EFFECT_PROOF}),
    (ActionState.READBACK_PENDING, ActionState.VERIFIED): frozenset({ArtifactKind.READBACK_DECISION}),
    (ActionState.READBACK_PENDING, ActionState.SETTLEMENT_PENDING): frozenset(
        {ArtifactKind.READBACK_DECISION, ArtifactKind.OBLIGATION}
    ),
    (ActionState.READBACK_PENDING, ActionState.COMPENSATION_REQUIRED): frozenset(
        {ArtifactKind.READBACK_DECISION, ArtifactKind.COMPENSATION_PLAN}
    ),
    (ActionState.SETTLEMENT_PENDING, ActionState.VERIFIED): frozenset({ArtifactKind.READBACK_DECISION}),
    (ActionState.SETTLEMENT_PENDING, ActionState.COMPENSATION_REQUIRED): frozenset(
        {ArtifactKind.READBACK_DECISION, ArtifactKind.COMPENSATION_PLAN}
    ),
    (ActionState.COMPENSATION_REQUIRED, ActionState.COMPENSATED): frozenset(
        {ArtifactKind.COMPENSATION_CHILD_ACTION, ArtifactKind.COMPENSATION_READBACK}
    ),
    (ActionState.COMPENSATION_REQUIRED, ActionState.COMPENSATION_FAILED): frozenset(
        {ArtifactKind.COMPENSATION_FAILURE}
    ),
}


_REQUIRED_ARTIFACT_HINTS: dict[ActionState, tuple[str, ...]] = {
    ActionState.EVIDENCE_VERIFIED: ("proof:", "evidence:"),
    ActionState.PENDING_APPROVAL: ("proof:", "evidence:", "approval-request:"),
    ActionState.AUTHORIZED: ("approval:", "authority:"),
    ActionState.RESERVED: ("effect-token:", "effect-reservation:", "semantic-lock:"),
    ActionState.EXECUTING: ("connector-attempt:", "connector:", "execution-attempt:"),
    ActionState.READBACK_PENDING: ("connector-result:", "execution-result:", "readback-plan:"),
    ActionState.VERIFIED: ("readback:", "source-of-truth:", "source:"),
    ActionState.REJECTED: ("quarantine:", "proposal:", "policy:"),
    ActionState.DENIED: ("approval:", "authority:", "policy:"),
    ActionState.DUPLICATE_BLOCKED: ("effect-token:", "semantic-lock:", "duplicate:"),
    ActionState.COMPENSATED: ("compensation-readback:", "readback:", "source-of-truth:"),
    ActionState.COMPENSATION_FAILED: ("compensation:", "compensation-error:"),
}


def normalize_action_state(value: ActionState | str) -> ActionState:
    if isinstance(value, ActionState):
        return value
    text = str(value or "").strip()
    if not text:
        raise ValueError("action state is required")
    normalized = text.upper().replace("-", "_").replace(" ", "_")
    try:
        return ActionState(normalized)
    except ValueError as exc:
        raise ValueError(f"unknown action state: {value!r}") from exc


def normalize_connector_attempt_status(value: ConnectorAttemptStatus | str) -> ConnectorAttemptStatus:
    if isinstance(value, ConnectorAttemptStatus):
        return value
    text = str(value or "").strip()
    if not text:
        raise ValueError("connector attempt status is required")
    normalized = text.upper().replace("-", "_").replace(" ", "_")
    try:
        return ConnectorAttemptStatus(normalized)
    except ValueError as exc:
        raise ValueError(f"unknown connector attempt status: {value!r}") from exc


def action_state_is_terminal(value: ActionState | str) -> bool:
    return normalize_action_state(value) in TERMINAL_ACTION_STATES


def action_state_is_success(value: ActionState | str) -> bool:
    return normalize_action_state(value) in SUCCESSFUL_TERMINAL_ACTION_STATES


def allowed_action_transition(from_state: ActionState | str, to_state: ActionState | str) -> bool:
    source = normalize_action_state(from_state)
    target = normalize_action_state(to_state)
    return target in ALLOWED_ACTION_TRANSITIONS.get(source, frozenset())


def allowed_action_transition_v2(from_state: ActionState | str, to_state: ActionState | str) -> bool:
    source = normalize_action_state(from_state)
    target = normalize_action_state(to_state)
    return target in ALLOWED_ACTION_TRANSITIONS_V2.get(source, frozenset())


def allowed_connector_attempt_transition(
    from_status: ConnectorAttemptStatus | str,
    to_status: ConnectorAttemptStatus | str,
) -> bool:
    source = normalize_connector_attempt_status(from_status)
    target = normalize_connector_attempt_status(to_status)
    return target in ALLOWED_CONNECTOR_ATTEMPT_TRANSITIONS.get(source, frozenset())


def connector_attempt_dispatch_was_ever_possible(value: ConnectorAttemptStatus | str) -> bool:
    status = normalize_connector_attempt_status(value)
    return status in {
        ConnectorAttemptStatus.DISPATCH_STARTED,
        ConnectorAttemptStatus.DISPATCH_ACKNOWLEDGED,
        ConnectorAttemptStatus.RESPONSE_OBSERVED,
        ConnectorAttemptStatus.READBACK_REQUIRED,
        ConnectorAttemptStatus.READBACK_RESOLVED,
        ConnectorAttemptStatus.NO_EFFECT_PROVEN,
    }


def connector_attempt_effect_may_have_occurred(value: ConnectorAttemptStatus | str) -> bool:
    status = normalize_connector_attempt_status(value)
    return status in {
        ConnectorAttemptStatus.DISPATCH_STARTED,
        ConnectorAttemptStatus.DISPATCH_ACKNOWLEDGED,
        ConnectorAttemptStatus.RESPONSE_OBSERVED,
        ConnectorAttemptStatus.READBACK_REQUIRED,
        ConnectorAttemptStatus.READBACK_RESOLVED,
    }


def _artifact_refs_include_any(artifact_refs: Iterable[str], hints: Iterable[str]) -> bool:
    refs = [str(ref or "").strip().lower() for ref in artifact_refs if str(ref or "").strip()]
    if not refs:
        return False
    lowered_hints = tuple(str(hint or "").lower() for hint in hints)
    return any(any(hint in ref for hint in lowered_hints) for ref in refs)


def validate_transition_artifacts(to_state: ActionState | str, artifact_refs: Iterable[str]) -> None:
    target = normalize_action_state(to_state)
    hints = _REQUIRED_ARTIFACT_HINTS.get(target, ())
    if not hints:
        return
    if not _artifact_refs_include_any(artifact_refs, hints):
        required = ", ".join(hints)
        raise ValueError(f"{target.value} transition requires artifact ref matching one of: {required}")


def validate_action_transition(
    from_state: ActionState | str,
    to_state: ActionState | str,
    *,
    artifact_refs: Iterable[str] = (),
) -> None:
    source = normalize_action_state(from_state)
    target = normalize_action_state(to_state)
    validate_transition_artifacts(target, artifact_refs)
    if not allowed_action_transition(source, target):
        raise ValueError(f"illegal action transition: {source.value} -> {target.value}")


@dataclass(frozen=True)
class ActionIdentity:
    tenant_id: str
    action_id: str
    process_id: str
    proposal_id: str
    action_type: str
    requested_by_principal_id: str
    scope_id: str
    target_hash: str
    parameters_hash: str
    intent_fingerprint: str
    parent_action_id: str = ""
    action_relationship: str = "primary"
    schema_version: str = ACTION_LIFECYCLE_V2_SCHEMA_VERSION

    def __post_init__(self) -> None:
        for field_name in (
            "tenant_id",
            "action_id",
            "process_id",
            "proposal_id",
            "action_type",
            "requested_by_principal_id",
            "scope_id",
            "target_hash",
            "parameters_hash",
            "intent_fingerprint",
        ):
            value = str(getattr(self, field_name) or "").strip()
            if not value:
                raise ValueError(f"{field_name} is required")
            object.__setattr__(self, field_name, value)
        relationship = str(self.action_relationship or "").strip() or "primary"
        object.__setattr__(self, "action_relationship", relationship)
        object.__setattr__(self, "parent_action_id", str(self.parent_action_id or "").strip())

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_dict(self)


@dataclass(frozen=True)
class ComponentPrincipalContext:
    tenant_id: str
    principal_id: str
    component_class: str
    allowed_transition_roles: tuple[str, ...]
    schema_version: str = ACTION_LIFECYCLE_V2_SCHEMA_VERSION

    def __post_init__(self) -> None:
        for field_name in ("tenant_id", "principal_id", "component_class"):
            value = str(getattr(self, field_name) or "").strip()
            if not value:
                raise ValueError(f"{field_name} is required")
            object.__setattr__(self, field_name, value)
        roles = tuple(str(item or "").strip() for item in self.allowed_transition_roles or () if str(item or "").strip())
        if not roles:
            raise ValueError("allowed_transition_roles is required")
        object.__setattr__(self, "allowed_transition_roles", roles)

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_dict(self)


@dataclass(frozen=True)
class ArtifactRef:
    tenant_id: str
    kind: ArtifactKind | str
    artifact_id: str
    subject_action_id: str
    subject_effect_id: str = ""
    source_system: str = ""
    content_sha256: str = ""
    schema_version: str = ACTION_LIFECYCLE_V2_SCHEMA_VERSION

    def __post_init__(self) -> None:
        try:
            kind = self.kind if isinstance(self.kind, ArtifactKind) else ArtifactKind(str(self.kind or ""))
        except ValueError as exc:
            raise ValueError(f"unknown artifact kind: {self.kind!r}") from exc
        object.__setattr__(self, "kind", kind)
        for field_name in ("tenant_id", "artifact_id", "subject_action_id"):
            value = str(getattr(self, field_name) or "").strip()
            if not value:
                raise ValueError(f"{field_name} is required")
            object.__setattr__(self, field_name, value)
        object.__setattr__(self, "subject_effect_id", str(self.subject_effect_id or "").strip())
        object.__setattr__(self, "source_system", str(self.source_system or "").strip())
        object.__setattr__(self, "content_sha256", str(self.content_sha256 or "").strip())

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_dict(self)


@dataclass(frozen=True)
class TransitionEvidence:
    refs: tuple[ArtifactRef, ...]
    expected_state_hash: str = ""
    observed_state_hash: str = ""
    operation_id: str = ""
    commit_token: str = ""
    schema_version: str = ACTION_LIFECYCLE_V2_SCHEMA_VERSION

    def __post_init__(self) -> None:
        refs = tuple(self.refs or ())
        for ref in refs:
            if not isinstance(ref, ArtifactRef):
                raise TypeError("TransitionEvidence refs must contain ArtifactRef values")
        object.__setattr__(self, "refs", refs)
        object.__setattr__(self, "expected_state_hash", str(self.expected_state_hash or "").strip())
        object.__setattr__(self, "observed_state_hash", str(self.observed_state_hash or "").strip())
        object.__setattr__(self, "operation_id", str(self.operation_id or "").strip())
        object.__setattr__(self, "commit_token", str(self.commit_token or "").strip())

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_dict(self)


def required_artifact_kinds_for_transition_v2(
    from_state: ActionState | str,
    to_state: ActionState | str,
) -> frozenset[ArtifactKind]:
    return _REQUIRED_ARTIFACT_KINDS_V2.get(
        (normalize_action_state(from_state), normalize_action_state(to_state)),
        frozenset(),
    )


def validate_transition_evidence_v2(
    from_state: ActionState | str,
    to_state: ActionState | str,
    evidence: TransitionEvidence,
    *,
    tenant_id: str,
    action_id: str,
) -> None:
    source = normalize_action_state(from_state)
    target = normalize_action_state(to_state)
    if not allowed_action_transition_v2(source, target):
        raise ValueError(f"illegal action transition: {source.value} -> {target.value}")

    normalized_tenant = str(tenant_id or "").strip()
    normalized_action = str(action_id or "").strip()
    if not normalized_tenant:
        raise ValueError("tenant_id is required")
    if not normalized_action:
        raise ValueError("action_id is required")
    for ref in evidence.refs:
        if ref.tenant_id != normalized_tenant:
            raise ValueError("artifact tenant does not match transition tenant")
        if ref.subject_action_id != normalized_action:
            raise ValueError("artifact subject action does not match transition action")

    present = frozenset(ref.kind for ref in evidence.refs)
    required = required_artifact_kinds_for_transition_v2(source, target)
    missing = tuple(kind.value for kind in sorted(required - present, key=lambda item: item.value))
    if missing:
        raise ValueError(f"transition requires artifact kind(s): {', '.join(missing)}")

    if target == ActionState.VERIFIED and not (
        evidence.operation_id
        or evidence.commit_token
        or evidence.observed_state_hash
        or any(ref.subject_effect_id for ref in evidence.refs)
    ):
        raise ValueError("VERIFIED transition requires source-bound identity evidence")


def validate_action_transition_v2(
    from_state: ActionState | str,
    to_state: ActionState | str,
    *,
    evidence: TransitionEvidence,
    tenant_id: str,
    action_id: str,
) -> None:
    validate_transition_evidence_v2(
        from_state,
        to_state,
        evidence,
        tenant_id=tenant_id,
        action_id=action_id,
    )


@dataclass(frozen=True)
class ActionRecord:
    action_id: str
    state: ActionState | str
    state_version: int = 1
    created_at: str = field(default_factory=_now_iso)
    updated_at: str = field(default_factory=_now_iso)
    metadata: dict[str, Any] = field(default_factory=dict)
    schema_version: str = ACTION_LIFECYCLE_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "state", normalize_action_state(self.state))
        object.__setattr__(self, "metadata", dict(self.metadata or {}))

    @property
    def terminal(self) -> bool:
        return action_state_is_terminal(self.state)

    @property
    def successful(self) -> bool:
        return action_state_is_success(self.state)

    def to_dict(self) -> dict[str, Any]:
        data = _dataclass_dict(self)
        data["terminal"] = self.terminal
        data["successful"] = self.successful
        return data


@dataclass(frozen=True)
class ActionTransition:
    transition_id: str
    action_id: str
    from_state: ActionState | str
    to_state: ActionState | str
    state_version: int
    command_id: str
    actor_principal_id: str
    reason_code: str
    artifact_refs: tuple[str, ...] = ()
    created_at: str = field(default_factory=_now_iso)
    schema_version: str = ACTION_LIFECYCLE_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "from_state", normalize_action_state(self.from_state))
        object.__setattr__(self, "to_state", normalize_action_state(self.to_state))
        object.__setattr__(self, "artifact_refs", tuple(str(item) for item in self.artifact_refs or ()))

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_dict(self)


@dataclass(frozen=True)
class ActionTransitionResult:
    record: ActionRecord
    transition: ActionTransition
    idempotent_replay: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "record": self.record.to_dict(),
            "transition": self.transition.to_dict(),
            "idempotent_replay": self.idempotent_replay,
        }


def action_state_transition_receipt_payload(
    *,
    action_id: str,
    from_state: ActionState | str,
    to_state: ActionState | str,
    state_version: int,
    command_id: str,
    actor_principal_id: str,
    reason_code: str,
    artifact_refs: Iterable[str] = (),
) -> dict[str, Any]:
    return {
        "receipt_type": "action_state_transition",
        "payload": {
            "action_id": str(action_id or ""),
            "from_state": normalize_action_state(from_state).value,
            "to_state": normalize_action_state(to_state).value,
            "state_version": int(state_version),
            "reason_code": str(reason_code or ""),
            "command_id": str(command_id or ""),
            "actor_principal_id": str(actor_principal_id or ""),
            "artifact_refs": [str(item) for item in artifact_refs or ()],
        },
    }


class InMemoryActionTransitionStore:
    """Small local transition owner used for contract tests and shadow mode."""

    def __init__(self) -> None:
        self._actions: dict[str, ActionRecord] = {}
        self._transitions: list[ActionTransition] = []
        self._commands: dict[str, ActionTransitionResult] = {}

    def create_action(
        self,
        *,
        action_id: str,
        actor_principal_id: str,
        metadata: Mapping[str, Any] | None = None,
    ) -> ActionRecord:
        if action_id in self._actions:
            return self._actions[action_id]
        now = _now_iso()
        record = ActionRecord(
            action_id=str(action_id or ""),
            state=ActionState.PROPOSED,
            state_version=1,
            created_at=now,
            updated_at=now,
            metadata={
                **dict(metadata or {}),
                "created_by": str(actor_principal_id or ""),
            },
        )
        self._actions[record.action_id] = record
        return record

    def get_action(self, action_id: str) -> ActionRecord | None:
        return self._actions.get(str(action_id or ""))

    def transitions(self, action_id: str = "") -> tuple[ActionTransition, ...]:
        if not action_id:
            return tuple(self._transitions)
        return tuple(item for item in self._transitions if item.action_id == action_id)

    def transition_action(
        self,
        *,
        action_id: str,
        expected_state: ActionState | str,
        to_state: ActionState | str,
        command_id: str,
        actor_principal_id: str,
        reason_code: str,
        artifact_refs: Iterable[str] = (),
    ) -> ActionTransitionResult:
        normalized_command = str(command_id or "").strip()
        if not normalized_command:
            raise ValueError("command_id is required")

        existing = self._commands.get(normalized_command)
        if existing is not None:
            if (
                existing.transition.action_id == str(action_id or "")
                and existing.transition.to_state == normalize_action_state(to_state)
                and tuple(existing.transition.artifact_refs) == tuple(str(item) for item in artifact_refs or ())
                and existing.transition.reason_code == str(reason_code or "")
            ):
                return ActionTransitionResult(
                    record=existing.record,
                    transition=existing.transition,
                    idempotent_replay=True,
                )
            raise ValueError(f"conflicting command_id reuse: {normalized_command}")

        record = self._actions.get(str(action_id or ""))
        if record is None:
            raise ValueError(f"unknown action_id: {action_id}")

        expected = normalize_action_state(expected_state)
        if record.state != expected:
            raise ValueError(
                f"stale action state: expected {expected.value}, got {record.state.value}"
            )

        target = normalize_action_state(to_state)
        artifact_tuple = tuple(str(item) for item in artifact_refs or ())
        validate_action_transition(record.state, target, artifact_refs=artifact_tuple)

        next_version = record.state_version + 1
        transition = ActionTransition(
            transition_id=stable_id(
                "action_state_transition",
                {
                    "action_id": record.action_id,
                    "from_state": record.state.value,
                    "to_state": target.value,
                    "state_version": next_version,
                    "command_id": normalized_command,
                },
                n=18,
            ),
            action_id=record.action_id,
            from_state=record.state,
            to_state=target,
            state_version=next_version,
            command_id=normalized_command,
            actor_principal_id=str(actor_principal_id or ""),
            reason_code=str(reason_code or ""),
            artifact_refs=artifact_tuple,
        )
        updated = ActionRecord(
            action_id=record.action_id,
            state=target,
            state_version=next_version,
            created_at=record.created_at,
            updated_at=transition.created_at,
            metadata=dict(record.metadata),
        )
        result = ActionTransitionResult(record=updated, transition=transition)
        self._actions[record.action_id] = updated
        self._transitions.append(transition)
        self._commands[normalized_command] = result
        return result


__all__ = [
    "ACTION_LIFECYCLE_SCHEMA_VERSION",
    "ACTION_LIFECYCLE_V2_SCHEMA_VERSION",
    "ALLOWED_ACTION_TRANSITIONS",
    "ALLOWED_ACTION_TRANSITIONS_V2",
    "ALLOWED_CONNECTOR_ATTEMPT_TRANSITIONS",
    "SUCCESSFUL_TERMINAL_ACTION_STATES",
    "TERMINAL_ACTION_STATES",
    "ActionIdentity",
    "ActionRecord",
    "ActionState",
    "ActionTransition",
    "ActionTransitionResult",
    "ArtifactKind",
    "ArtifactRef",
    "ComponentPrincipalContext",
    "ConnectorAttemptStatus",
    "InMemoryActionTransitionStore",
    "TransitionEvidence",
    "action_state_is_success",
    "action_state_is_terminal",
    "action_state_transition_receipt_payload",
    "allowed_action_transition_v2",
    "allowed_action_transition",
    "allowed_connector_attempt_transition",
    "connector_attempt_dispatch_was_ever_possible",
    "connector_attempt_effect_may_have_occurred",
    "normalize_connector_attempt_status",
    "normalize_action_state",
    "required_artifact_kinds_for_transition_v2",
    "validate_action_transition",
    "validate_action_transition_v2",
    "validate_transition_evidence_v2",
    "validate_transition_artifacts",
]
