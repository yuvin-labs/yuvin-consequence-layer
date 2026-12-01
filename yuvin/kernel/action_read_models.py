"""Phase 5 canonical action read-model contracts.

These objects are view contracts only. They never decide or mutate action
state; state truth comes from the canonical transition/store layer.
"""
from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from yuvin.kernel.action_lifecycle import (
    ACTION_LIFECYCLE_V2_SCHEMA_VERSION,
    ActionIdentity,
    ActionState,
    action_state_is_success,
    action_state_is_terminal,
    normalize_action_state,
)
from yuvin.kernel.action_transition_service import StoredActionRecord, StoredActionTransition


ACTION_READ_MODEL_SCHEMA_VERSION = "yuvin.action_read_model.v1"

_STATE_LABELS: dict[ActionState, tuple[str, str]] = {
    ActionState.PROPOSED: ("Proposed", "neutral"),
    ActionState.EVIDENCE_VERIFIED: ("Evidence verified", "info"),
    ActionState.PENDING_APPROVAL: ("Pending approval", "warning"),
    ActionState.AUTHORIZED: ("Authorized, not complete", "info"),
    ActionState.RESERVED: ("Reserved", "info"),
    ActionState.EXECUTING: ("Executing", "info"),
    ActionState.READBACK_PENDING: ("Readback pending", "warning"),
    ActionState.SETTLEMENT_PENDING: ("Settlement pending", "warning"),
    ActionState.COMPENSATION_REQUIRED: ("Compensation required", "danger"),
    ActionState.VERIFIED: ("Completed", "success"),
    ActionState.REJECTED: ("Rejected", "danger"),
    ActionState.DENIED: ("Denied", "danger"),
    ActionState.DUPLICATE_BLOCKED: ("Duplicate blocked", "warning"),
    ActionState.EXPIRED: ("Expired", "warning"),
    ActionState.REVOKED: ("Revoked", "danger"),
    ActionState.CANCELLED: ("Cancelled", "neutral"),
    ActionState.EXECUTION_FAILED: ("Execution failed", "danger"),
    ActionState.COMPENSATED: ("Compensated", "warning"),
    ActionState.COMPENSATION_FAILED: ("Compensation failed", "danger"),
}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _plain(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if hasattr(value, "to_dict"):
        return _plain(value.to_dict())
    if isinstance(value, Mapping):
        return {str(key): _plain(item) for key, item in sorted(value.items(), key=lambda item: str(item[0]))}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_plain(item) for item in value]
    return str(value)


def canonical_payload_hash(value: Any) -> str:
    payload = json.dumps(_plain(value), sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return "sha256:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()


def canonical_state_label(state: ActionState | str) -> str:
    normalized = normalize_action_state(state)
    return _STATE_LABELS[normalized][0]


def canonical_state_tone(state: ActionState | str) -> str:
    normalized = normalize_action_state(state)
    return _STATE_LABELS[normalized][1]


@dataclass(frozen=True)
class CanonicalActionStateView:
    state: ActionState | str
    label: str = ""
    tone: str = ""
    terminal: bool = False
    successful: bool = False
    schema_version: str = ACTION_READ_MODEL_SCHEMA_VERSION

    def __post_init__(self) -> None:
        normalized = normalize_action_state(self.state)
        object.__setattr__(self, "state", normalized)
        object.__setattr__(self, "label", self.label or canonical_state_label(normalized))
        object.__setattr__(self, "tone", self.tone or canonical_state_tone(normalized))
        object.__setattr__(self, "terminal", action_state_is_terminal(normalized))
        object.__setattr__(self, "successful", action_state_is_success(normalized))
        if self.successful and normalized != ActionState.VERIFIED:
            raise ValueError("VERIFIED is the only successful action state")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "state": self.state.value,
            "label": self.label,
            "tone": self.tone,
            "terminal": self.terminal,
            "successful": self.successful,
        }


@dataclass(frozen=True)
class ActionDescriptor:
    tenant_id: str
    action_id: str
    target: Any
    parameters: Mapping[str, Any] = field(default_factory=dict)
    descriptor_id: str = ""
    target_hash: str = ""
    parameters_hash: str = ""
    descriptor_hash: str = ""
    created_at: str = field(default_factory=_now_iso)
    schema_version: str = ACTION_READ_MODEL_SCHEMA_VERSION

    def __post_init__(self) -> None:
        tenant_id = str(self.tenant_id or "").strip()
        action_id = str(self.action_id or "").strip()
        if not tenant_id:
            raise ValueError("tenant_id is required")
        if not action_id:
            raise ValueError("action_id is required")
        parameters = dict(self.parameters or {})
        target_hash = self.target_hash or canonical_payload_hash(self.target)
        parameters_hash = self.parameters_hash or canonical_payload_hash(parameters)
        descriptor_payload = {
            "tenant_id": tenant_id,
            "action_id": action_id,
            "target_hash": target_hash,
            "parameters_hash": parameters_hash,
            "schema_version": self.schema_version,
        }
        object.__setattr__(self, "tenant_id", tenant_id)
        object.__setattr__(self, "action_id", action_id)
        object.__setattr__(self, "parameters", parameters)
        object.__setattr__(self, "target_hash", target_hash)
        object.__setattr__(self, "parameters_hash", parameters_hash)
        object.__setattr__(self, "descriptor_id", self.descriptor_id or canonical_payload_hash(descriptor_payload)[7:31])
        object.__setattr__(self, "descriptor_hash", self.descriptor_hash or canonical_payload_hash(descriptor_payload))

    def matches_identity(self, identity: ActionIdentity) -> bool:
        return (
            self.tenant_id == identity.tenant_id
            and self.action_id == identity.action_id
            and self.target_hash == identity.target_hash
            and self.parameters_hash == identity.parameters_hash
        )

    def to_dict(self, *, include_exact: bool = True) -> dict[str, Any]:
        payload = {
            "schema_version": self.schema_version,
            "tenant_id": self.tenant_id,
            "action_id": self.action_id,
            "descriptor_id": self.descriptor_id,
            "target_hash": self.target_hash,
            "parameters_hash": self.parameters_hash,
            "descriptor_hash": self.descriptor_hash,
            "created_at": self.created_at,
        }
        if include_exact:
            payload["target"] = _plain(self.target)
            payload["parameters"] = _plain(dict(self.parameters))
        return payload


@dataclass(frozen=True)
class CanonicalActionTimelineEntry:
    transition_id: str
    action_id: str
    from_state: ActionState | str
    to_state: ActionState | str
    expected_state_version: int
    state_version: int
    command_id: str
    actor_principal_id: str
    reason_code: str
    created_at: str
    evidence_refs: tuple[dict[str, Any], ...] = ()
    schema_version: str = ACTION_READ_MODEL_SCHEMA_VERSION

    @classmethod
    def from_transition(cls, transition: StoredActionTransition) -> "CanonicalActionTimelineEntry":
        return cls(
            transition_id=transition.transition_id,
            action_id=transition.action_id,
            from_state=transition.from_state,
            to_state=transition.to_state,
            expected_state_version=transition.expected_state_version,
            state_version=transition.state_version,
            command_id=transition.command_id,
            actor_principal_id=transition.command_actor_principal_id,
            reason_code=transition.reason_code,
            created_at=transition.created_at,
            evidence_refs=tuple(ref.to_dict() for ref in transition.evidence_refs),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "transition_id": self.transition_id,
            "action_id": self.action_id,
            "from_state": normalize_action_state(self.from_state).value,
            "to_state": normalize_action_state(self.to_state).value,
            "expected_state_version": int(self.expected_state_version),
            "state_version": int(self.state_version),
            "command_id": self.command_id,
            "actor_principal_id": self.actor_principal_id,
            "reason_code": self.reason_code,
            "created_at": self.created_at,
            "evidence_refs": [_plain(ref) for ref in self.evidence_refs],
        }


@dataclass(frozen=True)
class CanonicalActionView:
    record: StoredActionRecord
    state_source: str = "canonical"
    descriptor: ActionDescriptor | None = None
    descriptor_status: str = "missing"
    available_commands: tuple[str, ...] = ()
    proof_hold_open: bool = False
    timeline: tuple[CanonicalActionTimelineEntry, ...] = ()
    schema_version: str = ACTION_READ_MODEL_SCHEMA_VERSION

    def __post_init__(self) -> None:
        source = str(self.state_source or "").strip()
        if source != "canonical":
            raise ValueError("unknown action state source")
        object.__setattr__(self, "state_source", source)
        object.__setattr__(self, "available_commands", tuple(str(item) for item in self.available_commands or ()))
        object.__setattr__(self, "timeline", tuple(self.timeline or ()))

    @property
    def identity(self) -> ActionIdentity:
        return self.record.identity

    def to_dict(self, *, include_descriptor_exact: bool = True) -> dict[str, Any]:
        state_view = CanonicalActionStateView(self.record.state).to_dict()
        return {
            "schema_version": self.schema_version,
            "action_id": self.identity.action_id,
            "tenant_id": self.identity.tenant_id,
            "process_id": self.identity.process_id,
            "proposal_id": self.identity.proposal_id,
            "action_type": self.identity.action_type,
            "requested_by_principal_id": self.identity.requested_by_principal_id,
            "scope_id": self.identity.scope_id,
            "parent_action_id": self.identity.parent_action_id,
            "action_relationship": self.identity.action_relationship,
            "state": state_view["state"],
            "state_label": state_view["label"],
            "state_tone": state_view["tone"],
            "state_terminal": state_view["terminal"],
            "state_successful": state_view["successful"],
            "state_version": self.record.state_version,
            "state_source": self.state_source,
            "last_transition_id": self.record.last_transition_id,
            "created_at": self.record.created_at,
            "updated_at": self.record.updated_at,
            "identity": self.identity.to_dict(),
            "descriptor_status": self.descriptor_status,
            "descriptor": self.descriptor.to_dict(include_exact=include_descriptor_exact) if self.descriptor else None,
            "proof_hold_open": self.proof_hold_open,
            "available_commands": list(self.available_commands),
            "timeline": [entry.to_dict() for entry in self.timeline],
            "canonical_schema_version": ACTION_LIFECYCLE_V2_SCHEMA_VERSION,
        }


@dataclass(frozen=True)
class TaskActionSummary:
    tenant_id: str
    process_id: str
    actions: tuple[CanonicalActionView, ...]
    answer_release_status: str = "unknown"
    schema_version: str = ACTION_READ_MODEL_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        states = [view.record.state for view in self.actions]
        required = [state for state in states if state != ActionState.CANCELLED]
        all_verified = bool(required) and all(state == ActionState.VERIFIED for state in required)
        intervention = any(
            state in {ActionState.DENIED, ActionState.REJECTED, ActionState.COMPENSATION_REQUIRED, ActionState.EXECUTION_FAILED}
            for state in states
        )
        return {
            "schema_version": self.schema_version,
            "tenant_id": self.tenant_id,
            "process_id": self.process_id,
            "action_count": len(self.actions),
            "verified_count": sum(1 for state in states if state == ActionState.VERIFIED),
            "pending_count": sum(1 for state in states if not action_state_is_terminal(state)),
            "intervention_required": intervention,
            "all_required_verified": all_verified,
            "answer_release_status": self.answer_release_status,
            "actions": [view.to_dict() for view in self.actions],
        }


__all__ = [
    "ACTION_READ_MODEL_SCHEMA_VERSION",
    "ActionDescriptor",
    "CanonicalActionStateView",
    "CanonicalActionTimelineEntry",
    "CanonicalActionView",
    "TaskActionSummary",
    "canonical_payload_hash",
    "canonical_state_label",
    "canonical_state_tone",
]
