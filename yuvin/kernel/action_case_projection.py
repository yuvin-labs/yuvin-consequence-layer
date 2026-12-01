"""Product-facing action case projections for API v2.

These contracts are read models only. They translate canonical action state
into operator/business language for the replacement console boundary without
creating a second action writer or command authority.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from yuvin.kernel.action_lifecycle import ActionState, normalize_action_state
from yuvin.kernel.action_read_models import CanonicalActionView


ACTION_CASE_PROJECTION_SCHEMA_VERSION = "yuvin.action_case_projection.v1"
INTERVENTION_CASE_SCHEMA_VERSION = "yuvin.intervention_case.v1"
REASON_CODE_CATALOG_SCHEMA_VERSION = "yuvin.reason_code_catalog.v1"


_BUSINESS_STATUS: dict[ActionState, tuple[str, str, str]] = {
    ActionState.PROPOSED: ("intake", "Action proposal received", "Review the proposal evidence requirements."),
    ActionState.EVIDENCE_VERIFIED: ("ready_for_approval", "Evidence accepted", "Route the action for approval."),
    ActionState.PENDING_APPROVAL: ("needs_approval", "Needs approval", "Approve, deny, or ask for more proof."),
    ActionState.AUTHORIZED: ("approved_not_executed", "Approved, not executed", "Wait for reservation and controlled execution."),
    ActionState.RESERVED: ("execution_reserved", "Execution reserved", "Wait for the owning worker to dispatch."),
    ActionState.EXECUTING: ("executing", "Executing", "Monitor connector execution."),
    ActionState.READBACK_PENDING: ("checking_outcome", "Checking outcome", "Retry readback only through the canonical command path."),
    ActionState.SETTLEMENT_PENDING: ("settlement_pending", "Settlement pending", "Wait for settlement or escalate if overdue."),
    ActionState.COMPENSATION_REQUIRED: ("needs_compensation", "Needs compensation", "Start compensation from the canonical command path."),
    ActionState.VERIFIED: ("verified", "Verified complete", "No operator action required."),
    ActionState.REJECTED: ("rejected", "Rejected", "No execution is allowed."),
    ActionState.DENIED: ("denied", "Denied", "No execution is allowed."),
    ActionState.DUPLICATE_BLOCKED: ("duplicate_blocked", "Duplicate blocked", "Inspect the owning action before retrying."),
    ActionState.EXPIRED: ("expired", "Expired", "Create a fresh proposal if the work is still needed."),
    ActionState.REVOKED: ("revoked", "Revoked", "No execution is allowed."),
    ActionState.CANCELLED: ("cancelled", "Cancelled", "No execution is allowed."),
    ActionState.EXECUTION_FAILED: ("execution_failed", "Execution failed", "Investigate connector failure and recovery options."),
    ActionState.COMPENSATED: ("compensated", "Compensated", "Audit the compensation evidence."),
    ActionState.COMPENSATION_FAILED: ("compensation_failed", "Compensation failed", "Escalate compensation failure."),
}

_COMMAND_REASONS: dict[str, str] = {
    "approve": "Approve only if the evidence and requested outcome still match this exact action version.",
    "deny": "Deny the action without executing it.",
    "request_proof": "Ask for more proof while keeping the action blocked.",
    "cancel": "Cancel the action without executing it.",
    "retry_readback": "Retry source-of-truth readback without declaring success.",
    "start_compensation": "Start compensation from the canonical command path.",
}

_INTERVENTIONS: dict[ActionState, tuple[str, str, str]] = {
    ActionState.PENDING_APPROVAL: ("approval", "high", "Approve, deny, or request more proof."),
    ActionState.READBACK_PENDING: ("readback", "high", "Retry readback only through the canonical command path."),
    ActionState.SETTLEMENT_PENDING: ("settlement", "medium", "Review settlement evidence and due time."),
    ActionState.COMPENSATION_REQUIRED: ("compensation", "critical", "Start compensation from the canonical command path."),
    ActionState.EXECUTION_FAILED: ("execution_failure", "critical", "Investigate the failed connector attempt."),
    ActionState.COMPENSATION_FAILED: ("compensation_failure", "critical", "Escalate compensation failure."),
}


def reason_code_catalog_v1() -> dict[str, Any]:
    return {
        "schema_version": REASON_CODE_CATALOG_SCHEMA_VERSION,
        "business_statuses": {
            state.value: {
                "business_status": status,
                "label": label,
                "next_safe_step": next_safe_step,
                "successful": state == ActionState.VERIFIED,
            }
            for state, (status, label, next_safe_step) in _BUSINESS_STATUS.items()
        },
        "command_reasons": dict(_COMMAND_REASONS),
        "intervention_types": {
            state.value: {
                "intervention_type": kind,
                "priority": priority,
                "next_safe_step": step,
            }
            for state, (kind, priority, step) in _INTERVENTIONS.items()
        },
    }


@dataclass(frozen=True)
class SafeCommandControlV1:
    command: str
    requires_expected_state: str
    requires_expected_state_version: int
    requires_descriptor_hash: str = ""
    idempotency_key_required: bool = True
    mutates_canonical_state: bool = True
    plain_reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "command": self.command,
            "requires_expected_state": self.requires_expected_state,
            "requires_expected_state_version": int(self.requires_expected_state_version),
            "requires_descriptor_hash": self.requires_descriptor_hash,
            "idempotency_key_required": self.idempotency_key_required,
            "mutates_canonical_state": self.mutates_canonical_state,
            "plain_reason": self.plain_reason or _COMMAND_REASONS.get(self.command, "Use the canonical command path."),
        }


@dataclass(frozen=True)
class ActionCaseProjectionV1:
    case_id: str
    tenant_id: str
    action_id: str
    process_id: str
    action_type: str
    business_status: str
    status_label: str
    headline: str
    next_safe_step: str
    canonical: Mapping[str, Any]
    safe_command_controls: tuple[SafeCommandControlV1, ...] = ()
    outcome_check: Mapping[str, Any] = field(default_factory=dict)
    blocking_reason_codes: tuple[str, ...] = ()
    quarantine: bool = False
    intervention_required: bool = False
    schema_version: str = ACTION_CASE_PROJECTION_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "case_id": self.case_id,
            "tenant_id": self.tenant_id,
            "action_id": self.action_id,
            "process_id": self.process_id,
            "action_type": self.action_type,
            "business_status": self.business_status,
            "status_label": self.status_label,
            "headline": self.headline,
            "next_safe_step": self.next_safe_step,
            "canonical": dict(self.canonical),
            "safe_command_controls": [control.to_dict() for control in self.safe_command_controls],
            "outcome_check": dict(self.outcome_check),
            "blocking_reason_codes": list(self.blocking_reason_codes),
            "quarantine": bool(self.quarantine),
            "intervention_required": bool(self.intervention_required),
        }


@dataclass(frozen=True)
class InterventionCaseV1:
    intervention_id: str
    tenant_id: str
    action_id: str
    intervention_type: str
    priority: str
    next_safe_step: str
    action_case: ActionCaseProjectionV1
    canonical: Mapping[str, Any]
    schema_version: str = INTERVENTION_CASE_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "intervention_id": self.intervention_id,
            "tenant_id": self.tenant_id,
            "action_id": self.action_id,
            "intervention_type": self.intervention_type,
            "priority": self.priority,
            "next_safe_step": self.next_safe_step,
            "action_case": self.action_case.to_dict(),
            "canonical": dict(self.canonical),
        }


def project_action_case_v1(view: CanonicalActionView) -> ActionCaseProjectionV1:
    canonical = view.to_dict()
    state = normalize_action_state(canonical["state"])
    quarantine = False
    if state != ActionState.VERIFIED:
        canonical["state_successful"] = False
    business_status, label, next_safe_step = _BUSINESS_STATUS[state]
    blocking_reason_codes = []
    if state != ActionState.VERIFIED:
        blocking_reason_codes.append(business_status)
    identity = view.identity
    descriptor_hash = ""
    if view.descriptor is not None:
        descriptor_hash = view.descriptor.descriptor_hash
    controls = tuple(
        SafeCommandControlV1(
            command=command,
            requires_expected_state=state.value,
            requires_expected_state_version=int(view.record.state_version),
            requires_descriptor_hash=descriptor_hash,
        )
        for command in view.available_commands
    )
    return ActionCaseProjectionV1(
        case_id=identity.action_id,
        tenant_id=identity.tenant_id,
        action_id=identity.action_id,
        process_id=identity.process_id,
        action_type=identity.action_type,
        business_status=business_status,
        status_label=label,
        headline=f"{identity.action_type} for {identity.scope_id} {business_status.replace('_', ' ')}",
        next_safe_step=next_safe_step,
        canonical=canonical,
        safe_command_controls=controls,
        outcome_check={
            "status": "verified" if state == ActionState.VERIFIED else "not_verified",
            "verified": state == ActionState.VERIFIED,
            "plain_reason": "Only canonical VERIFIED is displayed as a successful outcome.",
        },
        blocking_reason_codes=tuple(blocking_reason_codes),
        quarantine=quarantine,
        intervention_required=quarantine or state in _INTERVENTIONS,
    )


def project_intervention_case_v1(view: CanonicalActionView) -> InterventionCaseV1 | None:
    state = normalize_action_state(view.record.state)
    quarantine = False
    if state not in _INTERVENTIONS and not quarantine:
        return None
    intervention_type, priority, next_safe_step = _INTERVENTIONS.get(
        state,
        ("projection_quarantine", "critical", "Inspect the canonical action record before taking action."),
    )
    action_case = project_action_case_v1(view)
    return InterventionCaseV1(
        intervention_id=f"intervention:{view.identity.action_id}:{state.value.lower()}",
        tenant_id=view.identity.tenant_id,
        action_id=view.identity.action_id,
        intervention_type=intervention_type,
        priority=priority,
        next_safe_step=next_safe_step,
        action_case=action_case,
        canonical=action_case.canonical,
    )

__all__ = [
    "ACTION_CASE_PROJECTION_SCHEMA_VERSION",
    "INTERVENTION_CASE_SCHEMA_VERSION",
    "REASON_CODE_CATALOG_SCHEMA_VERSION",
    "ActionCaseProjectionV1",
    "InterventionCaseV1",
    "SafeCommandControlV1",
    "project_action_case_v1",
    "project_intervention_case_v1",
    "reason_code_catalog_v1",
]
