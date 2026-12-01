"""Commit-token readback contracts for closed-loop Yuvin effects."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field, fields
from datetime import datetime, timezone
from typing import Any, Dict

from yuvin.kernel.stable_identity import stable_id


YUVIN_READBACK_SCHEMA_VERSION = "yuvin.readback.v1"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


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


def _dataclass_dict(value: Any) -> Dict[str, Any]:
    return {item.name: _plain(getattr(value, item.name)) for item in fields(value)}


def _mapping(value: Any) -> dict[str, Any]:
    if isinstance(value, Mapping):
        return dict(value)
    to_dict = getattr(value, "to_dict", None)
    if callable(to_dict):
        converted = to_dict()
        if isinstance(converted, Mapping):
            return dict(converted)
    return {}


def _matches_expected_state(expected: Mapping[str, Any], observed: Mapping[str, Any]) -> bool:
    for key, expected_value in expected.items():
        if observed.get(key) != expected_value:
            return False
    return True


def source_bound_readback_metadata(
    *,
    action_id: str,
    effect_id: str,
    operation_id: str,
    commit_token: str,
    readback_plan_id: str,
    source_system: str,
    metadata: Mapping[str, Any] | None = None,
) -> Dict[str, Any]:
    """Build exact identity metadata for canonical readback decisions."""

    return {
        **dict(metadata or {}),
        "source_binding": {
            "action_id": str(action_id or "").strip(),
            "effect_id": str(effect_id or "").strip(),
            "operation_id": str(operation_id or "").strip(),
            "commit_token": str(commit_token or "").strip(),
            "readback_plan_id": str(readback_plan_id or "").strip(),
            "source_system": str(source_system or "").strip(),
        },
    }


@dataclass(frozen=True)
class ExecutionResult:
    execution_status: str
    system_of_record_effect_token: str
    commit_token: str
    write_observed_at: str
    source_system: str
    metadata: Dict[str, Any] = field(default_factory=dict)
    schema_version: str = YUVIN_READBACK_SCHEMA_VERSION

    def to_dict(self) -> Dict[str, Any]:
        return _dataclass_dict(self)


@dataclass(frozen=True)
class ReadbackPlan:
    plan_id: str
    contract_id: str
    source_system: str
    expected_commit_token: str
    expected_state: Dict[str, Any] = field(default_factory=dict)
    expected_transition: Dict[str, Any] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)
    schema_version: str = YUVIN_READBACK_SCHEMA_VERSION

    def to_dict(self) -> Dict[str, Any]:
        return _dataclass_dict(self)


@dataclass(frozen=True)
class ReadbackDecision:
    decision_id: str
    plan_id: str
    contract_id: str
    source_system: str
    observed: bool
    commit_token_observed: bool
    state: Dict[str, Any] = field(default_factory=dict)
    consistency_status: str = ""
    verification_status: str = ""
    reason: str = ""
    needs_retry: bool = False
    needs_compensation: bool = False
    metadata: Dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=_now_iso)
    schema_version: str = YUVIN_READBACK_SCHEMA_VERSION

    def to_dict(self) -> Dict[str, Any]:
        return _dataclass_dict(self)


@dataclass(frozen=True)
class DualWitnessReadback:
    decision_id: str
    plan_id: str
    contract_id: str
    source_system: str
    verification_status: str
    consistency_status: str
    reason: str
    witness_count: int = 0
    dual_witness_required: bool = False
    primary_witness: Dict[str, Any] = field(default_factory=dict)
    secondary_witness: Dict[str, Any] = field(default_factory=dict)
    needs_compensation: bool = False
    created_at: str = field(default_factory=_now_iso)
    schema_version: str = YUVIN_READBACK_SCHEMA_VERSION

    def to_dict(self) -> Dict[str, Any]:
        return _dataclass_dict(self)


def evaluate_readback(
    plan: ReadbackPlan,
    *,
    accepted_write: bool,
    observed_state: Mapping[str, Any] | None = None,
    observed_commit_token: str = "",
    source_rejected: bool = False,
    metadata: Mapping[str, Any] | None = None,
) -> ReadbackDecision:
    state = _mapping(observed_state)
    expected_token = str(plan.expected_commit_token or "")
    actual_token = str(observed_commit_token or "")
    commit_token_observed = bool(expected_token and actual_token == expected_token)
    observed = bool(actual_token or state)
    expected_state = _mapping(plan.expected_state) or _mapping(plan.expected_transition)
    state_matches = _matches_expected_state(expected_state, state) if expected_state else True

    consistency_status = "unknown"
    verification_status = "pending_settlement"
    reason = "write_accepted_commit_token_not_visible"
    needs_compensation = False

    if source_rejected or not accepted_write:
        consistency_status = "diverged"
        verification_status = "needs_compensation"
        reason = "source_rejected_write"
        needs_compensation = True
    elif commit_token_observed and state_matches:
        consistency_status = "consistent"
        verification_status = "readback_verified"
        reason = "commit_token_and_expected_state_observed"
    elif not actual_token and accepted_write:
        consistency_status = "source_lagging"
        verification_status = "pending_settlement"
        reason = "write_accepted_commit_token_not_visible"
    else:
        consistency_status = "diverged"
        verification_status = "needs_compensation"
        reason = "commit_token_or_state_contradiction"
        needs_compensation = True

    payload = {
        "plan_id": plan.plan_id,
        "contract_id": plan.contract_id,
        "observed_commit_token": actual_token,
        "state": state,
        "consistency_status": consistency_status,
        "verification_status": verification_status,
        "reason": reason,
    }
    return ReadbackDecision(
        decision_id=stable_id("yuvin_readback", payload, n=18),
        plan_id=plan.plan_id,
        contract_id=plan.contract_id,
        source_system=plan.source_system,
        observed=observed,
        commit_token_observed=commit_token_observed,
        state=state,
        consistency_status=consistency_status,
        verification_status=verification_status,
        reason=reason,
        needs_retry=False,
        needs_compensation=needs_compensation,
        metadata={**dict(metadata or {}), "accepted_write": bool(accepted_write)},
    )


def evaluate_dual_witness_readback(
    plan: ReadbackPlan,
    *,
    primary_witness: ReadbackDecision,
    secondary_witness: ReadbackDecision | None = None,
    dual_witness_required: bool = False,
) -> DualWitnessReadback:
    primary = primary_witness.to_dict()
    secondary = secondary_witness.to_dict() if secondary_witness is not None else {}
    witness_count = 1 + int(secondary_witness is not None)

    primary_verified = primary_witness.verification_status == "readback_verified"
    secondary_verified = bool(
        secondary_witness is not None and secondary_witness.verification_status == "readback_verified"
    )
    any_diverged = primary_witness.consistency_status == "diverged" or bool(
        secondary_witness is not None and secondary_witness.consistency_status == "diverged"
    )

    if any_diverged:
        verification_status = "needs_compensation"
        consistency_status = "diverged"
        reason = "witness_contradiction"
        needs_compensation = True
    elif dual_witness_required and not secondary_witness:
        verification_status = "pending_settlement"
        consistency_status = "awaiting_second_witness"
        reason = "dual_witness_required"
        needs_compensation = False
    elif primary_verified and (secondary_verified or not dual_witness_required):
        verification_status = "readback_verified"
        consistency_status = "consistent"
        reason = "required_witnesses_verified"
        needs_compensation = False
    else:
        verification_status = "pending_settlement"
        consistency_status = "source_lagging"
        reason = "witness_pending_settlement"
        needs_compensation = False

    payload = {
        "plan_id": plan.plan_id,
        "primary": primary,
        "secondary": secondary,
        "dual_witness_required": bool(dual_witness_required),
        "verification_status": verification_status,
        "consistency_status": consistency_status,
    }
    return DualWitnessReadback(
        decision_id=stable_id("yuvin_dual_witness_readback", payload, n=18),
        plan_id=plan.plan_id,
        contract_id=plan.contract_id,
        source_system=plan.source_system,
        verification_status=verification_status,
        consistency_status=consistency_status,
        reason=reason,
        witness_count=witness_count,
        dual_witness_required=bool(dual_witness_required),
        primary_witness=primary,
        secondary_witness=secondary,
        needs_compensation=needs_compensation,
    )


__all__ = [
    "YUVIN_READBACK_SCHEMA_VERSION",
    "DualWitnessReadback",
    "ExecutionResult",
    "ReadbackDecision",
    "ReadbackPlan",
    "evaluate_dual_witness_readback",
    "evaluate_readback",
    "source_bound_readback_metadata",
]
