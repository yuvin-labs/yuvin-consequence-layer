"""Deterministic investigation and eligible-only model selection; no writers."""
from __future__ import annotations

import math
from collections.abc import Mapping

from .contracts import (
    STEP_IDS, DecisionValidationError, InvestigationCase, InvestigationDecision,
    InvestigationStep, parse_timestamp,
)

_STEPS = {
    "inspect_evidence": InvestigationStep("inspect_evidence", "Inspect evidence", "evidence_inspection_required"),
    "inspect_authority": InvestigationStep("inspect_authority", "Inspect authority", "authority_inspection_required"),
    "inspect_attempt": InvestigationStep("inspect_attempt", "Inspect original attempt", "original_attempt_inspection_required"),
    "refresh_readback": InvestigationStep("refresh_readback", "Refresh existing readback", "existing_readback_required"),
    "wait": InvestigationStep("wait", "Wait until the explicit deadline", "future_deadline_present"),
    "escalate": InvestigationStep("escalate", "Escalate for operator investigation", "operator_investigation_required"),
    "review_record": InvestigationStep("review_record", "Review canonical record", "closed_record_review"),
}
_REVIEW_STATES = frozenset({"VERIFIED", "REJECTED", "DENIED", "EXPIRED", "REVOKED", "CANCELLED"})
_READBACK_STATES = frozenset({"READBACK_PENDING", "SETTLEMENT_PENDING"})
_COMPENSATION_STATES = frozenset({"COMPENSATION_REQUIRED", "COMPENSATED", "COMPENSATION_FAILED"})
_RETRY_BLOCKED = _READBACK_STATES | _COMPENSATION_STATES | {"RESERVED", "EXECUTING", "DUPLICATE_BLOCKED"}
_STATE_STEPS = {
    "PROPOSED": ("inspect_evidence", "inspect_authority"),
    "EVIDENCE_VERIFIED": ("inspect_evidence", "inspect_authority"),
    "PENDING_APPROVAL": ("inspect_authority",),
    "AUTHORIZED": ("inspect_attempt",), "RESERVED": ("inspect_attempt",),
    "EXECUTING": ("inspect_attempt",), "DUPLICATE_BLOCKED": ("inspect_attempt",),
    "READBACK_PENDING": ("refresh_readback", "inspect_attempt"),
    "SETTLEMENT_PENDING": ("refresh_readback", "inspect_attempt"),
    "EXECUTION_FAILED": ("escalate", "inspect_attempt"),
    "COMPENSATION_REQUIRED": ("escalate", "inspect_attempt", "refresh_readback"),
    "COMPENSATED": ("escalate", "inspect_attempt", "refresh_readback"),
    "COMPENSATION_FAILED": ("escalate", "inspect_attempt", "refresh_readback"),
}
_QUALIFIED_INSPECTION = {
    "evidence": "inspect_evidence", "proof_hold": "inspect_evidence",
    "authority": "inspect_authority", "descriptor": "inspect_authority",
}


def _overdue(case: InvestigationCase) -> bool:
    return case.deadline_at is not None and parse_timestamp(case.deadline_at) <= parse_timestamp(case.as_of)


def eligible_steps(case: InvestigationCase) -> tuple[InvestigationStep, ...]:
    """Derive advice without changing state or qualifying outcome proof."""
    if not isinstance(case, InvestigationCase):
        raise DecisionValidationError("invalid_case")
    if case.canonical_state in _REVIEW_STATES:
        return (_STEPS["review_record"],)
    if _overdue(case):
        return (_STEPS["escalate"],)
    ids = list(_STATE_STEPS[case.canonical_state])
    for observation in case.observations:
        step = _QUALIFIED_INSPECTION.get(observation.kind)
        if observation.status != "present" and step is not None and step not in ids:
            ids.append(step)
    if case.deadline_at is not None:
        ids.append("wait")
    if "escalate" not in ids:
        ids.append("escalate")
    return tuple(_STEPS[step] for step in ids)


def _qualifications(case: InvestigationCase) -> tuple[tuple[str, ...], tuple[str, ...]]:
    reasons = []
    questions = []
    for observation in case.observations:
        if observation.status != "present":
            reason = f"{observation.kind}_{observation.status}"
            question = f"What resolves the {observation.status} {observation.kind} observation?"
            if reason not in reasons:
                reasons.append(reason)
                questions.append(question)
    required_kind = None
    if case.canonical_state in _READBACK_STATES | _COMPENSATION_STATES:
        required_kind = "readback"
    elif case.canonical_state in {"AUTHORIZED", "RESERVED", "EXECUTING", "DUPLICATE_BLOCKED", "EXECUTION_FAILED"}:
        required_kind = "attempt"
    elif case.canonical_state == "PENDING_APPROVAL":
        required_kind = "authority"
    elif case.canonical_state in {"PROPOSED", "EVIDENCE_VERIFIED"}:
        required_kind = "evidence"
    if required_kind is not None and not any(item.kind == required_kind for item in case.observations):
        reasons.append(f"{required_kind}_unavailable")
        questions.append(f"Where is the existing action's source-bound {required_kind} observation?")
    if case.canonical_state in _COMPENSATION_STATES:
        reasons.append("compensation_is_not_original_success")
        questions.append("What residual obligations remain for the original action?")
    if case.canonical_state == "DUPLICATE_BLOCKED":
        questions.append("Which original action owns this effect reservation?")
    if case.canonical_state not in _REVIEW_STATES:
        if _overdue(case):
            reasons.append("deadline_overdue")
            questions.append("Who will investigate the unresolved action after its deadline?")
        elif case.deadline_at is None:
            reasons.append("deadline_unavailable")
    return tuple(reasons), tuple(questions)


def recommend(case: InvestigationCase, model=None) -> InvestigationDecision:
    """Select one eligible advisory step; a model has no canonical authority."""
    eligible = eligible_steps(case)
    selected = eligible[0]
    strategy, model_status = "runbook", "not_configured"
    if model is not None:
        try:
            scores = model.score_steps(case)
            if not isinstance(scores, Mapping) or len(scores) > len(STEP_IDS):
                raise ValueError
            for key, score in scores.items():
                if (not isinstance(key, str) or key not in STEP_IDS
                        or type(score) not in (int, float) or not math.isfinite(score)):
                    raise ValueError
            ranked = [step for step in eligible if step.step_id in scores]
            if ranked:
                # Python's max keeps the first candidate on ties: the runbook order.
                selected = max(ranked, key=lambda step: scores[step.step_id])
                strategy, model_status = "model", "used"
            else:
                model_status = "no_eligible_scores"
        except Exception:
            # Never include model exception text, paths, or payloads in a decision.
            model_status = "invalid"
    reasons, questions = _qualifications(case)
    return InvestigationDecision(
        case_id=case.case_id, tenant_id=case.tenant_id, action_id=case.action_id,
        connector_id=case.connector_id, action_type=case.action_type,
        canonical_state=case.canonical_state, state_version=case.state_version, as_of=case.as_of,
        strategy=strategy, recommended_step=selected,
        eligible_alternatives=tuple(step for step in eligible if step != selected),
        reason_codes=(selected.reason_code, *reasons), unresolved_questions=questions,
        retry_new_effect_blocked=case.canonical_state in _RETRY_BLOCKED, model_status=model_status,
    )
