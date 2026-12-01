"""Versioned numeric facts available at decision time; no identities or labels."""
from __future__ import annotations

from .contracts import DecisionValidationError, InvestigationCase, parse_timestamp

FEATURE_VERSION = "yuvin.decision.features.v1"
_STATES = (
    "PROPOSED", "EVIDENCE_VERIFIED", "PENDING_APPROVAL", "AUTHORIZED", "RESERVED",
    "EXECUTING", "READBACK_PENDING", "SETTLEMENT_PENDING", "COMPENSATION_REQUIRED",
    "VERIFIED", "REJECTED", "DENIED", "DUPLICATE_BLOCKED", "EXPIRED", "REVOKED",
    "CANCELLED", "EXECUTION_FAILED", "COMPENSATED", "COMPENSATION_FAILED",
)
_KINDS = ("evidence", "authority", "attempt", "readback", "descriptor", "proof_hold")
_STATUSES = ("present", "missing", "unknown", "stale", "contradictory", "incomplete")
FEATURE_NAMES: tuple[str, ...] = (
    *(f"state_{state}" for state in _STATES),
    *(f"count_{kind}_{status}" for kind in _KINDS for status in _STATUSES),
    "deadline_missing", "deadline_future", "deadline_overdue",
    *(f"age_{kind}_{timestamp}_{summary}_seconds" for kind in _KINDS
      for timestamp in ("observed", "available") for summary in ("mean", "max")),
)


def case_features(case: InvestigationCase) -> tuple[float, ...]:
    """Encode state, qualified counts, deadline condition and observation ages."""
    if not isinstance(case, InvestigationCase):
        raise DecisionValidationError("invalid_case")
    as_of = parse_timestamp(case.as_of)
    values = [float(case.canonical_state == state) for state in _STATES]
    values.extend(float(sum(item.kind == kind and item.status == status for item in case.observations))
                  for kind in _KINDS for status in _STATUSES)
    missing = case.deadline_at is None
    future = not missing and parse_timestamp(case.deadline_at) > as_of
    values.extend((float(missing), float(future), float(not missing and not future)))
    for kind in _KINDS:
        observations = [item for item in case.observations if item.kind == kind]
        for timestamp in ("observed_at", "available_at"):
            ages = [(as_of - parse_timestamp(getattr(item, timestamp))).total_seconds()
                    for item in observations]
            values.extend((sum(ages) / len(ages) if ages else 0.0, max(ages, default=0.0)))
    return tuple(values)
