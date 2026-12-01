"""Local redacted observability helpers for Phase 7 rollout."""
from __future__ import annotations

from typing import Any

from yuvin.profile_observations import ProfileObservation


def profile_selection_observation(decision: Any) -> dict[str, Any]:
    return ProfileObservation(
        event_type="profile_selection",
        profile_id=str(getattr(decision, "effective_profile_id", "")),
        selection_source=str(getattr(decision, "selection_source", "")),
        decision_hash=str(getattr(decision, "decision_hash", "")),
        counters={
            "profile_selection_action_mutation_count": int(getattr(decision, "action_mutation_count", 0) or 0),
            "startup_connector_invocation_count": int(getattr(decision, "connector_invocation_count", 0) or 0),
            "profile_drift_count": 0,
        },
    ).to_dict()


def projection_mismatch_observation(*, mismatches: int, profile_id: str = "") -> dict[str, Any]:
    return ProfileObservation(
        event_type="canonical_legacy_projection_compare",
        profile_id=profile_id,
        selection_source="read_only_compare",
        decision_hash="",
        counters={"unclassified_mismatch_count": int(mismatches)},
    ).to_dict()


__all__ = ["profile_selection_observation", "projection_mismatch_observation"]
