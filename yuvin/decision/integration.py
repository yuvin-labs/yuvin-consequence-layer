"""Pure canonical-view conversion and read-only advisory investigation."""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from yuvin.kernel.action_read_models import CanonicalActionView

from .contracts import DecisionValidationError, InvestigationCase, Observation, utc_timestamp
from .model import load_model
from .runbook import recommend


def case_from_view(view: CanonicalActionView, *, as_of: str) -> InvestigationCase:
    """Read only exposed canonical fields; internal presence is never outcome proof.

    The canonical read model exposes neither a bound connector nor a diagnostic
    deadline. Keep the unknown identity explicit and do not borrow lifecycle,
    policy, descriptor payload, or timeline artifacts as provider observations.
    Timestamps describe this projection's observation, not an external event.
    """
    if not isinstance(view, CanonicalActionView) or view.state_source != 'canonical':
        raise DecisionValidationError('invalid_canonical_view')
    timestamp = utc_timestamp(as_of)
    descriptor_status = {
        'hash_valid': 'present', 'hash_mismatch': 'contradictory', 'missing': 'missing',
    }.get(view.descriptor_status, 'unknown')
    observations = tuple(
        Observation(
            observation_id=f'projection-{kind}', kind=kind, status=status,
            source='canonical_internal_projection', observed_at=timestamp, available_at=timestamp,
        )
        for kind, status in (
            ('descriptor', descriptor_status),
            ('proof_hold', 'present' if view.proof_hold_open else 'missing'),
            ('evidence', 'unknown'), ('authority', 'unknown'),
            ('attempt', 'unknown'), ('readback', 'unknown'),
        )
    )
    return InvestigationCase(
        case_id=view.identity.action_id, tenant_id=view.identity.tenant_id,
        action_id=view.identity.action_id, connector_id='unknown',
        action_type=view.identity.action_type, canonical_state=view.record.state.value,
        state_version=view.record.state_version, as_of=timestamp, observations=observations,
    )


def investigate_view(view: CanonicalActionView, *, as_of: str, model_path: Path | None = None) -> dict:
    """Return advice from a canonical projection and administrator-only model path."""
    case = case_from_view(view, as_of=as_of)
    model, invalid_model = None, False
    if model_path is not None:
        try:
            model = load_model(model_path)
        except DecisionValidationError:
            invalid_model = True
    decision = recommend(case, model)
    if invalid_model:
        decision = replace(decision, model_status='invalid')
    decision = replace(
        decision,
        reason_codes=(*decision.reason_codes, 'connector_identity_unavailable'),
        unresolved_questions=(*decision.unresolved_questions,
            'Which bound connector belongs to this action? The canonical projection does not expose its bound connector.'),
    )
    return {'case': case.to_dict(), 'decision': decision.to_dict(), 'read_only': True, 'writer': 'none'}
