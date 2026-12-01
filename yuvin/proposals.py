"""Public proposal API exports."""
from __future__ import annotations

from yuvin.kernel.action_proposal_intake import CanonicalProposalIntakeResult, CanonicalProposalIntakeService
from yuvin.kernel.action_proposal_intake_contracts import (
    CanonicalProposalEnvelopeV1,
    ConnectorActionContractSnapshotV2,
    UntrustedActionProposalCandidateV1,
)
def submit_action_proposal(
    candidate,
    principal_context,
    intake_service: CanonicalProposalIntakeService,
    *,
    evidence_handles=None,
    evidence_records=(),
) -> CanonicalProposalIntakeResult:
    """Submit an untrusted provider proposal through the canonical Phase 9 ingress."""

    if evidence_records:
        raise ValueError("evidence.direct_record_submission_blocked")
    return intake_service.submit(
        candidate,
        principal=principal_context,
        evidence_handles=tuple(evidence_handles or ()) or None,
    )


__all__ = [
    "CanonicalProposalEnvelopeV1",
    "CanonicalProposalIntakeResult",
    "CanonicalProposalIntakeService",
    "ConnectorActionContractSnapshotV2",
    "UntrustedActionProposalCandidateV1",
    "submit_action_proposal",
]
