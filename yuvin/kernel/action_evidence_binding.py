"""Phase 9 action-scoped evidence binding service."""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from yuvin.kernel.action_evidence_admission import (
    ActionEvidenceAdmissionService,
    EvidenceAdmissionPolicy,
)
from yuvin.kernel.action_evidence_contracts import (
    ActionEvidenceDecisionV2,
    CanonicalEvidenceRecordV2,
    EvidenceCandidate,
    TrustedEvidencePolicySnapshotV1,
    TypedArtifactRef,
    parse_evidence_time,
    trusted_evidence_policy_for_contract,
)
from yuvin.kernel.action_lifecycle import ArtifactKind, ArtifactRef
from yuvin.kernel.action_proposal_intake_contracts import (
    CanonicalProposalEnvelopeV1,
    ConnectorActionContractSnapshotV2,
    sha256_payload,
)
from yuvin.kernel.action_trusted_evidence_sources import TrustedResolvedEvidenceRecordV1
from yuvin.kernel.action_transition_service import StoredActionRecord


@dataclass(frozen=True)
class BoundEvidenceDecision:
    status: str
    reason_codes: tuple[str, ...]
    decision: ActionEvidenceDecisionV2 | None = None
    artifact_ref: ArtifactRef | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "reason_codes": list(self.reason_codes),
            "decision": self.decision.to_dict() if self.decision is not None else None,
            "artifact_ref": self.artifact_ref.to_dict() if self.artifact_ref is not None else None,
        }


@dataclass(frozen=True)
class EvidenceRequirementV2:
    """One independently satisfiable source-bound proof clause.

    This is deliberately separate from an optional-provider candidate.  The
    candidate can request a registered query; only this evaluator can decide
    whether an acquired authoritative record satisfied the clause.
    """

    requirement_id: str
    category: str
    source_system: str
    freshness_seconds: int
    required_source_groups: tuple[str, ...] = ()
    negative_evidence: bool = False

    def __post_init__(self) -> None:
        for name in ("requirement_id", "category", "source_system"):
            value = str(getattr(self, name) or "").strip()
            if not value:
                raise ValueError(f"evidence.requirement_{name}_required")
            object.__setattr__(self, name, value)
        freshness = int(self.freshness_seconds)
        if freshness < 1:
            raise ValueError("evidence.requirement_freshness_invalid")
        object.__setattr__(self, "freshness_seconds", freshness)
        groups = self.required_source_groups
        if isinstance(groups, str):
            groups = (groups,)
        object.__setattr__(self, "required_source_groups", tuple(str(value).strip() for value in groups or () if str(value).strip()))


@dataclass(frozen=True)
class EvidenceRequirementSetV2:
    """A conjunctive V2 requirement set; V1 contracts remain unchanged."""

    requirements: tuple[EvidenceRequirementV2, ...]
    mode: str = "all_of"

    def __post_init__(self) -> None:
        if self.mode != "all_of":
            raise ValueError("evidence.requirement_set_mode_invalid")
        rows = tuple(
            item if isinstance(item, EvidenceRequirementV2) else EvidenceRequirementV2(**dict(item))
            for item in self.requirements or ()
        )
        if not rows:
            raise ValueError("evidence.requirement_set_required")
        if len({item.requirement_id for item in rows}) != len(rows):
            raise ValueError("evidence.requirement_set_duplicate_id")
        object.__setattr__(self, "requirements", rows)


class ActionEvidenceBindingService:
    def __init__(self, *, admission_service: ActionEvidenceAdmissionService | None = None, trusted_now: str = "") -> None:
        self._admission_service = admission_service or ActionEvidenceAdmissionService()
        self._trusted_now = trusted_now

    @classmethod
    def default(cls) -> "ActionEvidenceBindingService":
        return cls()

    def admit(
        self,
        *,
        records: Iterable[TrustedResolvedEvidenceRecordV1],
        action_record: StoredActionRecord | None,
        envelope: CanonicalProposalEnvelopeV1,
        contract_snapshot: ConnectorActionContractSnapshotV2,
        policy_snapshot: TrustedEvidencePolicySnapshotV1 | None = None,
        requirement_set: EvidenceRequirementSetV2 | None = None,
    ) -> BoundEvidenceDecision:
        if action_record is None:
            return _rejected("action_record.required")
        resolved_rows = tuple(records or ())
        if not resolved_rows:
            return _rejected("evidence.required")
        if any(not isinstance(row, TrustedResolvedEvidenceRecordV1) for row in resolved_rows):
            return _rejected("evidence.untrusted_record_source")
        if requirement_set is not None:
            return self._admit_all_of(
                resolved_rows=resolved_rows,
                action_record=action_record,
                envelope=envelope,
                contract_snapshot=contract_snapshot,
                requirement_set=requirement_set,
            )
        rows = tuple(row.record for row in resolved_rows)
        required_categories = tuple(contract_snapshot.evidence_requirements or ())
        if required_categories and len(required_categories) != 1:
            return _rejected("evidence.multi_requirement_policy_missing")
        evidence_category = required_categories[0] if required_categories else rows[0].category
        policy = policy_snapshot or trusted_evidence_policy_for_contract(
            tenant_id=action_record.identity.tenant_id,
            scope_id=action_record.identity.scope_id,
            connector_snapshot=contract_snapshot,
            evidence_category=evidence_category,
        )
        record = self._select_applicable_record(
            rows,
            action_record=action_record,
            envelope=envelope,
            snapshot=contract_snapshot,
            policy=policy,
        )
        if isinstance(record, str):
            return _rejected(record)
        typed_ref = TypedArtifactRef(
            artifact_id=record.artifact_id,
            tenant_id=record.tenant_id,
            artifact_kind="canonical_evidence_record",
            source_type=record.source_system,
            source_id=record.exact_source_identity,
            content_hash=record.content_hash,
            observed_at=record.observed_at,
            issuer_id=record.issuer_id,
            attestation_id=record.source_snapshot_id,
        )
        identity = action_record.identity
        candidate = EvidenceCandidate(
            candidate_id="phase9-candidate-" + sha256_payload(record.to_dict())[7:31],
            tenant_id=identity.tenant_id,
            action_proposal_id=identity.proposal_id,
            canonical_action_id=identity.action_id,
            action_type=identity.action_type,
            target=identity.target_hash,
            parameter_bounds_hash=identity.parameters_hash,
            intent_fingerprint=identity.intent_fingerprint,
            artifact_refs=(typed_ref,),
            method_id="phase9.action_scoped_evidence.v1",
            verifier_id=record.verifier_id,
            verifier_build_id=record.verifier_build_id,
            tool_version=record.tool_version,
            input_hash=sha256_payload(
                {
                    "envelope_hash": envelope.envelope_hash,
                    "contract_hash": contract_snapshot.contract_hash,
                    "record": record.to_dict(),
                }
            ),
            result_hash=record.content_hash,
            candidate_status="pass_candidate",
            freshness_observed_at=record.observed_at,
            expires_at=record.expires_at or "9999-12-31T00:00:00Z",
            deterministic=True,
            diagnostics={"phase9": True, "lifecycle_status": "active"},
        )
        admission_policy = EvidenceAdmissionPolicy(
            trusted_verifier_ids=policy.trusted_verifier_ids,
            trusted_verifier_build_ids=policy.trusted_verifier_build_ids,
            trusted_tool_versions=policy.trusted_tool_versions,
            trusted_issuer_ids=policy.trusted_issuer_ids,
            expected_artifact_hashes={record.artifact_id: record.content_hash},
        )
        admission = self._admission_service.admit_candidate(candidate, action_record=action_record, policy=admission_policy)
        if admission.status != "admitted" or admission.admitted_artifact is None:
            return _rejected(*(admission.reason_codes or ("evidence.admission_rejected",)))
        decision = ActionEvidenceDecisionV2(
            tenant_id=identity.tenant_id,
            provider_proposal_id=envelope.provider_proposal_id,
            canonical_proposal_id=envelope.canonical_proposal_id,
            canonical_action_id=identity.action_id,
            action_type=identity.action_type,
            connector_spec_hash=contract_snapshot.connector_spec_hash,
            target_hash=identity.target_hash,
            parameter_bounds_hash=identity.parameters_hash,
            intent_fingerprint=identity.intent_fingerprint,
            source_artifact_hashes={record.artifact_id: record.content_hash},
            verifier_id=record.verifier_id,
            verifier_build_id=record.verifier_build_id,
            tool_version=record.tool_version,
            issuer_id=record.issuer_id,
            policy_snapshot_hash=policy.policy_hash,
            freshness_window=f"{record.observed_at}/{record.expires_at or 'open'}",
            admission_status="admitted",
            negative_evidence_coverage_complete=True,
        )
        artifact_ref = ArtifactRef(
            tenant_id=identity.tenant_id,
            kind=ArtifactKind.EVIDENCE_DECISION,
            artifact_id=admission.admitted_artifact.artifact_id,
            subject_action_id=identity.action_id,
            source_system="phase9_action_evidence_binding",
            content_sha256=sha256_payload(decision.to_dict()),
        )
        return BoundEvidenceDecision(status="admitted", reason_codes=(), decision=decision, artifact_ref=artifact_ref)

    def _admit_all_of(
        self,
        *,
        resolved_rows: tuple[TrustedResolvedEvidenceRecordV1, ...],
        action_record: StoredActionRecord,
        envelope: CanonicalProposalEnvelopeV1,
        contract_snapshot: ConnectorActionContractSnapshotV2,
        requirement_set: EvidenceRequirementSetV2,
    ) -> BoundEvidenceDecision:
        """Evaluate every V2 clause independently, then create one receipt.

        The receipt is an aggregation of already trusted source records.  It
        is not a new source and it cannot make a missing or unavailable source
        look satisfied.
        """

        selected: list[CanonicalEvidenceRecordV2] = []
        for requirement in requirement_set.requirements:
            rows = tuple(
                resolved.record
                for resolved in resolved_rows
                if resolved.record.category == requirement.category
                and resolved.record.source_system == requirement.source_system
            )
            if not rows:
                return _rejected(f"evidence.requirement_missing:{requirement.requirement_id}")
            policy = TrustedEvidencePolicySnapshotV1(
                tenant_id=action_record.identity.tenant_id,
                scope_id=action_record.identity.scope_id,
                connector_id=contract_snapshot.connector_id,
                connector_spec_hash=contract_snapshot.connector_spec_hash,
                connector_contract_hash=contract_snapshot.contract_hash,
                action_type=contract_snapshot.action_type,
                evidence_category=requirement.category,
                allowed_source_systems=(requirement.source_system,),
                trusted_issuer_ids=(requirement.source_system,),
                trusted_verifier_ids=("phase9_sqlite_source_resolver", "governed_evidence_acquisition"),
                trusted_verifier_build_ids=("phase9_sqlite_source_resolver@1", "governed_evidence_acquisition@1"),
                trusted_tool_versions=("phase9-source-resolver@1", "governed-evidence-acquisition@1"),
                max_age_seconds=requirement.freshness_seconds,
                source_identity_template="{source_system}:{subject_id}",
            )
            requirement_snapshot = contract_snapshot.with_updates(
                evidence_requirements=(requirement.category,),
                contract_hash="",
            )
            chosen = self._select_applicable_record(
                rows,
                action_record=action_record,
                envelope=envelope,
                snapshot=requirement_snapshot,
                policy=policy,
            )
            if isinstance(chosen, str):
                return _rejected(f"{chosen}:{requirement.requirement_id}")
            if requirement.negative_evidence:
                coverage_reason = _negative_coverage_reason(chosen, requirement=requirement)
                if coverage_reason:
                    return _rejected(f"{coverage_reason}:{requirement.requirement_id}")
            selected.append(chosen)
        identity = action_record.identity
        source_hashes = {record.artifact_id: record.content_hash for record in selected}
        decision = ActionEvidenceDecisionV2(
            tenant_id=identity.tenant_id,
            provider_proposal_id=envelope.provider_proposal_id,
            canonical_proposal_id=envelope.canonical_proposal_id,
            canonical_action_id=identity.action_id,
            action_type=identity.action_type,
            connector_spec_hash=contract_snapshot.connector_spec_hash,
            target_hash=identity.target_hash,
            parameter_bounds_hash=identity.parameters_hash,
            intent_fingerprint=identity.intent_fingerprint,
            source_artifact_hashes=source_hashes,
            verifier_id="yuvin.conjunctive_evidence_binding",
            verifier_build_id="yuvin.conjunctive_evidence_binding@1",
            tool_version="yuvin-conjunctive-evidence@1",
            issuer_id="yuvin.conjunctive_evidence_binding",
            policy_snapshot_hash=sha256_payload(
                {
                    "mode": requirement_set.mode,
                    "requirements": [
                        {
                            "id": item.requirement_id,
                            "category": item.category,
                            "source_system": item.source_system,
                            "freshness_seconds": item.freshness_seconds,
                            "required_source_groups": item.required_source_groups,
                            "negative_evidence": item.negative_evidence,
                        }
                        for item in requirement_set.requirements
                    ],
                }
            ),
            freshness_window="all_of:" + ",".join(sorted(record.expires_at for record in selected)),
            admission_status="admitted",
            negative_evidence_coverage_complete=True,
        )
        artifact_ref = ArtifactRef(
            tenant_id=identity.tenant_id,
            kind=ArtifactKind.EVIDENCE_DECISION,
            artifact_id="conjunctive-evidence-" + sha256_payload(decision.to_dict())[7:31],
            subject_action_id=identity.action_id,
            source_system="yuvin_conjunctive_evidence_binding",
            content_sha256=sha256_payload(decision.to_dict()),
        )
        return BoundEvidenceDecision(status="admitted", reason_codes=(), decision=decision, artifact_ref=artifact_ref)

    def _select_applicable_record(
        self,
        rows: tuple[CanonicalEvidenceRecordV2, ...],
        *,
        action_record: StoredActionRecord,
        envelope: CanonicalProposalEnvelopeV1,
        snapshot: ConnectorActionContractSnapshotV2,
        policy: TrustedEvidencePolicySnapshotV1,
    ) -> CanonicalEvidenceRecordV2 | str:
        identity = action_record.identity
        expected_subject_values = {
            str(value)
            for key, value in dict(envelope.target_claim).items()
            if key in set(snapshot.readback_identity_fields) | set(snapshot.idempotency_fields)
        }
        valid: list[CanonicalEvidenceRecordV2] = []
        blocking_reasons: list[str] = []
        rejection_reasons: list[str] = []
        for record in sorted(rows, key=lambda item: (item.category, item.artifact_id, item.content_hash)):
            reason = _record_rejection_reason(
                record,
                action_record=action_record,
                envelope=envelope,
                snapshot=snapshot,
                expected_subject_values=expected_subject_values,
                policy=policy,
                trusted_now=self._trusted_now,
            )
            if not reason:
                valid.append(record)
            else:
                rejection_reasons.append(reason)
                if reason in {
                    "evidence.conflict",
                    "evidence.revoked",
                    "evidence.expired",
                    "evidence.stale",
                    "evidence.future",
                    "evidence.policy_override",
                }:
                    blocking_reasons.append(reason)
        if blocking_reasons:
            return sorted(blocking_reasons)[0]
        if len({(record.category, record.subject_id, record.exact_source_identity, record.content_hash) for record in valid}) > 1:
            return "evidence.conflicting_artifacts"
        if valid:
            return valid[0]
        if len(rows) == 1 and rejection_reasons:
            return rejection_reasons[0]
        return "evidence.cross_action" if len(rows) == 1 else "evidence.no_applicable_record"


def _record_rejection_reason(
    record: CanonicalEvidenceRecordV2,
    *,
    action_record: StoredActionRecord,
    envelope: CanonicalProposalEnvelopeV1,
    snapshot: ConnectorActionContractSnapshotV2,
    expected_subject_values: set[str],
    policy: TrustedEvidencePolicySnapshotV1,
    trusted_now: str = "",
) -> str:
    identity = action_record.identity
    if record.tenant_id != identity.tenant_id:
        return "evidence.cross_tenant"
    if record.scope_id != identity.scope_id:
        return "evidence.cross_scope"
    claims = dict(record.applicability_claims)
    if any(str(key).lower() in {"policy_hash", "policy_snapshot_hash", "trusted_verifier_ids", "trusted_issuer_ids"} for key in claims):
        return "evidence.policy_override"
    if envelope.claimed_evidence_handles and record.artifact_id not in set(envelope.claimed_evidence_handles):
        return "evidence.unclaimed_handle"
    if record.source_system not in policy.allowed_source_systems:
        return "evidence.source_untrusted"
    if record.issuer_id not in policy.trusted_issuer_ids:
        return "evidence.issuer_untrusted"
    if record.verifier_id not in policy.trusted_verifier_ids:
        return "evidence.verifier_untrusted"
    if record.verifier_build_id not in policy.trusted_verifier_build_ids:
        return "evidence.verifier_build_untrusted"
    if record.tool_version not in policy.trusted_tool_versions:
        return "evidence.tool_untrusted"
    time_reason = _freshness_reason(record, policy=policy, trusted_now=trusted_now)
    if time_reason:
        return time_reason
    connector_claim = str(claims.get("connector_id") or snapshot.connector_id)
    action_claim = str(claims.get("action_type") or snapshot.action_type)
    if connector_claim != snapshot.connector_id or action_claim != snapshot.action_type:
        return "evidence.connector_mismatch"
    if snapshot.evidence_requirements and record.category not in snapshot.evidence_requirements:
        return "evidence.category_unknown"
    if str(record.verification_status).lower() not in {"verified", "proven", "valid"}:
        return "evidence.status_not_verified"
    if str(record.conflict_status).lower() not in {"clear", "none"}:
        return "evidence.conflict"
    if str(record.revocation_status).lower() not in {"active", "current", "none"}:
        return "evidence.revoked"
    if expected_subject_values and str(record.subject_id) not in expected_subject_values:
        return "evidence.cross_action"
    expected_source = policy.source_identity_template.format(
        connector_id=snapshot.connector_id,
        source_system=record.source_system,
        subject_id=record.subject_id,
    )
    if record.exact_source_identity != expected_source:
        return "evidence.source_identity_mismatch"
    parameter_bounds = dict(record.parameter_bounds)
    effect_claim = {**dict(envelope.target_claim), **dict(envelope.parameters_claim)}
    for key in set(snapshot.readback_identity_fields) | set(snapshot.idempotency_fields):
        if key in parameter_bounds and key in envelope.target_claim and parameter_bounds[key] != envelope.target_claim[key]:
            return "evidence.bounds_mismatch"
        if key in parameter_bounds and key in envelope.parameters_claim and parameter_bounds[key] != envelope.parameters_claim[key]:
            return "evidence.bounds_mismatch"
    if "currency" in parameter_bounds and "currency" in effect_claim and parameter_bounds["currency"] != effect_claim["currency"]:
        return "evidence.bounds_mismatch"
    amount = effect_claim.get("amount_cents")
    refundable = parameter_bounds.get(
        "refundable_amount_cents",
        parameter_bounds.get("max_amount_cents", parameter_bounds.get("refundable_balance")),
    )
    if amount not in (None, ""):
        if "currency" not in effect_claim or effect_claim.get("currency") in (None, ""):
            return "evidence.currency_missing"
        if "currency" not in parameter_bounds or parameter_bounds.get("currency") in (None, ""):
            return "evidence.bounds_missing"
        if refundable in (None, ""):
            return "evidence.bounds_missing"
        try:
            if int(amount) <= 0:
                return "evidence.amount_invalid"
            if int(amount) > int(refundable):
                return "evidence.bounds_mismatch"
        except (TypeError, ValueError):
            return "evidence.bounds_mismatch"
    return ""


def _freshness_reason(record: CanonicalEvidenceRecordV2, *, policy: TrustedEvidencePolicySnapshotV1, trusted_now: str = "") -> str:
    observed = parse_evidence_time(record.observed_at)
    if observed is None:
        return "evidence.observed_at_invalid"
    now = parse_evidence_time(trusted_now) or datetime.now(timezone.utc)
    if observed > now + timedelta(seconds=policy.allowed_future_skew_seconds):
        return "evidence.future"
    if (now - observed).total_seconds() > policy.max_age_seconds:
        return "evidence.stale"
    expires = parse_evidence_time(record.expires_at)
    if policy.expiry_required and expires is None:
        return "evidence.expiry_required"
    if expires is not None and expires <= now:
        return "evidence.expired"
    return ""


def _negative_coverage_reason(
    record: CanonicalEvidenceRecordV2,
    *,
    requirement: EvidenceRequirementV2,
) -> str:
    """An empty remedy result is only meaningful with explicit rail coverage."""

    metadata = dict(record.sanitized_metadata or {})
    if metadata.get("coverage_complete") is not True:
        return "evidence.negative_coverage_incomplete"
    if not str(metadata.get("high_water_mark") or "").strip():
        return "evidence.negative_coverage_missing_high_water_mark"
    availability = str(metadata.get("source_availability") or "available").strip().lower()
    if availability not in {"available", "current", "healthy"}:
        return "evidence.negative_coverage_source_unavailable"
    coverage = {
        str(value).strip()
        for value in metadata.get("source_coverage") or ()
        if str(value).strip()
    }
    if not set(requirement.required_source_groups).issubset(coverage):
        return "evidence.negative_coverage_incomplete"
    return ""


def _rejected(*reason_codes: str) -> BoundEvidenceDecision:
    codes = tuple(str(code) for code in reason_codes if str(code))
    return BoundEvidenceDecision(status="rejected", reason_codes=codes or ("evidence.rejected",))


__all__ = [
    "ActionEvidenceBindingService",
    "BoundEvidenceDecision",
    "EvidenceRequirementSetV2",
    "EvidenceRequirementV2",
]
