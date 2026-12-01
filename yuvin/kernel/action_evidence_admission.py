"""Action-scoped admission for bounded evidence candidates."""
from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from yuvin.kernel.action_lifecycle import ActionState
from yuvin.kernel.action_transition_service import StoredActionRecord
from yuvin.kernel.action_evidence_contracts import EvidenceCandidate


def _tuple(values: Any) -> tuple[str, ...]:
    if isinstance(values, str):
        values = (values,)
    return tuple(str(value or "").strip() for value in values or () if str(value or "").strip())


def _mapping(value: Any) -> dict[str, Any]:
    return dict(value) if isinstance(value, Mapping) else {}


def _stable_id(*parts: Any) -> str:
    encoded = json.dumps(parts, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()[:24]


@dataclass(frozen=True)
class EvidenceAdmissionPolicy:
    trusted_verifier_ids: tuple[str, ...]
    trusted_verifier_build_ids: tuple[str, ...]
    trusted_tool_versions: tuple[str, ...]
    trusted_issuer_ids: tuple[str, ...]
    expected_artifact_hashes: Mapping[str, str]

    def __post_init__(self) -> None:
        for name in (
            "trusted_verifier_ids",
            "trusted_verifier_build_ids",
            "trusted_tool_versions",
            "trusted_issuer_ids",
        ):
            object.__setattr__(self, name, _tuple(getattr(self, name)))
        object.__setattr__(
            self,
            "expected_artifact_hashes",
            {str(key): str(value) for key, value in dict(self.expected_artifact_hashes or {}).items()},
        )


@dataclass(frozen=True)
class AdmittedEvidenceArtifact:
    artifact_id: str
    tenant_id: str
    action_proposal_id: str
    canonical_action_id: str
    intent_fingerprint: str
    candidate_id: str
    result_hash: str
    verifier_id: str
    verifier_build_id: str
    evidence_status: str = "admitted_candidate"

    def to_dict(self) -> dict[str, Any]:
        return {
            "artifact_id": self.artifact_id,
            "tenant_id": self.tenant_id,
            "action_proposal_id": self.action_proposal_id,
            "canonical_action_id": self.canonical_action_id,
            "intent_fingerprint": self.intent_fingerprint,
            "candidate_id": self.candidate_id,
            "result_hash": self.result_hash,
            "verifier_id": self.verifier_id,
            "verifier_build_id": self.verifier_build_id,
            "evidence_status": self.evidence_status,
        }


@dataclass(frozen=True)
class ActionEvidenceAdmissionResult:
    status: str
    reason_codes: tuple[str, ...]
    admitted_artifact: AdmittedEvidenceArtifact | None = None
    transition_command: Any = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "reason_codes", _tuple(self.reason_codes))

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "reason_codes": list(self.reason_codes),
            "admitted_artifact": self.admitted_artifact.to_dict() if self.admitted_artifact is not None else None,
            "transition_command": self.transition_command,
        }


class ActionEvidenceAdmissionService:
    def admit_candidate(
        self,
        candidate: EvidenceCandidate,
        *,
        action_record: StoredActionRecord | None,
        policy: EvidenceAdmissionPolicy,
    ) -> ActionEvidenceAdmissionResult:
        if action_record is None:
            return _rejected("action_record.required")
        if action_record.state is not ActionState.PROPOSED:
            return _rejected("action_record.not_proposed")
        identity = action_record.identity
        mismatch = _identity_mismatch(candidate, identity)
        if mismatch:
            return _rejected(mismatch)
        lifecycle = _lifecycle_reason(candidate)
        if lifecycle:
            return _rejected(lifecycle)
        if candidate.verifier_id not in policy.trusted_verifier_ids:
            return _rejected("verifier.id_untrusted")
        if candidate.verifier_build_id not in policy.trusted_verifier_build_ids:
            return _rejected("verifier.build_untrusted")
        if candidate.tool_version not in policy.trusted_tool_versions:
            return _rejected("tool.version_untrusted")
        artifact_reason = _artifact_reason(candidate, policy)
        if artifact_reason:
            return _rejected(artifact_reason)
        artifact = AdmittedEvidenceArtifact(
            artifact_id="admitted-evidence-" + _stable_id(candidate.candidate_id, candidate.result_hash),
            tenant_id=candidate.tenant_id,
            action_proposal_id=candidate.action_proposal_id,
            canonical_action_id=candidate.canonical_action_id,
            intent_fingerprint=candidate.intent_fingerprint,
            candidate_id=candidate.candidate_id,
            result_hash=candidate.result_hash,
            verifier_id=candidate.verifier_id,
            verifier_build_id=candidate.verifier_build_id,
        )
        return ActionEvidenceAdmissionResult(status="admitted", reason_codes=(), admitted_artifact=artifact)


def _rejected(reason_code: str) -> ActionEvidenceAdmissionResult:
    return ActionEvidenceAdmissionResult(status="rejected", reason_codes=(reason_code,))


def _identity_mismatch(candidate: EvidenceCandidate, identity: Any) -> str:
    checks = (
        ("tenant_id", candidate.tenant_id, identity.tenant_id),
        ("action_proposal_id", candidate.action_proposal_id, identity.proposal_id),
        ("canonical_action_id", candidate.canonical_action_id, identity.action_id),
        ("action_type", candidate.action_type, identity.action_type),
        ("target_hash", candidate.target, identity.target_hash),
        ("parameter_bounds_hash", candidate.parameter_bounds_hash, identity.parameters_hash),
        ("intent_fingerprint", candidate.intent_fingerprint, identity.intent_fingerprint),
    )
    for label, actual, expected in checks:
        if str(actual or "") != str(expected or ""):
            return f"identity.{label}_mismatch"
    return ""


def _lifecycle_reason(candidate: EvidenceCandidate) -> str:
    diagnostics = _mapping(candidate.diagnostics)
    if "proof_passport" in diagnostics:
        return "passport.forged"
    lifecycle = str(diagnostics.get("lifecycle_status") or "").strip().lower()
    if lifecycle in {"stale", "revoked", "conflicted"}:
        return f"candidate.{lifecycle}"
    if candidate.candidate_status != "pass_candidate":
        return "candidate.status_not_pass"
    return ""


def _artifact_reason(candidate: EvidenceCandidate, policy: EvidenceAdmissionPolicy) -> str:
    if not candidate.artifact_refs:
        return "artifact.required"
    for artifact in candidate.artifact_refs:
        if artifact.issuer_id not in policy.trusted_issuer_ids:
            return "artifact.issuer_untrusted"
        expected_hash = policy.expected_artifact_hashes.get(artifact.artifact_id)
        if expected_hash and artifact.content_hash != expected_hash:
            return "artifact.hash_mismatch"
        if artifact.content_hash != candidate.result_hash:
            return "artifact.result_hash_mismatch"
    return ""


def evidence_candidate_from_payload(payload: Mapping[str, Any]) -> EvidenceCandidate:
    return EvidenceCandidate(**dict(payload))


def formal_dependency_status_to_admission_status(status: str) -> tuple[str, str]:
    normalized = str(status or "").strip()
    mapping = {
        "not_run": ("not_run", "dependency.not_run"),
        "unavailable": ("unavailable", "dependency.unavailable"),
        "error": ("error", "dependency.error"),
        "pass_candidate": ("candidate", "dependency.candidate"),
    }
    if normalized not in mapping:
        raise ValueError(f"unknown dependency status: {normalized}")
    return mapping[normalized]


__all__ = [
    "ActionEvidenceAdmissionResult",
    "ActionEvidenceAdmissionService",
    "AdmittedEvidenceArtifact",
    "EvidenceAdmissionPolicy",
    "evidence_candidate_from_payload",
    "formal_dependency_status_to_admission_status",
]
