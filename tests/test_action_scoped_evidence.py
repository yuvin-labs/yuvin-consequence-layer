import pytest


def _identity(**updates):
    from yuvin.kernel.action_lifecycle import ActionIdentity

    data = {
        "tenant_id": "tenant-a",
        "action_id": "action-1",
        "process_id": "process-1",
        "proposal_id": "proposal-1",
        "action_type": "send_email",
        "requested_by_principal_id": "user:requester",
        "scope_id": "workspace-1",
        "target_hash": "target-hash",
        "parameters_hash": "sha256:params",
        "intent_fingerprint": "sha256:intent",
    }
    data.update(updates)
    return ActionIdentity(**data)


def _record(**updates):
    from yuvin.kernel.action_lifecycle import ActionState
    from yuvin.kernel.action_transition_service import StoredActionRecord

    data = {
        "identity": _identity(),
        "state": ActionState.PROPOSED,
        "state_version": 1,
        "last_transition_id": "transition:create",
    }
    data.update(updates)
    return StoredActionRecord(**data)


def _artifact(**updates):
    from yuvin.kernel.action_evidence_contracts import TypedArtifactRef

    data = {
        "artifact_id": "artifact-1",
        "tenant_id": "tenant-a",
        "artifact_kind": "formal_result",
        "source_type": "formal_tool",
        "source_id": "formal-run-1",
        "content_hash": "sha256:formal-result",
        "observed_at": "2026-07-23T00:00:00Z",
        "issuer_id": "formal_evidence_candidate",
        "attestation_id": "attestation-1",
    }
    data.update(updates)
    return TypedArtifactRef(**data)


def _candidate(**updates):
    from yuvin.kernel.action_evidence_contracts import EvidenceCandidate

    data = {
        "candidate_id": "evidence-1",
        "tenant_id": "tenant-a",
        "action_proposal_id": "proposal-1",
        "canonical_action_id": "action-1",
        "action_type": "send_email",
        "target": "target-hash",
        "parameter_bounds_hash": "sha256:params",
        "intent_fingerprint": "sha256:intent",
        "artifact_refs": (_artifact(),),
        "method_id": "bounded_formal_check.v1",
        "verifier_id": "formal_evidence_candidate",
        "verifier_build_id": "formal_evidence_candidate@1",
        "tool_version": "formal-tool@1",
        "input_hash": "sha256:input",
        "result_hash": "sha256:formal-result",
        "candidate_status": "pass_candidate",
        "freshness_observed_at": "2026-07-23T00:00:00Z",
        "expires_at": "2026-07-24T00:00:00Z",
        "deterministic": True,
        "diagnostics": {"summary": "bounded"},
    }
    data.update(updates)
    return EvidenceCandidate(**data)


def _policy():
    from yuvin.kernel.action_evidence_admission import EvidenceAdmissionPolicy

    return EvidenceAdmissionPolicy(
        trusted_verifier_ids=("formal_evidence_candidate",),
        trusted_verifier_build_ids=("formal_evidence_candidate@1",),
        trusted_tool_versions=("formal-tool@1",),
        trusted_issuer_ids=("formal_evidence_candidate",),
        expected_artifact_hashes={"artifact-1": "sha256:formal-result"},
    )


def test_action_scoped_evidence_requires_proposed_record_and_exact_identity_binding():
    from yuvin.kernel.action_evidence_admission import ActionEvidenceAdmissionService
    from yuvin.kernel.action_lifecycle import ActionState

    service = ActionEvidenceAdmissionService()
    admitted = service.admit_candidate(_candidate(), action_record=_record(), policy=_policy())
    missing_record = service.admit_candidate(_candidate(), action_record=None, policy=_policy())
    wrong_state = service.admit_candidate(_candidate(), action_record=_record(state=ActionState.AUTHORIZED), policy=_policy())
    wrong_action = service.admit_candidate(_candidate(canonical_action_id="action-2"), action_record=_record(), policy=_policy())
    wrong_target = service.admit_candidate(_candidate(target="other-target"), action_record=_record(), policy=_policy())

    assert admitted.status == "admitted"
    assert admitted.admitted_artifact is not None
    assert admitted.admitted_artifact.canonical_action_id == "action-1"
    assert admitted.transition_command is None
    assert _record().state is ActionState.PROPOSED
    assert missing_record.reason_codes == ("action_record.required",)
    assert wrong_state.reason_codes == ("action_record.not_proposed",)
    assert wrong_action.reason_codes == ("identity.canonical_action_id_mismatch",)
    assert wrong_target.reason_codes == ("identity.target_hash_mismatch",)


def test_evidence_admission_rejects_forged_passports_untrusted_artifacts_and_bad_lifecycle():
    from yuvin.kernel.action_evidence_admission import ActionEvidenceAdmissionService

    service = ActionEvidenceAdmissionService()
    policy = _policy()
    cases = [
        (_candidate(diagnostics={"proof_passport": {"valid": True}}), "passport.forged"),
        (_candidate(verifier_id="untrusted"), "verifier.id_untrusted"),
        (_candidate(verifier_build_id="formal_evidence_candidate@old"), "verifier.build_untrusted"),
        (_candidate(tool_version="formal-tool@old"), "tool.version_untrusted"),
        (_candidate(artifact_refs=(_artifact(issuer_id="other"),)), "artifact.issuer_untrusted"),
        (_candidate(artifact_refs=(_artifact(content_hash="sha256:other"),)), "artifact.hash_mismatch"),
        (_candidate(candidate_status="fail_candidate"), "candidate.status_not_pass"),
        (_candidate(diagnostics={"lifecycle_status": "stale"}), "candidate.stale"),
        (_candidate(diagnostics={"lifecycle_status": "revoked"}), "candidate.revoked"),
        (_candidate(diagnostics={"lifecycle_status": "conflicted"}), "candidate.conflicted"),
    ]

    for candidate, reason in cases:
        result = service.admit_candidate(candidate, action_record=_record(), policy=policy)
        assert result.status == "rejected"
        assert reason in result.reason_codes


def test_bounded_candidate_payload_can_be_parsed_but_cannot_advance_action_state():
    from yuvin.kernel.action_evidence_admission import (
        ActionEvidenceAdmissionService,
        evidence_candidate_from_payload,
    )
    from yuvin.kernel.action_lifecycle import ActionState

    record = _record()
    candidate = evidence_candidate_from_payload(_candidate().to_dict())
    result = ActionEvidenceAdmissionService().admit_candidate(candidate, action_record=record, policy=_policy())

    assert result.status == "admitted"
    assert result.admitted_artifact is not None
    assert result.transition_command is None
    assert record.state is ActionState.PROPOSED


def test_dependency_result_statuses_are_distinct_and_fail_closed():
    from yuvin.kernel.action_evidence_admission import formal_dependency_status_to_admission_status

    assert formal_dependency_status_to_admission_status("not_run") == ("not_run", "dependency.not_run")
    assert formal_dependency_status_to_admission_status("unavailable") == ("unavailable", "dependency.unavailable")
    assert formal_dependency_status_to_admission_status("error") == ("error", "dependency.error")
    assert formal_dependency_status_to_admission_status("pass_candidate") == ("candidate", "dependency.candidate")
    with pytest.raises(ValueError, match="unknown dependency status"):
        formal_dependency_status_to_admission_status("authorized")


def test_canonical_evidence_values_preserve_validation_and_serialized_shape():
    from yuvin.kernel.action_evidence_contracts import EvidenceCandidate, TypedArtifactRef

    artifact = _artifact(
        artifact_id=" artifact-1 ",
        issuer_id=None,
        attestation_id=None,
    )
    assert artifact.artifact_id == "artifact-1"
    assert artifact.to_dict() == {
        "artifact_id": "artifact-1",
        "tenant_id": "tenant-a",
        "artifact_kind": "formal_result",
        "source_type": "formal_tool",
        "source_id": "formal-run-1",
        "content_hash": "sha256:formal-result",
        "observed_at": "2026-07-23T00:00:00Z",
        "issuer_id": None,
        "attestation_id": None,
        "schema_version": "yuvin.optional_provider_contracts.v1",
    }

    candidate = _candidate(
        artifact_refs=(artifact.to_dict(),),
        diagnostics={"nested": {"status": "bounded"}},
    )
    assert isinstance(candidate, EvidenceCandidate)
    assert isinstance(candidate.artifact_refs[0], TypedArtifactRef)
    assert candidate.to_dict()["artifact_refs"] == [artifact.to_dict()]
    assert candidate.to_dict()["diagnostics"] == {"nested": {"status": "bounded"}}
    assert candidate.to_dict()["schema_version"] == "yuvin.optional_provider_contracts.v1"

    with pytest.raises(ValueError, match="schema.evidence_candidate_status_not_allowed"):
        _candidate(candidate_status="authorized")


def test_canonical_evidence_candidate_preserves_artifact_object_and_enum_coercion():
    from enum import Enum

    from yuvin.kernel.action_evidence_contracts import TypedArtifactRef

    class DiagnosticStatus(Enum):
        BOUNDED = "bounded"

    class ArtifactPayload:
        def to_dict(self):
            return _artifact().to_dict()

    candidate = _candidate(
        artifact_refs=(ArtifactPayload(),),
        diagnostics={"status": DiagnosticStatus.BOUNDED},
    )

    assert isinstance(candidate.artifact_refs[0], TypedArtifactRef)
    assert candidate.to_dict()["diagnostics"] == {"status": "bounded"}


def test_existing_canonical_evidence_serializer_keeps_enum_string_semantics():
    from enum import Enum

    from yuvin.kernel.action_evidence_contracts import CanonicalEvidenceRecordV2

    class ExistingStatus(Enum):
        BOUNDED = "bounded"

    record = CanonicalEvidenceRecordV2(
        artifact_id="artifact-existing",
        tenant_id="tenant-a",
        scope_id="workspace-1",
        subject_kind="action",
        subject_id="action-1",
        category="general_proof",
        source_system="source-a",
        exact_source_identity="source-a:action-1",
        source_snapshot_id="snapshot-1",
        observed_at="2026-07-23T00:00:00Z",
        expires_at="2026-07-24T00:00:00Z",
        content_hash="sha256:existing",
        issuer_id="issuer-a",
        verifier_id="verifier-a",
        verifier_build_id="verifier-a@1",
        tool_version="tool-a@1",
        verification_status="verified",
        conflict_status="clear",
        revocation_status="active",
        sanitized_metadata={"status": ExistingStatus.BOUNDED},
    )

    assert record.to_dict()["sanitized_metadata"] == {
        "status": "ExistingStatus.BOUNDED"
    }
