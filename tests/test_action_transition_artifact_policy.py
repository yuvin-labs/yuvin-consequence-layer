from pathlib import Path

import pytest


def _artifact(kind, artifact_id, *, tenant_id="tenant-1", action_id="action-1", effect_id="effect-1"):
    from yuvin.kernel.action_lifecycle import ArtifactRef

    return ArtifactRef(
        tenant_id=tenant_id,
        kind=kind,
        artifact_id=artifact_id,
        subject_action_id=action_id,
        subject_effect_id=effect_id,
        source_system="system-of-record",
        content_sha256="sha256:artifact",
    )


def test_artifact_resolution_is_tenant_bound_and_exact():
    from yuvin.kernel.action_lifecycle import ArtifactKind, TransitionEvidence
    from yuvin.kernel.action_transition_artifacts import (
        InMemoryArtifactResolver,
        resolve_transition_evidence,
    )

    artifact = _artifact(ArtifactKind.READBACK_DECISION, "readback-1")
    resolver = InMemoryArtifactResolver((artifact,))

    resolved = resolve_transition_evidence(
        TransitionEvidence(refs=(artifact,), operation_id="operation-1"),
        resolver=resolver,
        tenant_id="tenant-1",
        action_id="action-1",
    )

    assert resolved.refs == (artifact,)

    missing = _artifact(ArtifactKind.READBACK_DECISION, "readback-missing")
    with pytest.raises(ValueError, match="unresolved artifact"):
        resolve_transition_evidence(
            TransitionEvidence(refs=(missing,), operation_id="operation-1"),
            resolver=resolver,
            tenant_id="tenant-1",
            action_id="action-1",
        )

    wrong_action = _artifact(ArtifactKind.READBACK_DECISION, "readback-2", action_id="action-2")
    resolver = InMemoryArtifactResolver((wrong_action,))
    with pytest.raises(ValueError, match="subject action"):
        resolve_transition_evidence(
            TransitionEvidence(refs=(wrong_action,), operation_id="operation-1"),
            resolver=resolver,
            tenant_id="tenant-1",
            action_id="action-1",
        )

    cross_tenant = _artifact(ArtifactKind.READBACK_DECISION, "readback-3", tenant_id="tenant-2")
    resolver = InMemoryArtifactResolver((cross_tenant,))
    with pytest.raises(ValueError, match="tenant"):
        resolve_transition_evidence(
            TransitionEvidence(refs=(cross_tenant,), operation_id="operation-1"),
            resolver=resolver,
            tenant_id="tenant-1",
            action_id="action-1",
        )


def test_artifact_resolution_rejects_credential_like_references_before_persistence():
    from yuvin.kernel.action_lifecycle import ArtifactKind, TransitionEvidence
    from yuvin.kernel.action_transition_artifacts import (
        InMemoryArtifactResolver,
        resolve_transition_evidence,
    )

    unsafe = _artifact(
        ArtifactKind.READBACK_DECISION,
        "https://demo:DUMMY_PASSWORD@example.invalid/readback",
    )
    resolver = InMemoryArtifactResolver((unsafe,))

    with pytest.raises(ValueError, match="unsafe artifact reference"):
        resolve_transition_evidence(
            TransitionEvidence(refs=(unsafe,), operation_id="operation-1"),
            resolver=resolver,
            tenant_id="tenant-1",
            action_id="action-1",
        )


def test_transition_service_and_artifact_resolution_are_storage_port_driven():
    repo_root = Path(__file__).resolve().parents[1]
    service_text = (repo_root / "yuvin/kernel/action_transition_service.py").read_text(
        encoding="utf-8"
    )
    artifact_text = (repo_root / "yuvin/kernel/action_transition_artifacts.py").read_text(
        encoding="utf-8"
    )

    assert "SQLiteActionStateStore" not in service_text
    assert "sqlite3" not in service_text
    assert "SQLiteActionStateStore" not in artifact_text
