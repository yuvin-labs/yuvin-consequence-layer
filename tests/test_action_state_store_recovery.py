import json
import subprocess
import sys

import pytest


def _identity(action_id="action-1"):
    from yuvin.kernel.action_lifecycle import ActionIdentity

    return ActionIdentity(
        tenant_id="tenant-1",
        action_id=action_id,
        process_id="process-1",
        proposal_id="proposal-1",
        action_type="send_customer_email",
        requested_by_principal_id="user:requester",
        scope_id="workspace-1",
        target_hash="target-hash",
        parameters_hash="parameters-hash",
        intent_fingerprint="intent-fingerprint",
    )


def _principal(role):
    from yuvin.kernel.action_lifecycle import ComponentPrincipalContext

    return ComponentPrincipalContext(
        tenant_id="tenant-1",
        principal_id=f"kernel:{role}",
        component_class="test_kernel",
        allowed_transition_roles=(role,),
    )


def _artifact(kind, artifact_id, action_id="action-1"):
    from yuvin.kernel.action_lifecycle import ArtifactRef

    return ArtifactRef(
        tenant_id="tenant-1",
        kind=kind,
        artifact_id=artifact_id,
        subject_action_id=action_id,
        subject_effect_id="effect-1",
        source_system="system-of-record",
        content_sha256=f"sha256:{artifact_id}",
    )


def _service(store, action_id="action-1"):
    from yuvin.kernel.action_lifecycle import ArtifactKind
    from yuvin.kernel.action_transition_artifacts import InMemoryArtifactResolver
    from yuvin.kernel.action_transition_service import CanonicalActionTransitionService

    resolver = InMemoryArtifactResolver(
        (
            _artifact(ArtifactKind.EVIDENCE_DECISION, "evidence-1", action_id),
            _artifact(ArtifactKind.PROPOSAL_QUARANTINE, "quarantine-1", action_id),
        )
    )
    return CanonicalActionTransitionService(store=store, artifact_resolver=resolver)


def _create_action(service, action_id="action-1"):
    from yuvin.kernel.action_transition_service import CreateActionCommand

    return service.create(
        CreateActionCommand(
            identity=_identity(action_id),
            command_id=f"cmd-create-{action_id}",
            reason_code="proposal_admitted",
        ),
        principal=_principal("create_action"),
    )


def _evidence_transition(service):
    from yuvin.kernel.action_lifecycle import ActionState, ArtifactKind, TransitionEvidence
    from yuvin.kernel.action_transition_service import TransitionActionCommand

    return service.transition(
        TransitionActionCommand(
            tenant_id="tenant-1",
            action_id="action-1",
            expected_state=ActionState.PROPOSED,
            expected_state_version=1,
            to_state=ActionState.EVIDENCE_VERIFIED,
            command_id="cmd-evidence",
            reason_code="evidence_admitted",
            evidence=TransitionEvidence(refs=(_artifact(ArtifactKind.EVIDENCE_DECISION, "evidence-1"),)),
        ),
        principal=_principal("evidence_verifier"),
    )


def test_sqlite_v2_schema_versions_and_history_reconstruction(tmp_path):
    from yuvin.kernel.action_state_store import (
        ACTION_STATE_STORE_V2_SCHEMA_VERSION,
        SQLiteActionStateStore,
    )

    store = SQLiteActionStateStore(tmp_path / "actions.sqlite3")
    service = _service(store)
    _create_action(service)
    _evidence_transition(service)

    assert store.schema_versions()["action_state_store_v2"] == ACTION_STATE_STORE_V2_SCHEMA_VERSION
    assert store.assert_schema_ready() is True

    current = store.get_action_v2("tenant-1", "action-1")
    reconstructed = store.reconstruct_action_from_history_v2("tenant-1", "action-1")
    assert reconstructed == current
    assert reconstructed.state_version == 2
    assert reconstructed.last_transition_id

    pragmas = store.connection_pragmas()
    assert pragmas["foreign_keys"] == 1
    assert pragmas["busy_timeout_ms"] >= 5000
    assert pragmas["journal_mode"] in {"wal", "delete", "truncate", "persist", "memory"}


def test_sqlite_v2_reservations_and_connector_attempts_are_co_located_and_idempotent(tmp_path):
    from yuvin.kernel.action_lifecycle import ConnectorAttemptStatus
    from yuvin.kernel.action_state_store import SQLiteActionStateStore

    store = SQLiteActionStateStore(tmp_path / "actions.sqlite3")
    service = _service(store)
    _create_action(service)

    reservation = store.reserve_consequence_ownership_v2(
        tenant_id="tenant-1",
        action_id="action-1",
        command_id="cmd-reserve",
        effect_id="effect-1",
        semantic_lock_id="lock-1",
        mandate_use_id="mandate-1",
    )
    replay = store.reserve_consequence_ownership_v2(
        tenant_id="tenant-1",
        action_id="action-1",
        command_id="cmd-reserve",
        effect_id="effect-1",
        semantic_lock_id="lock-1",
        mandate_use_id="mandate-1",
    )

    assert reservation["idempotent_replay"] is False
    assert replay["idempotent_replay"] is True

    other_service = _service(store, action_id="action-2")
    _create_action(other_service, action_id="action-2")
    with pytest.raises(ValueError, match="duplicate effect"):
        store.reserve_consequence_ownership_v2(
            tenant_id="tenant-1",
            action_id="action-2",
            command_id="cmd-reserve-other",
            effect_id="effect-1",
            semantic_lock_id="lock-2",
            mandate_use_id="mandate-2",
        )

    attempt = store.prepare_connector_attempt_v2(
        tenant_id="tenant-1",
        action_id="action-1",
        action_state_version=1,
        attempt_id="attempt-1",
        connector_id="github",
        operation_id="operation-1",
        effect_id="effect-1",
        idempotency_key="idem-1",
        request_hash="request-hash",
    )
    replay_attempt = store.prepare_connector_attempt_v2(
        tenant_id="tenant-1",
        action_id="action-1",
        action_state_version=1,
        attempt_id="attempt-1",
        connector_id="github",
        operation_id="operation-1",
        effect_id="effect-1",
        idempotency_key="idem-1",
        request_hash="request-hash",
    )

    assert attempt["dispatch_status"] == ConnectorAttemptStatus.PREPARED.value
    assert replay_attempt["idempotent_replay"] is True

    with pytest.raises(ValueError, match="connector attempt mismatch"):
        store.prepare_connector_attempt_v2(
            tenant_id="tenant-1",
            action_id="action-1",
            action_state_version=1,
            attempt_id="attempt-1",
            connector_id="github",
            operation_id="operation-1",
            effect_id="effect-1",
            idempotency_key="idem-1",
            request_hash="different-request",
        )


def test_sqlite_v2_connections_close_after_v2_substrate_operations(tmp_path):
    from yuvin.kernel.action_state_store import SQLiteActionStateStore

    db_path = tmp_path / "actions.sqlite3"
    renamed_path = tmp_path / "actions-renamed.sqlite3"
    store = SQLiteActionStateStore(db_path)
    service = _service(store)
    _create_action(service)
    _evidence_transition(service)
    store.reserve_consequence_ownership_v2(
        tenant_id="tenant-1",
        action_id="action-1",
        command_id="cmd-reserve",
        effect_id="effect-1",
        semantic_lock_id="lock-1",
    )
    store.prepare_connector_attempt_v2(
        tenant_id="tenant-1",
        action_id="action-1",
        action_state_version=2,
        attempt_id="attempt-1",
        connector_id="github",
        operation_id="operation-1",
        effect_id="effect-1",
        idempotency_key="idem-1",
        request_hash="request-hash",
    )

    db_path.rename(renamed_path)
    renamed_path.unlink()
    assert not db_path.exists()
    assert not renamed_path.exists()


def test_sqlite_v2_creation_is_idempotent_across_processes(tmp_path):
    from yuvin.kernel.action_state_store import SQLiteActionStateStore

    db_path = tmp_path / "actions.sqlite3"
    script = f"""
from yuvin.kernel.action_lifecycle import ActionIdentity, ComponentPrincipalContext
from yuvin.kernel.action_state_store import SQLiteActionStateStore
from yuvin.kernel.action_transition_artifacts import InMemoryArtifactResolver
from yuvin.kernel.action_transition_service import CanonicalActionTransitionService, CreateActionCommand
store = SQLiteActionStateStore(r'''{db_path}''')
service = CanonicalActionTransitionService(store=store, artifact_resolver=InMemoryArtifactResolver(()))
identity = ActionIdentity(tenant_id='tenant-1', action_id='action-1', process_id='process-1', proposal_id='proposal-1', action_type='send_customer_email', requested_by_principal_id='user:requester', scope_id='workspace-1', target_hash='target-hash', parameters_hash='parameters-hash', intent_fingerprint='intent-fingerprint')
principal = ComponentPrincipalContext(tenant_id='tenant-1', principal_id='kernel:create', component_class='test', allowed_transition_roles=('create_action',))
result = service.create(CreateActionCommand(identity=identity, command_id='cmd-create-action-1', reason_code='proposal_admitted'), principal=principal)
print(json.dumps({{'state_version': result.record.state_version, 'idempotent': result.idempotent_replay}}))
"""
    processes = [
        subprocess.Popen(
            [sys.executable, "-c", "import json\n" + script],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for _ in range(2)
    ]
    outputs = [process.communicate(timeout=20) for process in processes]
    failures = [(out, err, process.returncode) for process, (out, err) in zip(processes, outputs) if process.returncode]
    assert failures == []

    parsed = [json.loads(out.strip().splitlines()[-1]) for out, _ in outputs]
    assert [item["state_version"] for item in parsed] == [1, 1]
    assert SQLiteActionStateStore(db_path).get_action_v2("tenant-1", "action-1").state_version == 1
