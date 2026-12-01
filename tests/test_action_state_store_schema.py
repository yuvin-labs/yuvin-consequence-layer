import pytest


def test_sqlite_action_state_store_transitions_are_atomic_and_receipted(tmp_path):
    from yuvin.kernel.action_lifecycle import ActionState
    from yuvin.kernel.action_state_store import SQLiteActionStateStore

    store = SQLiteActionStateStore(tmp_path / "actions.sqlite3")
    record = store.create_action(
        action_id="act-store",
        actor_principal_id="kernel:test",
        target_hash="target-hash",
        parameters_hash="parameters-hash",
    )

    assert record.state == ActionState.PROPOSED
    assert record.state_version == 1
    assert store.transitions("act-store") == ()

    result = store.transition_action(
        action_id="act-store",
        expected_state=ActionState.PROPOSED,
        to_state=ActionState.EVIDENCE_VERIFIED,
        command_id="cmd-1",
        actor_principal_id="kernel:test",
        reason_code="evidence_admitted",
        artifact_refs=("proof:1",),
    )
    replay = store.transition_action(
        action_id="act-store",
        expected_state=ActionState.PROPOSED,
        to_state=ActionState.EVIDENCE_VERIFIED,
        command_id="cmd-1",
        actor_principal_id="kernel:test",
        reason_code="evidence_admitted",
        artifact_refs=("proof:1",),
    )

    assert result.record.state == ActionState.EVIDENCE_VERIFIED
    assert result.record.state_version == 2
    assert replay.idempotent_replay is True
    transitions = store.transitions("act-store")
    assert len(transitions) == 1
    assert transitions[0].from_state == ActionState.PROPOSED
    assert transitions[0].to_state == ActionState.EVIDENCE_VERIFIED
    assert len(store.outbox_rows()) == 2
    assert store.outbox_rows()[0]["receipt"]["receipt_type"] == "action_state_created"
    assert store.outbox_rows()[0]["transition_id"] is None
    assert store.outbox_rows()[1]["receipt"]["receipt_type"] == "action_state_transition"


def test_sqlite_action_state_store_rejects_conflicting_commands_and_invalid_state(tmp_path):
    from yuvin.kernel.action_lifecycle import ActionState
    from yuvin.kernel.action_state_store import SQLiteActionStateStore

    store = SQLiteActionStateStore(tmp_path / "actions.sqlite3")
    store.create_action(action_id="act-conflict", actor_principal_id="kernel:test")
    store.transition_action(
        action_id="act-conflict",
        expected_state=ActionState.PROPOSED,
        to_state=ActionState.REJECTED,
        command_id="cmd-reject",
        actor_principal_id="kernel:test",
        reason_code="proposal_firewall_rejected",
        artifact_refs=("quarantine:1",),
    )

    with pytest.raises(ValueError, match="conflicting command_id"):
        store.transition_action(
            action_id="act-conflict",
            expected_state=ActionState.PROPOSED,
            to_state=ActionState.DENIED,
            command_id="cmd-reject",
            actor_principal_id="kernel:test",
            reason_code="approval_denied",
            artifact_refs=("approval:denied",),
        )
    with pytest.raises(ValueError, match="unknown action state"):
        store.insert_raw_action_for_test(action_id="act-invalid", state="BOGUS", state_version=1)


def test_sqlite_action_state_store_rejects_identity_drift_and_stale_versions(tmp_path):
    from yuvin.kernel.action_lifecycle import ActionState
    from yuvin.kernel.action_state_store import SQLiteActionStateStore

    store = SQLiteActionStateStore(tmp_path / "actions.sqlite3")
    store.create_action(
        action_id="act-identity",
        actor_principal_id="kernel:test",
        target_hash="target-a",
        parameters_hash="parameters-a",
    )

    with pytest.raises(ValueError, match="action identity mismatch"):
        store.create_action(
            action_id="act-identity",
            actor_principal_id="kernel:other",
            target_hash="target-b",
            parameters_hash="parameters-a",
        )

    result = store.transition_action(
        action_id="act-identity",
        expected_state=ActionState.PROPOSED,
        expected_state_version=1,
        to_state=ActionState.REJECTED,
        command_id="cmd-versioned",
        actor_principal_id="kernel:test",
        reason_code="proposal_firewall_rejected",
        artifact_refs=("quarantine:1",),
    )

    assert result.record.state_version == 2
    with pytest.raises(ValueError, match="stale action state_version"):
        store.transition_action(
            action_id="act-identity",
            expected_state=ActionState.REJECTED,
            expected_state_version=1,
            to_state=ActionState.DENIED,
            command_id="cmd-stale-version",
            actor_principal_id="kernel:test",
            reason_code="approval_denied",
            artifact_refs=("approval:denied",),
        )


def test_sqlite_action_state_store_closes_connections_for_windows_file_ops(tmp_path):
    from yuvin.kernel.action_lifecycle import ActionState
    from yuvin.kernel.action_state_store import SQLiteActionStateStore

    db_path = tmp_path / "actions.sqlite3"
    renamed_path = tmp_path / "actions-renamed.sqlite3"
    store = SQLiteActionStateStore(db_path)
    store.create_action(action_id="act-close", actor_principal_id="kernel:test")
    store.transition_action(
        action_id="act-close",
        expected_state=ActionState.PROPOSED,
        expected_state_version=1,
        to_state=ActionState.REJECTED,
        command_id="cmd-close",
        actor_principal_id="kernel:test",
        reason_code="proposal_firewall_rejected",
        artifact_refs=("quarantine:1",),
    )
    assert store.get_action("act-close").state == ActionState.REJECTED

    db_path.rename(renamed_path)
    renamed_path.unlink()

    assert not db_path.exists()
    assert not renamed_path.exists()
