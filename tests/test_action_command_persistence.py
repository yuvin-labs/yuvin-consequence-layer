def _target():
    return {"repo": "acme/widgets"}


def _parameters():
    return {"title": "Fix widget", "body": "Source-bound"}


def _identity():
    from yuvin.kernel.action_lifecycle import ActionIdentity
    from yuvin.kernel.action_read_models import canonical_payload_hash

    return ActionIdentity(
        tenant_id="tenant-1",
        action_id="action-1",
        process_id="process-1",
        proposal_id="proposal-1",
        action_type="create_github_issue",
        requested_by_principal_id="user:requester",
        scope_id="workspace-1",
        target_hash=canonical_payload_hash(_target()),
        parameters_hash=canonical_payload_hash(_parameters()),
        intent_fingerprint="intent-1",
    )


def test_sqlite_command_side_data_survives_restart(tmp_path):
    from yuvin.kernel.action_command_journal import SQLiteActionCommandJournal
    from yuvin.kernel.action_command_work import ActionCommandWorkRequest, SQLiteActionCommandWorkQueue
    from yuvin.kernel.action_descriptor_store import SQLiteActionDescriptorStore
    from yuvin.kernel.action_proof_holds import SQLiteProofHoldStore

    db = tmp_path / "action_state.sqlite3"
    identity = _identity()

    SQLiteActionDescriptorStore(db).bind_descriptor(identity, target=_target(), parameters=_parameters())
    SQLiteProofHoldStore(db).open_hold(
        tenant_id="tenant-1",
        action_id="action-1",
        state_version=3,
        command_id="cmd-proof",
        actor_principal_id="operator:1",
        reason="need source",
    )
    SQLiteActionCommandJournal(db).record(
        tenant_id="tenant-1",
        command_id="cmd-proof",
        fingerprint="sha256:fingerprint",
        result={"status": "proof_hold_opened", "receipt_ids": ["hold-1"]},
    )
    queue = SQLiteActionCommandWorkQueue(db)
    queued = queue.enqueue(
        ActionCommandWorkRequest(
            tenant_id="tenant-1",
            action_id="action-1",
            command_id="cmd-readback",
            work_type="readback_retry",
            owner_service="readback_kernel",
            state_version=6,
            actor_principal_id="operator:1",
            payload={"source_state": "READBACK_PENDING"},
        )
    )
    claimed = queue.claim(queued.work_id, owner_service="readback_kernel", worker_id="readback-worker-1")
    queue.complete(
        claimed.work_id,
        owner_receipt_id="readback-owner-receipt-1",
        owner_result={
            "schema_version": "yuvin.readback_retry_owner_result.v1",
            "owner_invoked": True,
            "owner_service": "readback_kernel",
        },
    )

    assert SQLiteActionDescriptorStore(db).require_descriptor(identity).parameters == _parameters()
    assert SQLiteProofHoldStore(db).open_hold_for_action("tenant-1", "action-1").reason == "need source"
    assert SQLiteActionCommandJournal(db).get("tenant-1", "cmd-proof").result["status"] == "proof_hold_opened"
    restored = SQLiteActionCommandWorkQueue(db).get_by_command("tenant-1", "cmd-readback")
    assert restored.owner_service == "readback_kernel"
    assert restored.status == "owner_invoked"
    assert restored.worker_id == "readback-worker-1"
    assert restored.owner_receipt_id == "readback-owner-receipt-1"
    assert restored.owner_result["owner_invoked"] is True
