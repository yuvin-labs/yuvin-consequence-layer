def test_proof_hold_store_opens_idempotent_hold_without_changing_state():
    from yuvin.kernel.action_proof_holds import InMemoryProofHoldStore

    store = InMemoryProofHoldStore()

    first = store.open_hold(
        tenant_id="tenant-1",
        action_id="action-1",
        state_version=3,
        command_id="cmd-proof",
        actor_principal_id="operator:1",
        reason="Need source proof",
    )
    replay = store.open_hold(
        tenant_id="tenant-1",
        action_id="action-1",
        state_version=3,
        command_id="cmd-proof",
        actor_principal_id="operator:1",
        reason="Different display text",
    )

    assert replay.hold_id == first.hold_id
    assert store.open_hold_for_action("tenant-1", "action-1") == first
    closed = store.close_holds_for_action("tenant-1", "action-1")
    assert closed[0].status == "closed"
    assert store.open_hold_for_action("tenant-1", "action-1") is None

