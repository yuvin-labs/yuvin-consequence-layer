import pytest


def _identity(action_id, *, tenant_id="tenant-1", process_id="process-1"):
    from yuvin.kernel.action_lifecycle import ActionIdentity
    from yuvin.kernel.action_read_models import canonical_payload_hash

    target = {"repo": "acme/widgets", "action": action_id}
    parameters = {"title": action_id}
    return ActionIdentity(
        tenant_id=tenant_id,
        action_id=action_id,
        process_id=process_id,
        proposal_id=f"proposal-{action_id}",
        action_type="create_github_issue",
        requested_by_principal_id="user:requester",
        scope_id="workspace-1",
        target_hash=canonical_payload_hash(target),
        parameters_hash=canonical_payload_hash(parameters),
        intent_fingerprint=f"intent-{action_id}",
    )


def _principal():
    from yuvin.kernel.action_lifecycle import ComponentPrincipalContext

    return ComponentPrincipalContext(
        tenant_id="tenant-1",
        principal_id="kernel:create",
        component_class="test",
        allowed_transition_roles=("create_action",),
    )


def test_sqlite_query_store_lists_tenant_scoped_actions_with_cursor(tmp_path):
    from yuvin.kernel.action_state_store import SQLiteActionStateStore
    from yuvin.kernel.action_transition_service import CanonicalActionTransitionService, CreateActionCommand

    store = SQLiteActionStateStore(tmp_path / "actions.sqlite3")
    service = CanonicalActionTransitionService(store=store)
    for index in range(4):
        service.create(
            CreateActionCommand(
                identity=_identity(f"action-{index}"),
                command_id=f"cmd-create-{index}",
                reason_code="proposal_admitted",
            ),
            principal=_principal(),
        )

    first = store.list_actions_v2(tenant_id="tenant-1", limit=2)
    second = store.list_actions_v2(tenant_id="tenant-1", limit=2, cursor=first.next_cursor)

    assert len(first.records) == 2
    assert len(second.records) == 2
    assert {record.identity.action_id for record in first.records}.isdisjoint(
        {record.identity.action_id for record in second.records}
    )
    assert store.list_actions_v2(tenant_id="tenant-2").records == ()
    with pytest.raises(ValueError, match="cursor does not match"):
        store.list_actions_v2(tenant_id="tenant-2", cursor=first.next_cursor)


def test_query_store_filters_by_process_and_state(tmp_path):
    from yuvin.kernel.action_lifecycle import ActionState
    from yuvin.kernel.action_state_store import SQLiteActionStateStore
    from yuvin.kernel.action_transition_service import CanonicalActionTransitionService, CreateActionCommand

    store = SQLiteActionStateStore(tmp_path / "actions.sqlite3")
    service = CanonicalActionTransitionService(store=store)
    service.create(
        CreateActionCommand(identity=_identity("action-a", process_id="process-a"), command_id="cmd-a", reason_code="proposal_admitted"),
        principal=_principal(),
    )
    service.create(
        CreateActionCommand(identity=_identity("action-b", process_id="process-b"), command_id="cmd-b", reason_code="proposal_admitted"),
        principal=_principal(),
    )

    filtered = store.list_actions_v2(
        tenant_id="tenant-1",
        state_filter=(ActionState.PROPOSED,),
        process_id="process-b",
    )

    assert [record.identity.action_id for record in filtered.records] == ["action-b"]

