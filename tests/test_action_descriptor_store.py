import pytest


def _identity(*, target=None, parameters=None):
    from yuvin.kernel.action_lifecycle import ActionIdentity
    from yuvin.kernel.action_read_models import canonical_payload_hash

    target = {"repo": "acme/widgets"} if target is None else target
    parameters = {"title": "Fix widget"} if parameters is None else parameters
    return ActionIdentity(
        tenant_id="tenant-1",
        action_id="action-1",
        process_id="process-1",
        proposal_id="proposal-1",
        action_type="create_github_issue",
        requested_by_principal_id="user:requester",
        scope_id="workspace-1",
        target_hash=canonical_payload_hash(target),
        parameters_hash=canonical_payload_hash(parameters),
        intent_fingerprint="intent-1",
    )


def test_descriptor_store_rejects_descriptor_drift():
    from yuvin.kernel.action_descriptor_store import InMemoryActionDescriptorStore

    store = InMemoryActionDescriptorStore()
    identity = _identity()

    first = store.bind_descriptor(identity, target={"repo": "acme/widgets"}, parameters={"title": "Fix widget"})
    replay = store.bind_descriptor(identity, target={"repo": "acme/widgets"}, parameters={"title": "Fix widget"})

    assert replay.idempotent_replay is True
    assert replay.descriptor.descriptor_hash == first.descriptor.descriptor_hash
    with pytest.raises(ValueError, match="descriptor hashes"):
        store.bind_descriptor(identity, target={"repo": "other/repo"}, parameters={"title": "Fix widget"})


def test_descriptor_store_requires_identity_hash_match():
    from yuvin.kernel.action_descriptor_store import InMemoryActionDescriptorStore

    store = InMemoryActionDescriptorStore()

    with pytest.raises(ValueError, match="descriptor hashes"):
        store.bind_descriptor(_identity(), target={"repo": "acme/widgets"}, parameters={"title": "Different"})

