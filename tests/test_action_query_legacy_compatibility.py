import pytest


def _record(state="PENDING_APPROVAL"):
    from yuvin.kernel.action_lifecycle import ActionIdentity
    from yuvin.kernel.action_transition_service import StoredActionRecord

    return StoredActionRecord(
        identity=ActionIdentity(
            tenant_id="tenant-1",
            action_id="action-1",
            process_id="process-1",
            proposal_id="proposal-1",
            action_type="create_github_issue",
            requested_by_principal_id="user:requester",
            scope_id="workspace-1",
            target_hash="sha256:target",
            parameters_hash="sha256:params",
            intent_fingerprint="intent-1",
        ),
        state=state,
        state_version=3,
    )


class _SingleRecordStore:
    def __init__(self, record=None):
        self.record = record

    def get_action_v2(self, tenant_id, action_id):
        if self.record and self.record.identity.tenant_id == tenant_id and self.record.identity.action_id == action_id:
            return self.record
        return None

    def list_actions_v2(self, **kwargs):
        from yuvin.kernel.action_query_store import filter_and_page_records

        return filter_and_page_records([self.record] if self.record else [], **kwargs)

    def transitions_v2(self, tenant_id, action_id):
        return ()


def test_query_service_returns_only_the_canonical_pending_record():
    from yuvin.kernel.action_query_service import ActionQueryService
    from yuvin.kernel.action_reader_policy import ActionReaderPolicy

    service = ActionQueryService(
        store=_SingleRecordStore(_record("PENDING_APPROVAL")),
        reader_policy=ActionReaderPolicy("preferred"),
    )

    view = service.get_action(tenant_id="tenant-1", action_id="action-1")

    assert view.state_source == "canonical"
    assert view.to_dict()["state"] == "PENDING_APPROVAL"
    assert view.to_dict()["state_successful"] is False


@pytest.mark.parametrize("reader_mode", ("preferred", "required", "shadow"))
def test_query_service_never_falls_back_when_canonical_record_is_absent(
    reader_mode,
):
    from yuvin.kernel.action_query_service import ActionQueryError, ActionQueryService
    from yuvin.kernel.action_reader_policy import ActionReaderPolicy

    service = ActionQueryService(
        store=_SingleRecordStore(None),
        reader_policy=ActionReaderPolicy(reader_mode),
    )

    with pytest.raises(ActionQueryError, match="canonical action not found"):
        service.get_action(tenant_id="tenant-1", action_id="unknown-action")


def test_query_service_store_error_does_not_fall_back_to_legacy():
    from yuvin.kernel.action_query_service import ActionQueryError, ActionQueryService
    from yuvin.kernel.action_reader_policy import ActionReaderPolicy

    class BrokenStore(_SingleRecordStore):
        def get_action_v2(self, tenant_id, action_id):
            raise RuntimeError("database locked")

    service = ActionQueryService(
        store=BrokenStore(None),
        reader_policy=ActionReaderPolicy("preferred"),
    )

    with pytest.raises(ActionQueryError, match="canonical action store unavailable"):
        service.get_action(tenant_id="tenant-1", action_id="action-1")
