import pytest


def _record(state="PENDING_APPROVAL", *, action_id="action-1", tenant_id="tenant-1", process_id="process-1"):
    from yuvin.kernel.action_lifecycle import ActionIdentity
    from yuvin.kernel.action_read_models import canonical_payload_hash
    from yuvin.kernel.action_transition_service import StoredActionRecord

    target = {"repo": "acme/widgets"}
    parameters = {"title": "Fix widget"}
    identity = ActionIdentity(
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
    return StoredActionRecord(identity=identity, state=state, state_version=3)


def test_query_service_reads_the_canonical_record():
    from yuvin.kernel.action_query_service import ActionQueryService
    from yuvin.kernel.action_query_store import InMemoryActionQueryStore

    service = ActionQueryService(
        store=InMemoryActionQueryStore(records=(_record("DENIED"),)),
    )

    view = service.get_action(tenant_id="tenant-1", action_id="action-1")

    assert view.record.state.value == "DENIED"
    assert view.state_source == "canonical"
    assert view.to_dict()["state_successful"] is False


def test_query_service_fails_closed_when_canonical_record_is_absent():
    from yuvin.kernel.action_query_service import ActionQueryError, ActionQueryService
    from yuvin.kernel.action_query_store import InMemoryActionQueryStore
    from yuvin.kernel.action_reader_policy import ActionReaderPolicy

    service = ActionQueryService(
        store=InMemoryActionQueryStore(),
        reader_policy=ActionReaderPolicy("required"),
    )

    with pytest.raises(ActionQueryError, match="canonical action not found"):
        service.get_action(tenant_id="tenant-1", action_id="missing-action")


def test_query_service_exposes_multi_action_summary_without_collapsing_partial_success():
    from yuvin.kernel.action_query_service import ActionQueryService
    from yuvin.kernel.action_query_store import InMemoryActionQueryStore

    service = ActionQueryService(
        store=InMemoryActionQueryStore(
            records=(
                _record("VERIFIED", action_id="action-a", process_id="process-1"),
                _record("DENIED", action_id="action-b", process_id="process-1"),
            )
        )
    )

    summary = service.task_summary(tenant_id="tenant-1", process_id="process-1").to_dict()

    assert summary["verified_count"] == 1
    assert summary["all_required_verified"] is False
    assert summary["intervention_required"] is True


def test_proposed_action_exposes_trusted_evidence_admission_command():
    from yuvin.kernel.action_query_service import ActionQueryService
    from yuvin.kernel.action_query_store import InMemoryActionQueryStore

    service = ActionQueryService(
        store=InMemoryActionQueryStore(records=(_record("PROPOSED"),))
    )

    view = service.get_action(tenant_id="tenant-1", action_id="action-1")

    assert view.available_commands == ("admit_evidence", "cancel")
