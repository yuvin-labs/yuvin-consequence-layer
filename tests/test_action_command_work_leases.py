from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _request(*, not_before: str = "", deadline_at: str = ""):
    from yuvin.kernel.action_command_work import ActionCommandWorkRequest

    return ActionCommandWorkRequest(
        tenant_id="tenant-1",
        action_id="action-1",
        command_id="command-1",
        work_type="readback_retry",
        owner_service="readback_kernel",
        state_version=6,
        actor_principal_id="operator:1",
        not_before=not_before,
        deadline_at=deadline_at,
    )


def test_dead_worker_lease_can_be_taken_over_and_stale_completion_is_fenced(tmp_path):
    from yuvin.kernel.action_command_work import SQLiteActionCommandWorkQueue

    queue = SQLiteActionCommandWorkQueue(tmp_path / "work.sqlite3")
    queued = queue.enqueue(_request())
    started = datetime(2026, 7, 28, 10, 0, tzinfo=timezone.utc)

    first = queue.claim(
        queued.work_id,
        owner_service="readback_kernel",
        worker_id="worker-a",
        process_incarnation_id="process-a",
        lease_ttl_seconds=30,
        now=_iso(started),
    )
    with pytest.raises(ValueError, match="active work lease"):
        queue.claim(
            queued.work_id,
            owner_service="readback_kernel",
            worker_id="worker-b",
            process_incarnation_id="process-b",
            lease_ttl_seconds=30,
            now=_iso(started + timedelta(seconds=20)),
        )

    second = queue.claim(
        queued.work_id,
        owner_service="readback_kernel",
        worker_id="worker-b",
        process_incarnation_id="process-b",
        lease_ttl_seconds=30,
        now=_iso(started + timedelta(seconds=31)),
    )

    assert first.lease_epoch == 1
    assert second.lease_epoch == 2
    assert second.worker_id == "worker-b"
    assert second.lease_id != first.lease_id

    with pytest.raises(ValueError, match="stale work lease"):
        queue.complete(
            queued.work_id,
            owner_result={"worker": "a"},
            expected_lease_id=first.lease_id,
            expected_lease_epoch=first.lease_epoch,
        )
    completed = queue.complete(
        queued.work_id,
        owner_result={"worker": "b"},
        expected_lease_id=second.lease_id,
        expected_lease_epoch=second.lease_epoch,
    )
    assert completed.status == "owner_invoked"
    assert completed.owner_result == {"worker": "b"}


def test_lease_heartbeat_requires_current_epoch_and_extends_database_deadline(tmp_path):
    from yuvin.kernel.action_command_work import SQLiteActionCommandWorkQueue

    queue = SQLiteActionCommandWorkQueue(tmp_path / "work.sqlite3")
    queued = queue.enqueue(_request())
    started = datetime(2026, 7, 28, 10, 0, tzinfo=timezone.utc)
    claimed = queue.claim(
        queued.work_id,
        owner_service="readback_kernel",
        worker_id="worker-a",
        process_incarnation_id="process-a",
        lease_ttl_seconds=30,
        now=_iso(started),
    )

    heartbeat = queue.heartbeat(
        queued.work_id,
        expected_lease_id=claimed.lease_id,
        expected_lease_epoch=claimed.lease_epoch,
        lease_ttl_seconds=30,
        now=_iso(started + timedelta(seconds=10)),
    )

    assert heartbeat.heartbeat_at == _iso(started + timedelta(seconds=10))
    assert heartbeat.lease_expires_at == _iso(started + timedelta(seconds=40))
    with pytest.raises(ValueError, match="stale work lease"):
        queue.heartbeat(
            queued.work_id,
            expected_lease_id="wrong",
            expected_lease_epoch=claimed.lease_epoch,
            lease_ttl_seconds=30,
            now=_iso(started + timedelta(seconds=11)),
        )


def test_due_work_is_database_time_ordered_and_future_work_is_not_claimed(tmp_path):
    from yuvin.kernel.action_command_work import (
        ActionCommandWorkRequest,
        SQLiteActionCommandWorkQueue,
    )

    queue = SQLiteActionCommandWorkQueue(tmp_path / "work.sqlite3")
    started = datetime(2026, 7, 28, 10, 0, tzinfo=timezone.utc)
    future = queue.enqueue(
        _request(
            not_before=_iso(started + timedelta(minutes=5)),
            deadline_at=_iso(started + timedelta(minutes=10)),
        )
    )
    due = queue.enqueue(
        ActionCommandWorkRequest(
            tenant_id="tenant-1",
            action_id="action-2",
            command_id="command-2",
            work_type="readback_retry",
            owner_service="readback_kernel",
            state_version=4,
            actor_principal_id="kernel:closure_scheduler",
            not_before=_iso(started - timedelta(seconds=1)),
            deadline_at=_iso(started + timedelta(minutes=2)),
        )
    )

    claimed = queue.claim_next_due(
        owner_service="readback_kernel",
        worker_id="worker-a",
        process_incarnation_id="process-a",
        lease_ttl_seconds=30,
        now=_iso(started),
    )

    assert claimed is not None
    assert claimed.work_id == due.work_id
    assert claimed.status == "claimed"
    assert claimed.lease_epoch == 1
    assert queue.claim_next_due(
        owner_service="readback_kernel",
        worker_id="worker-a",
        process_incarnation_id="process-a",
        lease_ttl_seconds=30,
        now=_iso(started),
    ) is None
    assert queue.get_by_command("tenant-1", future.command_id).status == "queued"


def test_unresolved_due_work_can_be_rescheduled_only_by_current_fenced_owner(tmp_path):
    from yuvin.kernel.action_command_work import SQLiteActionCommandWorkQueue

    queue = SQLiteActionCommandWorkQueue(tmp_path / "work.sqlite3")
    started = datetime(2026, 7, 28, 10, 0, tzinfo=timezone.utc)
    queued = queue.enqueue(
        _request(
            not_before=_iso(started),
            deadline_at=_iso(started + timedelta(minutes=10)),
        )
    )
    claimed = queue.claim_next_due(
        owner_service="readback_kernel",
        worker_id="worker-a",
        process_incarnation_id="process-a",
        now=_iso(started),
    )

    with pytest.raises(ValueError, match="stale work lease"):
        queue.reschedule(
            queued.work_id,
            next_due_at=_iso(started + timedelta(seconds=30)),
            owner_result={"pending_reason": "source_lag"},
            expected_lease_id="forged",
            expected_lease_epoch=claimed.lease_epoch,
        )

    rescheduled = queue.reschedule(
        queued.work_id,
        next_due_at=_iso(started + timedelta(seconds=30)),
        owner_result={"pending_reason": "source_lag"},
        expected_lease_id=claimed.lease_id,
        expected_lease_epoch=claimed.lease_epoch,
    )

    assert rescheduled.status == "queued"
    assert rescheduled.attempt_count == 1
    assert rescheduled.not_before == _iso(started + timedelta(seconds=30))
    assert rescheduled.owner_result["pending_reason"] == "source_lag"
    assert rescheduled.lease_id == ""
    assert queue.claim_next_due(
        owner_service="readback_kernel",
        worker_id="worker-b",
        process_incarnation_id="process-b",
        now=_iso(started + timedelta(seconds=29)),
    ) is None
    takeover = queue.claim_next_due(
        owner_service="readback_kernel",
        worker_id="worker-b",
        process_incarnation_id="process-b",
        now=_iso(started + timedelta(seconds=30)),
    )
    assert takeover is not None
    assert takeover.lease_epoch == 2
