from __future__ import annotations

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from yuvin.kernel.action_lifecycle import ActionIdentity, ActionState
from yuvin.kernel.action_transition_service import StoredActionRecord
from yuvin.kernel.readback import (
    ReadbackDecision,
    source_bound_readback_metadata,
)


def _iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _record(state: ActionState, version: int = 6) -> StoredActionRecord:
    return StoredActionRecord(
        identity=ActionIdentity(
            tenant_id="tenant-1",
            action_id="action-1",
            process_id="process-1",
            proposal_id="proposal-1",
            action_type="refund_customer",
            requested_by_principal_id="requester-1",
            scope_id="payments",
            target_hash="sha256:target",
            parameters_hash="sha256:parameters",
            intent_fingerprint="sha256:intent",
        ),
        state=state,
        state_version=version,
    )


def _attempt() -> dict[str, object]:
    return {
        "tenant_id": "tenant-1",
        "action_id": "action-1",
        "action_state_version": 5,
        "attempt_id": "attempt-1",
        "connector_id": "stripe",
        "operation_id": "refund.create",
        "effect_id": "refund:1",
        "idempotency_key": "commit-1",
        "request_hash": "sha256:request",
        "readback_plan_id": "stripe.refund.readback.v1",
        "source_system": "stripe-api",
        "dispatch_status": "READBACK_REQUIRED",
    }


def _decision(
    *,
    verification_status: str = "readback_verified",
    consistency_status: str = "consistent",
) -> ReadbackDecision:
    binding = source_bound_readback_metadata(
        action_id="action-1",
        effect_id="refund:1",
        operation_id="refund.create",
        commit_token="commit-1",
        readback_plan_id="stripe.refund.readback.v1",
        source_system="stripe-api",
    )
    return ReadbackDecision(
        decision_id=f"decision:{verification_status}:{consistency_status}",
        plan_id="stripe.refund.readback.v1",
        contract_id="stripe.refund.readback.contract.v1",
        state={"status": verification_status},
        observed=True,
        source_system="stripe-api",
        verification_status=verification_status,
        consistency_status=consistency_status,
        commit_token_observed=verification_status == "readback_verified",
        needs_compensation=verification_status == "needs_compensation",
        metadata=binding,
    )


def test_outcome_observation_is_immutable_action_bound_and_durably_replayable(tmp_path):
    from yuvin.kernel.action_closure_runtime import (
        OutcomeObservationV2,
        SQLiteClosureEvidenceStore,
    )

    store = SQLiteClosureEvidenceStore(tmp_path / "closure.sqlite3")
    observation = OutcomeObservationV2.from_readback_decision(
        attempt=_attempt(),
        action_state_version=6,
        reader_release_id="stripe-reader@1",
        decision=_decision(),
    )

    first = store.record_observation(observation)
    replay = store.record_observation(observation)

    assert first["idempotent_replay"] is False
    assert replay["idempotent_replay"] is True
    assert replay["observation_hash"] == observation.observation_hash
    assert store.latest_observation("tenant-1", "action-1").observation_id == (
        observation.observation_id
    )
    with pytest.raises(ValueError, match="observation_hash_mismatch"):
        OutcomeObservationV2(
            **{
                **observation.to_dict(),
                "action_id": "action-forged",
                "observation_id": observation.observation_id,
                "observation_hash": observation.observation_hash,
            }
        )


def test_closure_scheduler_survives_restart_and_executes_only_due_current_state_work(
    tmp_path,
):
    from yuvin.kernel.action_closure_runtime import (
        CanonicalLocalClosureWorkerRuntime,
    )
    from yuvin.kernel.action_command_work import (
        SQLiteActionCommandWorkQueue,
    )

    started = datetime(2026, 7, 28, 10, 0, tzinfo=timezone.utc)

    class _Store:
        def __init__(self):
            self.record = _record(ActionState.READBACK_PENDING)

        def get_action_v2(self, tenant_id, action_id):
            assert (tenant_id, action_id) == ("tenant-1", "action-1")
            return self.record

    class _Kernel:
        worker_id = "readback-kernel:test"

        def __init__(self):
            self.calls = 0

        def execute(self, *, work, command, record):
            self.calls += 1
            return {
                "canonical_transition_applied": True,
                "canonical_state": "VERIFIED",
                "canonical_state_version": 7,
                "success_state_claimed": False,
            }

    store = _Store()
    queue = SQLiteActionCommandWorkQueue(tmp_path / "closure.sqlite3")
    kernel = _Kernel()
    scheduler = CanonicalLocalClosureWorkerRuntime(
        action_store=store,
        work_queue=queue,
        readback_kernel=kernel,
        settlement_kernel=SimpleNamespace(worker_id="settlement-kernel:test"),
        compensation_kernel=SimpleNamespace(worker_id="compensation-kernel:test"),
    )
    scheduled = scheduler.schedule_action(
        tenant_id="tenant-1",
        action_id="action-1",
        not_before=_iso(started + timedelta(seconds=30)),
        deadline_at=_iso(started + timedelta(minutes=5)),
    )
    assert scheduled.status == "queued"
    assert scheduler.run_once(
        owner_service="readback_kernel",
        worker_id="worker-a",
        process_incarnation_id="process-a",
        now=_iso(started + timedelta(seconds=29)),
    ) is None

    restarted = CanonicalLocalClosureWorkerRuntime(
        action_store=store,
        work_queue=SQLiteActionCommandWorkQueue(tmp_path / "closure.sqlite3"),
        readback_kernel=kernel,
        settlement_kernel=SimpleNamespace(worker_id="settlement-kernel:test"),
        compensation_kernel=SimpleNamespace(worker_id="compensation-kernel:test"),
    )
    completed = restarted.run_once(
        owner_service="readback_kernel",
        worker_id="worker-b",
        process_incarnation_id="process-b",
        now=_iso(started + timedelta(seconds=30)),
    )

    assert completed.status == "owner_invoked"
    assert completed.owner_result["canonical_state"] == "VERIFIED"
    assert kernel.calls == 1


def test_settlement_worker_persists_observation_and_uses_canonical_delayed_service(
    tmp_path,
):
    from yuvin.kernel.action_closure_runtime import (
        CanonicalSettlementWatcherKernel,
        SQLiteClosureEvidenceStore,
        SQLiteRecoveryCaseStore,
        TrustedSourceReaderRegistry,
    )
    from yuvin.kernel.action_command_work import ActionCommandWorkRequest

    class _Store:
        def latest_connector_attempt_for_action_v2(self, tenant_id, action_id):
            return _attempt()

    class _Delayed:
        def __init__(self):
            self.obligation = None
            self.poll = None

        def create_or_claim_settlement_obligation(self, command):
            self.obligation = command
            return SimpleNamespace(
                applied=True,
                obligation={
                    "obligation_id": command.obligation_id,
                    "lease_owner_id": command.lease_owner_id,
                },
            )

        def apply_settlement_poll(self, command):
            self.poll = command
            return SimpleNamespace(
                applied=True,
                pending_reason="",
                receipt_id="receipt:settlement",
                record=SimpleNamespace(
                    state=ActionState.VERIFIED,
                    state_version=8,
                ),
            )

    readers = TrustedSourceReaderRegistry()
    readers.register(
        connector_id="stripe",
        source_system="stripe-api",
        readback_plan_id="stripe.refund.readback.v1",
        release_id="stripe-reader@1",
        reader=lambda request: _decision(),
    )
    delayed = _Delayed()
    evidence = SQLiteClosureEvidenceStore(tmp_path / "closure.sqlite3")
    kernel = CanonicalSettlementWatcherKernel(
        action_store=_Store(),
        delayed_service=delayed,
        source_readers=readers,
        recovery_cases=SQLiteRecoveryCaseStore(tmp_path / "closure.sqlite3"),
        closure_evidence=evidence,
    )
    work = ActionCommandWorkRequest(
        tenant_id="tenant-1",
        action_id="action-1",
        command_id="command:settlement",
        work_type="settlement_poll",
        owner_service="settlement_kernel",
        state_version=7,
        actor_principal_id="kernel:closure_scheduler",
        not_before="2026-07-28T10:00:00Z",
        deadline_at="2026-07-28T11:00:00Z",
        payload={"poll_interval_seconds": 30},
    )

    result = kernel.execute(
        work=work,
        command=SimpleNamespace(tenant_id="tenant-1", action_id="action-1"),
        record=_record(ActionState.SETTLEMENT_PENDING, 7),
    )

    assert result["canonical_transition_applied"] is True
    assert result["canonical_state"] == "VERIFIED"
    assert delayed.obligation.action_id == "action-1"
    assert delayed.poll.decision.decision_id.startswith("decision:")
    assert evidence.latest_observation("tenant-1", "action-1") is not None
    dimensions = evidence.latest_dimensions("tenant-1", "action-1")
    assert dimensions.reality == "confirmed"
    assert dimensions.obligation == "closed"

def test_settlement_worker_fails_closed_when_reconciliation_gate_rejects(tmp_path):
    from yuvin.kernel.action_closure_runtime import (
        CanonicalSettlementWatcherKernel,
        SQLiteClosureEvidenceStore,
        SQLiteRecoveryCaseStore,
        TrustedSourceReaderRegistry,
    )
    from yuvin.kernel.action_command_work import ActionCommandWorkRequest
    from types import SimpleNamespace

    class _Store:
        def latest_connector_attempt_for_action_v2(self, tenant_id, action_id):
            return _attempt()

    class _Delayed:
        def create_or_claim_settlement_obligation(self, command):
            return SimpleNamespace(
                applied=True,
                obligation={
                    "obligation_id": command.obligation_id,
                    "lease_owner_id": command.lease_owner_id,
                    "lease_id": "lease-1",
                    "lease_epoch": 1,
                },
            )

        def apply_settlement_poll(self, command):
            return SimpleNamespace(
                applied=True,
                pending_reason="",
                receipt_id="receipt:settlement",
                record=SimpleNamespace(
                    state=ActionState.VERIFIED,
                    state_version=8,
                ),
            )

    class _RejectingGate:
        def assert_settlement_verified_transition(self, **kwargs):
            raise ValueError("passport_reconciliation_required")

    readers = TrustedSourceReaderRegistry()
    readers.register(
        connector_id="stripe",
        source_system="stripe-api",
        readback_plan_id="stripe.refund.readback.v1",
        release_id="stripe-reader@1",
        reader=lambda request: _decision(),
    )
    kernel = CanonicalSettlementWatcherKernel(
        action_store=_Store(),
        delayed_service=_Delayed(),
        source_readers=readers,
        recovery_cases=SQLiteRecoveryCaseStore(tmp_path / "closure.sqlite3"),
        closure_evidence=SQLiteClosureEvidenceStore(tmp_path / "closure.sqlite3"),
        reconciliation_gate=_RejectingGate(),
    )
    work = ActionCommandWorkRequest(
        tenant_id="tenant-1",
        action_id="action-1",
        command_id="command:settlement",
        work_type="settlement_poll",
        owner_service="settlement_kernel",
        state_version=7,
        actor_principal_id="kernel:closure_scheduler",
        not_before="2026-07-28T10:00:00Z",
        deadline_at="2026-07-28T11:00:00Z",
        payload={"poll_interval_seconds": 30},
    )
    result = kernel.execute(
        work=work,
        command=SimpleNamespace(tenant_id="tenant-1", action_id="action-1"),
        record=_record(ActionState.SETTLEMENT_PENDING, 7),
    )
    assert result["canonical_transition_applied"] is False
    assert result["recovery_class"] == "SOURCE_CONTRADICTORY"
