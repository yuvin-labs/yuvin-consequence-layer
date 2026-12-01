from datetime import datetime, timedelta, timezone


def _identity():
    from yuvin.kernel.action_lifecycle import ActionIdentity

    return ActionIdentity(
        tenant_id="tenant-1",
        action_id="action-1",
        process_id="process-1",
        proposal_id="proposal-1",
        action_type="send_customer_email",
        requested_by_principal_id="user:requester",
        scope_id="workspace-1",
        target_hash="target-hash",
        parameters_hash="parameters-hash",
        intent_fingerprint="intent-fingerprint",
    )


def _principal():
    from yuvin.kernel.action_lifecycle import ComponentPrincipalContext

    return ComponentPrincipalContext(
        tenant_id="tenant-1",
        principal_id="kernel:create",
        component_class="test",
        allowed_transition_roles=("create_action",),
    )


def _seed_outbox(db_path):
    from yuvin.kernel.action_state_store import SQLiteActionStateStore
    from yuvin.kernel.action_transition_artifacts import InMemoryArtifactResolver
    from yuvin.kernel.action_transition_service import CanonicalActionTransitionService, CreateActionCommand

    store = SQLiteActionStateStore(db_path)
    service = CanonicalActionTransitionService(store=store, artifact_resolver=InMemoryArtifactResolver(()))
    service.create(
        CreateActionCommand(
            identity=_identity(),
            command_id="cmd-create",
            reason_code="proposal_admitted",
        ),
        principal=_principal(),
    )
    return store


def _iso(value):
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def test_outbox_claim_lease_ack_and_idempotent_publish_state(tmp_path):
    from yuvin.kernel.action_transition_outbox import SQLiteActionTransitionOutbox

    db_path = tmp_path / "actions.sqlite3"
    _seed_outbox(db_path)
    outbox = SQLiteActionTransitionOutbox(db_path)
    now = _iso(datetime(2026, 7, 23, tzinfo=timezone.utc))

    claimed = outbox.claim_batch(owner="worker-1", limit=1, lease_seconds=60, now=now)
    assert len(claimed) == 1
    assert claimed[0].event_type == "action_state_created"
    assert claimed[0].attempt_count == 1
    assert claimed[0].claim_owner == "worker-1"
    assert outbox.claim_batch(owner="worker-2", limit=1, lease_seconds=60, now=now) == ()

    outbox.mark_published(
        event_id=claimed[0].event_id,
        owner="worker-1",
        receipt_id=claimed[0].receipt_id,
        published_at=_iso(datetime(2026, 7, 23, 0, 1, tzinfo=timezone.utc)),
    )

    row = outbox.rows()[0]
    assert row.published_at == "2026-07-23T00:01:00Z"
    assert row.claim_owner == ""
    assert outbox.claim_batch(owner="worker-2", limit=1, lease_seconds=60, now=now) == ()


def test_outbox_failed_claim_obeys_retry_time_and_lease_takeover(tmp_path):
    from yuvin.kernel.action_transition_outbox import SQLiteActionTransitionOutbox

    db_path = tmp_path / "actions.sqlite3"
    _seed_outbox(db_path)
    outbox = SQLiteActionTransitionOutbox(db_path)
    now_dt = datetime(2026, 7, 23, tzinfo=timezone.utc)
    now = _iso(now_dt)

    first = outbox.claim_batch(owner="worker-1", limit=1, lease_seconds=10, now=now)[0]
    assert outbox.claim_batch(
        owner="worker-2",
        limit=1,
        lease_seconds=10,
        now=_iso(now_dt + timedelta(seconds=5)),
    ) == ()

    takeover = outbox.claim_batch(
        owner="worker-2",
        limit=1,
        lease_seconds=10,
        now=_iso(now_dt + timedelta(seconds=11)),
    )
    assert len(takeover) == 1
    assert takeover[0].event_id == first.event_id
    assert takeover[0].attempt_count == 2

    outbox.mark_failed(
        event_id=first.event_id,
        owner="worker-2",
        error_code="ledger_unavailable",
        retry_after_seconds=30,
        now=_iso(now_dt + timedelta(seconds=12)),
    )
    failed_row = outbox.rows()[0]
    assert failed_row.last_error_code == "ledger_unavailable"
    assert failed_row.claim_owner == ""

    assert outbox.claim_batch(
        owner="worker-3",
        limit=1,
        lease_seconds=10,
        now=_iso(now_dt + timedelta(seconds=20)),
    ) == ()
    retry = outbox.claim_batch(
        owner="worker-3",
        limit=1,
        lease_seconds=10,
        now=_iso(now_dt + timedelta(seconds=43)),
    )
    assert len(retry) == 1
    assert retry[0].attempt_count == 3


def test_outbox_row_converts_to_typed_receipt_and_publishes_idempotently_after_crash(tmp_path):
    from yuvin.kernel.action_transition_outbox import (
        SQLiteActionTransitionOutbox,
        receipt_from_outbox_row,
    )
    from yuvin.kernel.receipt_ledger import (
        _GovernanceReceiptLedger,
        append_receipt_idempotent,
    )

    db_path = tmp_path / "actions.sqlite3"
    ledger_path = tmp_path / "receipts.jsonl"
    _seed_outbox(db_path)
    outbox = SQLiteActionTransitionOutbox(db_path)
    now_dt = datetime(2026, 7, 23, tzinfo=timezone.utc)
    claimed = outbox.claim_batch(owner="worker-1", limit=1, lease_seconds=5, now=_iso(now_dt))[0]

    receipt = receipt_from_outbox_row(claimed)
    assert receipt.receipt_id == claimed.receipt_id
    assert receipt.receipt_type == "action_state_created"
    assert receipt.subject_id == "action-1"
    assert receipt.process_id == "process-1"

    first_append = append_receipt_idempotent(ledger_path, receipt)
    replay_append = append_receipt_idempotent(ledger_path, receipt)
    assert first_append["appended"] is True
    assert replay_append["idempotent_replay"] is True

    publish_result = outbox.publish_claimed_batch(
        owner="worker-2",
        ledger_path=ledger_path,
        limit=1,
        lease_seconds=5,
        now=_iso(now_dt + timedelta(seconds=6)),
    )
    assert publish_result["published_count"] == 1
    assert _GovernanceReceiptLedger(ledger_path).summary()["receipt_count"] == 1
    assert _GovernanceReceiptLedger(ledger_path).verify_all()["ok"] is True
    assert outbox.rows()[0].published_at


def test_outbox_publication_rejects_same_receipt_id_with_different_payload(tmp_path):
    import pytest

    from yuvin.kernel.contracts import GovernanceReceiptV1
    from yuvin.kernel.action_transition_outbox import SQLiteActionTransitionOutbox
    from yuvin.kernel.receipt_ledger import _GovernanceReceiptLedger

    db_path = tmp_path / "actions.sqlite3"
    ledger_path = tmp_path / "receipts.jsonl"
    _seed_outbox(db_path)
    outbox = SQLiteActionTransitionOutbox(db_path)
    claimed = outbox.claim_batch(
        owner="worker-1",
        limit=1,
        lease_seconds=60,
        now=_iso(datetime(2026, 7, 23, tzinfo=timezone.utc)),
    )[0]
    _GovernanceReceiptLedger(ledger_path).append(
        GovernanceReceiptV1(
            receipt_id=claimed.receipt_id,
            process_id="process-1",
            receipt_type=claimed.event_type,
            subject_id=claimed.action_id,
            payload={"different": True},
        )
    )

    with pytest.raises(ValueError, match="receipt_id payload conflict"):
        outbox.publish_claimed_batch(
            owner="worker-1",
            ledger_path=ledger_path,
            limit=1,
            lease_seconds=60,
            now=_iso(datetime(2026, 7, 23, 0, 1, tzinfo=timezone.utc)),
        )

    row = outbox.rows()[0]
    assert row.published_at == ""
    assert row.last_error_code == "receipt_id_payload_conflict"
