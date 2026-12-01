"""Enterprise operations, tenant isolation, and multi-instance regressions."""
from __future__ import annotations

import pytest

from tests.test_enterprise_phase2 import postgres_store
from tests.test_yuvin_product_api_v2 import _client, _headers, _trusted_principal


def test_operations_route_reports_live_tenant_scoped_state_counts():
    client = _client()
    response = client.get("/api/v2/operations", headers=_headers("operations-read"))
    assert response.status_code == 200
    data = response.json()["data"]
    assert data["tenant_id"] == "tenant-1"
    assert data["action_case_count"] >= 1
    assert data["action_state_counts"]
    assert data["verified_action_case_count"] == data["action_state_counts"].get("VERIFIED", 0)


def test_tenant_scoped_reads_do_not_cross_tenant_boundary():
    client = _client(principal=_trusted_principal(tenant_id="tenant-2"))
    response = client.get("/api/v2/action-cases", headers=_headers("tenant-2-cases"))
    assert response.status_code == 200
    assert response.json()["data"]["action_cases"] == []


def test_postgres_process_leases_fence_overlapping_workers(postgres_store):
    from yuvin.kernel.postgresql_multi_instance_runtime import (
        PostgreSQLProcessLeaseStore,
    )

    leases = PostgreSQLProcessLeaseStore(postgres_store)
    now = "2026-10-28T12:00:00Z"
    first = leases.claim(
        deployment_id="deployment-1",
        role_id="canonical-action-flow",
        shard_id="shard-1",
        worker_id="worker-a",
        process_incarnation_id="process-a",
        lease_ttl_seconds=30,
        now=now,
    )
    assert first["lease_epoch"] >= 1

    with pytest.raises(ValueError, match="active process role lease"):
        leases.claim(
            deployment_id="deployment-1",
            role_id="canonical-action-flow",
            shard_id="shard-1",
            worker_id="worker-b",
            process_incarnation_id="process-b",
            lease_ttl_seconds=30,
            now=now,
        )

    heartbeat = leases.heartbeat(
        deployment_id="deployment-1",
        role_id="canonical-action-flow",
        shard_id="shard-1",
        expected_lease_id=first["lease_id"],
        expected_lease_epoch=first["lease_epoch"],
        process_incarnation_id="process-a",
        lease_ttl_seconds=30,
        now="2026-10-28T12:00:10Z",
    )
    assert heartbeat["lease_id"] == first["lease_id"]
    assert heartbeat["lease_expires_at"] > first["lease_expires_at"]

    leases.assert_current(
        deployment_id="deployment-1",
        role_id="canonical-action-flow",
        shard_id="shard-1",
        expected_lease_id=first["lease_id"],
        expected_lease_epoch=first["lease_epoch"],
        process_incarnation_id="process-a",
        now="2026-10-28T12:00:15Z",
    )

    with pytest.raises(ValueError, match="stale process role lease"):
        leases.assert_current(
            deployment_id="deployment-1",
            role_id="canonical-action-flow",
            shard_id="shard-1",
            expected_lease_id="wrong",
            expected_lease_epoch=first["lease_epoch"],
            process_incarnation_id="process-a",
            now="2026-10-28T12:00:15Z",
        )


def test_postgres_outbox_consumer_is_idempotent_and_claims_one_event(postgres_store):
    from yuvin.kernel.postgresql_multi_instance_runtime import (
        PostgreSQLInternalOutboxConsumer,
    )

    consumer = PostgreSQLInternalOutboxConsumer(postgres_store)
    event_id = "event-ops-1"
    receipt_id = "receipt-ops-1"
    with postgres_store._transaction() as connection:
        connection.execute(
            """
            INSERT INTO action_outbox_v2 (
                event_id, receipt_id, event_type, tenant_id, action_id,
                transition_id, payload_json, created_at
            ) VALUES (
                %s, %s, 'action_state_transition', 'tenant-ops', 'action-ops',
                'transition-ops', '{"state":"VERIFIED"}', clock_timestamp()
            )
            """,
            (event_id, receipt_id),
        )

    def apply(connection, row):
        return {"event_id": row["event_id"], "receipt_id": row["receipt_id"]}

    first = consumer.consume_next(consumer_id="worker-a", apply=apply)
    assert first is not None
    assert first["event_id"] == event_id
    assert first["idempotent_replay"] is False

    second = consumer.consume_next(consumer_id="worker-b", apply=apply)
    assert second is None



