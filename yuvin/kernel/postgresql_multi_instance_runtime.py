"""PostgreSQL multi-instance process fencing and internal event consumption."""
from __future__ import annotations

from datetime import timedelta
from typing import Any, Callable, Mapping

from yuvin.kernel.action_proposal_intake_contracts import (
    sha256_payload,
)
from yuvin.kernel.postgresql_action_state_store import (
    PostgreSQLActionStateStore,
    _iso,
)
from yuvin.kernel.stable_identity import stable_id


def _jsonb(payload: Any) -> Any:
    from psycopg.types.json import Jsonb

    return Jsonb(payload)


class PostgreSQLProcessLeaseStore:
    """Database-time process ownership for one deployment role and shard."""

    def __init__(self, state_store: PostgreSQLActionStateStore) -> None:
        self.state_store = state_store
        with state_store._transaction() as connection:
            connection.execute(
                """
                CREATE SEQUENCE IF NOT EXISTS process_lease_epoch_seq
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS process_role_leases_v1 (
                    deployment_id TEXT NOT NULL,
                    role_id TEXT NOT NULL,
                    shard_id TEXT NOT NULL,
                    worker_id TEXT NOT NULL,
                    process_incarnation_id TEXT NOT NULL,
                    lease_id TEXT NOT NULL,
                    lease_epoch BIGINT NOT NULL,
                    acquired_at TIMESTAMPTZ NOT NULL,
                    heartbeat_at TIMESTAMPTZ NOT NULL,
                    lease_expires_at TIMESTAMPTZ NOT NULL,
                    released_at TIMESTAMPTZ,
                    PRIMARY KEY (deployment_id, role_id, shard_id)
                )
                """
            )

    @staticmethod
    def _row(row: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "schema_version": "yuvin.process_role_lease.v1",
            "deployment_id": str(row["deployment_id"]),
            "role_id": str(row["role_id"]),
            "shard_id": str(row["shard_id"]),
            "worker_id": str(row["worker_id"]),
            "process_incarnation_id": str(row["process_incarnation_id"]),
            "lease_id": str(row["lease_id"]),
            "lease_epoch": int(row["lease_epoch"]),
            "acquired_at": _iso(row["acquired_at"]),
            "heartbeat_at": _iso(row["heartbeat_at"]),
            "lease_expires_at": _iso(row["lease_expires_at"]),
            "released_at": (
                _iso(row["released_at"]) if row["released_at"] else ""
            ),
        }

    def claim(
        self,
        *,
        deployment_id: str,
        role_id: str,
        shard_id: str,
        worker_id: str,
        process_incarnation_id: str,
        lease_ttl_seconds: int,
        now: str = "",
    ) -> dict[str, Any]:
        values = tuple(
            str(value or "").strip()
            for value in (
                deployment_id,
                role_id,
                shard_id,
                worker_id,
                process_incarnation_id,
            )
        )
        if any(not value for value in values):
            raise ValueError("process lease identity is incomplete")
        if int(lease_ttl_seconds) <= 0:
            raise ValueError("process lease ttl must be positive")
        deployment, role, shard, worker, process = values
        with self.state_store._transaction() as connection:
            self.state_store._lock_keys(
                connection,
                f"process-role:{deployment}:{role}:{shard}",
            )
            current_time = self.state_store._database_now(connection, now)
            row = connection.execute(
                """
                SELECT * FROM process_role_leases_v1
                 WHERE deployment_id = %s AND role_id = %s AND shard_id = %s
                 FOR UPDATE
                """,
                (deployment, role, shard),
            ).fetchone()
            if (
                row
                and row["released_at"] is None
                and row["lease_expires_at"] > current_time
            ):
                if (
                    str(row["worker_id"]) == worker
                    and str(row["process_incarnation_id"]) == process
                ):
                    return self._row(row)
                raise ValueError("active process role lease")
            epoch = int(
                connection.execute(
                    "SELECT nextval('process_lease_epoch_seq') AS value"
                ).fetchone()["value"]
            )
            lease_id = stable_id(
                "process_role_lease",
                {
                    "deployment_id": deployment,
                    "role_id": role,
                    "shard_id": shard,
                    "worker_id": worker,
                    "process_incarnation_id": process,
                    "lease_epoch": epoch,
                    "acquired_at": _iso(current_time),
                },
                n=32,
            )
            expires = current_time + timedelta(seconds=int(lease_ttl_seconds))
            row = connection.execute(
                """
                INSERT INTO process_role_leases_v1 (
                    deployment_id, role_id, shard_id, worker_id,
                    process_incarnation_id, lease_id, lease_epoch, acquired_at,
                    heartbeat_at, lease_expires_at, released_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, NULL)
                ON CONFLICT (deployment_id, role_id, shard_id)
                DO UPDATE SET
                    worker_id = EXCLUDED.worker_id,
                    process_incarnation_id = EXCLUDED.process_incarnation_id,
                    lease_id = EXCLUDED.lease_id,
                    lease_epoch = EXCLUDED.lease_epoch,
                    acquired_at = EXCLUDED.acquired_at,
                    heartbeat_at = EXCLUDED.heartbeat_at,
                    lease_expires_at = EXCLUDED.lease_expires_at,
                    released_at = NULL
                RETURNING *
                """,
                (
                    deployment,
                    role,
                    shard,
                    worker,
                    process,
                    lease_id,
                    epoch,
                    current_time,
                    current_time,
                    expires,
                ),
            ).fetchone()
        return self._row(row)

    def heartbeat(
        self,
        *,
        deployment_id: str,
        role_id: str,
        shard_id: str,
        expected_lease_id: str,
        expected_lease_epoch: int,
        process_incarnation_id: str,
        lease_ttl_seconds: int,
        now: str = "",
    ) -> dict[str, Any]:
        with self.state_store._transaction() as connection:
            current_time = self.state_store._database_now(connection, now)
            row = connection.execute(
                """
                SELECT * FROM process_role_leases_v1
                 WHERE deployment_id = %s AND role_id = %s AND shard_id = %s
                 FOR UPDATE
                """,
                (deployment_id, role_id, shard_id),
            ).fetchone()
            self._validate(
                row,
                expected_lease_id=expected_lease_id,
                expected_lease_epoch=expected_lease_epoch,
                process_incarnation_id=process_incarnation_id,
                now=current_time,
            )
            expires = current_time + timedelta(seconds=int(lease_ttl_seconds))
            row = connection.execute(
                """
                UPDATE process_role_leases_v1
                   SET heartbeat_at = %s, lease_expires_at = %s
                 WHERE deployment_id = %s AND role_id = %s AND shard_id = %s
                 RETURNING *
                """,
                (
                    current_time,
                    expires,
                    deployment_id,
                    role_id,
                    shard_id,
                ),
            ).fetchone()
        return self._row(row)

    def assert_current(
        self,
        *,
        deployment_id: str,
        role_id: str,
        shard_id: str,
        expected_lease_id: str,
        expected_lease_epoch: int,
        process_incarnation_id: str,
        now: str = "",
    ) -> dict[str, Any]:
        with self.state_store._transaction() as connection:
            current_time = self.state_store._database_now(connection, now)
            row = connection.execute(
                """
                SELECT * FROM process_role_leases_v1
                 WHERE deployment_id = %s AND role_id = %s AND shard_id = %s
                """,
                (deployment_id, role_id, shard_id),
            ).fetchone()
        self._validate(
            row,
            expected_lease_id=expected_lease_id,
            expected_lease_epoch=expected_lease_epoch,
            process_incarnation_id=process_incarnation_id,
            now=current_time,
        )
        return self._row(row)

    @staticmethod
    def _validate(
        row: Mapping[str, Any] | None,
        *,
        expected_lease_id: str,
        expected_lease_epoch: int,
        process_incarnation_id: str,
        now: Any,
    ) -> None:
        if (
            not row
            or row["released_at"] is not None
            or str(row["lease_id"]) != str(expected_lease_id or "").strip()
            or int(row["lease_epoch"]) != int(expected_lease_epoch)
            or str(row["process_incarnation_id"])
            != str(process_incarnation_id or "").strip()
            or row["lease_expires_at"] <= now
        ):
            raise ValueError("stale process role lease")


class PostgreSQLInternalOutboxConsumer:
    """Apply an internal projection and inbox receipt in one transaction."""

    def __init__(self, state_store: PostgreSQLActionStateStore) -> None:
        self.state_store = state_store
        with state_store._transaction() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS action_event_inbox_v1 (
                    consumer_id TEXT NOT NULL,
                    event_id TEXT NOT NULL,
                    receipt_id TEXT NOT NULL,
                    event_hash TEXT NOT NULL,
                    result_json JSONB NOT NULL,
                    processed_at TIMESTAMPTZ NOT NULL,
                    PRIMARY KEY (consumer_id, event_id)
                )
                """
            )

    def consume_next(
        self,
        *,
        consumer_id: str,
        apply: Callable[[Any, Mapping[str, Any]], Mapping[str, Any]],
    ) -> dict[str, Any] | None:
        consumer = str(consumer_id or "").strip()
        if not consumer:
            raise ValueError("consumer_id is required")
        with self.state_store._transaction() as connection:
            row = connection.execute(
                """
                SELECT * FROM action_outbox_v2
                 WHERE published_at IS NULL
                 ORDER BY outbox_id
                 FOR UPDATE SKIP LOCKED
                 LIMIT 1
                """
            ).fetchone()
            if not row:
                return None
            event_hash = sha256_payload(dict(row["payload_json"]))
            replay = connection.execute(
                """
                SELECT * FROM action_event_inbox_v1
                 WHERE consumer_id = %s AND event_id = %s
                 FOR UPDATE
                """,
                (consumer, row["event_id"]),
            ).fetchone()
            if replay:
                if (
                    str(replay["receipt_id"]) != str(row["receipt_id"])
                    or str(replay["event_hash"]) != event_hash
                ):
                    raise ValueError("consumer inbox event identity drift")
                result = dict(replay["result_json"])
                idempotent_replay = True
            else:
                result = dict(apply(connection, row))
                connection.execute(
                    """
                    INSERT INTO action_event_inbox_v1 (
                        consumer_id, event_id, receipt_id, event_hash,
                        result_json, processed_at
                    ) VALUES (%s, %s, %s, %s, %s, clock_timestamp())
                    """,
                    (
                        consumer,
                        row["event_id"],
                        row["receipt_id"],
                        event_hash,
                        _jsonb(result),
                    ),
                )
                idempotent_replay = False
            connection.execute(
                """
                UPDATE action_outbox_v2
                   SET published_at = clock_timestamp(), claim_owner = '',
                       claim_until = NULL, last_error_code = ''
                 WHERE outbox_id = %s
                """,
                (row["outbox_id"],),
            )
        return {
            "schema_version": "yuvin.internal_outbox_consumption.v1",
            "consumer_id": consumer,
            "event_id": str(row["event_id"]),
            "receipt_id": str(row["receipt_id"]),
            "result": result,
            "idempotent_replay": idempotent_replay,
        }


class PostgreSQLDeadLetterInterventionStore:
    """Atomically dead-letter fenced work and open one intervention case."""

    def __init__(self, state_store: PostgreSQLActionStateStore) -> None:
        self.state_store = state_store
        with state_store._transaction() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS distributed_intervention_cases_v1 (
                    intervention_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    action_id TEXT NOT NULL,
                    work_id TEXT NOT NULL UNIQUE,
                    reason_code TEXT NOT NULL,
                    source_lease_id TEXT NOT NULL,
                    source_lease_epoch BIGINT NOT NULL,
                    process_incarnation_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    payload_json JSONB NOT NULL,
                    opened_at TIMESTAMPTZ NOT NULL
                )
                """
            )

    def dead_letter_work(
        self,
        *,
        work_id: str,
        expected_lease_id: str,
        expected_lease_epoch: int,
        process_incarnation_id: str,
        reason_code: str,
        payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        work = str(work_id or "").strip()
        reason = str(reason_code or "").strip()
        if not work or not reason:
            raise ValueError("dead-letter identity is incomplete")
        with self.state_store._transaction() as connection:
            row = connection.execute(
                """
                SELECT * FROM action_command_work_requests_v1
                 WHERE work_id = %s
                 FOR UPDATE
                """,
                (work,),
            ).fetchone()
            if not row:
                raise ValueError("dead-letter work not found")
            if str(row["status"]) == "dead_lettered":
                case = connection.execute(
                    """
                    SELECT * FROM distributed_intervention_cases_v1
                     WHERE work_id = %s
                    """,
                    (work,),
                ).fetchone()
                if (
                    str(case["source_lease_id"])
                    != str(expected_lease_id or "").strip()
                    or int(case["source_lease_epoch"])
                    != int(expected_lease_epoch)
                    or str(case["process_incarnation_id"])
                    != str(process_incarnation_id or "").strip()
                ):
                    raise ValueError("dead-letter replay identity drift")
                return self._case(case, replay=True)
            if (
                str(row["status"]) != "claimed"
                or str(row["lease_id"]) != str(expected_lease_id or "").strip()
                or int(row["lease_epoch"]) != int(expected_lease_epoch)
                or str(row["process_incarnation_id"])
                != str(process_incarnation_id or "").strip()
            ):
                raise ValueError("stale work lease")
            now = self.state_store._database_now(connection)
            intervention_id = stable_id(
                "distributed_intervention",
                {
                    "tenant_id": row["tenant_id"],
                    "action_id": row["action_id"],
                    "work_id": work,
                    "reason_code": reason,
                    "lease_epoch": int(row["lease_epoch"]),
                },
                n=32,
            )
            connection.execute(
                """
                UPDATE action_command_work_requests_v1
                   SET status = 'dead_lettered', finished_at = %s,
                       owner_result_json = %s
                 WHERE work_id = %s
                """,
                (
                    now,
                    _jsonb(
                        {
                            "reason_code": reason,
                            "intervention_id": intervention_id,
                        }
                    ),
                    work,
                ),
            )
            case = connection.execute(
                """
                INSERT INTO distributed_intervention_cases_v1 (
                    intervention_id, tenant_id, action_id, work_id,
                    reason_code, source_lease_id, source_lease_epoch,
                    process_incarnation_id, status, payload_json, opened_at
                ) VALUES (
                    %s, %s, %s, %s, %s, %s, %s, %s, 'OPEN', %s, %s
                )
                RETURNING *
                """,
                (
                    intervention_id,
                    row["tenant_id"],
                    row["action_id"],
                    work,
                    reason,
                    row["lease_id"],
                    int(row["lease_epoch"]),
                    row["process_incarnation_id"],
                    _jsonb(dict(payload)),
                    now,
                ),
            ).fetchone()
        return self._case(case, replay=False)

    @staticmethod
    def _case(row: Mapping[str, Any], *, replay: bool) -> dict[str, Any]:
        return {
            "schema_version": "yuvin.distributed_intervention_case.v1",
            "intervention_id": str(row["intervention_id"]),
            "tenant_id": str(row["tenant_id"]),
            "action_id": str(row["action_id"]),
            "work_id": str(row["work_id"]),
            "reason_code": str(row["reason_code"]),
            "source_lease_id": str(row["source_lease_id"]),
            "source_lease_epoch": int(row["source_lease_epoch"]),
            "process_incarnation_id": str(row["process_incarnation_id"]),
            "status": str(row["status"]),
            "payload": dict(row["payload_json"]),
            "opened_at": _iso(row["opened_at"]),
            "idempotent_replay": replay,
        }


__all__ = [
    "PostgreSQLDeadLetterInterventionStore",
    "PostgreSQLInternalOutboxConsumer",
    "PostgreSQLProcessLeaseStore",
]
