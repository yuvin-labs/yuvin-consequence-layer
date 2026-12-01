"""PostgreSQL leased command-work queue with database-time fencing."""
from __future__ import annotations

from typing import Any

from yuvin.kernel.action_command_work import ActionCommandWorkRequest
from yuvin.kernel.postgresql_action_state_store import (
    PostgreSQLActionStateStore,
    _iso,
)
from yuvin.kernel.stable_identity import stable_id


class PostgreSQLActionCommandWorkQueue:
    def __init__(self, state_store: PostgreSQLActionStateStore) -> None:
        self.state_store = state_store
        self._init_schema()

    def _init_schema(self) -> None:
        with self.state_store._transaction() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS action_command_work_requests_v1 (
                    tenant_id TEXT NOT NULL,
                    command_id TEXT NOT NULL,
                    work_id TEXT NOT NULL UNIQUE,
                    action_id TEXT NOT NULL,
                    work_type TEXT NOT NULL,
                    owner_service TEXT NOT NULL,
                    state_version BIGINT NOT NULL,
                    actor_principal_id TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    payload_json JSONB NOT NULL,
                    not_before TIMESTAMPTZ NOT NULL,
                    deadline_at TIMESTAMPTZ,
                    attempt_count INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL,
                    worker_id TEXT NOT NULL DEFAULT '',
                    claimed_at TIMESTAMPTZ,
                    lease_id TEXT NOT NULL DEFAULT '',
                    lease_epoch BIGINT NOT NULL DEFAULT 0,
                    process_incarnation_id TEXT NOT NULL DEFAULT '',
                    lease_expires_at TIMESTAMPTZ,
                    heartbeat_at TIMESTAMPTZ,
                    finished_at TIMESTAMPTZ,
                    owner_receipt_id TEXT NOT NULL DEFAULT '',
                    owner_result_json JSONB NOT NULL DEFAULT '{}'::jsonb,
                    created_at TIMESTAMPTZ NOT NULL,
                    schema_version TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, command_id)
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_action_command_work_due_v1
                    ON action_command_work_requests_v1 (
                        owner_service, status, not_before, lease_expires_at
                    )
                """
            )

    def _time_window(
        self,
        connection: Any,
        *,
        now: str,
        ttl_seconds: int,
    ) -> tuple[Any, Any]:
        if int(ttl_seconds) <= 0:
            raise ValueError("lease_ttl_seconds must be positive")
        current_time = self.state_store._database_now(connection, now)
        expires_at = connection.execute(
            """
            SELECT %s::timestamptz + make_interval(secs => %s) AS expires_at
            """,
            (current_time, int(ttl_seconds)),
        ).fetchone()["expires_at"]
        return current_time, expires_at

    @staticmethod
    def _from_row(row: Any) -> ActionCommandWorkRequest:
        return ActionCommandWorkRequest(
            tenant_id=row["tenant_id"],
            action_id=row["action_id"],
            command_id=row["command_id"],
            work_type=row["work_type"],
            owner_service=row["owner_service"],
            state_version=int(row["state_version"]),
            actor_principal_id=row["actor_principal_id"],
            payload=dict(row["payload_json"] or {}),
            not_before=_iso(row["not_before"]),
            deadline_at=_iso(row["deadline_at"]) if row["deadline_at"] else "",
            attempt_count=int(row["attempt_count"]),
            work_id=row["work_id"],
            status=row["status"],
            worker_id=row["worker_id"],
            claimed_at=_iso(row["claimed_at"]) if row["claimed_at"] else "",
            lease_id=row["lease_id"],
            lease_epoch=int(row["lease_epoch"]),
            process_incarnation_id=row["process_incarnation_id"],
            lease_expires_at=(
                _iso(row["lease_expires_at"]) if row["lease_expires_at"] else ""
            ),
            heartbeat_at=_iso(row["heartbeat_at"]) if row["heartbeat_at"] else "",
            finished_at=_iso(row["finished_at"]) if row["finished_at"] else "",
            owner_receipt_id=row["owner_receipt_id"],
            owner_result=dict(row["owner_result_json"] or {}),
            created_at=_iso(row["created_at"]),
            schema_version=row["schema_version"],
        )

    @staticmethod
    def _validate_lease(
        request: ActionCommandWorkRequest,
        *,
        expected_lease_id: str,
        expected_lease_epoch: int,
    ) -> None:
        if (
            request.status != "claimed"
            or request.lease_id != str(expected_lease_id or "").strip()
            or request.lease_epoch != int(expected_lease_epoch)
        ):
            raise ValueError("stale work lease")

    def enqueue(self, request: ActionCommandWorkRequest) -> ActionCommandWorkRequest:
        from psycopg.types.json import Jsonb

        with self.state_store._transaction() as connection:
            self.state_store._lock_keys(
                connection, f"work-command:{request.tenant_id}:{request.command_id}"
            )
            row = connection.execute(
                """
                SELECT * FROM action_command_work_requests_v1
                 WHERE tenant_id = %s AND command_id = %s
                """,
                (request.tenant_id, request.command_id),
            ).fetchone()
            if row:
                existing = self._from_row(row)
                if (
                    existing.payload_hash != request.payload_hash
                    or existing.work_type != request.work_type
                ):
                    raise ValueError(
                        f"conflicting command work reuse: {request.command_id}"
                    )
                return existing
            connection.execute(
                """
                INSERT INTO action_command_work_requests_v1 (
                    tenant_id, command_id, work_id, action_id, work_type,
                    owner_service, state_version, actor_principal_id,
                    payload_hash, payload_json, not_before, deadline_at,
                    attempt_count, status, worker_id, claimed_at, lease_id,
                    lease_epoch, process_incarnation_id, lease_expires_at,
                    heartbeat_at, finished_at, owner_receipt_id,
                    owner_result_json, created_at, schema_version
                ) VALUES (
                    %s, %s, %s, %s, %s, %s, %s, %s,
                    %s, %s, %s, %s, %s, %s, %s, %s,
                    %s, %s, %s, %s, %s, %s, %s, %s,
                    %s, %s
                )
                """,
                (
                    request.tenant_id,
                    request.command_id,
                    request.work_id,
                    request.action_id,
                    request.work_type,
                    request.owner_service,
                    request.state_version,
                    request.actor_principal_id,
                    request.payload_hash,
                    Jsonb(request.payload),
                    request.not_before,
                    request.deadline_at or None,
                    request.attempt_count,
                    request.status,
                    request.worker_id,
                    request.claimed_at or None,
                    request.lease_id,
                    request.lease_epoch,
                    request.process_incarnation_id,
                    request.lease_expires_at or None,
                    request.heartbeat_at or None,
                    request.finished_at or None,
                    request.owner_receipt_id,
                    Jsonb(request.owner_result),
                    request.created_at,
                    request.schema_version,
                ),
            )
        return request

    def _claim_locked(
        self,
        connection: Any,
        row: Any,
        *,
        worker_id: str,
        process_incarnation_id: str,
        lease_now: Any,
        lease_expires_at: Any,
    ) -> ActionCommandWorkRequest:
        current = self._from_row(row)
        next_epoch = current.lease_epoch + 1
        lease_id = stable_id(
            "action_command_work_lease",
            {
                "tenant_id": current.tenant_id,
                "work_id": current.work_id,
                "worker_id": worker_id,
                "process_incarnation_id": process_incarnation_id,
                "lease_epoch": next_epoch,
                "claimed_at": _iso(lease_now),
            },
            n=24,
        )
        updated = connection.execute(
            """
            UPDATE action_command_work_requests_v1
               SET status = 'claimed', worker_id = %s, claimed_at = %s,
                   lease_id = %s, lease_epoch = %s,
                   process_incarnation_id = %s, lease_expires_at = %s,
                   heartbeat_at = %s
             WHERE work_id = %s
             RETURNING *
            """,
            (
                worker_id,
                lease_now,
                lease_id,
                next_epoch,
                process_incarnation_id,
                lease_expires_at,
                lease_now,
                current.work_id,
            ),
        ).fetchone()
        return self._from_row(updated)

    def claim(
        self,
        work_id: str,
        *,
        owner_service: str,
        worker_id: str,
        process_incarnation_id: str = "",
        lease_ttl_seconds: int = 60,
        now: str = "",
    ) -> ActionCommandWorkRequest:
        normalized_worker = str(worker_id or "").strip()
        if not normalized_worker:
            raise ValueError("worker_id is required")
        normalized_process = (
            str(process_incarnation_id or "").strip() or normalized_worker
        )
        with self.state_store._transaction() as connection:
            lease_now, lease_expires = self._time_window(
                connection, now=now, ttl_seconds=lease_ttl_seconds
            )
            row = connection.execute(
                """
                SELECT * FROM action_command_work_requests_v1
                 WHERE work_id = %s FOR UPDATE
                """,
                (str(work_id or "").strip(),),
            ).fetchone()
            if row is None:
                raise ValueError(f"unknown work_id: {work_id}")
            current = self._from_row(row)
            if current.owner_service != str(owner_service or "").strip():
                raise ValueError("work owner mismatch")
            if current.status not in {"queued", "claimed"}:
                return current
            if current.status == "claimed" and row["lease_expires_at"] > lease_now:
                if (
                    current.worker_id == normalized_worker
                    and current.process_incarnation_id == normalized_process
                ):
                    return current
                raise ValueError("active work lease")
            return self._claim_locked(
                connection,
                row,
                worker_id=normalized_worker,
                process_incarnation_id=normalized_process,
                lease_now=lease_now,
                lease_expires_at=lease_expires,
            )

    def claim_next_due(
        self,
        *,
        owner_service: str,
        worker_id: str,
        process_incarnation_id: str = "",
        lease_ttl_seconds: int = 60,
        now: str = "",
    ) -> ActionCommandWorkRequest | None:
        owner = str(owner_service or "").strip()
        worker = str(worker_id or "").strip()
        if not owner:
            raise ValueError("owner_service is required")
        if not worker:
            raise ValueError("worker_id is required")
        process = str(process_incarnation_id or "").strip() or worker
        with self.state_store._transaction() as connection:
            lease_now, lease_expires = self._time_window(
                connection, now=now, ttl_seconds=lease_ttl_seconds
            )
            row = connection.execute(
                """
                SELECT * FROM action_command_work_requests_v1
                 WHERE owner_service = %s
                   AND (
                     (status = 'queued' AND not_before <= %s)
                     OR
                     (status = 'claimed' AND lease_expires_at <= %s)
                   )
                 ORDER BY deadline_at NULLS LAST, not_before, created_at, work_id
                 FOR UPDATE SKIP LOCKED
                 LIMIT 1
                """,
                (owner, lease_now, lease_now),
            ).fetchone()
            if row is None:
                return None
            return self._claim_locked(
                connection,
                row,
                worker_id=worker,
                process_incarnation_id=process,
                lease_now=lease_now,
                lease_expires_at=lease_expires,
            )

    def heartbeat(
        self,
        work_id: str,
        *,
        expected_lease_id: str,
        expected_lease_epoch: int,
        lease_ttl_seconds: int = 60,
        now: str = "",
    ) -> ActionCommandWorkRequest:
        with self.state_store._transaction() as connection:
            heartbeat_at, expires_at = self._time_window(
                connection, now=now, ttl_seconds=lease_ttl_seconds
            )
            row = connection.execute(
                """
                SELECT * FROM action_command_work_requests_v1
                 WHERE work_id = %s FOR UPDATE
                """,
                (str(work_id or "").strip(),),
            ).fetchone()
            if row is None:
                raise ValueError(f"unknown work_id: {work_id}")
            current = self._from_row(row)
            self._validate_lease(
                current,
                expected_lease_id=expected_lease_id,
                expected_lease_epoch=expected_lease_epoch,
            )
            updated = connection.execute(
                """
                UPDATE action_command_work_requests_v1
                   SET heartbeat_at = %s, lease_expires_at = %s
                 WHERE work_id = %s AND lease_id = %s AND lease_epoch = %s
                 RETURNING *
                """,
                (
                    heartbeat_at,
                    expires_at,
                    current.work_id,
                    current.lease_id,
                    current.lease_epoch,
                ),
            ).fetchone()
            if updated is None:
                raise ValueError("stale work lease")
            return self._from_row(updated)

    def reschedule(
        self,
        work_id: str,
        *,
        next_due_at: str,
        owner_result: dict[str, Any],
        expected_lease_id: str,
        expected_lease_epoch: int,
    ) -> ActionCommandWorkRequest:
        from psycopg.types.json import Jsonb

        with self.state_store._transaction() as connection:
            row = connection.execute(
                """
                SELECT * FROM action_command_work_requests_v1
                 WHERE work_id = %s FOR UPDATE
                """,
                (str(work_id or "").strip(),),
            ).fetchone()
            if row is None:
                raise ValueError(f"unknown work_id: {work_id}")
            current = self._from_row(row)
            self._validate_lease(
                current,
                expected_lease_id=expected_lease_id,
                expected_lease_epoch=expected_lease_epoch,
            )
            updated = connection.execute(
                """
                UPDATE action_command_work_requests_v1
                   SET status = 'queued', worker_id = '', claimed_at = NULL,
                       lease_id = '', process_incarnation_id = '',
                       lease_expires_at = NULL, heartbeat_at = NULL,
                       not_before = %s, attempt_count = attempt_count + 1,
                       owner_result_json = %s
                 WHERE work_id = %s AND lease_id = %s AND lease_epoch = %s
                 RETURNING *
                """,
                (
                    next_due_at,
                    Jsonb(dict(owner_result or {})),
                    current.work_id,
                    current.lease_id,
                    current.lease_epoch,
                ),
            ).fetchone()
            if updated is None:
                raise ValueError("stale work lease")
            return self._from_row(updated)

    def _finish(
        self,
        work_id: str,
        *,
        status: str,
        owner_result: dict[str, Any],
        owner_receipt_id: str,
        expected_lease_id: str,
        expected_lease_epoch: int,
    ) -> ActionCommandWorkRequest:
        from psycopg.types.json import Jsonb

        with self.state_store._transaction() as connection:
            row = connection.execute(
                """
                SELECT * FROM action_command_work_requests_v1
                 WHERE work_id = %s FOR UPDATE
                """,
                (str(work_id or "").strip(),),
            ).fetchone()
            if row is None:
                raise ValueError(f"unknown work_id: {work_id}")
            current = self._from_row(row)
            if expected_lease_id or int(expected_lease_epoch):
                self._validate_lease(
                    current,
                    expected_lease_id=expected_lease_id,
                    expected_lease_epoch=expected_lease_epoch,
                )
            receipt_id = str(owner_receipt_id or "").strip() or stable_id(
                "action_command_work_owner_receipt",
                {
                    "tenant_id": current.tenant_id,
                    "work_id": current.work_id,
                    "status": status,
                },
                n=24,
            )
            updated = connection.execute(
                """
                UPDATE action_command_work_requests_v1
                   SET status = %s, finished_at = clock_timestamp(),
                       owner_receipt_id = %s, owner_result_json = %s
                 WHERE work_id = %s
                 RETURNING *
                """,
                (
                    status,
                    receipt_id,
                    Jsonb(dict(owner_result or {})),
                    current.work_id,
                ),
            ).fetchone()
            return self._from_row(updated)

    def complete(
        self,
        work_id: str,
        *,
        owner_result: dict[str, Any],
        owner_receipt_id: str = "",
        expected_lease_id: str = "",
        expected_lease_epoch: int = 0,
    ) -> ActionCommandWorkRequest:
        return self._finish(
            work_id,
            status="owner_invoked",
            owner_result=owner_result,
            owner_receipt_id=owner_receipt_id,
            expected_lease_id=expected_lease_id,
            expected_lease_epoch=expected_lease_epoch,
        )

    def fail(
        self,
        work_id: str,
        *,
        owner_result: dict[str, Any],
        owner_receipt_id: str = "",
        expected_lease_id: str = "",
        expected_lease_epoch: int = 0,
    ) -> ActionCommandWorkRequest:
        return self._finish(
            work_id,
            status="owner_failed",
            owner_result=owner_result,
            owner_receipt_id=owner_receipt_id,
            expected_lease_id=expected_lease_id,
            expected_lease_epoch=expected_lease_epoch,
        )

    def get_by_command(
        self, tenant_id: str, command_id: str
    ) -> ActionCommandWorkRequest | None:
        with self.state_store._transaction() as connection:
            row = connection.execute(
                """
                SELECT * FROM action_command_work_requests_v1
                 WHERE tenant_id = %s AND command_id = %s
                """,
                (str(tenant_id or "").strip(), str(command_id or "").strip()),
            ).fetchone()
        return self._from_row(row) if row else None

    def list_for_action(
        self, tenant_id: str, action_id: str
    ) -> tuple[ActionCommandWorkRequest, ...]:
        with self.state_store._transaction() as connection:
            rows = connection.execute(
                """
                SELECT * FROM action_command_work_requests_v1
                 WHERE tenant_id = %s AND action_id = %s
                 ORDER BY created_at, work_id
                """,
                (str(tenant_id or "").strip(), str(action_id or "").strip()),
            ).fetchall()
        return tuple(self._from_row(row) for row in rows)


__all__ = ["PostgreSQLActionCommandWorkQueue"]
