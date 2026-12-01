"""Durable work requests owned by readback and compensation kernels."""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from yuvin.kernel.action_command_contracts import ActionCommandRequest
from yuvin.kernel.action_read_models import canonical_payload_hash
from yuvin.kernel.action_transition_service import StoredActionRecord
from yuvin.kernel.stable_identity import stable_id


ACTION_COMMAND_WORK_SCHEMA_VERSION = "yuvin.action_command_work.v1"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_iso(value: str) -> datetime:
    text = str(value or "").strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _lease_times(*, now: str = "", ttl_seconds: int = 60) -> tuple[str, str]:
    current = _parse_iso(now) if now else datetime.now(timezone.utc)
    if int(ttl_seconds) <= 0:
        raise ValueError("lease_ttl_seconds must be positive")
    return (
        current.isoformat().replace("+00:00", "Z"),
        (current + timedelta(seconds=int(ttl_seconds))).isoformat().replace("+00:00", "Z"),
    )


@dataclass(frozen=True)
class ActionCommandWorkRequest:
    tenant_id: str
    action_id: str
    command_id: str
    work_type: str
    owner_service: str
    state_version: int
    actor_principal_id: str
    payload: dict[str, Any] = field(default_factory=dict)
    not_before: str = ""
    deadline_at: str = ""
    attempt_count: int = 0
    work_id: str = ""
    status: str = "queued"
    worker_id: str = ""
    claimed_at: str = ""
    lease_id: str = ""
    lease_epoch: int = 0
    process_incarnation_id: str = ""
    lease_expires_at: str = ""
    heartbeat_at: str = ""
    finished_at: str = ""
    owner_receipt_id: str = ""
    owner_result: dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=_now_iso)
    schema_version: str = ACTION_COMMAND_WORK_SCHEMA_VERSION

    def __post_init__(self) -> None:
        for field_name in ("tenant_id", "action_id", "command_id", "work_type", "owner_service", "actor_principal_id"):
            value = str(getattr(self, field_name) or "").strip()
            if not value:
                raise ValueError(f"{field_name} is required")
            object.__setattr__(self, field_name, value)
        if int(self.state_version) < 1:
            raise ValueError("state_version must be positive")
        object.__setattr__(self, "state_version", int(self.state_version))
        object.__setattr__(self, "payload", dict(self.payload or {}))
        object.__setattr__(self, "owner_result", dict(self.owner_result or {}))
        object.__setattr__(self, "status", str(self.status or "").strip() or "queued")
        object.__setattr__(self, "created_at", str(self.created_at or "").strip() or _now_iso())
        object.__setattr__(
            self,
            "not_before",
            str(self.not_before or "").strip() or self.created_at,
        )
        object.__setattr__(self, "deadline_at", str(self.deadline_at or "").strip())
        _parse_iso(self.not_before)
        if self.deadline_at:
            if _parse_iso(self.deadline_at) < _parse_iso(self.not_before):
                raise ValueError("deadline_at cannot precede not_before")
        if int(self.attempt_count) < 0:
            raise ValueError("attempt_count cannot be negative")
        object.__setattr__(self, "attempt_count", int(self.attempt_count))
        for field_name in (
            "worker_id",
            "claimed_at",
            "lease_id",
            "process_incarnation_id",
            "lease_expires_at",
            "heartbeat_at",
            "finished_at",
            "owner_receipt_id",
        ):
            object.__setattr__(self, field_name, str(getattr(self, field_name) or "").strip())
        if int(self.lease_epoch) < 0:
            raise ValueError("lease_epoch cannot be negative")
        object.__setattr__(self, "lease_epoch", int(self.lease_epoch))
        if not self.work_id:
            object.__setattr__(
                self,
                "work_id",
                stable_id(
                    "action_command_work",
                    {
                        "tenant_id": self.tenant_id,
                        "action_id": self.action_id,
                        "command_id": self.command_id,
                        "work_type": self.work_type,
                    },
                    n=24,
                ),
            )

    @property
    def payload_hash(self) -> str:
        return canonical_payload_hash(self.payload)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "tenant_id": self.tenant_id,
            "action_id": self.action_id,
            "command_id": self.command_id,
            "work_id": self.work_id,
            "work_type": self.work_type,
            "owner_service": self.owner_service,
            "state_version": self.state_version,
            "actor_principal_id": self.actor_principal_id,
            "payload": dict(self.payload),
            "payload_hash": self.payload_hash,
            "not_before": self.not_before,
            "deadline_at": self.deadline_at,
            "attempt_count": self.attempt_count,
            "status": self.status,
            "worker_id": self.worker_id,
            "claimed_at": self.claimed_at,
            "lease_id": self.lease_id,
            "lease_epoch": self.lease_epoch,
            "process_incarnation_id": self.process_incarnation_id,
            "lease_expires_at": self.lease_expires_at,
            "heartbeat_at": self.heartbeat_at,
            "finished_at": self.finished_at,
            "owner_receipt_id": self.owner_receipt_id,
            "owner_result": dict(self.owner_result),
            "created_at": self.created_at,
        }


def _replace_work(request: ActionCommandWorkRequest, **updates: Any) -> ActionCommandWorkRequest:
    payload = request.to_dict()
    payload.pop("payload_hash", None)
    payload.update(updates)
    return ActionCommandWorkRequest(
        tenant_id=payload["tenant_id"],
        action_id=payload["action_id"],
        command_id=payload["command_id"],
        work_type=payload["work_type"],
        owner_service=payload["owner_service"],
        state_version=payload["state_version"],
        actor_principal_id=payload["actor_principal_id"],
        payload=payload["payload"],
        not_before=payload["not_before"],
        deadline_at=payload["deadline_at"],
        attempt_count=payload["attempt_count"],
        work_id=payload["work_id"],
        status=payload["status"],
        worker_id=payload["worker_id"],
        claimed_at=payload["claimed_at"],
        lease_id=payload["lease_id"],
        lease_epoch=payload["lease_epoch"],
        process_incarnation_id=payload["process_incarnation_id"],
        lease_expires_at=payload["lease_expires_at"],
        heartbeat_at=payload["heartbeat_at"],
        finished_at=payload["finished_at"],
        owner_receipt_id=payload["owner_receipt_id"],
        owner_result=payload["owner_result"],
        created_at=payload["created_at"],
        schema_version=payload["schema_version"],
    )


class InMemoryActionCommandWorkQueue:
    def __init__(self) -> None:
        self._requests: dict[tuple[str, str], ActionCommandWorkRequest] = {}

    def enqueue(self, request: ActionCommandWorkRequest) -> ActionCommandWorkRequest:
        key = (request.tenant_id, request.command_id)
        existing = self._requests.get(key)
        if existing is not None:
            if existing.payload_hash != request.payload_hash or existing.work_type != request.work_type:
                raise ValueError(f"conflicting command work reuse: {request.command_id}")
            return existing
        self._requests[key] = request
        return request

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
        request = self._request_by_work_id(work_id)
        if request is None:
            raise ValueError(f"unknown work_id: {work_id}")
        if request.owner_service != str(owner_service or "").strip():
            raise ValueError("work owner mismatch")
        normalized_worker = str(worker_id or "").strip()
        if not normalized_worker:
            raise ValueError("worker_id is required")
        normalized_process = str(process_incarnation_id or "").strip() or normalized_worker
        if request.status not in {"queued", "claimed"}:
            return request
        lease_now, lease_expires_at = _lease_times(now=now, ttl_seconds=lease_ttl_seconds)
        if request.status == "claimed":
            same_owner = (
                request.worker_id == normalized_worker
                and request.process_incarnation_id == normalized_process
            )
            if same_owner and _parse_iso(request.lease_expires_at) > _parse_iso(lease_now):
                return request
            if request.lease_expires_at and _parse_iso(request.lease_expires_at) > _parse_iso(lease_now):
                raise ValueError("active work lease")
        next_epoch = request.lease_epoch + 1
        lease_id = stable_id(
            "action_command_work_lease",
            {
                "tenant_id": request.tenant_id,
                "work_id": request.work_id,
                "worker_id": normalized_worker,
                "process_incarnation_id": normalized_process,
                "lease_epoch": next_epoch,
                "claimed_at": lease_now,
            },
            n=24,
        )
        replacement = _replace_work(
            request,
            status="claimed",
            worker_id=normalized_worker,
            claimed_at=lease_now,
            lease_id=lease_id,
            lease_epoch=next_epoch,
            process_incarnation_id=normalized_process,
            lease_expires_at=lease_expires_at,
            heartbeat_at=lease_now,
        )
        self._requests[(replacement.tenant_id, replacement.command_id)] = replacement
        return replacement

    def heartbeat(
        self,
        work_id: str,
        *,
        expected_lease_id: str,
        expected_lease_epoch: int,
        lease_ttl_seconds: int = 60,
        now: str = "",
    ) -> ActionCommandWorkRequest:
        request = self._request_by_work_id(work_id)
        if request is None:
            raise ValueError(f"unknown work_id: {work_id}")
        self._validate_current_lease(
            request,
            expected_lease_id=expected_lease_id,
            expected_lease_epoch=expected_lease_epoch,
        )
        heartbeat_at, lease_expires_at = _lease_times(now=now, ttl_seconds=lease_ttl_seconds)
        replacement = _replace_work(
            request,
            heartbeat_at=heartbeat_at,
            lease_expires_at=lease_expires_at,
        )
        self._requests[(replacement.tenant_id, replacement.command_id)] = replacement
        return replacement

    def claim_next_due(
        self,
        *,
        owner_service: str,
        worker_id: str,
        process_incarnation_id: str = "",
        lease_ttl_seconds: int = 60,
        now: str = "",
    ) -> ActionCommandWorkRequest | None:
        now_iso, _ = _lease_times(now=now, ttl_seconds=lease_ttl_seconds)
        candidates = sorted(
            (
                request
                for request in self._requests.values()
                if request.owner_service == str(owner_service or "").strip()
                and (
                    (
                        request.status == "queued"
                        and _parse_iso(request.not_before) <= _parse_iso(now_iso)
                    )
                    or (
                        request.status == "claimed"
                        and request.lease_expires_at
                        and _parse_iso(request.lease_expires_at) <= _parse_iso(now_iso)
                    )
                )
            ),
            key=lambda item: (
                item.deadline_at or "9999-12-31T23:59:59Z",
                item.not_before,
                item.created_at,
                item.work_id,
            ),
        )
        if not candidates:
            return None
        return self.claim(
            candidates[0].work_id,
            owner_service=owner_service,
            worker_id=worker_id,
            process_incarnation_id=process_incarnation_id,
            lease_ttl_seconds=lease_ttl_seconds,
            now=now_iso,
        )

    def reschedule(
        self,
        work_id: str,
        *,
        next_due_at: str,
        owner_result: dict[str, Any],
        expected_lease_id: str,
        expected_lease_epoch: int,
    ) -> ActionCommandWorkRequest:
        request = self._request_by_work_id(work_id)
        if request is None:
            raise ValueError(f"unknown work_id: {work_id}")
        self._validate_current_lease(
            request,
            expected_lease_id=expected_lease_id,
            expected_lease_epoch=expected_lease_epoch,
        )
        normalized_due = str(next_due_at or "").strip()
        _parse_iso(normalized_due)
        replacement = _replace_work(
            request,
            status="queued",
            worker_id="",
            claimed_at="",
            lease_id="",
            process_incarnation_id="",
            lease_expires_at="",
            heartbeat_at="",
            not_before=normalized_due,
            attempt_count=request.attempt_count + 1,
            owner_result=dict(owner_result or {}),
        )
        self._requests[(replacement.tenant_id, replacement.command_id)] = replacement
        return replacement

    def complete(
        self,
        work_id: str,
        *,
        owner_result: dict[str, Any],
        owner_receipt_id: str = "",
        expected_lease_id: str = "",
        expected_lease_epoch: int = 0,
    ) -> ActionCommandWorkRequest:
        request = self._request_by_work_id(work_id)
        if request is None:
            raise ValueError(f"unknown work_id: {work_id}")
        self._validate_expected_lease_when_supplied(
            request,
            expected_lease_id=expected_lease_id,
            expected_lease_epoch=expected_lease_epoch,
        )
        receipt_id = str(owner_receipt_id or "").strip() or stable_id(
            "action_command_work_owner_receipt",
            {"tenant_id": request.tenant_id, "work_id": request.work_id, "status": "owner_invoked"},
            n=24,
        )
        replacement = _replace_work(
            request,
            status="owner_invoked",
            finished_at=request.finished_at or _now_iso(),
            owner_receipt_id=receipt_id,
            owner_result=dict(owner_result or {}),
        )
        self._requests[(replacement.tenant_id, replacement.command_id)] = replacement
        return replacement

    def fail(
        self,
        work_id: str,
        *,
        owner_result: dict[str, Any],
        owner_receipt_id: str = "",
        expected_lease_id: str = "",
        expected_lease_epoch: int = 0,
    ) -> ActionCommandWorkRequest:
        request = self._request_by_work_id(work_id)
        if request is None:
            raise ValueError(f"unknown work_id: {work_id}")
        self._validate_expected_lease_when_supplied(
            request,
            expected_lease_id=expected_lease_id,
            expected_lease_epoch=expected_lease_epoch,
        )
        receipt_id = str(owner_receipt_id or "").strip() or stable_id(
            "action_command_work_owner_receipt",
            {"tenant_id": request.tenant_id, "work_id": request.work_id, "status": "owner_failed"},
            n=24,
        )
        replacement = _replace_work(
            request,
            status="owner_failed",
            finished_at=request.finished_at or _now_iso(),
            owner_receipt_id=receipt_id,
            owner_result=dict(owner_result or {}),
        )
        self._requests[(replacement.tenant_id, replacement.command_id)] = replacement
        return replacement

    def get_by_command(self, tenant_id: str, command_id: str) -> ActionCommandWorkRequest | None:
        return self._requests.get((str(tenant_id or "").strip(), str(command_id or "").strip()))

    def list_for_action(self, tenant_id: str, action_id: str) -> tuple[ActionCommandWorkRequest, ...]:
        normalized_tenant = str(tenant_id or "").strip()
        normalized_action = str(action_id or "").strip()
        return tuple(
            request
            for request in self._requests.values()
            if request.tenant_id == normalized_tenant and request.action_id == normalized_action
        )

    def _request_by_work_id(self, work_id: str) -> ActionCommandWorkRequest | None:
        normalized = str(work_id or "").strip()
        for request in self._requests.values():
            if request.work_id == normalized:
                return request
        return None

    @staticmethod
    def _validate_current_lease(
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

    @classmethod
    def _validate_expected_lease_when_supplied(
        cls,
        request: ActionCommandWorkRequest,
        *,
        expected_lease_id: str,
        expected_lease_epoch: int,
    ) -> None:
        if str(expected_lease_id or "").strip() or int(expected_lease_epoch):
            cls._validate_current_lease(
                request,
                expected_lease_id=expected_lease_id,
                expected_lease_epoch=expected_lease_epoch,
            )


class SQLiteActionCommandWorkQueue:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self):
        connection = sqlite3.connect(self.path, timeout=30.0)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 5000")
        try:
            connection.execute("PRAGMA journal_mode = WAL")
        except sqlite3.OperationalError as exc:
            if "locked" not in str(exc).lower():
                raise
        try:
            yield connection
        except Exception:
            connection.rollback()
            raise
        else:
            connection.commit()
        finally:
            connection.close()

    def _init_schema(self) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS action_command_work_requests_v1 (
                    tenant_id TEXT NOT NULL,
                    command_id TEXT NOT NULL,
                    work_id TEXT NOT NULL UNIQUE,
                    action_id TEXT NOT NULL,
                    work_type TEXT NOT NULL,
                    owner_service TEXT NOT NULL,
                    state_version INTEGER NOT NULL,
                    actor_principal_id TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    not_before TEXT NOT NULL DEFAULT '',
                    deadline_at TEXT NOT NULL DEFAULT '',
                    attempt_count INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL,
                    worker_id TEXT NOT NULL DEFAULT '',
                    claimed_at TEXT NOT NULL DEFAULT '',
                    lease_id TEXT NOT NULL DEFAULT '',
                    lease_epoch INTEGER NOT NULL DEFAULT 0,
                    process_incarnation_id TEXT NOT NULL DEFAULT '',
                    lease_expires_at TEXT NOT NULL DEFAULT '',
                    heartbeat_at TEXT NOT NULL DEFAULT '',
                    finished_at TEXT NOT NULL DEFAULT '',
                    owner_receipt_id TEXT NOT NULL DEFAULT '',
                    owner_result_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    schema_version TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, command_id)
                )
                """
            )
            columns = {
                row["name"]
                for row in connection.execute("PRAGMA table_info(action_command_work_requests_v1)").fetchall()
            }
            for name, definition in {
                "not_before": "TEXT NOT NULL DEFAULT ''",
                "deadline_at": "TEXT NOT NULL DEFAULT ''",
                "attempt_count": "INTEGER NOT NULL DEFAULT 0",
                "worker_id": "TEXT NOT NULL DEFAULT ''",
                "claimed_at": "TEXT NOT NULL DEFAULT ''",
                "lease_id": "TEXT NOT NULL DEFAULT ''",
                "lease_epoch": "INTEGER NOT NULL DEFAULT 0",
                "process_incarnation_id": "TEXT NOT NULL DEFAULT ''",
                "lease_expires_at": "TEXT NOT NULL DEFAULT ''",
                "heartbeat_at": "TEXT NOT NULL DEFAULT ''",
                "finished_at": "TEXT NOT NULL DEFAULT ''",
                "owner_receipt_id": "TEXT NOT NULL DEFAULT ''",
                "owner_result_json": "TEXT NOT NULL DEFAULT '{}'",
            }.items():
                if name not in columns:
                    connection.execute(f"ALTER TABLE action_command_work_requests_v1 ADD COLUMN {name} {definition}")

    def enqueue(self, request: ActionCommandWorkRequest) -> ActionCommandWorkRequest:
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """
                SELECT * FROM action_command_work_requests_v1
                 WHERE tenant_id = ? AND command_id = ?
                """,
                (request.tenant_id, request.command_id),
            ).fetchone()
            if row is not None:
                existing = self._request_from_row(row)
                if existing.payload_hash != request.payload_hash or existing.work_type != request.work_type:
                    raise ValueError(f"conflicting command work reuse: {request.command_id}")
                return existing
            connection.execute(
                """
                INSERT INTO action_command_work_requests_v1 (
                    tenant_id, command_id, work_id, action_id, work_type,
                    owner_service, state_version, actor_principal_id,
                    payload_hash, payload_json, not_before, deadline_at,
                    attempt_count, status, worker_id, claimed_at,
                    lease_id, lease_epoch, process_incarnation_id,
                    lease_expires_at, heartbeat_at, finished_at,
                    owner_receipt_id, owner_result_json, created_at,
                    schema_version
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    json.dumps(request.payload, ensure_ascii=True, sort_keys=True, separators=(",", ":")),
                    request.not_before,
                    request.deadline_at,
                    request.attempt_count,
                    request.status,
                    request.worker_id,
                    request.claimed_at,
                    request.lease_id,
                    request.lease_epoch,
                    request.process_incarnation_id,
                    request.lease_expires_at,
                    request.heartbeat_at,
                    request.finished_at,
                    request.owner_receipt_id,
                    json.dumps(request.owner_result, ensure_ascii=True, sort_keys=True, separators=(",", ":")),
                    request.created_at,
                    request.schema_version,
                ),
            )
        return request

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
        normalized_work = str(work_id or "").strip()
        normalized_owner = str(owner_service or "").strip()
        normalized_worker = str(worker_id or "").strip()
        if not normalized_worker:
            raise ValueError("worker_id is required")
        normalized_process = str(process_incarnation_id or "").strip() or normalized_worker
        lease_now, lease_expires_at = _lease_times(now=now, ttl_seconds=lease_ttl_seconds)
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM action_command_work_requests_v1 WHERE work_id = ?",
                (normalized_work,),
            ).fetchone()
            if row is None:
                raise ValueError(f"unknown work_id: {normalized_work}")
            current = self._request_from_row(row)
            if current.owner_service != normalized_owner:
                raise ValueError("work owner mismatch")
            if current.status not in {"queued", "claimed"}:
                return current
            if current.status == "claimed":
                same_owner = (
                    current.worker_id == normalized_worker
                    and current.process_incarnation_id == normalized_process
                )
                if same_owner and _parse_iso(current.lease_expires_at) > _parse_iso(lease_now):
                    return current
                if current.lease_expires_at and _parse_iso(current.lease_expires_at) > _parse_iso(lease_now):
                    raise ValueError("active work lease")
            next_epoch = current.lease_epoch + 1
            lease_id = stable_id(
                "action_command_work_lease",
                {
                    "tenant_id": current.tenant_id,
                    "work_id": current.work_id,
                    "worker_id": normalized_worker,
                    "process_incarnation_id": normalized_process,
                    "lease_epoch": next_epoch,
                    "claimed_at": lease_now,
                },
                n=24,
            )
            connection.execute(
                """
                UPDATE action_command_work_requests_v1
                   SET status = 'claimed', worker_id = ?, claimed_at = ?,
                       lease_id = ?, lease_epoch = ?, process_incarnation_id = ?,
                       lease_expires_at = ?, heartbeat_at = ?
                 WHERE work_id = ?
                """,
                (
                    normalized_worker,
                    lease_now,
                    lease_id,
                    next_epoch,
                    normalized_process,
                    lease_expires_at,
                    lease_now,
                    normalized_work,
                ),
            )
            row = connection.execute(
                "SELECT * FROM action_command_work_requests_v1 WHERE work_id = ?",
                (normalized_work,),
            ).fetchone()
        return self._request_from_row(row)

    def heartbeat(
        self,
        work_id: str,
        *,
        expected_lease_id: str,
        expected_lease_epoch: int,
        lease_ttl_seconds: int = 60,
        now: str = "",
    ) -> ActionCommandWorkRequest:
        normalized_work = str(work_id or "").strip()
        heartbeat_at, lease_expires_at = _lease_times(now=now, ttl_seconds=lease_ttl_seconds)
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM action_command_work_requests_v1 WHERE work_id = ?",
                (normalized_work,),
            ).fetchone()
            if row is None:
                raise ValueError(f"unknown work_id: {normalized_work}")
            current = self._request_from_row(row)
            self._validate_current_lease(
                current,
                expected_lease_id=expected_lease_id,
                expected_lease_epoch=expected_lease_epoch,
            )
            connection.execute(
                """
                UPDATE action_command_work_requests_v1
                   SET heartbeat_at = ?, lease_expires_at = ?
                 WHERE work_id = ? AND lease_id = ? AND lease_epoch = ?
                """,
                (
                    heartbeat_at,
                    lease_expires_at,
                    normalized_work,
                    current.lease_id,
                    current.lease_epoch,
                ),
            )
            row = connection.execute(
                "SELECT * FROM action_command_work_requests_v1 WHERE work_id = ?",
                (normalized_work,),
            ).fetchone()
        return self._request_from_row(row)

    def claim_next_due(
        self,
        *,
        owner_service: str,
        worker_id: str,
        process_incarnation_id: str = "",
        lease_ttl_seconds: int = 60,
        now: str = "",
    ) -> ActionCommandWorkRequest | None:
        normalized_owner = str(owner_service or "").strip()
        normalized_worker = str(worker_id or "").strip()
        if not normalized_owner:
            raise ValueError("owner_service is required")
        if not normalized_worker:
            raise ValueError("worker_id is required")
        normalized_process = str(process_incarnation_id or "").strip() or normalized_worker
        lease_now, lease_expires_at = _lease_times(
            now=now,
            ttl_seconds=lease_ttl_seconds,
        )
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """
                SELECT * FROM action_command_work_requests_v1
                 WHERE owner_service = ?
                   AND (
                       (
                           status = 'queued'
                           AND (not_before = '' OR julianday(not_before) <= julianday(?))
                       )
                       OR (
                           status = 'claimed'
                           AND lease_expires_at != ''
                           AND julianday(lease_expires_at) <= julianday(?)
                       )
                   )
                 ORDER BY
                       CASE WHEN deadline_at = '' THEN 1 ELSE 0 END,
                       julianday(deadline_at),
                       julianday(not_before),
                       julianday(created_at),
                       work_id
                 LIMIT 1
                """,
                (normalized_owner, lease_now, lease_now),
            ).fetchone()
            if row is None:
                return None
            current = self._request_from_row(row)
            next_epoch = current.lease_epoch + 1
            lease_id = stable_id(
                "action_command_work_lease",
                {
                    "tenant_id": current.tenant_id,
                    "work_id": current.work_id,
                    "worker_id": normalized_worker,
                    "process_incarnation_id": normalized_process,
                    "lease_epoch": next_epoch,
                    "claimed_at": lease_now,
                },
                n=24,
            )
            connection.execute(
                """
                UPDATE action_command_work_requests_v1
                   SET status = 'claimed', worker_id = ?, claimed_at = ?,
                       lease_id = ?, lease_epoch = ?, process_incarnation_id = ?,
                       lease_expires_at = ?, heartbeat_at = ?
                 WHERE work_id = ?
                """,
                (
                    normalized_worker,
                    lease_now,
                    lease_id,
                    next_epoch,
                    normalized_process,
                    lease_expires_at,
                    lease_now,
                    current.work_id,
                ),
            )
            updated = connection.execute(
                "SELECT * FROM action_command_work_requests_v1 WHERE work_id = ?",
                (current.work_id,),
            ).fetchone()
        return self._request_from_row(updated)

    def reschedule(
        self,
        work_id: str,
        *,
        next_due_at: str,
        owner_result: dict[str, Any],
        expected_lease_id: str,
        expected_lease_epoch: int,
    ) -> ActionCommandWorkRequest:
        normalized_work = str(work_id or "").strip()
        normalized_due = str(next_due_at or "").strip()
        _parse_iso(normalized_due)
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM action_command_work_requests_v1 WHERE work_id = ?",
                (normalized_work,),
            ).fetchone()
            if row is None:
                raise ValueError(f"unknown work_id: {normalized_work}")
            current = self._request_from_row(row)
            self._validate_current_lease(
                current,
                expected_lease_id=expected_lease_id,
                expected_lease_epoch=expected_lease_epoch,
            )
            connection.execute(
                """
                UPDATE action_command_work_requests_v1
                   SET status = 'queued', worker_id = '', claimed_at = '',
                       lease_id = '', process_incarnation_id = '',
                       lease_expires_at = '', heartbeat_at = '',
                       not_before = ?, attempt_count = attempt_count + 1,
                       owner_result_json = ?
                 WHERE work_id = ? AND lease_id = ? AND lease_epoch = ?
                """,
                (
                    normalized_due,
                    json.dumps(
                        dict(owner_result or {}),
                        ensure_ascii=True,
                        sort_keys=True,
                        separators=(",", ":"),
                    ),
                    normalized_work,
                    current.lease_id,
                    current.lease_epoch,
                ),
            )
            updated = connection.execute(
                "SELECT * FROM action_command_work_requests_v1 WHERE work_id = ?",
                (normalized_work,),
            ).fetchone()
        return self._request_from_row(updated)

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
        normalized_work = str(work_id or "").strip()
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                "SELECT * FROM action_command_work_requests_v1 WHERE work_id = ?",
                (normalized_work,),
            ).fetchone()
            if row is None:
                raise ValueError(f"unknown work_id: {normalized_work}")
            current = self._request_from_row(row)
            self._validate_expected_lease_when_supplied(
                current,
                expected_lease_id=expected_lease_id,
                expected_lease_epoch=expected_lease_epoch,
            )
            receipt_id = str(owner_receipt_id or "").strip() or stable_id(
                "action_command_work_owner_receipt",
                {"tenant_id": current.tenant_id, "work_id": current.work_id, "status": status},
                n=24,
            )
            finished_at = current.finished_at or _now_iso()
            connection.execute(
                """
                UPDATE action_command_work_requests_v1
                   SET status = ?, finished_at = ?, owner_receipt_id = ?, owner_result_json = ?
                 WHERE work_id = ?
                """,
                (
                    status,
                    finished_at,
                    receipt_id,
                    json.dumps(dict(owner_result or {}), ensure_ascii=True, sort_keys=True, separators=(",", ":")),
                    normalized_work,
                ),
            )
            row = connection.execute(
                "SELECT * FROM action_command_work_requests_v1 WHERE work_id = ?",
                (normalized_work,),
            ).fetchone()
        return self._request_from_row(row)

    def get_by_command(self, tenant_id: str, command_id: str) -> ActionCommandWorkRequest | None:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT * FROM action_command_work_requests_v1
                 WHERE tenant_id = ? AND command_id = ?
                """,
                (str(tenant_id or "").strip(), str(command_id or "").strip()),
            ).fetchone()
        return self._request_from_row(row) if row is not None else None

    def list_for_action(self, tenant_id: str, action_id: str) -> tuple[ActionCommandWorkRequest, ...]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT * FROM action_command_work_requests_v1
                 WHERE tenant_id = ? AND action_id = ?
                 ORDER BY created_at, work_id
                """,
                (str(tenant_id or "").strip(), str(action_id or "").strip()),
            ).fetchall()
        return tuple(self._request_from_row(row) for row in rows)

    def _request_from_row(self, row: sqlite3.Row) -> ActionCommandWorkRequest:
        return ActionCommandWorkRequest(
            tenant_id=row["tenant_id"],
            action_id=row["action_id"],
            command_id=row["command_id"],
            work_type=row["work_type"],
            owner_service=row["owner_service"],
            state_version=int(row["state_version"]),
            actor_principal_id=row["actor_principal_id"],
            payload=json.loads(row["payload_json"]),
            not_before=row["not_before"] or row["created_at"],
            deadline_at=row["deadline_at"],
            attempt_count=int(row["attempt_count"]),
            work_id=row["work_id"],
            status=row["status"],
            worker_id=row["worker_id"],
            claimed_at=row["claimed_at"],
            lease_id=row["lease_id"],
            lease_epoch=int(row["lease_epoch"]),
            process_incarnation_id=row["process_incarnation_id"],
            lease_expires_at=row["lease_expires_at"],
            heartbeat_at=row["heartbeat_at"],
            finished_at=row["finished_at"],
            owner_receipt_id=row["owner_receipt_id"],
            owner_result=json.loads(row["owner_result_json"]),
            created_at=row["created_at"],
            schema_version=row["schema_version"],
        )

    @staticmethod
    def _validate_current_lease(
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

    @classmethod
    def _validate_expected_lease_when_supplied(
        cls,
        request: ActionCommandWorkRequest,
        *,
        expected_lease_id: str,
        expected_lease_epoch: int,
    ) -> None:
        if str(expected_lease_id or "").strip() or int(expected_lease_epoch):
            cls._validate_current_lease(
                request,
                expected_lease_id=expected_lease_id,
                expected_lease_epoch=expected_lease_epoch,
            )


class ReadbackRetryKernel:
    worker_id = "readback_kernel:phase5"

    def execute(
        self,
        *,
        work: ActionCommandWorkRequest,
        command: ActionCommandRequest,
        record: StoredActionRecord,
    ) -> dict[str, Any]:
        return {
            "schema_version": "yuvin.readback_retry_owner_result.v1",
            "owner_invoked": True,
            "owner_service": "readback_kernel",
            "action_id": command.action_id,
            "state_observed": record.state.value,
            "state_version_observed": record.state_version,
            "next_step": "readback_kernel_poll_required",
            "success_state_claimed": False,
        }


class CompensationStartKernel:
    worker_id = "compensation_kernel:phase5"

    def execute(
        self,
        *,
        work: ActionCommandWorkRequest,
        command: ActionCommandRequest,
        record: StoredActionRecord,
    ) -> dict[str, Any]:
        return {
            "schema_version": "yuvin.compensation_start_owner_result.v1",
            "owner_invoked": True,
            "owner_service": "compensation_kernel",
            "parent_action_id": command.action_id,
            "state_observed": record.state.value,
            "state_version_observed": record.state_version,
            "next_step": "compensation_kernel_claim_required",
            "success_state_claimed": False,
        }


class ReadbackCommandOwner:
    def __init__(
        self,
        work_queue: InMemoryActionCommandWorkQueue | SQLiteActionCommandWorkQueue,
        *,
        kernel: ReadbackRetryKernel | None = None,
    ) -> None:
        self._work_queue = work_queue
        self._kernel = kernel or ReadbackRetryKernel()

    def request_retry(self, command: ActionCommandRequest, record: StoredActionRecord) -> ActionCommandWorkRequest:
        queued = self._work_queue.enqueue(
            ActionCommandWorkRequest(
                tenant_id=command.tenant_id,
                action_id=command.action_id,
                command_id=command.command_id,
                work_type="readback_retry",
                owner_service="readback_kernel",
                state_version=record.state_version,
                actor_principal_id=command.actor.principal_id,
                payload={
                    "source_state": record.state.value,
                    "expected_state_version": command.expected_state_version,
                    "note_hash": canonical_payload_hash(command.note),
                    "evidence_ref_count": len(command.evidence_refs),
                },
            )
        )
        return self._invoke_owner(queued, command, record)

    def get_by_command(self, tenant_id: str, command_id: str) -> ActionCommandWorkRequest | None:
        return self._work_queue.get_by_command(tenant_id, command_id)

    def _invoke_owner(
        self,
        request: ActionCommandWorkRequest,
        command: ActionCommandRequest,
        record: StoredActionRecord,
    ) -> ActionCommandWorkRequest:
        if request.status == "owner_invoked":
            return request
        claimed = self._work_queue.claim(
            request.work_id,
            owner_service=request.owner_service,
            worker_id=str(getattr(self._kernel, "worker_id", "readback_kernel:phase5")),
        )
        if claimed.status == "owner_invoked":
            return claimed
        if claimed.worker_id != str(getattr(self._kernel, "worker_id", "readback_kernel:phase5")):
            return claimed
        try:
            owner_result = self._kernel.execute(work=claimed, command=command, record=record)
        except Exception as exc:
            self._work_queue.fail(
                claimed.work_id,
                owner_result={
                    "schema_version": "yuvin.command_owner_failure.v1",
                    "owner_invoked": False,
                    "owner_service": request.owner_service,
                    "error_type": type(exc).__name__,
                },
                expected_lease_id=claimed.lease_id,
                expected_lease_epoch=claimed.lease_epoch,
            )
            raise
        return self._work_queue.complete(
            claimed.work_id,
            owner_result=owner_result,
            expected_lease_id=claimed.lease_id,
            expected_lease_epoch=claimed.lease_epoch,
        )


class CompensationCommandOwner:
    def __init__(
        self,
        work_queue: InMemoryActionCommandWorkQueue | SQLiteActionCommandWorkQueue,
        *,
        kernel: CompensationStartKernel | None = None,
    ) -> None:
        self._work_queue = work_queue
        self._kernel = kernel or CompensationStartKernel()

    def start(self, command: ActionCommandRequest, record: StoredActionRecord) -> ActionCommandWorkRequest:
        queued = self._work_queue.enqueue(
            ActionCommandWorkRequest(
                tenant_id=command.tenant_id,
                action_id=command.action_id,
                command_id=command.command_id,
                work_type="compensation_start",
                owner_service="compensation_kernel",
                state_version=record.state_version,
                actor_principal_id=command.actor.principal_id,
                payload={
                    "source_state": record.state.value,
                    "expected_state_version": command.expected_state_version,
                    "parent_action_id": command.action_id,
                },
            )
        )
        return self._invoke_owner(queued, command, record)

    def get_by_command(self, tenant_id: str, command_id: str) -> ActionCommandWorkRequest | None:
        return self._work_queue.get_by_command(tenant_id, command_id)

    def _invoke_owner(
        self,
        request: ActionCommandWorkRequest,
        command: ActionCommandRequest,
        record: StoredActionRecord,
    ) -> ActionCommandWorkRequest:
        if request.status == "owner_invoked":
            return request
        claimed = self._work_queue.claim(
            request.work_id,
            owner_service=request.owner_service,
            worker_id=str(getattr(self._kernel, "worker_id", "compensation_kernel:phase5")),
        )
        if claimed.status == "owner_invoked":
            return claimed
        if claimed.worker_id != str(getattr(self._kernel, "worker_id", "compensation_kernel:phase5")):
            return claimed
        try:
            owner_result = self._kernel.execute(work=claimed, command=command, record=record)
        except Exception as exc:
            self._work_queue.fail(
                claimed.work_id,
                owner_result={
                    "schema_version": "yuvin.command_owner_failure.v1",
                    "owner_invoked": False,
                    "owner_service": request.owner_service,
                    "error_type": type(exc).__name__,
                },
                expected_lease_id=claimed.lease_id,
                expected_lease_epoch=claimed.lease_epoch,
            )
            raise
        return self._work_queue.complete(
            claimed.work_id,
            owner_result=owner_result,
            expected_lease_id=claimed.lease_id,
            expected_lease_epoch=claimed.lease_epoch,
        )


__all__ = [
    "ACTION_COMMAND_WORK_SCHEMA_VERSION",
    "ActionCommandWorkRequest",
    "CompensationCommandOwner",
    "CompensationStartKernel",
    "InMemoryActionCommandWorkQueue",
    "ReadbackCommandOwner",
    "ReadbackRetryKernel",
    "SQLiteActionCommandWorkQueue",
]
