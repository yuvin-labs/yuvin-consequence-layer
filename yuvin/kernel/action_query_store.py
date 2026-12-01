"""Tenant-scoped canonical action query port for Phase 5."""
from __future__ import annotations

import base64
import json
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any, Protocol

from yuvin.kernel.action_lifecycle import ActionState, normalize_action_state
from yuvin.kernel.action_transition_service import StoredActionRecord, StoredActionTransition


ACTION_QUERY_STORE_SCHEMA_VERSION = "yuvin.action_query_store.v1"


def _encode_cursor(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return base64.urlsafe_b64encode(raw.encode("utf-8")).decode("ascii").rstrip("=")


def _decode_cursor(cursor: str) -> dict[str, Any]:
    text = str(cursor or "").strip()
    if not text:
        return {}
    padding = "=" * (-len(text) % 4)
    try:
        payload = json.loads(base64.urlsafe_b64decode((text + padding).encode("ascii")).decode("utf-8"))
    except Exception as exc:
        raise ValueError("malformed action query cursor") from exc
    if not isinstance(payload, dict):
        raise ValueError("malformed action query cursor")
    return payload


@dataclass(frozen=True)
class ActionQueryPage:
    records: tuple[StoredActionRecord, ...]
    next_cursor: str = ""
    schema_version: str = ACTION_QUERY_STORE_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "records": [record.to_dict() for record in self.records],
            "next_cursor": self.next_cursor,
        }


class ActionQueryStore(Protocol):
    def get_action_v2(self, tenant_id: str, action_id: str) -> StoredActionRecord | None: ...

    def transitions_v2(self, tenant_id: str, action_id: str) -> tuple[StoredActionTransition, ...]: ...

    def list_actions_v2(
        self,
        *,
        tenant_id: str,
        state_filter: Iterable[ActionState | str] = (),
        process_id: str = "",
        parent_action_id: str = "",
        limit: int = 100,
        cursor: str = "",
    ) -> ActionQueryPage: ...


def filter_and_page_records(
    records: Iterable[StoredActionRecord],
    *,
    tenant_id: str,
    state_filter: Iterable[ActionState | str] = (),
    process_id: str = "",
    parent_action_id: str = "",
    limit: int = 100,
    cursor: str = "",
) -> ActionQueryPage:
    normalized_tenant = str(tenant_id or "").strip()
    if not normalized_tenant:
        raise ValueError("tenant_id is required")
    states = tuple(normalize_action_state(item).value for item in state_filter or ())
    normalized_process = str(process_id or "").strip()
    normalized_parent = str(parent_action_id or "").strip()
    capped = max(1, min(int(limit or 100), 500))
    cursor_payload = _decode_cursor(cursor)
    expected = {
        "tenant_id": normalized_tenant,
        "state_filter": list(states),
        "process_id": normalized_process,
        "parent_action_id": normalized_parent,
    }
    if cursor_payload:
        for key, value in expected.items():
            if cursor_payload.get(key) != value:
                raise ValueError("action query cursor does not match current filters")
    rows = [
        record
        for record in records
        if record.identity.tenant_id == normalized_tenant
        and (not states or record.state.value in states)
        and (not normalized_process or record.identity.process_id == normalized_process)
        and (not normalized_parent or record.identity.parent_action_id == normalized_parent)
    ]
    rows.sort(key=lambda record: (record.updated_at, record.identity.action_id), reverse=True)
    after = tuple(cursor_payload.get("after") or ())
    if after:
        rows = [
            record
            for record in rows
            if (record.updated_at, record.identity.action_id) < (str(after[0]), str(after[1]))
        ]
    page = tuple(rows[:capped])
    next_cursor = ""
    if len(rows) > capped and page:
        last = page[-1]
        next_cursor = _encode_cursor({**expected, "after": [last.updated_at, last.identity.action_id]})
    return ActionQueryPage(records=page, next_cursor=next_cursor)


class InMemoryActionQueryStore:
    def __init__(self, records: Iterable[StoredActionRecord] = (), transitions: Iterable[StoredActionTransition] = ()) -> None:
        self._records = {(record.identity.tenant_id, record.identity.action_id): record for record in records}
        self._transitions = tuple(transitions or ())

    def put(self, record: StoredActionRecord) -> None:
        self._records[(record.identity.tenant_id, record.identity.action_id)] = record

    def get_action_v2(self, tenant_id: str, action_id: str) -> StoredActionRecord | None:
        return self._records.get((str(tenant_id or "").strip(), str(action_id or "").strip()))

    def transitions_v2(self, tenant_id: str, action_id: str) -> tuple[StoredActionTransition, ...]:
        normalized_tenant = str(tenant_id or "").strip()
        normalized_action = str(action_id or "").strip()
        return tuple(
            transition
            for transition in self._transitions
            if transition.tenant_id == normalized_tenant and transition.action_id == normalized_action
        )

    def list_actions_v2(
        self,
        *,
        tenant_id: str,
        state_filter: Iterable[ActionState | str] = (),
        process_id: str = "",
        parent_action_id: str = "",
        limit: int = 100,
        cursor: str = "",
    ) -> ActionQueryPage:
        return filter_and_page_records(
            self._records.values(),
            tenant_id=tenant_id,
            state_filter=state_filter,
            process_id=process_id,
            parent_action_id=parent_action_id,
            limit=limit,
            cursor=cursor,
        )


__all__ = [
    "ACTION_QUERY_STORE_SCHEMA_VERSION",
    "ActionQueryPage",
    "ActionQueryStore",
    "InMemoryActionQueryStore",
    "filter_and_page_records",
]
