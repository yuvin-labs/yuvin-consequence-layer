"""Phase 5 canonical action query service."""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from yuvin.kernel.action_lifecycle import ActionState
from yuvin.kernel.action_descriptor_store import InMemoryActionDescriptorStore
from yuvin.kernel.action_proof_holds import InMemoryProofHoldStore
from yuvin.kernel.action_query_store import ActionQueryPage, ActionQueryStore
from yuvin.kernel.action_read_models import (
    CanonicalActionTimelineEntry,
    CanonicalActionView,
    TaskActionSummary,
)
from yuvin.kernel.action_reader_policy import ActionReaderPolicy
from yuvin.kernel.action_transition_service import StoredActionRecord


ACTION_QUERY_SERVICE_SCHEMA_VERSION = "yuvin.action_query_service.v1"


class ActionQueryError(RuntimeError):
    pass


@dataclass(frozen=True)
class ActionListView:
    actions: tuple[CanonicalActionView, ...]
    next_cursor: str = ""
    schema_version: str = ACTION_QUERY_SERVICE_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "actions": [action.to_dict() for action in self.actions],
            "next_cursor": self.next_cursor,
        }


class ActionQueryService:
    def __init__(
        self,
        *,
        store: ActionQueryStore,
        descriptor_store: InMemoryActionDescriptorStore | None = None,
        proof_hold_store: InMemoryProofHoldStore | None = None,
        reader_policy: ActionReaderPolicy | None = None,
    ) -> None:
        self._store = store
        self._descriptor_store = descriptor_store or InMemoryActionDescriptorStore()
        self._proof_holds = proof_hold_store or InMemoryProofHoldStore()
        self._policy = reader_policy or ActionReaderPolicy("disabled")

    def get_action(self, *, tenant_id: str, action_id: str, include_timeline: bool = True) -> CanonicalActionView:
        try:
            record = self._store.get_action_v2(tenant_id, action_id)
        except Exception as exc:
            raise ActionQueryError("canonical action store unavailable") from exc
        if record is not None:
            return self._view(record, state_source="canonical", include_timeline=include_timeline)
        raise ActionQueryError("canonical action not found")

    def list_actions(
        self,
        *,
        tenant_id: str,
        state_filter: Iterable[ActionState | str] = (),
        process_id: str = "",
        parent_action_id: str = "",
        limit: int = 100,
        cursor: str = "",
    ) -> ActionListView:
        states = tuple(state_filter or ())
        try:
            page: ActionQueryPage = self._store.list_actions_v2(
                tenant_id=tenant_id,
                state_filter=states,
                process_id=process_id,
                parent_action_id=parent_action_id,
                limit=limit,
                cursor=cursor,
            )
        except Exception as exc:
            raise ActionQueryError("canonical action query failed") from exc
        views = [self._view(record, include_timeline=False) for record in page.records]
        return ActionListView(actions=tuple(views), next_cursor=page.next_cursor)

    def task_summary(self, *, tenant_id: str, process_id: str, limit: int = 500) -> TaskActionSummary:
        page = self.list_actions(tenant_id=tenant_id, process_id=process_id, limit=limit)
        return TaskActionSummary(tenant_id=tenant_id, process_id=process_id, actions=page.actions)

    def _view(self, record: StoredActionRecord, *, state_source: str = "canonical", include_timeline: bool = True) -> CanonicalActionView:
        descriptor = self._descriptor_store.get_descriptor(record.identity.tenant_id, record.identity.action_id)
        descriptor_status = "missing"
        if descriptor is not None:
            descriptor_status = "hash_valid" if descriptor.matches_identity(record.identity) else "hash_mismatch"
        hold = self._proof_holds.open_hold_for_action(record.identity.tenant_id, record.identity.action_id)
        timeline = ()
        if include_timeline:
            timeline = tuple(
                CanonicalActionTimelineEntry.from_transition(transition)
                for transition in self._store.transitions_v2(record.identity.tenant_id, record.identity.action_id)
            )
        return CanonicalActionView(
            record=record,
            state_source=state_source,
            descriptor=descriptor if descriptor_status == "hash_valid" else None,
            descriptor_status=descriptor_status,
            available_commands=_available_commands(record.state, descriptor_status=descriptor_status, proof_hold_open=hold is not None),
            proof_hold_open=hold is not None,
            timeline=timeline,
        )


def _available_commands(state: ActionState, *, descriptor_status: str, proof_hold_open: bool) -> tuple[str, ...]:
    if state == ActionState.PENDING_APPROVAL:
        commands = ["deny", "request_proof", "cancel"]
        if descriptor_status == "hash_valid" and not proof_hold_open:
            commands.insert(0, "approve")
        return tuple(commands)
    if state == ActionState.PROPOSED:
        return ("admit_evidence", "cancel")
    if state == ActionState.EVIDENCE_VERIFIED:
        return ("cancel",)
    if state == ActionState.READBACK_PENDING:
        return ("retry_readback",)
    if state == ActionState.COMPENSATION_REQUIRED:
        return ("start_compensation",)
    return ()


__all__ = [
    "ACTION_QUERY_SERVICE_SCHEMA_VERSION",
    "ActionListView",
    "ActionQueryError",
    "ActionQueryService",
]
