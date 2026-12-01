"""Container-backed runtime facade for canonical Yuvin operations."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal


@dataclass(frozen=True)
class YuvinRuntime:
    container: Any
    governance_profile_id: Literal["governance"] = "governance"

    @classmethod
    def from_container(cls, container: Any) -> "YuvinRuntime":
        profile_id = str(getattr(container, "governance_profile_id", ""))
        if profile_id != "governance":
            raise ValueError("YuvinRuntime requires a governance service container")
        return cls(container=container)

    def propose_action(self, proposal: Any, *, principal: Any) -> Any:
        return self.container.canonical_action_flow_service.accept_proposal(
            proposal,
            principal=principal,
        )

    def action_status(
        self,
        action_id: str,
        *,
        tenant_id: str,
        include_timeline: bool = True,
    ) -> Any:
        return self.container.action_query_service.get_action(
            tenant_id=tenant_id,
            action_id=action_id,
            include_timeline=include_timeline,
        )


__all__ = ["YuvinRuntime"]
