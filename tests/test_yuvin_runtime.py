from __future__ import annotations

from types import SimpleNamespace

import pytest


class _ProposalService:
    def accept_proposal(self, proposal, *, principal):
        return {"proposal": proposal, "principal": principal}


class _QueryService:
    def get_action(self, *, tenant_id, action_id, include_timeline):
        return {
            "tenant_id": tenant_id,
            "action_id": action_id,
            "include_timeline": include_timeline,
        }


def _container():
    return SimpleNamespace(
        governance_profile_id="governance",
        canonical_action_flow_service=_ProposalService(),
        action_query_service=_QueryService(),
    )


def test_runtime_is_a_container_backed_proposal_and_status_facade():
    from yuvin.runtime import YuvinRuntime

    runtime = YuvinRuntime.from_container(_container())

    assert runtime.propose_action({"proposal_id": "proposal-1"}, principal="agent:1") == {
        "proposal": {"proposal_id": "proposal-1"},
        "principal": "agent:1",
    }
    assert runtime.action_status(
        "action-1",
        tenant_id="tenant-a",
        include_timeline=False,
    ) == {
        "tenant_id": "tenant-a",
        "action_id": "action-1",
        "include_timeline": False,
    }
    assert not hasattr(runtime, "execute_action")
    assert not hasattr(runtime, "run_task")


def test_runtime_rejects_non_governance_composition():
    from yuvin.runtime import YuvinRuntime

    with pytest.raises(
        ValueError,
        match="YuvinRuntime requires a governance service container",
    ):
        YuvinRuntime.from_container(SimpleNamespace())
