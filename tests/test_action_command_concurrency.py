import pytest


def _actor():
    from yuvin.kernel.action_command_contracts import TrustedActionPrincipal

    return TrustedActionPrincipal(
        tenant_id="tenant-1",
        principal_id="operator:1",
        roles=("authority", "operator_command"),
    )


def _command(command: str, command_id: str, *, note: str = ""):
    from yuvin.kernel.action_command_contracts import parse_action_command_payload

    return parse_action_command_payload(
        {
            "expected_state": "PENDING_APPROVAL",
            "expected_state_version": 3,
            "note": note,
        },
        actor=_actor(),
        action_id="action-1",
        command=command,
        command_id=command_id,
    )


def test_two_operator_race_has_one_legal_winner_and_no_state_rollback():
    from yuvin.kernel.action_command_service import ActionCommandError
    from tests.test_yuvin_actions_v1_api import _services

    services = _services()

    first = services.command.handle(_command("approve", "cmd-approve"))
    with pytest.raises(ActionCommandError, match="stale action state"):
        services.command.handle(_command("deny", "cmd-deny"))
    detail = services.query.get_action(tenant_id="tenant-1", action_id="action-1").to_dict()

    assert first.to_dict()["action"]["state"] == "AUTHORIZED"
    assert detail["state"] == "AUTHORIZED"
    assert detail["state_version"] == 4
    assert detail["state_successful"] is False


def test_command_replay_is_idempotent_but_conflicting_reuse_fails_closed():
    from yuvin.kernel.action_command_service import ActionCommandError
    from tests.test_yuvin_actions_v1_api import _services

    services = _services()

    first = services.command.handle(_command("request_proof", "cmd-proof", note="need source"))
    replay = services.command.handle(_command("request_proof", "cmd-proof", note="need source"))
    with pytest.raises(ActionCommandError, match="conflicting command_id reuse"):
        services.command.handle(_command("request_proof", "cmd-proof", note="changed"))

    assert first.to_dict()["idempotent_replay"] is False
    assert replay.to_dict()["idempotent_replay"] is True
    assert services.query.get_action(tenant_id="tenant-1", action_id="action-1").to_dict()["state"] == "PENDING_APPROVAL"
