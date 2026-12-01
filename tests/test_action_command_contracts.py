import pytest


def _actor():
    from yuvin.kernel.action_command_contracts import TrustedActionPrincipal

    return TrustedActionPrincipal(
        tenant_id="tenant-1",
        principal_id="operator:1",
        roles=("operator_command",),
    )


def test_action_command_payload_requires_expected_state_and_version():
    from yuvin.kernel.action_command_contracts import parse_action_command_payload

    with pytest.raises(ValueError, match="expected_state is required"):
        parse_action_command_payload(
            {"action_id": "action-1", "command": "deny", "expected_state_version": 3, "command_id": "cmd-1"},
            actor=_actor(),
        )
    with pytest.raises(ValueError, match="expected_state_version is required"):
        parse_action_command_payload(
            {"action_id": "action-1", "command": "deny", "expected_state": "PENDING_APPROVAL", "command_id": "cmd-1"},
            actor=_actor(),
        )


def test_action_command_payload_rejects_forged_state_effect_and_authority_fields():
    from yuvin.kernel.action_command_contracts import parse_action_command_payload

    with pytest.raises(ValueError, match="forbidden command payload"):
        parse_action_command_payload(
            {
                "action_id": "action-1",
                "command": "approve",
                "expected_state": "PENDING_APPROVAL",
                "expected_state_version": 3,
                "idempotency_key": "cmd-1",
                "nested": {
                    "state": "VERIFIED",
                    "effect_token": "forged",
                    "authorization_status": "authorized",
                },
            },
            actor=_actor(),
        )

    with pytest.raises(ValueError, match="evidence_refs"):
        parse_action_command_payload(
            {
                "action_id": "action-1",
                "command": "approve",
                "expected_state": "PENDING_APPROVAL",
                "expected_state_version": 3,
                "idempotency_key": "cmd-2",
                "evidence_refs": [{"effect_token": "forged"}],
            },
            actor=_actor(),
        )


def test_action_command_payload_rejects_body_identity_target_and_parameters():
    from yuvin.kernel.action_command_contracts import parse_action_command_payload

    for key in ("tenant_id", "role", "roles", "principal_id", "target", "parameters", "effect_id"):
        with pytest.raises(ValueError, match="forbidden command payload"):
            parse_action_command_payload(
                {
                    key: "forged",
                    "action_id": "action-1",
                    "command": "deny",
                    "expected_state": "PENDING_APPROVAL",
                    "expected_state_version": 3,
                    "idempotency_key": f"cmd-{key}",
                },
                actor=_actor(),
            )


def test_action_command_tenant_comes_from_trusted_actor():
    from yuvin.kernel.action_command_contracts import parse_action_command_payload

    command = parse_action_command_payload(
        {
            "action_id": "action-1",
            "command": "deny",
            "expected_state": "PENDING_APPROVAL",
            "expected_state_version": 3,
            "idempotency_key": "cmd-1",
        },
        actor=_actor(),
    )

    assert command.tenant_id == "tenant-1"
    assert command.to_dict()["tenant_id"] == "tenant-1"
