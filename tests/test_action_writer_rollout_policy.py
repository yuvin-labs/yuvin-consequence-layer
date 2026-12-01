import pytest


def test_writer_policy_defaults_disabled_and_redacts_state_root():
    from yuvin.kernel.action_writer_policy import (
        ActionWriterMode,
        resolve_action_writer_policy,
    )

    policy = resolve_action_writer_policy(env={})

    assert policy.mode == ActionWriterMode.DISABLED
    assert policy.enabled is False
    assert policy.store_required is False
    assert policy.state_root == ""
    assert policy.to_diagnostics() == {
        "mode": "disabled",
        "enabled": False,
        "store_required": False,
        "state_root_configured": False,
        "state_root": "<redacted>",
    }


def test_writer_policy_validates_modes_and_requires_explicit_roots(tmp_path):
    from yuvin.kernel.action_writer_policy import (
        ActionWriterMode,
        resolve_action_writer_policy,
    )

    shadow_root = tmp_path / "shadow-state"
    shadow = resolve_action_writer_policy(
        env={
            "YUVIN_CANONICAL_ACTION_WRITER": "shadow",
            "YUVIN_ACTION_STATE_ROOT": str(shadow_root),
        }
    )
    assert shadow.mode == ActionWriterMode.SHADOW
    assert shadow.store_required is True
    assert shadow.enforced is False
    assert shadow.state_root == str(shadow_root)

    enforced_root = tmp_path / "enforced-state"
    enforced_root.mkdir()
    enforced = resolve_action_writer_policy(
        env={
            "YUVIN_CANONICAL_ACTION_WRITER": "enforced",
            "YUVIN_ACTION_STATE_ROOT": str(enforced_root),
        }
    )
    assert enforced.mode == ActionWriterMode.ENFORCED
    assert enforced.enforced is True

    with pytest.raises(ValueError, match="state root"):
        resolve_action_writer_policy(env={"YUVIN_CANONICAL_ACTION_WRITER": "shadow"})
    with pytest.raises(ValueError, match="persistent state root"):
        resolve_action_writer_policy(
            env={
                "YUVIN_CANONICAL_ACTION_WRITER": "enforced",
                "YUVIN_ACTION_STATE_ROOT": "memory://volatile",
            }
        )
    with pytest.raises(ValueError, match="missing action writer state root"):
        resolve_action_writer_policy(
            env={
                "YUVIN_CANONICAL_ACTION_WRITER": "enforced",
                "YUVIN_ACTION_STATE_ROOT": str(tmp_path / "missing"),
            }
        )
    with pytest.raises(ValueError, match="unknown action writer mode"):
        resolve_action_writer_policy(env={"YUVIN_CANONICAL_ACTION_WRITER": "live"})


def test_writer_policy_ignores_retired_igm_environment_spelling(tmp_path):
    from yuvin.kernel.action_writer_policy import ActionWriterMode, resolve_action_writer_policy

    legacy_root = tmp_path / "legacy-state"
    legacy_root.mkdir()
    policy = resolve_action_writer_policy(
        env={
            "IGM_YUVIN_CANONICAL_ACTION_WRITER": "enforced",
            "IGM_YUVIN_ACTION_STATE_ROOT": str(legacy_root),
        }
    )

    assert policy.mode is ActionWriterMode.DISABLED
    assert policy.state_root == ""
