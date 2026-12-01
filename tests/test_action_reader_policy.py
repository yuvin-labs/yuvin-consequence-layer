import pytest


def test_action_reader_policy_modes_are_explicit():
    from yuvin.kernel.action_reader_policy import ActionReaderPolicy

    assert ActionReaderPolicy("disabled").to_dict() == {
        "schema_version": "yuvin.action_reader_policy.v1",
        "mode": "disabled",
        "canonical_enabled": False,
        "canonical_preferred": False,
        "canonical_required": False,
    }
    assert ActionReaderPolicy("shadow").canonical_enabled is True
    assert ActionReaderPolicy("preferred").canonical_preferred is True
    assert ActionReaderPolicy("required").canonical_required is True


def test_action_reader_policy_rejects_unknown_mode():
    from yuvin.kernel.action_reader_policy import ActionReaderPolicy

    with pytest.raises(ValueError, match="unknown action reader mode"):
        ActionReaderPolicy("cutover-now")
