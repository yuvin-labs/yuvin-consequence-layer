import importlib
import warnings

import pytest


def test_yuvin_import_does_not_emit_deprecation_warning():
    import yuvin

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        importlib.reload(yuvin)

    assert not [item for item in caught if item.category is DeprecationWarning]


def test_yuvin_derive_action_state_compatibility_facade_is_absent():
    import yuvin

    with pytest.raises(AttributeError, match="derive_action_state"):
        getattr(yuvin, "derive_action_state")
