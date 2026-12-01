from __future__ import annotations

import pytest


def _keys(registry) -> set[tuple[str, str]]:
    return {
        (snapshot.connector_id, snapshot.action_type)
        for snapshot in registry.snapshots()
    }


def test_production_and_test_local_fixture_registries_are_disjoint(
    fake_connector_contract_registry,
):
    import yuvin.kernel.connector_contract_registry as registry_module
    from yuvin.kernel.connector_contract_registry import (
        PRODUCTION_CONNECTOR_ACTION_KEYS,
        production_connector_contract_registry,
    )

    production = _keys(production_connector_contract_registry())
    test = _keys(fake_connector_contract_registry)

    assert production == set(PRODUCTION_CONNECTOR_ACTION_KEYS)
    assert test == {
        ("fake_payment", "issue_refund"),
        ("fake_travel", "book_ticket"),
    }
    assert len(production) == 3
    assert len(test) == 2
    assert production.isdisjoint(test)
    assert not hasattr(registry_module, "TEST_CONNECTOR_ACTION_KEYS")
    assert not hasattr(registry_module, "test_connector_contract_registry")


@pytest.mark.parametrize(
    ("connector_id", "action_type", "reason"),
    (
        ("fake_payment", "issue_refund", "connector.unknown"),
        (
            "stripe",
            "payment_intent.create",
            "connector.action_not_declared",
        ),
    ),
)
def test_production_registry_rejects_unselected_actions(
    connector_id,
    action_type,
    reason,
):
    from yuvin.kernel.connector_contract_registry import (
        production_connector_contract_registry,
    )

    with pytest.raises(ValueError, match=f"^{reason}$"):
        production_connector_contract_registry().resolve(connector_id, action_type)


def test_production_registry_preserves_unknown_connector_error():
    from yuvin.kernel.connector_contract_registry import (
        production_connector_contract_registry,
    )

    with pytest.raises(ValueError, match="^connector.unknown$"):
        production_connector_contract_registry().resolve("not_a_connector", "mutate")
