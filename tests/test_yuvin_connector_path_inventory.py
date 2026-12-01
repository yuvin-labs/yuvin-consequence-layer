from __future__ import annotations

from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_connector_inventory_has_no_unknown_external_call_sites():
    from yuvin.kernel.connector_path_inventory import (
        load_connector_path_inventory,
        scan_unclassified_external_call_paths,
    )

    inventory = load_connector_path_inventory(ROOT)
    assert inventory.schema_version == "yuvin.connector_path_inventory.v1"
    assert scan_unclassified_external_call_paths(ROOT, inventory=inventory) == ()


def test_inventory_contains_only_canonical_selected_connector_sources():
    from yuvin.kernel.connector_path_inventory import (
        load_connector_path_inventory,
    )

    inventory = load_connector_path_inventory(ROOT)
    paths = {record.path for record in inventory.records}
    assert paths
    assert all(path.startswith("yuvin/connectors/") for path in paths)
    assert all(record.classification == "canonical" for record in inventory.records)


def test_effect_call_sites_are_membrane_owned():
    from yuvin.kernel.connector_path_inventory import (
        load_connector_path_inventory,
    )

    inventory = load_connector_path_inventory(ROOT)
    for record in inventory.records:
        if not record.external_call_capable:
            continue
        assert record.authority_path == "canonical_membrane"
        if record.effect_capable:
            assert record.authority_path == "canonical_membrane"


def test_connector_inventory_has_no_authoring_escape_hatch():
    import yuvin.kernel.connector_path_inventory as inventory

    assert not hasattr(inventory, "legacy_connector_authoring_allowed")
    assert "YUVIN_ALLOW_LEGACY_CONNECTOR_AUTHORING" not in Path(inventory.__file__).read_text(
        encoding="utf-8"
    )
