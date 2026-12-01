def test_frozen_console_surface_inventory_has_workstream0_shape():
    import json
    from pathlib import Path

    payload = json.loads(Path("docs/yuvin_console_surface_inventory.v1.json").read_text(encoding="utf-8"))

    assert payload["schema_version"] == "yuvin.console_surface_inventory.v1"
    assert payload["plan_ref"] == "docs/YUVIN_PRODUCTIZATION_AND_CONSOLE_REBUILD_PLAN.md#workstream-0-baseline-and-freeze"
    assert payload["inventory_hash"].startswith("sha256:")
    assert payload["read_model_sources"]
    assert payload["command_sources"]
    assert any(route["path_pattern"] == "/api/v2/action-cases*" for route in payload["target_product_api_v2"])
    assert all(route["removal_allowed"] is False for route in payload["current_console_routes"])
