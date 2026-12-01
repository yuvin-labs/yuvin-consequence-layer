from fastapi import FastAPI


def test_surface_registry_contains_canonical_descriptors_only():
    import pytest

    from yuvin.surface_registry import (
        ProductSurfaceClass,
        ProductSurfaceDescriptor,
        ProductSurfaceRegistry,
        default_product_surface_registry,
    )

    registry = default_product_surface_registry()
    api_paths = {
        row.path_or_name
        for row in registry.descriptors
        if row.kind == "api"
    }
    assert {row.surface_class for row in registry.descriptors} == {
        ProductSurfaceClass.CANONICAL
    }
    assert "/api/v2/*" not in api_paths
    assert {
        "/api/v2/product-control/{record_type}/commands/{command}/descriptor",
        "/api/v2/product-control/{record_type}/commands/{command}",
        "/api/v2/product-control/commands/{command_id}",
        "/api/v2/connectors/{connector_id}/actions/{action_type}/qualification-campaigns",
        "/api/v2/readiness",
    }.issubset(api_paths)
    assert registry.get("browser.console").owning_pack_id == "canonical_shell"
    assert (
        registry.descriptor_for_route("/api/v1/actions/action-1/approve").surface_id
        == "api.actions_v1"
    )
    assert (
        registry.descriptor_for_route("/api/v2/workflow-packs").surface_id
        == "api.workflow_packs_v2"
    )
    assert registry.descriptor_for_route("/api/benchmark/runs") is None
    assert registry.descriptor_for_route("/api/v2/unowned") is None
    assert (
        registry.descriptor_for_route(
            "/api/v2/product-control/policy/refund-policy/commands"
        )
        is None
    )
    assert registry.stable_hash() == registry.stable_hash()

    descriptor = ProductSurfaceDescriptor(
        "dup",
        ProductSurfaceClass.CANONICAL,
        "browser",
        "/console/*",
        "canonical_shell",
        ("governance",),
    )
    with pytest.raises(ValueError, match="duplicate surface path"):
        ProductSurfaceRegistry((registry.get("browser.console"), descriptor))


def test_route_inventory_fails_closed_on_unclassified_route():
    import pytest

    from yuvin.surface_registry import (
        default_product_surface_registry,
        validate_route_inventory,
    )

    app = FastAPI()

    @app.get("/api/unowned")
    def unowned():
        return {}

    with pytest.raises(ValueError, match="unclassified product routes"):
        validate_route_inventory(app, default_product_surface_registry())


def test_factory_route_inventory_has_only_canonical_unique_routes(tmp_path):
    from yuvin.app import create_yuvin_app
    from yuvin.app_settings import YuvinAppSettings

    console = tmp_path / "console"
    console.mkdir()
    (console / "index.html").write_text("<html>console</html>", encoding="utf-8")
    settings = YuvinAppSettings.resolve(
        {
            "state_root": str(tmp_path / "state"),
            "action_db_path": str(tmp_path / "state" / "actions.sqlite3"),
            "console_asset_root": str(console),
        },
        environ={},
    )
    report = create_yuvin_app(settings=settings).state.yuvin_route_inventory

    assert report["unclassified_route_count"] == 0
    assert report["noncanonical_route_count"] == 0
    assert report["duplicate_route_count"] == 0
    assert set(report["class_counts"]) == {"canonical"}
