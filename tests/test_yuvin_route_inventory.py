def test_route_inventory_contains_required_receipt_fields(tmp_path):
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
    app = create_yuvin_app(settings=settings)
    report = app.state.yuvin_route_inventory

    assert report["schema_version"] == "yuvin.route_inventory.v1"
    assert report["route_inventory_hash"].startswith("sha256:")
    assert report["duplicate_route_count"] == 0
    assert report["unclassified_route_count"] == 0
    assert report["routes"]
    assert {row["surface_class"] for row in report["routes"]} == {"canonical"}
    sample = report["routes"][0]
    assert {
        "method",
        "path",
        "router_module",
        "route_name",
        "surface_id",
        "surface_class",
        "owning_pack_id",
        "required_profile_ids",
        "mutating",
        "operator_visible",
        "compatibility_replacement",
    }.issubset(sample)


def test_route_inventory_contains_only_canonical_product_routes(tmp_path):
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

    assert report["duplicate_route_count"] == 0
    assert report["unclassified_route_count"] == 0
    assert all(row["surface_class"] == "canonical" for row in report["routes"])
    route_paths = {row["path"] for row in report["routes"]}
    assert "/api/v2/product-control/{resource_type}/{resource_id}/commands" not in route_paths
    assert (
        "/api/v2/product-control/{resource_type}/{resource_id}/commands/{command}"
        not in route_paths
    )
