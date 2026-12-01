from fastapi.testclient import TestClient


def test_governance_route_pack_is_fixed_and_canonical(tmp_path):
    from yuvin.app import create_yuvin_app
    from yuvin.app_settings import YuvinAppSettings
    from yuvin.route_packs import route_pack_ids_for_profile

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
    client = TestClient(app, follow_redirects=False)

    assert route_pack_ids_for_profile("governance") == (
        "canonical_shell",
        "canonical_core",
    )
    assert settings.enabled_route_pack_ids == (
        "canonical_shell",
        "canonical_core",
    )
    assert set(app.state.yuvin_route_inventory["class_counts"]) == {"canonical"}
    assert client.get("/").headers["location"] == "/console"
    assert client.get("/api/benchmark/runs").status_code == 404
    assert client.get("/api/igm-control-room/overview").status_code == 404


def test_alternate_profiles_surface_modes_and_route_pack_subsets_are_rejected(tmp_path):
    import pytest

    from yuvin.app_settings import YuvinAppSettings
    from yuvin.route_packs import route_pack_ids_for_profile

    with pytest.raises(ValueError, match="unsupported Consequence Layer profile"):
        route_pack_ids_for_profile("legacy_full")
    with pytest.raises(ValueError, match="surface mode"):
        route_pack_ids_for_profile("governance", surface_mode="compatibility")
    with pytest.raises(ValueError, match="route packs are fixed"):
        YuvinAppSettings.resolve(
            {
                "state_root": str(tmp_path / "state"),
                "enabled_route_pack_ids": ("canonical_core",),
            },
            environ={},
        )
