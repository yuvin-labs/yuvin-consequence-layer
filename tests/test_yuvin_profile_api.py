from fastapi.testclient import TestClient


def test_profile_status_api_is_read_only_and_redacted(tmp_path):
    from yuvin.app import create_yuvin_app
    from yuvin.app_settings import YuvinAppSettings

    console = tmp_path / "console"
    console.mkdir()
    (console / "index.html").write_text("<html>console</html>", encoding="utf-8")
    settings = YuvinAppSettings.resolve(
        {
            "state_root": str(tmp_path / "state"),
            "action_db_path": str(tmp_path / "state" / "action_state.sqlite3"),
            "console_asset_root": str(console),
        },
        environ={},
    )
    app = create_yuvin_app(settings=settings)

    payload = TestClient(app).get("/api/profile/status").json()

    assert payload["profile_id"] == "governance"
    assert payload["database_inspection_mode"] == "read_only"
    assert payload["bootstrap_recovery_intent_required"] is True
    assert payload["orphan_bootstrap_sidecars_fail_closed"] is True
    from yuvin.profile_migration import profile_status

    export_command, import_command = profile_status(
        tmp_path / "state"
    )["recovery_commands"]
    assert "--recipient-public-key-file <path>" in export_command
    assert "--recipient-private-key-file <path>" in import_command
    assert payload["profile_selection"]["selection_source"] in {"new_install_claim", "persisted_installation"}
    assert "secret_values" in payload
    assert str(tmp_path) not in str(payload)
