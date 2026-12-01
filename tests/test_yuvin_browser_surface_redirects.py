from fastapi.testclient import TestClient


def _client(tmp_path, *, build_console=True):
    from yuvin.app import create_yuvin_app
    from yuvin.app_settings import YuvinAppSettings

    console_dir = tmp_path / "console"
    if build_console:
        console_dir.mkdir(parents=True)
        (console_dir / "index.html").write_text(
            "<html><body>Yuvin console</body></html>",
            encoding="utf-8",
        )
        (console_dir / "app.abc123.js").write_text(
            "console.log('ok')",
            encoding="utf-8",
        )
    settings = YuvinAppSettings.resolve(
        {
            "state_root": str(tmp_path / "state"),
            "action_db_path": str(tmp_path / "state" / "actions.sqlite3"),
            "console_asset_root": str(console_dir),
        },
        environ={},
    )
    return TestClient(create_yuvin_app(settings=settings), follow_redirects=False)


def test_only_root_and_console_remain_as_browser_entrypoints(tmp_path):
    client = _client(tmp_path)

    root = client.get("/?next=https://evil.example")

    assert root.status_code == 307
    assert root.headers["location"] == "/console"
    for retired in (
        "/agent",
        "/welcome",
        "/legacy",
        "/console-compat",
        "/console-next",
    ):
        assert client.get(retired).status_code == 404


def test_console_assets_headers_spa_fallback_and_missing_build(tmp_path):
    client = _client(tmp_path)

    index = client.get("/console")
    spa = client.get("/console/tasks/run-1")
    asset = client.get("/console/app.abc123.js")
    missing = _client(tmp_path / "missing", build_console=False).get("/console")

    assert index.status_code == 200
    assert "no-store" in index.headers["cache-control"]
    assert "default-src 'self'" in index.headers["content-security-policy"]
    assert "Yuvin console" in spa.text
    assert asset.text == "console.log('ok')"
    assert "immutable" in asset.headers["cache-control"]
    assert missing.status_code == 503
    assert missing.json()["error"] == "console_not_built"
    assert missing.json()["executed"] is False


def test_console_path_traversal_and_api_html_fallback_fail_closed(tmp_path):
    client = _client(tmp_path)

    traversal = client.get("/console/..%2F..%2Froute_mounts.py")
    api_miss = client.get("/api/not-a-console-route")

    assert traversal.status_code == 404
    assert "route_mounts" not in traversal.text
    assert api_miss.status_code == 404
    assert "<html" not in api_miss.text.lower()
