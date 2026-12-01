"""The built console SPA is served at /console with index fallback."""
from fastapi import FastAPI
from fastapi.testclient import TestClient


def _app(tmp_path, monkeypatch):
    import yuvin.operator.routes as rm

    monkeypatch.setattr(rm, "CONSOLE_DIR", tmp_path)
    app = FastAPI()
    rm.mount_console_ui(app)
    return TestClient(app)


def test_missing_build_returns_honest_503(tmp_path, monkeypatch):
    client = _app(tmp_path, monkeypatch)
    resp = client.get("/console")
    assert resp.status_code == 503
    assert resp.json()["error"] == "console_not_built"
    assert resp.json()["next_step"] == "Run the documented frontend build."


def test_index_and_spa_fallback(tmp_path, monkeypatch):
    (tmp_path / "index.html").write_text("<html>console</html>", encoding="utf-8")
    (tmp_path / "app.js").write_text("// js", encoding="utf-8")
    client = _app(tmp_path, monkeypatch)
    assert client.get("/console").status_code == 200
    assert client.get("/console/app.js").text == "// js"
    # unknown client-side route falls back to index.html
    assert "console" in client.get("/console/tasks/run-123").text


def test_no_path_traversal(tmp_path, monkeypatch):
    (tmp_path / "index.html").write_text("<html>console</html>", encoding="utf-8")
    client = _app(tmp_path, monkeypatch)
    resp = client.get("/console/..%2F..%2Froute_mounts.py")
    # must not serve files outside CONSOLE_DIR: fallback to index or 404
    assert "route_mounts" not in resp.text
