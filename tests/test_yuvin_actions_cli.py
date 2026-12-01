import json

from typer.testing import CliRunner


class _FakeResponse:
    def __init__(self, payload):
        self._payload = payload

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def read(self):
        return json.dumps(self._payload).encode("utf-8")


def test_yuvin_actions_list_uses_versioned_api_headers(monkeypatch):
    import yuvin.actions as actions_module
    from yuvin.cli import app

    captured = {}

    def fake_urlopen(request, timeout):
        captured["url"] = request.full_url
        captured["headers"] = dict(request.header_items())
        captured["method"] = request.get_method()
        return _FakeResponse({"data": {"actions": []}})

    monkeypatch.setattr(actions_module, "urlopen", fake_urlopen)

    result = CliRunner().invoke(
        app,
        [
            "actions",
            "list",
            "--base-url",
            "http://testserver",
            "--tenant",
            "tenant-1",
            "--principal",
            "viewer:1",
            "--roles",
            "viewer",
            "--state",
            "PENDING_APPROVAL",
        ],
    )

    assert result.exit_code == 0
    assert captured["method"] == "GET"
    assert captured["url"] == "http://testserver/api/v1/actions?state=PENDING_APPROVAL&limit=100"
    assert captured["headers"]["X-yuvin-tenant"] == "tenant-1"
    assert captured["headers"]["X-yuvin-principal"] == "viewer:1"
    assert captured["headers"]["X-yuvin-roles"] == "viewer"


def test_yuvin_actions_command_posts_expected_version_and_idempotency(monkeypatch):
    import yuvin.actions as actions_module
    from yuvin.cli import app

    captured = {}

    def fake_urlopen(request, timeout):
        captured["url"] = request.full_url
        captured["headers"] = dict(request.header_items())
        captured["method"] = request.get_method()
        captured["body"] = json.loads(request.data.decode("utf-8"))
        return _FakeResponse({"data": {"recorded": True, "executed": False}})

    monkeypatch.setattr(actions_module, "urlopen", fake_urlopen)

    result = CliRunner().invoke(
        app,
        [
            "actions",
            "command",
            "action-1",
            "approve",
            "--expected-state",
            "PENDING_APPROVAL",
            "--expected-state-version",
            "3",
            "--command-id",
            "cmd-1",
            "--base-url",
            "http://testserver",
            "--tenant",
            "tenant-1",
            "--principal",
            "operator:1",
            "--roles",
            "authority,operator_command",
        ],
    )

    assert result.exit_code == 0
    assert captured["method"] == "POST"
    assert captured["url"] == "http://testserver/api/v1/actions/action-1/commands/approve"
    assert captured["headers"]["Idempotency-key"] == "cmd-1"
    assert captured["body"] == {"expected_state": "PENDING_APPROVAL", "expected_state_version": 3, "note": ""}


def test_yuvin_api_client_sends_trusted_operator_token_when_configured(monkeypatch):
    from yuvin.actions import trusted_action_headers

    monkeypatch.setenv("YUVIN_TRUSTED_OPERATOR_TOKEN", "operator-secret")

    headers = trusted_action_headers(
        tenant="tenant-1",
        principal="operator:1",
        roles="connector_admin,operator_command",
    )

    assert headers["X-Yuvin-Operator-Token"] == "operator-secret"


def test_yuvin_actions_legacy_migration_inventory_is_absent():
    from yuvin.cli import app

    result = CliRunner().invoke(app, ["actions", "migrate-dry-run"])

    assert result.exit_code == 2
    assert "No such command 'migrate-dry-run'" in result.output
