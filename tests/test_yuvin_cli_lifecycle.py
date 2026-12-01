import json

from typer.testing import CliRunner


def test_console_url_normalization():
    from yuvin.cli import _console_url

    assert _console_url("http://127.0.0.1:8765") == "http://127.0.0.1:8765/console"
    assert _console_url("http://127.0.0.1:8765/") == "http://127.0.0.1:8765/console"


def test_yuvin_open_targets_console_without_browser():
    from yuvin.cli import app

    result = CliRunner().invoke(app, ["open", "--base-url", "http://testserver/", "--no-browser"])

    assert result.exit_code == 0
    payload = json.loads(result.output)
    assert payload["console_url"] == "http://testserver/console"
    assert payload["executed"] is False


def test_yuvin_background_daemon_commands_are_absent():
    from yuvin.cli import app

    start = CliRunner().invoke(app, ["start"])
    stop = CliRunner().invoke(app, ["stop"])

    assert start.exit_code == 2
    assert stop.exit_code == 2
    assert "No such command 'start'" in start.output
    assert "No such command 'stop'" in stop.output


def test_yuvin_doctor_redacts_paths_and_reports_console(tmp_path):
    from yuvin.cli import app

    result = CliRunner().invoke(app, ["doctor", "--state-root", str(tmp_path)])

    assert result.exit_code == 0
    payload = json.loads(result.output)
    assert payload["ok"] is True
    assert payload["settings"]["state_root"] == "<configured>"
    assert payload["settings"]["action_db_path"] == "<configured>"
    assert payload["console_url"].endswith("/console")
    assert str(tmp_path) not in result.output
