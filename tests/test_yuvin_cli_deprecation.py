import inspect
import json

from typer.testing import CliRunner


def _streams(result):
    return result.output, getattr(result, "stderr", "")


def _runner():
    params = inspect.signature(CliRunner).parameters
    if "mix_stderr" in params:
        return CliRunner(mix_stderr=False)
    return CliRunner()


def test_yuvin_cli_canonical_command_emits_no_compatibility_warning():
    from yuvin.cli import app

    result = _runner().invoke(app, ["open", "--base-url", "http://testserver/", "--no-browser"])
    stdout, stderr = _streams(result)

    assert result.exit_code == 0
    assert json.loads(stdout)["console_url"] == "http://testserver/console"
    assert "deprecated" not in stdout.lower()
    assert "deprecated" not in stderr.lower()
