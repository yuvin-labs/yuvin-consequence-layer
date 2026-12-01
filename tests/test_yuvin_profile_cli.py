from __future__ import annotations

from typer.testing import CliRunner


def test_profile_status_is_read_only_for_new_root(tmp_path):
    from yuvin.cli import app

    state = tmp_path / "state"
    result = CliRunner().invoke(app, ["profile-status", "--state-root", str(state)])

    assert result.exit_code == 0
    assert '"database_inspection_mode": "read_only"' in result.output
    assert '"classification": "new"' in result.output
    assert not (state / "installation_profile.sqlite3").exists()


def test_profile_command_exposes_only_governance_profile():
    from yuvin.cli import app

    result = CliRunner().invoke(app, ["profile"])

    assert result.exit_code == 0
    assert '"profile_id": "governance"' in result.output
    assert "enabled_pack_ids" not in result.output
    assert "capability" not in result.output.lower()


def test_legacy_profile_and_profile_mutation_commands_are_absent(tmp_path):
    from yuvin.cli import app

    runner = CliRunner()
    profile = runner.invoke(app, ["profile", "legacy_full"])
    migration = runner.invoke(
        app,
        [
            "profile-migrate",
            "legacy_full",
            "--expected-generation",
            "0",
            "--command-id",
            "removed-command",
            "--state-root",
            str(tmp_path / "state"),
        ],
    )
    legacy = runner.invoke(app, ["legacy", "status"])

    assert profile.exit_code != 0
    assert migration.exit_code != 0
    assert legacy.exit_code != 0
    assert not (tmp_path / "state" / "installation_profile.sqlite3").exists()
