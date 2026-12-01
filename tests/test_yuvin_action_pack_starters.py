from __future__ import annotations

import json

from typer.testing import CliRunner


def test_github_starter_is_packaged_and_compiles_to_one_issue_contract():
    from yuvin.kernel.action_packs.starters import (
        load_action_pack_starter,
    )
    from yuvin.kernel.connector_definition_v2 import (
        compile_connector_definition,
    )

    starter = load_action_pack_starter("github-issue")
    compiled = compile_connector_definition(
        starter.render(),
        tenant_id="acme",
        environment_id="sandbox",
        effective_from="2026-08-11T00:00:00Z",
        expires_at="2027-08-11T00:00:00Z",
    )

    assert starter.starter_id == "github-issue"
    assert [action.action_type for action in compiled.action_contracts] == [
        "create_issue"
    ]
    assert compiled.network_policy["egress_hosts"] == ["api.github.com"]
    assert compiled.credential_manifest["credential_refs"] == [
        "github_app_private_key_ref"
    ]
    assert compiled.action_pack_manifest["actions"][0]["approval_required"] is True


def test_legacy_starter_import_reexports_the_canonical_catalog():
    from yuvin.kernel.action_pack_starters import (
        load_action_pack_starter as load_legacy_starter,
    )
    from yuvin.kernel.action_packs.starters import (
        load_action_pack_starter,
    )

    legacy = load_legacy_starter("github-issue")
    canonical = load_action_pack_starter("github-issue")

    assert legacy == canonical
    assert legacy.render() == canonical.render()


def test_cli_lists_and_initializes_github_starter_without_overwrite(tmp_path):
    from yuvin.kernel.action_pack_starters import (
        load_action_pack_starter,
    )
    from yuvin.cli import app

    runner = CliRunner()
    listed = runner.invoke(app, ["connectors", "starters"])
    initialized = runner.invoke(
        app,
        ["connectors", "init", "github-issue", "--output", str(tmp_path)],
    )
    generated = tmp_path / "github-issue.yaml"
    duplicate = runner.invoke(
        app,
        ["connectors", "init", "github-issue", "--output", str(tmp_path)],
    )

    assert listed.exit_code == 0
    assert json.loads(listed.output)["starter_ids"] == ["github-issue"]
    assert initialized.exit_code == 0
    assert generated.is_file()
    assert generated.read_text(encoding="utf-8") == load_action_pack_starter(
        "github-issue"
    ).render()
    receipt = json.loads(initialized.output)
    assert receipt == {
        "schema_version": "yuvin.action_pack_init_receipt.v1",
        "starter_id": "github-issue",
        "filename": "github-issue.yaml",
        "content_hash": receipt["content_hash"],
        "initialized": True,
        "executed": False,
        "next_safe_step": "Validate and compile the Action Pack; a qualified runtime binding is required before any provider call.",
    }
    assert "github_app_private_key_ref" not in initialized.output
    assert duplicate.exit_code == 3
    assert json.loads(duplicate.output)["reason_code"] == "action_pack_starter.destination_exists"


def test_cli_refuses_unknown_or_path_like_starter_ids(tmp_path):
    from yuvin.cli import app

    runner = CliRunner()
    unknown = runner.invoke(
        app,
        ["connectors", "init", "unknown", "--output", str(tmp_path)],
    )
    traversal = runner.invoke(
        app,
        ["connectors", "init", "../github-issue", "--output", str(tmp_path)],
    )

    assert unknown.exit_code == 3
    assert traversal.exit_code == 3
    assert list(tmp_path.iterdir()) == []
    assert json.loads(unknown.output)["reason_code"] == "action_pack_starter.unknown_starter"
    assert json.loads(traversal.output)["reason_code"] == "action_pack_starter.unknown_starter"


def test_generated_starter_validates_and_compiles_without_activation(tmp_path):
    from yuvin.cli import app

    runner = CliRunner()
    initialized = runner.invoke(
        app,
        ["connectors", "init", "github-issue", "--output", str(tmp_path)],
    )
    definition = tmp_path / "github-issue.yaml"
    compiled_path = tmp_path / "github-issue.compiled.json"
    validated = runner.invoke(app, ["connectors", "validate", "--file", str(definition)])
    compiled = runner.invoke(
        app,
        [
            "connectors",
            "compile",
            "--file",
            str(definition),
            "--tenant",
            "example-team",
            "--environment",
            "sandbox",
            "--output",
            str(compiled_path),
        ],
    )

    assert initialized.exit_code == 0
    assert validated.exit_code == 0
    assert compiled.exit_code == 0
    assert json.loads(validated.output)["action_ids"] == ["create_issue"]
    assert json.loads(compiled.output)["activated"] is False
    artifact = json.loads(compiled_path.read_text(encoding="utf-8"))
    assert artifact["bundle"]["qualification_tier"] == "development"
    assert artifact["bundle"]["activation_receipt"] == {}
