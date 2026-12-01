from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner


ROOT = Path(__file__).resolve().parents[1]
GITHUB = (
    ROOT
    / "yuvin"
    / "connectors"
    / "github"
    / "definitions"
    / "github.connector.v2.yaml"
)


def test_public_connector_selection_rejects_unselected_provider():
    from yuvin.connectors import require_supported_connector_id

    with pytest.raises(
        ValueError,
        match="^unsupported Consequence Layer connector: jira$",
    ):
        require_supported_connector_id("jira")


def test_connectors_validate_and_compile_cli(tmp_path: Path):
    from yuvin.cli import app

    runner = CliRunner()
    validated = runner.invoke(app, ["connectors", "validate", "--file", str(GITHUB)])
    assert validated.exit_code == 0, validated.output
    validation = json.loads(validated.output)
    assert validation["valid"] is True
    assert validation["connector_id"] == "github"
    assert validation["action_ids"] == [
        "create_issue",
        "close_issue",
    ]

    output = tmp_path / "github.compiled.json"
    compiled = runner.invoke(
        app,
        [
            "connectors",
            "compile",
            "--file",
            str(GITHUB),
            "--tenant",
            "tenant-a",
            "--environment",
            "sandbox",
            "--output",
            str(output),
        ],
    )
    assert compiled.exit_code == 0, compiled.output
    receipt = json.loads(compiled.output)
    assert receipt["compiled"] is True
    assert output.is_file()
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert payload["bundle"]["tenant_id"] == "tenant-a"
    assert payload["definition"]["connector"]["id"] == "github"


def test_connectors_inventory_cli_reports_no_unknown_paths():
    from yuvin.cli import app

    result = CliRunner().invoke(
        app,
        ["connectors", "inventory", "--repo-root", str(ROOT)],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["unclassified_external_call_paths"] == []
    assert payload["critical_counter_total"] == 0


def _compiled_github_bundle_file(tmp_path: Path) -> Path:
    from yuvin.kernel.connector_definition_v2 import (
        compile_connector_definition,
    )

    compiled = compile_connector_definition(
        GITHUB,
        tenant_id="tenant-a",
        environment_id="sandbox",
        effective_from="2026-08-11T00:00:00Z",
        expires_at="2027-08-11T00:00:00Z",
    )
    output = tmp_path / "github.compiled.json"
    output.write_text(json.dumps(compiled.to_dict(), sort_keys=True), encoding="utf-8")
    return output


def test_connectors_install_submits_compiled_bundle_through_api_client(
    tmp_path: Path,
    monkeypatch,
):
    from yuvin import cli
    from yuvin.cli import app

    calls = []

    def fake_command_api(**kwargs):
        calls.append(kwargs)
        return {
            "schema_version": "yuvin.connector_activation_command_receipt.v1",
            "command": kwargs["command"],
            "record_type": kwargs["record_type"],
            "successful": False,
            "reason_code": "product_control_command_pending_approval",
            "next_safe_step": "Approve the governed configuration meta-action.",
            "secret_values": "<never emitted>",
        }

    monkeypatch.setattr(cli, "_connector_product_control_command_api", fake_command_api)

    result = CliRunner().invoke(
        app,
        [
            "connectors",
            "install",
            "--file",
            str(_compiled_github_bundle_file(tmp_path)),
            "--base-url",
            "http://yuvin.example",
            "--tenant",
            "tenant-a",
            "--principal",
            "operator:connector",
            "--roles",
            "connector_admin,operator_command",
            "--command-id",
            "install-github",
        ],
    )

    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["record_type"] == "connector_bundle"
    assert payload["successful"] is False
    assert calls == [
        {
            "record_type": "connector_bundle",
            "command": "activate",
            "candidate": calls[0]["candidate"],
            "base_url": "http://yuvin.example",
            "tenant": "tenant-a",
            "principal": "operator:connector",
            "roles": "connector_admin,operator_command",
            "command_id": "install-github",
            "dependency_hashes": {},
        }
    ]
    assert calls[0]["candidate"]["connector_id"] == "github"
    assert calls[0]["candidate"]["tenant_id"] == "tenant-a"
    assert "api_key" not in json.dumps(calls[0]["candidate"]).lower()


def test_connectors_bind_builds_secret_ref_candidate_and_rejects_raw_tokens(
    monkeypatch,
):
    from yuvin import cli
    from yuvin.cli import app

    calls = []

    monkeypatch.setattr(
        cli,
        "_connector_product_control_command_api",
        lambda **kwargs: calls.append(kwargs)
        or {
            "schema_version": "yuvin.connector_activation_command_receipt.v1",
            "command": kwargs["command"],
            "record_type": kwargs["record_type"],
            "successful": False,
            "reason_code": "product_control_command_pending_approval",
            "next_safe_step": "Approve the governed connection meta-action.",
            "secret_values": "<never emitted>",
        },
    )

    valid = CliRunner().invoke(
        app,
        [
            "connectors",
            "bind",
            "--connector",
            "github",
            "--connection",
            "github-sandbox",
            "--secret-ref",
            "developer_encrypted/github_app_private_key_ref/v1",
            "--resource",
            "repo-id-1",
            "--environment",
            "sandbox",
            "--tenant",
            "tenant-a",
            "--created-at",
            "2026-08-12T00:00:00Z",
            "--command-id",
            "bind-github",
        ],
    )
    raw = CliRunner().invoke(
        app,
        [
            "connectors",
            "bind",
            "--connector",
            "github",
            "--connection",
            "github-sandbox",
            "--secret-ref",
            "sk_test_abc123",
            "--resource",
            "repo-id-1",
            "--environment",
            "sandbox",
            "--tenant",
            "tenant-a",
            "--command-id",
            "bind-raw-secret",
        ],
    )

    assert valid.exit_code == 0, valid.output
    candidate = calls[0]["candidate"]
    assert calls[0]["record_type"] == "connector_connection"
    assert calls[0]["command"] == "activate"
    assert candidate["schema_version"] == "yuvin.connector_connection_candidate.v1"
    assert candidate["secret_refs"] == [
        {"provider": "developer_encrypted", "name": "github_app_private_key_ref", "version": "v1"}
    ]
    assert candidate["required_scopes"] == ["issues:write", "metadata:read"]
    assert candidate["allowed_resources"] == ["repo-id-1"]
    assert candidate["created_at"] == "2026-08-12T00:00:00Z"
    assert raw.exit_code == 3
    assert json.loads(raw.output)["reason_code"] == "connector_secret_ref_not_reference"
    assert len(calls) == 1


def test_connectors_qualify_is_external_effect_guarded(monkeypatch, tmp_path: Path):
    from yuvin import cli
    from yuvin.cli import app

    calls = []
    evidence_file = tmp_path / "qualification-evidence.json"
    evidence_file.write_text(
        json.dumps(
            {
                "schema_version": "yuvin.action_pack_qualification_evidence_bundle.v1",
                "tested_source_commit": "b" * 40,
                "package_artifact": {
                    "encoding": "base64",
                    "content": "cGFja2FnZQ==",
                },
                "source_files": [],
                "case_observations": [],
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(
        cli,
        "_connector_qualification_campaign_api",
        lambda **kwargs: calls.append(kwargs)
        or {
            "schema_version": "yuvin.connector_qualification_command_receipt.v1",
            "qualification_started": False,
            "successful": False,
            "reason_code": "selected_action_qualification_runner_unavailable",
            "next_safe_step": "Implement and configure the selected-action qualification runner.",
        },
    )

    missing_confirmation = CliRunner().invoke(
        app,
        [
            "connectors",
            "qualify",
            "--connector",
            "github",
            "--action",
            "create_issue",
            "--connection",
            "github-sandbox",
            "--environment",
            "sandbox",
            "--resource",
            "repo-id-1",
            "--campaign-id",
            "campaign-1",
            "--max-effect-count",
            "1",
        ],
    )
    production = CliRunner().invoke(
        app,
        [
            "connectors",
            "qualify",
            "--connector",
            "github",
            "--action",
            "create_issue",
            "--connection",
            "github-sandbox",
            "--environment",
            "production",
            "--resource",
            "repo-id-1",
            "--campaign-id",
            "campaign-2",
            "--max-effect-count",
            "1",
            "--confirm-external-effects",
        ],
    )
    guarded = CliRunner().invoke(
        app,
        [
            "connectors",
            "qualify",
            "--connector",
            "github",
            "--action",
            "create_issue",
            "--connection",
            "github-sandbox",
            "--environment",
            "sandbox",
            "--resource",
            "repo-id-1",
            "--campaign-id",
            "campaign-3",
            "--max-effect-count",
            "1",
            "--confirm-external-effects",
            "--evidence-file",
            str(evidence_file),
            "--base-url",
            "http://yuvin.example",
            "--tenant",
            "tenant-a",
        ],
    )

    assert missing_confirmation.exit_code == 3
    assert json.loads(missing_confirmation.output)["reason_code"] == "external_effect_confirmation_required"
    assert production.exit_code == 3
    assert json.loads(production.output)["reason_code"] == "external_qualification_sandbox_required"
    assert guarded.exit_code == 0, guarded.output
    assert calls == [
        {
            "connector_id": "github",
            "action_type": "create_issue",
            "connection_id": "github-sandbox",
            "environment": "sandbox",
            "resource": "repo-id-1",
            "campaign_id": "campaign-3",
            "max_effect_count": 1,
            "cleanup_policy": "manual_cleanup_required",
            "qualification_evidence": json.loads(evidence_file.read_text(encoding="utf-8")),
            "base_url": "http://yuvin.example",
            "tenant": "tenant-a",
            "principal": "",
            "roles": "connector_admin,operator_command",
        }
    ]


def test_connectors_status_joins_runtime_readiness_without_mutation(monkeypatch):
    from yuvin import cli
    from yuvin.cli import app

    calls = []

    def fake_status_api(**kwargs):
        calls.append(kwargs)
        return {
            "schema_version": "yuvin.connector_action_pack_status.v1",
            "connector_id": kwargs["connector_id"],
            "action_type": kwargs["action_type"],
            "environment": kwargs["environment"],
            "installed_bundle": True,
            "connection_ready": True,
            "qualification_active": False,
            "runtime_factory_present": True,
            "runtime_binding_ready": False,
            "worker_healthy": True,
            "bounded_pilot_ready": False,
            "enterprise_release_qualified": False,
            "successful": False,
            "next_safe_step": "Run external sandbox qualification for github/create_issue.",
            "secret_values": "<never emitted>",
        }

    monkeypatch.setattr(cli, "_connector_status_api", fake_status_api)

    result = CliRunner().invoke(
        app,
        [
            "connectors",
            "status",
            "--connector",
            "github",
            "--action",
            "create_issue",
            "--environment",
            "sandbox",
            "--base-url",
            "http://yuvin.example",
            "--tenant",
            "tenant-a",
        ],
    )

    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["installed_bundle"] is True
    assert payload["qualification_active"] is False
    assert payload["runtime_binding_ready"] is False
    assert payload["enterprise_release_qualified"] is False
    assert calls == [
        {
            "connector_id": "github",
            "action_type": "create_issue",
            "environment": "sandbox",
            "base_url": "http://yuvin.example",
            "tenant": "tenant-a",
            "principal": "",
            "roles": "viewer,connector_admin,operator_command",
        }
    ]
