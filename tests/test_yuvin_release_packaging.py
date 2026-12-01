from __future__ import annotations

import io
import json
import tarfile
import tomllib
import zipfile
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
EXPECTED_CONNECTOR_DOCUMENT_PATHS = (
    "yuvin/connectors/github/README.md",
    "yuvin/connectors/github/docs/ACTION_CATALOG.md",
    "yuvin/connectors/github/docs/ARCHITECTURE.md",
    "yuvin/connectors/github/docs/OPERATIONS.md",
    "yuvin/connectors/github/docs/QUALIFICATION.md",
    "yuvin/connectors/github/docs/SECURITY.md",
    "yuvin/connectors/stripe/README.md",
    "yuvin/connectors/stripe/docs/ACTION_CATALOG.md",
    "yuvin/connectors/stripe/docs/ARCHITECTURE.md",
    "yuvin/connectors/stripe/docs/OPERATIONS.md",
    "yuvin/connectors/stripe/docs/QUALIFICATION.md",
    "yuvin/connectors/stripe/docs/SECURITY.md",
)


def _closure_package_data() -> set[str]:
    closure = json.loads(
        (ROOT / "yuvin/retained_module_closure.v1.json").read_text(
            encoding="utf-8"
        )
    )
    return set(closure["package_data"])


def _write_sdist(path: Path, payloads: dict[str, bytes]) -> None:
    _write_raw_sdist(
        path,
        [
            (f"yuvin-0.1.0/{relative}", payload)
            for relative, payload in sorted(payloads.items())
        ],
    )


def _write_raw_sdist(
    path: Path,
    members: list[tuple[str, bytes]],
) -> None:
    with tarfile.open(path, "w:gz") as archive:
        for raw_name, payload in members:
            member = tarfile.TarInfo(raw_name)
            member.size = len(payload)
            archive.addfile(member, io.BytesIO(payload))


def _rewrite_wheel_member(
    source: Path,
    target: Path,
    member_name: str,
    replacement: bytes,
) -> None:
    with zipfile.ZipFile(source) as original, zipfile.ZipFile(target, "w") as altered:
        for member in original.infolist():
            payload = original.read(member.filename)
            altered.writestr(
                member,
                replacement if member.filename == member_name else payload,
            )


def test_release_manifest_requires_yuvin_and_console_assets():
    import scripts.build_yuvin_release as release
    from scripts.check_yuvin_product_boundary import scan_product_boundary

    payload = release.build_release_manifest()

    assert payload["schema_version"] == "yuvin.release_build.v1"
    assert "yuvin" in payload["wheel_required_packages"]
    assert payload["console_build_manifest"]["index_present"] is True
    assert payload["python_artifact_manifest"]["wheel"]["console_file_count"] > 0
    assert payload["python_artifact_manifest"]["sdist"]["console_file_count"] > 0
    assert payload["python_artifact_manifest"]["installed_wheel_smoke"]["console_status_code"] == 200
    assert payload["python_artifact_manifest"]["installed_wheel_smoke"]["new_install_profile_id"] == "governance"
    assert payload["python_artifact_manifest"]["installed_wheel_smoke"]["api_chat_status_code"] == 404
    assert payload["python_artifact_manifest"]["installed_wheel_smoke"].get(
        "action_pack_starter_rendered",
        False,
    ) is True
    assert payload["python_artifact_manifest"]["installed_wheel_smoke"].get(
        "connector_inventory_record_count",
        0,
    ) == 2
    assert payload["python_artifact_manifest"]["installed_wheel_smoke"].get(
        "console_assets_functional",
        False,
    ) is True
    assert payload["python_artifact_manifest"]["installed_wheel_smoke"][
        "non_product_imports_found"
    ] == []
    assert payload["python_artifact_manifest"]["wheel"][
        "forbidden_content_count"
    ] == 0
    assert payload["python_artifact_manifest"]["sdist"][
        "forbidden_content_count"
    ] == 0
    assert payload["failure_count"] == 0
    assert scan_product_boundary(ROOT)["failure_count"] == 0
    assert payload["normalized_manifest_hash"] == release.build_release_manifest()["normalized_manifest_hash"]


def test_release_manifest_forbidden_package_parts_are_explicit():
    import scripts.build_yuvin_release as release

    payload = release.build_release_manifest()

    assert ".env" in payload["sdist_forbidden_parts"]
    assert "node_modules" in payload["sdist_forbidden_parts"]
    assert ".pytest_tmp" in payload["sdist_forbidden_parts"]
    assert "benchmarks" in payload["sdist_forbidden_parts"]
    assert "evals" in payload["sdist_forbidden_parts"]
    assert "validation" in payload["sdist_forbidden_parts"]
    assert "build" in payload["sdist_forbidden_parts"]
    assert ".yuvin" in payload["sdist_forbidden_parts"]


def test_release_manifest_can_require_clean_archive_source():
    import scripts.build_yuvin_release as release

    payload = release.build_release_manifest(source_mode="worktree")

    assert payload["source_mode"] == "worktree"
    assert payload["built_from_git_archive"] is False


def test_release_manifest_has_no_retired_vscode_release_dependency():
    import scripts.build_yuvin_release as release

    payload = release.build_release_manifest()

    assert "vscode_build_manifest" not in payload


def test_python_distribution_contains_only_yuvin_packages_and_dependencies():
    project = tomllib.loads(
        (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    )

    assert project["project"]["name"] == "yuvin"
    assert project["project"]["authors"] == [{"name": "Yuvin"}]
    assert set(project["project"]["dependencies"]) == {
        "pydantic>=2.0",
        "fastapi>=0.110",
        "python-multipart>=0.0.20",
        "uvicorn>=0.27",
        "httpx>=0.27",
        "typer>=0.12",
        "rich>=13.7",
        "pyyaml>=6.0",
        "cryptography>=41.0",
        "PyNaCl>=1.5",
    }
    assert set(project["project"]["optional-dependencies"]) == {"dev", "postgres", "decision"}
    assert project["project"]["optional-dependencies"]["decision"] == [
        "scikit-learn>=1.5,<2"
    ]
    assert project["project"]["optional-dependencies"]["postgres"] == [
        "psycopg[binary,pool]>=3.2,<4"
    ]
    assert set(project["project"]["scripts"]) == {"yuvin", "yuvin-passport"}
    includes = set(project["tool"]["setuptools"]["packages"]["find"]["include"])
    assert includes == {"yuvin*", "yuvin_passport*"}

    package_data = project["tool"]["setuptools"]["package-data"]
    assert set(package_data) == {
        "yuvin.operator",
        "yuvin.connectors",
        "yuvin.kernel.action_packs",
    }
    assert package_data["yuvin.kernel.action_packs"] == [
        "templates/*.yaml"
    ]
    connector_data = set(package_data["yuvin.connectors"])
    assert connector_data == {
        "connector_path_inventory.v1.json",
        "schemas/*.json",
        "github/README.md",
        "github/connector.package.v1.json",
        "github/definitions/github.connector.v2.yaml",
        "github/docs/ACTION_CATALOG.md",
        "github/docs/ARCHITECTURE.md",
        "github/docs/OPERATIONS.md",
        "github/docs/QUALIFICATION.md",
        "github/docs/SECURITY.md",
        "stripe/README.md",
        "stripe/connector.package.v1.json",
        "stripe/definitions/stripe.connector.v2.yaml",
        "stripe/docs/ACTION_CATALOG.md",
        "stripe/docs/ARCHITECTURE.md",
        "stripe/docs/OPERATIONS.md",
        "stripe/docs/QUALIFICATION.md",
        "stripe/docs/SECURITY.md",
    }


def test_release_selection_requires_only_selected_connector_definitions():
    import scripts.build_yuvin_release_source_selection as source_selection

    platform_definition = (
        "yuvin/connectors/stripe/definitions/"
        "stripe_platform.connector.v3.yaml"
    )

    assert (
        "yuvin/connectors/stripe/definitions/stripe.connector.v2.yaml"
        in source_selection.REQUIRED_SELECTED_PATHS
    )
    assert platform_definition not in source_selection.REQUIRED_SELECTED_PATHS


def test_release_selection_accepts_only_exact_canonical_remediation_proof():
    import scripts.build_yuvin_release_source_selection as source_selection

    accepted = {
        ".superpowers/sdd/2026-08-20-yuvin-only-extraction/"
        "canonical-remediation-deletion-manifest.json",
        ".superpowers/sdd/2026-08-21-yuvin-canonical-remediation/"
        "task-3-report.md",
    }

    assert source_selection.ACCEPTED_AUDIT_PROOF_PATHS == frozenset(accepted)
    assert accepted <= source_selection.REQUIRED_SELECTED_PATHS
    for path in accepted:
        assert source_selection.classify_path(path) == (
            "include",
            "accepted_audit_proof",
        )
    assert source_selection.classify_path(
        ".superpowers/sdd/unreviewed/report.md"
    ) == ("exclude", "audit_proof")


def test_built_artifacts_and_installed_wheel_contain_only_selected_connector_actions(
    tmp_path,
):
    import scripts.build_yuvin_release as release

    expected_keys = [
        "github:close_issue",
        "github:create_issue",
        "stripe:issue_refund",
    ]
    platform_definition = (
        "yuvin/connectors/stripe/definitions/"
        "stripe_platform.connector.v3.yaml"
    )
    evidence_dir = tmp_path / "connector-artifacts"
    payload = release.build_release_manifest(evidence_dir=evidence_dir)
    artifacts = payload["python_artifact_manifest"]
    for artifact_kind in ("wheel", "sdist"):
        artifact = artifacts[artifact_kind]
        assert artifact["connector_action_keys"] == expected_keys
        assert artifact["connector_action_count"] == 3
        assert artifact["connector_definition_paths"] == [
            "yuvin/connectors/github/definitions/github.connector.v2.yaml",
            "yuvin/connectors/stripe/definitions/stripe.connector.v2.yaml",
        ]
        assert artifact["connector_document_paths"] == list(
            EXPECTED_CONNECTOR_DOCUMENT_PATHS
        )
        assert artifact["connector_asset_paths"] == sorted(
            [
                "yuvin/connectors/github/definitions/github.connector.v2.yaml",
                "yuvin/connectors/stripe/definitions/stripe.connector.v2.yaml",
                *EXPECTED_CONNECTOR_DOCUMENT_PATHS,
            ]
        )
        assert platform_definition not in artifact["content_paths"]

    smoke = artifacts["installed_wheel_smoke"]
    assert smoke["connector_action_keys"] == expected_keys
    assert smoke["nonselected_action_error"] == (
        "connector.action_not_declared"
    )
    assert smoke["removed_connector_modules_found"] == []
    assert smoke["test_registry_exports_found"] == []


@pytest.mark.parametrize("archive_kind", ("wheel", "sdist"))
def test_archive_report_rejects_an_extra_connector_document(archive_kind):
    import scripts.build_yuvin_release as release

    contents = {
        path: (ROOT / path).read_bytes()
        for path in (
            *release.CONNECTOR_DEFINITION_PATHS,
            *EXPECTED_CONNECTOR_DOCUMENT_PATHS,
        )
    }
    extra_document = "yuvin/connectors/github/docs/LEGACY_ACTION.md"
    contents[extra_document] = b"# Removed action\n"
    names = sorted(
        {
            *release.REQUIRED_PYTHON_ARTIFACT_PATHS,
            *contents,
        }
    )

    report = release._archive_report(
        archive_kind=archive_kind,
        names=names,
        hashes={name: "sha256:" + "a" * 64 for name in names},
        contents=contents,
        source_root=ROOT,
        artifact_sha256="sha256:" + "b" * 64,
        distribution_name="yuvin",
    )

    assert report["connector_definition_paths"] == list(
        release.CONNECTOR_DEFINITION_PATHS
    )
    assert extra_document in report["content_paths"]
    assert extra_document in report["connector_asset_paths"]
    assert f"{archive_kind}_connector_document_set_mismatch" in (
        report["failures"]
    )


def test_release_path_policy_rejects_non_product_and_credential_content():
    import scripts.build_yuvin_release as release

    forbidden = (
        "benchmarks/beam/runner.py",
        "evals/yuvin_pilot/campaign.py",
        "validation/receipt.json",
        "build/lib/yuvin/app.py",
        ".yuvin/action_state.sqlite3",
        "core/private_credentials/provider.json",
        "core/credentials/service-account.json",
        "yuvin/secrets/operator-token.txt",
        "dashboard/static/console/.env.production",
        "connector/client.pem",
    )
    assert all(release._is_forbidden_package_path(path) for path in forbidden)
    assert not release._is_forbidden_package_path("yuvin/app.py")
    assert not release._is_forbidden_package_path(
        "yuvin/connectors/github/connector.package.v1.json"
    )

    historical = (
        "igm/cli.py",
        "core/kernel.py",
        "dashboard/server.py",
        "company_os/adapter.py",
        "company_memory/store.py",
        "research/experiment.py",
        "benchmark/runner.py",
        "eval/campaign.py",
        "legacy/compat.py",
    )
    assert all(release._is_historical_namespace_path(path) for path in historical)
    assert not release._is_historical_namespace_path("yuvin/app.py")


def test_built_artifacts_are_yuvin_only_and_include_connector_assets():
    import scripts.build_yuvin_release as release

    payload = release.build_release_manifest()
    artifacts = payload["python_artifact_manifest"]
    required = set(artifacts["wheel"]["required_paths"])
    expected_required = {
        "yuvin/app.py",
        "yuvin/service_container.py",
        "yuvin/kernel/action_lifecycle.py",
        "yuvin/connectors/github/connector.package.v1.json",
        "yuvin/connectors/stripe/connector.package.v1.json",
        "yuvin/operator/static/console/index.html",
    }
    expected_packaged_assets = {
        "yuvin/connectors/connector_path_inventory.v1.json",
        "yuvin/connectors/schemas/connector_compiled_v2.schema.json",
        "yuvin/connectors/github/definitions/github.connector.v2.yaml",
        "yuvin/connectors/github/docs/OPERATIONS.md",
        "yuvin/connectors/stripe/definitions/stripe.connector.v2.yaml",
        "yuvin/connectors/stripe/docs/OPERATIONS.md",
        "yuvin/kernel/action_packs/templates/github-issue.yaml",
    }
    closure_package_data = _closure_package_data()

    assert artifacts["wheel"]["distribution_name"] == "yuvin"
    assert artifacts["sdist"]["distribution_name"] == "yuvin"
    assert required == expected_required
    for artifact_kind in ("wheel", "sdist"):
        artifact = artifacts[artifact_kind]
        assert expected_packaged_assets <= set(artifact["content_paths"])
        assert set(artifact.get("required_package_data_paths", [])) == (
            closure_package_data
        )
        assert closure_package_data <= set(artifact["content_paths"])
        assert artifact.get("missing_required_package_data", ["missing"]) == []
    assert any(
        path.startswith("yuvin_passport/")
        for path in artifacts["wheel"]["content_paths"]
    )
    assert artifacts["wheel"]["historical_namespace_count"] == 0
    assert artifacts["sdist"]["historical_namespace_count"] == 0
    assert not artifacts["wheel"]["missing_required_paths"]
    assert not artifacts["sdist"]["missing_required_paths"]
    assert not artifacts["wheel"].get("missing_console_assets", ["missing"])
    assert not artifacts["sdist"].get("missing_console_assets", ["missing"])


def test_wheel_report_rejects_its_embedded_index_without_referenced_assets(
    tmp_path,
):
    import scripts.build_yuvin_release as release

    wheel_path = tmp_path / "yuvin-0.1.0-py3-none-any.whl"
    payloads = {
        name: b"fixture"
        for name in release.REQUIRED_PYTHON_ARTIFACT_PATHS
    }
    payloads["yuvin/operator/static/console/index.html"] = b"""<!doctype html>
<script type="module" src="/console/assets/app.js"></script>
<link rel="stylesheet" href="/console/assets/app.css">
"""
    with zipfile.ZipFile(wheel_path, "w") as archive:
        for relative, payload in payloads.items():
            archive.writestr(relative, payload)

    report = release._wheel_content_manifest(wheel_path, source_root=ROOT)

    assert report.get("missing_console_assets", []) == [
        "yuvin/operator/static/console/assets/app.css",
        "yuvin/operator/static/console/assets/app.js",
    ]
    assert "wheel_console_referenced_assets_missing" in report["failures"]
    assert report["failure_count"] > 0


def test_wheel_report_uses_altered_archive_index_not_source_index(tmp_path):
    import scripts.build_yuvin_release as release

    wheel_path = tmp_path / "yuvin-0.1.0-py3-none-any.whl"
    names = set(release.REQUIRED_PYTHON_ARTIFACT_PATHS) | _closure_package_data()
    payloads = {name: b"fixture" for name in names}
    payloads["yuvin/operator/static/console/index.html"] = b"""<!doctype html>
<link rel="stylesheet" href="/console/assets/index-B3AX54eb.css">
<SCRIPT data-order="first" SRC = "/console/assets/missing.js" TYPE="module"></SCRIPT>
"""
    with zipfile.ZipFile(wheel_path, "w") as archive:
        for relative, payload in payloads.items():
            archive.writestr(relative, payload)

    report = release._wheel_content_manifest(wheel_path, source_root=ROOT)

    assert report.get("missing_console_assets", []) == [
        "yuvin/operator/static/console/assets/missing.js"
    ]
    assert "wheel_console_referenced_assets_missing" in report["failures"]


def test_installed_smoke_detects_whitespace_form_missing_console_asset(
    tmp_path,
):
    import scripts.build_yuvin_release as release

    evidence_dir = tmp_path / "base"
    manifest = release.build_release_manifest(evidence_dir=evidence_dir)
    wheel_report = manifest["python_artifact_manifest"]["wheel"]
    source_wheel = evidence_dir / wheel_report["relative_path"]
    altered_dir = tmp_path / "altered"
    altered_dir.mkdir()
    altered_wheel = altered_dir / source_wheel.name
    _rewrite_wheel_member(
        source_wheel,
        altered_wheel,
        "yuvin/operator/static/console/index.html",
        b"""<!doctype html>
<link rel="stylesheet" href="/console/assets/index-B3AX54eb.css">
<SCRIPT data-order="first" SRC = "/console/assets/missing.js" TYPE="module"></SCRIPT>
""",
    )

    smoke = release._installed_wheel_smoke(altered_wheel)

    assert smoke["console_referenced_assets"] == [
        "assets/index-B3AX54eb.css",
        "assets/missing.js",
    ]
    assert smoke["console_asset_failures"] == ["assets/missing.js"]
    assert smoke["console_assets_functional"] is False
    assert "installed_wheel_console_assets_not_functional" in smoke["failures"]


def test_sdist_report_rejects_missing_closure_listed_package_data(tmp_path):
    import scripts.build_yuvin_release as release

    omitted = {
        "yuvin/connectors/connector_path_inventory.v1.json",
        "yuvin/kernel/action_packs/templates/github-issue.yaml",
    }
    names = (
        set(release.REQUIRED_PYTHON_ARTIFACT_PATHS)
        | _closure_package_data()
    ) - omitted
    payloads = {name: b"fixture" for name in names}
    payloads["yuvin/operator/static/console/index.html"] = (
        ROOT / "yuvin/operator/static/console/index.html"
    ).read_bytes()
    sdist_path = tmp_path / "yuvin-0.1.0.tar.gz"
    _write_sdist(sdist_path, payloads)

    report = release._sdist_content_manifest(sdist_path, source_root=ROOT)

    assert report.get("archive_layout_valid") is True
    assert set(report.get("missing_required_package_data", [])) == omitted
    assert "sdist_required_package_data_missing" in report["failures"]


def test_sdist_report_rejects_unsafe_ambiguous_or_wrong_roots(tmp_path):
    import scripts.build_yuvin_release as release

    complete_names = (
        set(release.REQUIRED_PYTHON_ARTIFACT_PATHS)
        | _closure_package_data()
    )
    renamed_complete_members = [
        (
            f"renamed-0.1.0/{name}",
            (
                (ROOT / "yuvin/operator/static/console/index.html").read_bytes()
                if name == "yuvin/operator/static/console/index.html"
                else b"complete-fixture"
            ),
        )
        for name in sorted(complete_names)
    ]
    cases = {
        "absolute": [("/yuvin-0.1.0/yuvin/app.py", b"absolute")],
        "traversal": [("yuvin-0.1.0/../yuvin/app.py", b"traversal")],
        "backslash": [(r"yuvin-0.1.0\yuvin\app.py", b"backslash")],
        "ambiguous": [("yuvin-0.1.0//yuvin/app.py", b"ambiguous")],
        "duplicate": [
            ("yuvin-0.1.0/yuvin/app.py", b"first"),
            ("yuvin-0.1.0/yuvin/app.py", b"second"),
        ],
        "multiple_roots": [
            ("yuvin-0.1.0/yuvin/app.py", b"first-root"),
            ("other-0.1.0/yuvin/service_container.py", b"second-root"),
        ],
        "renamed_root": renamed_complete_members,
    }
    observed = {}
    for case_name, members in cases.items():
        case_dir = tmp_path / case_name
        case_dir.mkdir()
        sdist_path = case_dir / "yuvin-0.1.0.tar.gz"
        _write_raw_sdist(sdist_path, members)

        report = release._sdist_content_manifest(sdist_path, source_root=ROOT)
        observed[case_name] = {
            "layout_valid": report.get("archive_layout_valid"),
            "layout_failure": "sdist_archive_layout_invalid"
            in report["failures"],
            "content_path_count": len(report["content_paths"]),
            "missing_required_count": len(report["missing_required_paths"]),
            "missing_package_data_count": len(
                report["missing_required_package_data"]
            ),
            "referenced_console_count": len(
                report["referenced_console_assets"]
            ),
        }

    assert observed == {
        case_name: {
            "layout_valid": False,
            "layout_failure": True,
            "content_path_count": 0,
            "missing_required_count": len(
                release.REQUIRED_PYTHON_ARTIFACT_PATHS
            ),
            "missing_package_data_count": len(_closure_package_data()),
            "referenced_console_count": 0,
        }
        for case_name in cases
    }


def test_sdist_report_rejects_regular_file_ancestors_in_any_member_order(
    tmp_path,
):
    import scripts.build_yuvin_release as release

    ancestor = ("yuvin-0.1.0/yuvin", b"regular-file-ancestor")
    descendant = ("yuvin-0.1.0/yuvin/app.py", b"descendant")
    observed = {}
    for case_name, members in {
        "ancestor_first": [ancestor, descendant],
        "descendant_first": [descendant, ancestor],
    }.items():
        case_dir = tmp_path / case_name
        case_dir.mkdir()
        sdist_path = case_dir / "yuvin-0.1.0.tar.gz"
        _write_raw_sdist(sdist_path, members)

        report = release._sdist_content_manifest(sdist_path, source_root=ROOT)
        observed[case_name] = {
            "layout_valid": report["archive_layout_valid"],
            "layout_findings": report["archive_layout_findings"],
            "layout_failure": "sdist_archive_layout_invalid"
            in report["failures"],
        }

    assert observed == {
        case_name: {
            "layout_valid": False,
            "layout_findings": [
                "sdist_regular_file_has_descendants",
            ],
            "layout_failure": True,
        }
        for case_name in ("ancestor_first", "descendant_first")
    }


def test_archive_report_fails_closed_if_tracked_research_enters_artifact():
    import scripts.build_yuvin_release as release

    names = list(release.REQUIRED_PYTHON_ARTIFACT_PATHS)
    names.extend(
        [
            "igm/cli.py",
            "core/kernel.py",
            "dashboard/server.py",
            "benchmarks/beam/runner.py",
            "evals/yuvin_pilot/campaign.py",
        ]
    )
    report = release._archive_report(
        archive_kind="wheel",
        names=names,
        hashes={name: "sha256:" + "a" * 64 for name in names},
        source_root=ROOT,
        artifact_sha256="sha256:" + "b" * 64,
        distribution_name="yuvin",
    )

    assert report["failure_count"] > 0
    assert report["forbidden_content_count"] == 2
    assert report["historical_namespace_count"] == 3
    assert "wheel_forbidden_content" in report["failures"]
    assert "wheel_historical_namespace_content" in report["failures"]


def test_archive_report_rejects_agent_os_and_cell_proposal_member_content():
    from scripts import build_yuvin_release as release

    path = "yuvin/kernel/bad.py"
    payload = (
        b"SCHEMA = 'igm.agent_os.receipt.v1'\n"
        b"USER_AGENT = 'igm-agent-os-github-proof'\n"
        b"class AgentOSReceipt: pass\n"
        b"class CellProposal: pass\n"
        b"class SubCellProposal: pass\n"
    )
    report = release._archive_report(
        archive_kind="wheel",
        names=[path],
        hashes={path: "sha256:" + "1" * 64},
        contents={path: payload},
        source_root=ROOT,
        artifact_sha256="sha256:" + "2" * 64,
        distribution_name="yuvin",
    )

    assert report.get("forbidden_product_identity_count") == 5
    assert report.get("forbidden_product_identity_samples") == [
        f"{path}:AgentOSReceipt",
        f"{path}:CellProposal",
        f"{path}:SubCellProposal",
        f"{path}:igm-agent-os",
        f"{path}:igm.agent_os",
    ]
    assert "wheel_forbidden_product_identity" in report["failures"]


def test_source_selection_commit_binding_requires_parent_and_result_tree(
    monkeypatch,
):
    import scripts.build_yuvin_release as release

    base = "a" * 40
    release_commit = "b" * 40
    release_tree = "c" * 40
    monkeypatch.setattr(
        release,
        "_git_parents",
        lambda commit: [base] if commit == release_commit else [],
    )
    monkeypatch.setattr(
        release,
        "_git_tree",
        lambda commit: release_tree if commit == release_commit else "",
    )

    valid = {
        "base_git_commit": base,
        "tested_git_commit": base,
        "candidate_git_commit": release_commit,
        "resulting_tree_hash": release_tree,
    }
    assert (
        release._source_selection_commit_binding_failures(
            valid,
            expected_commit=release_commit,
        )
        == []
    )

    wrong_parent = dict(valid, base_git_commit="d" * 40)
    assert "release_source_selection_base_not_parent" in (
        release._source_selection_commit_binding_failures(
            wrong_parent,
            expected_commit=release_commit,
        )
    )
    wrong_tree = dict(valid, resulting_tree_hash="e" * 40)
    assert "release_source_selection_tree_mismatch" in (
        release._source_selection_commit_binding_failures(
            wrong_tree,
            expected_commit=release_commit,
        )
    )
    wrong_candidate = dict(valid, candidate_git_commit="f" * 40)
    assert "release_source_selection_candidate_mismatch" in (
        release._source_selection_commit_binding_failures(
            wrong_candidate,
            expected_commit=release_commit,
        )
    )
