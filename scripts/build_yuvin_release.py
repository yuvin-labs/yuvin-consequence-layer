"""Build and verify Yuvin release package inputs without publishing."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import yaml


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


SCHEMA_VERSION = "yuvin.release_build.v1"
EXPECTED_DISTRIBUTION_NAME = "yuvin"
FORBIDDEN_PACKAGE_PARTS = (
    ".pytest_tmp",
    "node_modules",
    ".env",
    "igm_data",
    "runs",
    "benchmarks",
    "evals",
    "validation",
    "build",
    ".yuvin",
    "abduction",
    "embodiment",
    "credentials",
    "private_credentials",
    "secrets",
)
FORBIDDEN_PACKAGE_ROOTS = frozenset(
    {
        "benchmarks",
        "evals",
        "validation",
        "build",
        ".yuvin",
        "abduction",
        "embodiment",
    }
)
FORBIDDEN_CREDENTIAL_PARTS = frozenset(
    {"credentials", "private_credentials", "secrets"}
)
FORBIDDEN_CREDENTIAL_SUFFIXES = (
    ".key",
    ".pem",
    ".p12",
    ".pfx",
    ".secret",
)
NON_PRODUCT_RUNTIME_MODULES = (
    "igm",
    "core",
    "dashboard",
    "company_os",
    "company_memory",
    "research",
    "benchmark",
    "eval",
    "legacy",
)
HISTORICAL_NAMESPACE_PARTS = frozenset(NON_PRODUCT_RUNTIME_MODULES)
REQUIRED_PYTHON_ARTIFACT_PATHS = (
    "yuvin/app.py",
    "yuvin/service_container.py",
    "yuvin/kernel/action_lifecycle.py",
    "yuvin/connectors/github/connector.package.v1.json",
    "yuvin/connectors/stripe/connector.package.v1.json",
    "yuvin/operator/static/console/index.html",
)
CONSOLE_INDEX_PATH = "yuvin/operator/static/console/index.html"
CONNECTOR_DEFINITION_PATHS = (
    "yuvin/connectors/github/definitions/github.connector.v2.yaml",
    "yuvin/connectors/stripe/definitions/stripe.connector.v2.yaml",
)
CONNECTOR_DOCUMENT_PATHS = (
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
EXPECTED_CONNECTOR_ACTION_KEYS = (
    "github:close_issue",
    "github:create_issue",
    "stripe:issue_refund",
)
REMOVED_CONNECTOR_MODULES = (
    "yuvin.connectors.stripe.external_matrix_capture",
    "yuvin.connectors.stripe.platform_contracts_v3",
)
_FORBIDDEN_PRODUCT_IDENTITY_PATTERNS = (
    re.compile(r"\bigm\.agent_os\b"),
    re.compile(r"\bigm-agent-os\b"),
    re.compile(r"\bigm-effect\b"),
    re.compile(r"\bAgentOS[A-Za-z0-9_]*\b"),
    re.compile(r"\b(?:Sub)?CellProposal[A-Za-z0-9_]*\b"),
    re.compile(r"\bAGENT_OS_[A-Z0-9_]+\b"),
    re.compile(r"\bAgent OS\b"),
)
_MANIFEST_CACHE: dict[tuple[str, bool, bool], dict[str, Any]] = {}


def build_release_manifest(
    *,
    source_mode: str = "worktree",
    run_frontend: bool = False,
    build_artifacts: bool = True,
    evidence_dir: Path | None = None,
    source_selection_manifest: Path | None = None,
) -> dict[str, Any]:
    cache_key = (source_mode, run_frontend, build_artifacts)
    cache_allowed = (
        evidence_dir is None and source_selection_manifest is None
    )
    if cache_allowed and cache_key in _MANIFEST_CACHE:
        return json.loads(json.dumps(_MANIFEST_CACHE[cache_key]))
    if source_mode not in {"worktree", "git_archive"}:
        raise ValueError(f"unknown release source mode: {source_mode}")

    with tempfile.TemporaryDirectory(prefix="yuvin-release-") as tmp:
        tmp_root = Path(tmp)
        source_root = _source_root(source_mode=source_mode, tmp_root=tmp_root)
        pyproject = (source_root / "pyproject.toml").read_text(encoding="utf-8")
        frontend = _frontend_manifest(source_root, run=run_frontend)
        console = _console_manifest(source_root)
        python_artifacts = (
            _python_artifact_manifest(
                source_root=source_root,
                out_dir=tmp_root / "dist",
                evidence_dir=evidence_dir,
            )
            if build_artifacts
            else _unbuilt_python_artifact_manifest()
        )
    source_selection = _source_selection_receipt(
        source_selection_manifest,
        expected_commit=_git_commit(),
        evidence_dir=evidence_dir,
    )

    failures: list[str] = []
    if '"yuvin*"' not in pyproject:
        failures.append("pyproject_missing_yuvin_package")
    if 'name = "yuvin"' not in pyproject:
        failures.append("pyproject_distribution_name_not_yuvin")
    if not console["index_present"]:
        failures.append("console_index_missing")
    if console["secret_violation_count"]:
        failures.append("console_secret_violation")
    if frontend["failure_count"]:
        failures.extend(frontend["failures"])
    if python_artifacts["failure_count"]:
        failures.extend(python_artifacts["failures"])
    if source_mode == "git_archive" and not source_selection["valid"]:
        failures.extend(source_selection["failures"])

    payload = {
        "schema_version": SCHEMA_VERSION,
        "tested_git_commit": _git_commit(),
        "source_mode": source_mode,
        "built_from_git_archive": source_mode == "git_archive",
        "frontend_gate_manifest": frontend,
        "console_build_manifest": console,
        "python_artifact_manifest": python_artifacts,
        "source_selection_manifest": source_selection,
        "wheel_required_packages": ["yuvin", "yuvin_passport"],
        "sdist_forbidden_parts": list(FORBIDDEN_PACKAGE_PARTS),
        "failure_count": len(sorted(set(failures))),
        "failures": sorted(set(failures)),
    }
    payload["normalized_manifest_hash"] = _sha256_json(
        {
            "source_mode": payload["source_mode"],
            "frontend": _stable_command_manifest(frontend),
            "console": console,
            "python_artifacts": python_artifacts,
            "source_selection_manifest": source_selection,
            "wheel_required_packages": payload["wheel_required_packages"],
            "sdist_forbidden_parts": payload["sdist_forbidden_parts"],
            "failures": payload["failures"],
        }
    )
    if cache_allowed:
        _MANIFEST_CACHE[cache_key] = json.loads(json.dumps(payload))
    return payload


def _source_root(*, source_mode: str, tmp_root: Path) -> Path:
    if source_mode == "worktree":
        return ROOT
    archive_path = tmp_root / "source.zip"
    source_root = tmp_root / "source"
    subprocess.check_call(["git", "archive", "--format=zip", "--output", str(archive_path), "HEAD"], cwd=ROOT)
    with zipfile.ZipFile(archive_path) as archive:
        archive.extractall(source_root)
    return source_root


def _source_selection_receipt(
    path: Path | None,
    *,
    expected_commit: str,
    evidence_dir: Path | None,
) -> dict[str, Any]:
    if path is None:
        return {
            "schema_version": "yuvin.release_source_selection.receipt.v1",
            "valid": False,
            "relative_path": "",
            "file_hash": "",
            "manifest_hash": "",
            "tested_git_commit": expected_commit,
            "candidate_git_commit": "",
            "resulting_tree_hash": "",
            "accepted_audit_proof_paths": [],
            "retained_non_product_baseline": {},
            "failure_count": 1,
            "failures": ["release_source_selection_missing"],
        }
    target = Path(path)
    if evidence_dir is not None and target.is_file():
        evidence_root = Path(evidence_dir)
        evidence_root.mkdir(parents=True, exist_ok=True)
        copied = evidence_root / target.name
        if copied.resolve() != target.resolve():
            shutil.copy2(target, copied)
        target = copied
    failures: list[str] = []
    try:
        payload = json.loads(target.read_text(encoding="utf-8"))
        if not isinstance(payload, dict):
            raise ValueError("source selection manifest must be an object")
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
        payload = {}
        failures.append("release_source_selection_invalid")
    if payload:
        from scripts.build_yuvin_release_source_selection import (
            ACCEPTED_AUDIT_PROOF_PATHS,
            validate_source_selection_manifest,
        )

        failures.extend(
            validate_source_selection_manifest(
                payload,
                expected_tree=_git_tree(expected_commit),
            )["failures"]
        )
        failures.extend(
            _source_selection_commit_binding_failures(
                payload,
                expected_commit=expected_commit,
            )
        )
        if payload.get("accepted_audit_proof_paths") != sorted(
            ACCEPTED_AUDIT_PROOF_PATHS
        ):
            failures.append("release_source_selection_audit_proof_mismatch")
    return {
        "schema_version": "yuvin.release_source_selection.receipt.v1",
        "valid": not failures,
        "relative_path": target.name,
        "file_hash": (
            _sha256_bytes(target.read_bytes()) if target.is_file() else ""
        ),
        "manifest_hash": str(payload.get("manifest_hash") or ""),
        "tested_git_commit": expected_commit,
        "base_git_commit": str(
            payload.get("base_git_commit")
            or payload.get("tested_git_commit")
            or ""
        ),
        "selection_tested_git_commit": str(
            payload.get("tested_git_commit")
            or payload.get("base_git_commit")
            or ""
        ),
        "resulting_tree_hash": str(
            payload.get("resulting_tree_hash")
            or payload.get("selected_candidate_tree_hash")
            or ""
        ),
        "candidate_git_commit": str(payload.get("candidate_git_commit") or ""),
        "accepted_audit_proof_paths": list(
            payload.get("accepted_audit_proof_paths") or []
        ),
        "retained_non_product_baseline": dict(
            payload.get("retained_non_product_baseline") or {}
        ),
        "failure_count": len(sorted(set(failures))),
        "failures": sorted(set(failures)),
    }


def _source_selection_commit_binding_failures(
    payload: dict[str, Any],
    *,
    expected_commit: str,
) -> list[str]:
    failures: list[str] = []
    base_commit = str(
        payload.get("base_git_commit")
        or payload.get("tested_git_commit")
        or ""
    )
    tested_commit = str(payload.get("tested_git_commit") or "")
    if tested_commit != base_commit:
        failures.append("release_source_selection_base_commit_mismatch")
    if str(payload.get("candidate_git_commit") or "") != expected_commit:
        failures.append("release_source_selection_candidate_mismatch")
    if base_commit not in _git_parents(expected_commit):
        failures.append("release_source_selection_base_not_parent")
    if str(payload.get("resulting_tree_hash") or "") != _git_tree(
        expected_commit
    ):
        failures.append("release_source_selection_tree_mismatch")
    return sorted(set(failures))


def _frontend_manifest(source_root: Path, *, run: bool) -> dict[str, Any]:
    ui_dir = source_root / "yuvin" / "operator" / "ui"
    package_json = ui_dir / "package.json"
    package_lock = ui_dir / "package-lock.json"
    commands = [
        ("npm_ci", ["npm", "ci"]),
        ("react_tests", ["npm", "test"]),
        ("react_build", ["npm", "run", "build"]),
        ("react_e2e", ["npm", "run", "e2e"]),
    ]
    failures: list[str] = []
    rows: list[dict[str, Any]] = []
    if not run:
        return {
            "schema_version": "yuvin.frontend_gate.v1",
            "tested_git_commit": _git_commit(),
            "status": "not_run",
            "run_required_for_closeout": True,
            "package_json_sha256": _sha256_bytes(package_json.read_bytes()) if package_json.exists() else "",
            "package_lock_sha256": _sha256_bytes(package_lock.read_bytes()) if package_lock.exists() else "",
            "commands": [],
            "failure_count": 0,
            "failures": [],
        }
    if not package_json.exists():
        failures.append("frontend_package_json_missing")
    for command_id, command in commands:
        result = _run_command(command, cwd=ui_dir)
        row = {
            "command_id": command_id,
            "command": " ".join(command),
            "exit_code": result.returncode,
            "stdout_sha256": _sha256_text(result.stdout),
            "stderr_sha256": _sha256_text(result.stderr),
            "parsed_pass_count": _parse_pass_count(result.stdout),
        }
        if result.returncode != 0:
            failures.append(f"{command_id}_failed")
        rows.append(row)
        if result.returncode != 0:
            break
    return {
        "schema_version": "yuvin.frontend_gate.v1",
        "tested_git_commit": _git_commit(),
        "status": "passed" if not failures else "failed",
        "run_required_for_closeout": True,
        "package_json_sha256": _sha256_bytes(package_json.read_bytes()) if package_json.exists() else "",
        "package_lock_sha256": _sha256_bytes(package_lock.read_bytes()) if package_lock.exists() else "",
        "commands": rows,
        "failure_count": len(failures),
        "failures": failures,
    }


def _console_manifest(source_root: Path) -> dict[str, Any]:
    console_dir = source_root / "yuvin/operator/static/console"
    index = console_dir / "index.html"
    files = sorted(path for path in console_dir.rglob("*") if path.is_file()) if console_dir.exists() else []
    secret_patterns = ("BEGIN PRIVATE KEY", "OPENAI_API_KEY", "GITHUB_TEST_TOKEN", "YUVIN_TRUSTED_OPERATOR_TOKEN")
    secret_violations = 0
    asset_hashes = {}
    for path in files:
        text = path.read_text(encoding="utf-8", errors="ignore")
        if any(pattern in text for pattern in secret_patterns):
            secret_violations += 1
        asset_hashes[path.relative_to(console_dir).as_posix()] = _sha256_bytes(path.read_bytes())
    return {
        "schema_version": "yuvin.console_build.v1",
        "tested_git_commit": _git_commit(),
        "index_present": index.is_file(),
        "index_sha256": _sha256_bytes(index.read_bytes()) if index.is_file() else "",
        "asset_hashes": asset_hashes,
        "referenced_assets": _referenced_console_assets(index),
        "source_map_count": sum(1 for path in files if path.suffix == ".map"),
        "secret_violation_count": secret_violations,
    }


def _python_artifact_manifest(
    *,
    source_root: Path,
    out_dir: Path,
    evidence_dir: Path | None = None,
) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    package_source = out_dir.parent / "python-release-source"
    _copy_python_release_source(source_root, package_source)
    build = _run_command(
        [
            sys.executable,
            "-m",
            "build",
            "--wheel",
            "--sdist",
            "--outdir",
            str(out_dir),
        ],
        cwd=package_source,
    )
    failures: list[str] = []
    if build.returncode != 0:
        failures.append("python_build_failed")
    wheels = sorted(out_dir.glob("*.whl"))
    sdists = sorted(out_dir.glob("*.tar.gz"))
    if len(wheels) != 1:
        failures.append("wheel_artifact_count_mismatch")
    if len(sdists) != 1:
        failures.append("sdist_artifact_count_mismatch")
    wheel_report = _wheel_content_manifest(wheels[0], source_root=source_root) if wheels else _missing_archive_manifest("wheel")
    sdist_report = _sdist_content_manifest(sdists[0], source_root=source_root) if sdists else _missing_archive_manifest("sdist")
    installed_smoke = _installed_wheel_smoke(wheels[0]) if wheels else _missing_installed_smoke()
    if evidence_dir is not None:
        evidence_dir = Path(evidence_dir)
        evidence_dir.mkdir(parents=True, exist_ok=True)
        if wheels:
            wheel_target = evidence_dir / wheels[0].name
            shutil.copy2(wheels[0], wheel_target)
            wheel_report["relative_path"] = wheel_target.name
        if sdists:
            sdist_target = evidence_dir / sdists[0].name
            shutil.copy2(sdists[0], sdist_target)
            sdist_report["relative_path"] = sdist_target.name
        smoke_target = evidence_dir / "installed_wheel_smoke.json"
        smoke_target.write_text(
            json.dumps(installed_smoke, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        installed_smoke["relative_path"] = smoke_target.name
        installed_smoke["artifact_sha256"] = _sha256_bytes(
            smoke_target.read_bytes()
        )
    for report_name, report in (("wheel", wheel_report), ("sdist", sdist_report)):
        if report["failure_count"]:
            failures.extend(f"{report_name}:{failure}" for failure in report["failures"])
    if installed_smoke["failure_count"]:
        failures.extend(installed_smoke["failures"])
    return {
        "schema_version": "yuvin.python_artifacts.v1",
        "tested_git_commit": _git_commit(),
        "build_command": f"{sys.executable} -m build --wheel --sdist --outdir <tmp>",
        "build_exit_code": build.returncode,
        "build_stdout_sha256": _sha256_text(build.stdout),
        "build_stderr_sha256": _sha256_text(build.stderr),
        "wheel": wheel_report,
        "sdist": sdist_report,
        "installed_wheel_smoke": installed_smoke,
        "failure_count": len(sorted(set(failures))),
        "failures": sorted(set(failures)),
    }


def _copy_python_release_source(source_root: Path, target: Path) -> None:
    """Create a fresh product-only build root.

    Setuptools reuses ``build/`` and ``*.egg-info/SOURCES.txt`` when they are
    present beside the source tree.  A dirty development checkout can
    therefore leak a package that is no longer selected by ``pyproject.toml``.
    Building from a fresh explicit root makes package discovery authoritative
    without deleting any historical or user-owned workspace artifacts.
    """

    target.mkdir(parents=True, exist_ok=False)
    for file_name in ("pyproject.toml", "README.md", "LICENSE", "NOTICE"):
        source = source_root / file_name
        if source.is_file():
            shutil.copy2(source, target / file_name)
    for package_name in ("yuvin", "yuvin_passport"):
        source = source_root / package_name
        if not source.is_dir():
            continue
        shutil.copytree(
            source,
            target / package_name,
            ignore=_python_release_copy_ignore,
        )


def _python_release_copy_ignore(directory: str, names: list[str]) -> set[str]:
    ignored = {
        name
        for name in names
        if name in {
            "__pycache__",
            ".pytest_cache",
            ".pytest_tmp",
            "node_modules",
        }
        or name.endswith((".pyc", ".pyo"))
        or name.endswith(".egg-info")
    }
    if Path(directory).name == "operator":
        ignored.add("ui")
    return ignored


def _unbuilt_python_artifact_manifest() -> dict[str, Any]:
    return {
        "schema_version": "yuvin.python_artifacts.v1",
        "tested_git_commit": _git_commit(),
        "build_exit_code": 0,
        "wheel": _missing_archive_manifest("wheel"),
        "sdist": _missing_archive_manifest("sdist"),
        "installed_wheel_smoke": _missing_installed_smoke(),
        "failure_count": 0,
        "failures": [],
        "not_built": True,
    }


def _wheel_content_manifest(path: Path, *, source_root: Path) -> dict[str, Any]:
    with zipfile.ZipFile(path) as archive:
        names = sorted(name for name in archive.namelist() if not name.endswith("/"))
        contents = {name: archive.read(name) for name in names}
        hashes = {name: _sha256_bytes(contents[name]) for name in names}
    return _archive_report(
        archive_kind="wheel",
        names=names,
        hashes=hashes,
        contents=contents,
        source_root=source_root,
        console_index_bytes=contents.get(CONSOLE_INDEX_PATH, b""),
        artifact_sha256=_sha256_bytes(path.read_bytes()),
        distribution_name=_distribution_name_from_artifact(
            path,
            archive_kind="wheel",
        ),
    )


def _sdist_content_manifest(path: Path, *, source_root: Path) -> dict[str, Any]:
    with tarfile.open(path, "r:gz") as archive:
        all_members = archive.getmembers()
        expected_root, layout_findings = _validate_sdist_archive_layout(
            path,
            all_members,
        )
        members = (
            [member for member in all_members if member.isfile()]
            if not layout_findings
            else []
        )
        names = sorted(_strip_sdist_root(member.name) for member in members)
        contents = {}
        hashes = {}
        console_index_bytes = b""
        for member in members:
            extracted = archive.extractfile(member)
            if extracted is not None:
                relative = _strip_sdist_root(member.name)
                content = extracted.read()
                contents[relative] = content
                hashes[relative] = _sha256_bytes(content)
                if relative == CONSOLE_INDEX_PATH:
                    console_index_bytes = content
    report = _archive_report(
        archive_kind="sdist",
        names=names,
        hashes=hashes,
        contents=contents,
        source_root=source_root,
        console_index_bytes=console_index_bytes,
        artifact_sha256=_sha256_bytes(path.read_bytes()),
        distribution_name=_distribution_name_from_artifact(
            path,
            archive_kind="sdist",
        ),
    )
    report["archive_layout_valid"] = not layout_findings
    report["archive_layout_root"] = (
        expected_root if not layout_findings else ""
    )
    report["archive_layout_findings"] = layout_findings
    if layout_findings:
        report["failures"] = sorted(
            {*report["failures"], "sdist_archive_layout_invalid"}
        )
        report["failure_count"] = len(report["failures"])
    return report


def _connector_asset_inventory(
    contents: dict[str, bytes],
) -> dict[str, Any]:
    definition_paths = sorted(
        path
        for path in contents
        if path.startswith("yuvin/connectors/")
        and "/definitions/" in path
    )
    document_paths = sorted(
        path
        for path in contents
        if path.startswith("yuvin/connectors/")
        and (
            "/docs/" in path
            or Path(path).name.lower().startswith("readme.")
        )
    )
    findings: list[str] = []
    action_keys: list[str] = []
    if definition_paths != list(CONNECTOR_DEFINITION_PATHS):
        findings.append("connector_definition_set_mismatch")
    if document_paths != list(CONNECTOR_DOCUMENT_PATHS):
        findings.append("connector_document_set_mismatch")
    for path in definition_paths:
        try:
            payload = yaml.safe_load(contents[path].decode("utf-8"))
            connector_id = str(payload["connector"]["id"])
            actions = payload["actions"]
            if not isinstance(actions, list):
                raise TypeError("actions must be a list")
            action_keys.extend(
                f"{connector_id}:{str(action['id'])}"
                for action in actions
            )
        except (KeyError, TypeError, UnicodeDecodeError, yaml.YAMLError):
            findings.append("connector_definition_invalid")
    action_keys = sorted(action_keys)
    if action_keys != list(EXPECTED_CONNECTOR_ACTION_KEYS):
        findings.append("connector_action_set_mismatch")
    return {
        "definition_paths": definition_paths,
        "document_paths": document_paths,
        "asset_paths": sorted([*definition_paths, *document_paths]),
        "action_keys": action_keys,
        "findings": sorted(set(findings)),
    }


def _archive_report(
    *,
    archive_kind: str,
    names: list[str],
    hashes: dict[str, str],
    contents: dict[str, bytes] | None = None,
    source_root: Path,
    console_index_bytes: bytes = b"",
    artifact_sha256: str,
    distribution_name: str,
) -> dict[str, Any]:
    required = list(REQUIRED_PYTHON_ARTIFACT_PATHS)
    missing_required = [path for path in required if path not in names]
    required_package_data = _closure_package_data_paths(source_root)
    missing_required_package_data = [
        path for path in required_package_data if path not in names
    ]
    forbidden = [name for name in names if _is_forbidden_package_path(name)]
    historical_namespaces = [
        name for name in names if _is_historical_namespace_path(name)
    ]
    forbidden_product_identities = _archive_product_identity_findings(
        contents or {}
    )
    console_files = [name for name in names if name.startswith("yuvin/operator/static/console/")]
    console_prefix = "yuvin/operator/static/console/"
    referenced_console_assets = [
        console_prefix + relative
        for relative in _referenced_console_assets_from_bytes(
            console_index_bytes
        )
    ]
    missing_console_assets = [
        path for path in referenced_console_assets if path not in names
    ]
    connector_inventory = _connector_asset_inventory(contents or {})
    failures = []
    if missing_required:
        failures.append(f"{archive_kind}_required_content_missing")
    if missing_required_package_data:
        failures.append(f"{archive_kind}_required_package_data_missing")
    if forbidden:
        failures.append(f"{archive_kind}_forbidden_content")
    if historical_namespaces:
        failures.append(f"{archive_kind}_historical_namespace_content")
    if forbidden_product_identities:
        failures.append(f"{archive_kind}_forbidden_product_identity")
    if not console_files:
        failures.append(f"{archive_kind}_console_files_missing")
    if missing_console_assets:
        failures.append(f"{archive_kind}_console_referenced_assets_missing")
    if distribution_name != EXPECTED_DISTRIBUTION_NAME:
        failures.append(f"{archive_kind}_distribution_name_mismatch")
    failures.extend(
        f"{archive_kind}_{finding}"
        for finding in connector_inventory["findings"]
    )
    return {
        "schema_version": f"yuvin.{archive_kind}_content.v1",
        "artifact_sha256": artifact_sha256,
        "distribution_name": distribution_name,
        "file_count": len(names),
        "content_paths": names,
        "console_file_count": len(console_files),
        "referenced_console_assets": referenced_console_assets,
        "missing_console_assets": missing_console_assets,
        "connector_definition_paths": connector_inventory[
            "definition_paths"
        ],
        "connector_document_paths": connector_inventory["document_paths"],
        "connector_asset_paths": connector_inventory["asset_paths"],
        "connector_action_count": len(connector_inventory["action_keys"]),
        "connector_action_keys": connector_inventory["action_keys"],
        "required_paths": required,
        "missing_required_paths": missing_required,
        "required_package_data_paths": required_package_data,
        "missing_required_package_data": missing_required_package_data,
        "forbidden_content_count": len(forbidden),
        "forbidden_content_samples": forbidden[:10],
        "historical_namespace_count": len(historical_namespaces),
        "historical_namespace_samples": historical_namespaces[:10],
        "forbidden_product_identity_count": len(
            forbidden_product_identities
        ),
        "forbidden_product_identity_samples": forbidden_product_identities[:10],
        "normalized_content_hash": _sha256_json({"files": hashes}),
        "failure_count": len(failures),
        "failures": failures,
    }


def _installed_wheel_smoke(path: Path) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="yuvin-installed-wheel-") as tmp:
        root = Path(tmp)
        target = root / "target"
        outside = root / "outside"
        target.mkdir()
        outside.mkdir()
        install = _run_command([sys.executable, "-m", "pip", "install", "--no-deps", "--target", str(target), str(path)], cwd=outside)
        smoke_code = """
import importlib.machinery
import importlib.util
import json
import os
from html.parser import HTMLParser
from pathlib import Path
from fastapi.testclient import TestClient
from yuvin.app import create_yuvin_app
from yuvin.kernel.action_packs.starters import load_action_pack_starter
from yuvin.kernel.connector_path_inventory import load_connector_path_inventory
import yuvin.kernel.connector_contract_registry as connector_registry_module
from yuvin.kernel.connector_contract_registry import production_connector_contract_registry

class ConsoleAssetReferenceParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.assets = set()

    def handle_starttag(self, tag, attrs):
        for name, value in attrs:
            if name in {'src', 'href'} and value:
                candidate = str(value).strip()
                if candidate.startswith('/console/'):
                    relative = candidate[len('/console/'):]
                    if relative:
                        self.assets.add(relative)

app = create_yuvin_app()
with TestClient(app) as client:
    response = client.get('/console')
    profile_response = client.get('/api/profile/status')
    api_chat_status_code = client.get('/api/chat').status_code
    console_asset_parser = ConsoleAssetReferenceParser()
    console_asset_parser.feed(response.text)
    console_asset_parser.close()
    console_referenced_assets = sorted(console_asset_parser.assets)
    console_asset_responses = {
        relative: client.get('/console/' + relative)
        for relative in console_referenced_assets
    }
console_asset_failures = sorted(
    relative
    for relative, asset_response in console_asset_responses.items()
    if asset_response.status_code != 200
    or not asset_response.content
    or asset_response.content == response.content
)
starter = load_action_pack_starter('github-issue')
starter_text = starter.render()
connector_inventory = load_connector_path_inventory(
    Path(os.environ['YUVIN_INSTALLED_WHEEL_TARGET'])
)
contract_registry = production_connector_contract_registry()
connector_action_keys = sorted(
    snapshot.connector_id + ':' + snapshot.action_type
    for snapshot in contract_registry.snapshots()
)
try:
    contract_registry.resolve('stripe', 'customer.create')
except ValueError as exc:
    nonselected_action_error = str(exc)
else:
    nonselected_action_error = ''
removed_connector_modules_found = []
for module_name in __REMOVED_CONNECTOR_MODULES__:
    try:
        found = importlib.util.find_spec(module_name) is not None
    except ModuleNotFoundError:
        found = False
    if found:
        removed_connector_modules_found.append(module_name)
broad_registry_exports_found = sorted(
    name
    for name in (
        'default_phase9_connector_contract_registry',
        'incubation_connector_contract_registry',
    )
    if hasattr(connector_registry_module, name)
)
test_registry_exports_found = sorted(
    name
    for name in (
        'TEST_CONNECTOR_ACTION_KEYS',
        'test_connector_contract_registry',
    )
    if hasattr(connector_registry_module, name)
)
ownership = dict(getattr(app.state, 'yuvin_container_ownership', {}) or {})
non_product_imports_found = [
    name
    for name in __NON_PRODUCT_RUNTIME_MODULES__
    if importlib.machinery.PathFinder.find_spec(
        name,
        [os.environ['YUVIN_INSTALLED_WHEEL_TARGET']],
    ) is not None
]
print(json.dumps({
    'status_code': response.status_code,
    'contains_root': 'id="root"' in response.text,
    'title': app.title,
    'console_error': response.json().get('error') if response.headers.get('content-type', '').startswith('application/json') else '',
    'new_install_profile_id': str(getattr(getattr(app.state, 'yuvin_settings', None), 'profile_id', '')),
    'new_install_profile_status_code': profile_response.status_code,
    'new_install_selection_source': str(ownership.get('profile_selection_source') or ''),
    'api_chat_status_code': api_chat_status_code,
    'action_pack_starter_id': starter.starter_id,
    'action_pack_starter_rendered': bool(starter_text.strip()),
    'connector_inventory_record_count': len(connector_inventory.records),
    'connector_action_keys': connector_action_keys,
    'nonselected_action_error': nonselected_action_error,
    'removed_connector_modules_found': removed_connector_modules_found,
    'broad_registry_exports_found': broad_registry_exports_found,
    'test_registry_exports_found': test_registry_exports_found,
    'console_referenced_assets': console_referenced_assets,
    'console_asset_status_codes': {
        relative: asset_response.status_code
        for relative, asset_response in console_asset_responses.items()
    },
    'console_asset_failures': console_asset_failures,
    'console_assets_functional': bool(console_referenced_assets) and not console_asset_failures,
    'non_product_imports_found': non_product_imports_found,
}))
""".replace(
            "__NON_PRODUCT_RUNTIME_MODULES__",
            repr(NON_PRODUCT_RUNTIME_MODULES),
        ).replace(
            "__REMOVED_CONNECTOR_MODULES__",
            repr(REMOVED_CONNECTOR_MODULES),
        )
        env = dict(os.environ)
        env["PYTHONPATH"] = str(target)
        env["YUVIN_INSTALLED_WHEEL_TARGET"] = str(target)
        env["YUVIN_STATE_DIR"] = str(outside / "state")
        env["YUVIN_HOST"] = "127.0.0.1"
        smoke = subprocess.run(
            [sys.executable, "-c", smoke_code],
            cwd=outside,
            env=env,
            text=True,
            encoding="utf-8",
            errors="replace",
            capture_output=True,
        )
    payload = _parse_json_line(smoke.stdout)
    failures: list[str] = []
    if install.returncode != 0:
        failures.append("installed_wheel_pip_install_failed")
    if smoke.returncode != 0:
        failures.append("installed_wheel_app_smoke_failed")
    if int(payload.get("status_code", 0) or 0) != 200:
        failures.append("installed_wheel_console_not_served")
    if payload and not bool(payload.get("contains_root")):
        failures.append("installed_wheel_console_root_missing")
    if str(payload.get("new_install_profile_id") or "") != "governance":
        failures.append("installed_wheel_new_install_not_governance")
    if int(payload.get("new_install_profile_status_code", 0) or 0) != 200:
        failures.append("installed_wheel_profile_status_failed")
    if not bool(payload.get("action_pack_starter_rendered")):
        failures.append("installed_wheel_action_pack_starter_unusable")
    if int(payload.get("connector_inventory_record_count", 0) or 0) < 1:
        failures.append("installed_wheel_connector_inventory_unusable")
    if tuple(payload.get("connector_action_keys") or ()) != (
        EXPECTED_CONNECTOR_ACTION_KEYS
    ):
        failures.append("installed_wheel_connector_action_set_mismatch")
    if str(payload.get("nonselected_action_error") or "") != (
        "connector.action_not_declared"
    ):
        failures.append("installed_wheel_nonselected_action_available")
    if payload.get("removed_connector_modules_found"):
        failures.append("installed_wheel_removed_connector_module_present")
    if payload.get("broad_registry_exports_found"):
        failures.append("installed_wheel_broad_registry_export_present")
    if payload.get("test_registry_exports_found"):
        failures.append("installed_wheel_test_registry_export_present")
    if not bool(payload.get("console_assets_functional")):
        failures.append("installed_wheel_console_assets_not_functional")
    api_chat_status_code = int(payload.get("api_chat_status_code", 0) or 0)
    if api_chat_status_code != 404:
        failures.append("installed_wheel_api_chat_exposed")
    non_product_imports = sorted(
        str(value)
        for value in (payload.get("non_product_imports_found") or ())
        if str(value)
    )
    if non_product_imports:
        failures.append("installed_wheel_non_product_modules_present")
    return {
        "schema_version": "yuvin.installed_wheel_smoke.v1",
        "pip_install_exit_code": install.returncode,
        "app_smoke_exit_code": smoke.returncode,
        "console_status_code": int(payload.get("status_code", 0) or 0),
        "console_contains_root": bool(payload.get("contains_root")),
        "app_title": str(payload.get("title") or ""),
        "console_error": str(payload.get("console_error") or ""),
        "new_install_profile_id": str(payload.get("new_install_profile_id") or ""),
        "new_install_profile_status_code": int(payload.get("new_install_profile_status_code", 0) or 0),
        "new_install_selection_source": str(payload.get("new_install_selection_source") or ""),
        "api_chat_status_code": api_chat_status_code,
        "action_pack_starter_id": str(
            payload.get("action_pack_starter_id") or ""
        ),
        "action_pack_starter_rendered": bool(
            payload.get("action_pack_starter_rendered")
        ),
        "connector_inventory_record_count": int(
            payload.get("connector_inventory_record_count", 0) or 0
        ),
        "connector_action_keys": sorted(
            str(value)
            for value in (payload.get("connector_action_keys") or ())
            if str(value)
        ),
        "nonselected_action_error": str(
            payload.get("nonselected_action_error") or ""
        ),
        "removed_connector_modules_found": sorted(
            str(value)
            for value in (
                payload.get("removed_connector_modules_found") or ()
            )
            if str(value)
        ),
        "broad_registry_exports_found": sorted(
            str(value)
            for value in (
                payload.get("broad_registry_exports_found") or ()
            )
            if str(value)
        ),
        "test_registry_exports_found": sorted(
            str(value)
            for value in (
                payload.get("test_registry_exports_found") or ()
            )
            if str(value)
        ),
        "console_referenced_assets": sorted(
            str(value)
            for value in (payload.get("console_referenced_assets") or ())
            if str(value)
        ),
        "console_asset_status_codes": dict(
            payload.get("console_asset_status_codes") or {}
        ),
        "console_asset_failures": sorted(
            str(value)
            for value in (payload.get("console_asset_failures") or ())
            if str(value)
        ),
        "console_assets_functional": bool(
            payload.get("console_assets_functional")
        ),
        "non_product_imports_found": non_product_imports,
        "stdout_sha256": _sha256_text(smoke.stdout),
        "stderr_sha256": _sha256_text(smoke.stderr),
        "failure_count": len(failures),
        "failures": failures,
    }


def _missing_archive_manifest(kind: str) -> dict[str, Any]:
    required_package_data = _closure_package_data_paths(ROOT)
    return {
        "schema_version": f"yuvin.{kind}_content.v1",
        "artifact_sha256": "",
        "distribution_name": "",
        "file_count": 0,
        "content_paths": [],
        "console_file_count": 0,
        "referenced_console_assets": [],
        "missing_console_assets": [],
        "connector_definition_paths": [],
        "connector_document_paths": [],
        "connector_asset_paths": [],
        "connector_action_count": 0,
        "connector_action_keys": [],
        "required_paths": list(REQUIRED_PYTHON_ARTIFACT_PATHS),
        "missing_required_paths": list(REQUIRED_PYTHON_ARTIFACT_PATHS),
        "required_package_data_paths": required_package_data,
        "missing_required_package_data": required_package_data,
        "forbidden_content_count": 0,
        "forbidden_content_samples": [],
        "historical_namespace_count": 0,
        "historical_namespace_samples": [],
        "forbidden_product_identity_count": 0,
        "forbidden_product_identity_samples": [],
        "normalized_content_hash": "",
        "failure_count": 1,
        "failures": [f"{kind}_missing"],
    }


def _missing_installed_smoke() -> dict[str, Any]:
    return {
        "schema_version": "yuvin.installed_wheel_smoke.v1",
        "pip_install_exit_code": 1,
        "app_smoke_exit_code": 1,
        "console_status_code": 0,
        "console_contains_root": False,
        "app_title": "",
        "console_error": "wheel_missing",
        "new_install_profile_id": "",
        "new_install_profile_status_code": 0,
        "new_install_selection_source": "",
        "api_chat_status_code": 0,
        "action_pack_starter_id": "",
        "action_pack_starter_rendered": False,
        "connector_inventory_record_count": 0,
        "connector_action_keys": [],
        "nonselected_action_error": "",
        "removed_connector_modules_found": [],
        "broad_registry_exports_found": [],
        "test_registry_exports_found": [],
        "console_referenced_assets": [],
        "console_asset_status_codes": {},
        "console_asset_failures": [],
        "console_assets_functional": False,
        "non_product_imports_found": list(NON_PRODUCT_RUNTIME_MODULES),
        "failure_count": 1,
        "failures": ["installed_wheel_missing"],
    }


def _strip_sdist_root(name: str) -> str:
    parts = str(name).split("/", 1)
    return parts[1] if len(parts) == 2 else parts[0]


def _referenced_console_assets(index: Path) -> list[str]:
    if not index.exists():
        return []
    return _referenced_console_assets_from_bytes(index.read_bytes())


def _referenced_console_assets_from_bytes(index: bytes) -> list[str]:
    parser = _ConsoleAssetReferenceParser()
    parser.feed(index.decode("utf-8", errors="ignore"))
    parser.close()
    return sorted(parser.assets)


class _ConsoleAssetReferenceParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.assets: set[str] = set()

    def handle_starttag(
        self,
        tag: str,
        attrs: list[tuple[str, str | None]],
    ) -> None:
        del tag
        for name, value in attrs:
            if name in {"src", "href"} and value:
                candidate = str(value).strip()
                if candidate.startswith("/console/"):
                    relative = candidate.removeprefix("/console/")
                    if relative:
                        self.assets.add(relative)


def _validate_sdist_archive_layout(
    path: Path,
    members: list[tarfile.TarInfo],
) -> tuple[str, list[str]]:
    suffix = ".tar.gz"
    expected_root = (
        path.name[: -len(suffix)] if path.name.endswith(suffix) else path.name
    )
    findings: set[str] = set()
    if re.fullmatch(
        rf"{re.escape(EXPECTED_DISTRIBUTION_NAME)}-[A-Za-z0-9][A-Za-z0-9._+]*",
        expected_root,
    ) is None:
        findings.add("sdist_expected_root_invalid")

    roots: set[str] = set()
    normalized_members: set[str] = set()
    normalized_regular_files: set[str] = set()
    for member in members:
        raw_name = str(member.name)
        if not raw_name:
            findings.add("sdist_member_name_empty")
            continue
        if "\\" in raw_name:
            findings.add("sdist_member_backslash_separator")
            continue
        if raw_name.startswith("/") or re.match(r"^[A-Za-z]:/", raw_name):
            findings.add("sdist_member_absolute")
            continue
        parts = raw_name.split("/")
        if any(part in {"", ".", ".."} for part in parts):
            findings.add("sdist_member_ambiguous_or_traversing")
            continue
        if not (member.isfile() or member.isdir()):
            findings.add("sdist_member_type_unsupported")
            continue

        roots.add(parts[0])
        if len(parts) == 1:
            if not member.isdir():
                findings.add("sdist_root_member_not_directory")
            normalized = ""
        else:
            normalized = "/".join(parts[1:])
        if normalized in normalized_members:
            findings.add("sdist_member_duplicate_normalized")
        normalized_members.add(normalized)
        if member.isfile():
            normalized_regular_files.add(normalized)

    for regular_file in normalized_regular_files:
        has_descendant = any(
            candidate != regular_file
            and (
                not regular_file
                or candidate.startswith(f"{regular_file}/")
            )
            for candidate in normalized_members
        )
        if has_descendant:
            findings.add("sdist_regular_file_has_descendants")

    if not roots:
        findings.add("sdist_common_root_missing")
    elif len(roots) != 1:
        findings.add("sdist_multiple_roots")
    if roots and roots != {expected_root}:
        findings.add("sdist_root_name_mismatch")
    return expected_root, sorted(findings)


def _closure_package_data_paths(source_root: Path) -> list[str]:
    closure_path = source_root / "yuvin/retained_module_closure.v1.json"
    closure = json.loads(closure_path.read_text(encoding="utf-8"))
    package_data = closure.get("package_data")
    if not isinstance(package_data, list) or not all(
        isinstance(path, str) and path for path in package_data
    ):
        raise ValueError("retained closure package_data must be a list of paths")
    return sorted(set(package_data))


def _archive_product_identity_findings(
    contents: dict[str, bytes],
) -> list[str]:
    findings: set[str] = set()
    for name, payload in contents.items():
        normalized = name.replace("\\", "/")
        if not normalized.startswith(("yuvin/", "yuvin_passport/")):
            continue
        source = payload.decode("utf-8", errors="replace")
        for pattern in _FORBIDDEN_PRODUCT_IDENTITY_PATTERNS:
            findings.update(
                f"{normalized}:{match.group(0)}"
                for match in pattern.finditer(source)
            )
    return sorted(findings)


def _is_forbidden_package_path(name: str) -> bool:
    normalized = name.replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    parts = tuple(part.lower() for part in normalized.split("/") if part)
    if not parts:
        return False
    if parts[0] in FORBIDDEN_PACKAGE_ROOTS:
        return True
    if any(part in FORBIDDEN_CREDENTIAL_PARTS for part in parts):
        return True
    if any(part == ".env" or part.startswith(".env.") for part in parts):
        return True
    return normalized.lower().endswith(FORBIDDEN_CREDENTIAL_SUFFIXES)


def _is_historical_namespace_path(name: str) -> bool:
    parts = {
        part.lower()
        for part in name.replace("\\", "/").split("/")
        if part
    }
    return bool(parts & HISTORICAL_NAMESPACE_PARTS)


def _distribution_name_from_artifact(
    path: Path,
    *,
    archive_kind: str,
) -> str:
    name = path.name
    if archive_kind == "wheel":
        value = name.split("-", 1)[0]
    elif archive_kind == "sdist":
        stem = name[: -len(".tar.gz")] if name.endswith(".tar.gz") else name
        value = stem.rsplit("-", 1)[0]
    else:
        raise ValueError(f"unknown archive kind: {archive_kind}")
    return value.replace("_", "-").lower()


def _stable_command_manifest(frontend: dict[str, Any]) -> dict[str, Any]:
    return {
        key: value
        for key, value in frontend.items()
        if key not in {"commands"}
    } | {
        "commands": [
            {
                "command_id": row.get("command_id"),
                "command": row.get("command"),
                "exit_code": row.get("exit_code"),
                "parsed_pass_count": row.get("parsed_pass_count"),
            }
            for row in frontend.get("commands") or []
        ]
    }


def _parse_pass_count(stdout: str) -> int:
    matches = re.findall(r"(\d+)\s+passed", stdout)
    return sum(int(value) for value in matches)


def _parse_json_line(stdout: str) -> dict[str, Any]:
    for line in reversed(stdout.splitlines()):
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(payload, dict):
            return payload
    return {}


def _run_command(command: list[str], *, cwd: Path) -> subprocess.CompletedProcess[str]:
    executable = _resolve_executable(command[0])
    return subprocess.run(
        [executable, *command[1:]],
        cwd=cwd,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
    )


def _resolve_executable(name: str) -> str:
    if os.name == "nt" and not Path(name).suffix:
        for suffix in (".cmd", ".exe", ".bat"):
            candidate = shutil.which(name + suffix)
            if candidate:
                return candidate
    return shutil.which(name) or name


def _git_commit() -> str:
    try:
        return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    except Exception:
        return "unknown"


def _git_parents(commit: str) -> list[str]:
    try:
        row = subprocess.check_output(
            ["git", "rev-list", "--parents", "-n", "1", commit],
            cwd=ROOT,
            text=True,
        ).strip()
    except Exception:
        return []
    parts = row.split()
    return parts[1:] if parts and parts[0] == commit else []


def _git_tree(commit: str) -> str:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", f"{commit}^{{tree}}"],
            cwd=ROOT,
            text=True,
        ).strip()
    except Exception:
        return "unknown"


def _sha256_bytes(payload: bytes) -> str:
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def _sha256_text(payload: str | None) -> str:
    return _sha256_bytes(str(payload or "").encode("utf-8", errors="replace"))


def _sha256_json(payload: Any) -> str:
    return _sha256_bytes(json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8"))


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default="")
    parser.add_argument("--source-mode", choices=("worktree", "git_archive"), default="git_archive")
    parser.add_argument("--skip-frontend", action="store_true")
    parser.add_argument("--skip-python-artifacts", action="store_true")
    parser.add_argument("--source-selection-manifest", type=Path)
    args = parser.parse_args()
    output_path = Path(args.out).resolve() if args.out else None
    payload = build_release_manifest(
        source_mode=args.source_mode,
        run_frontend=not args.skip_frontend,
        build_artifacts=not args.skip_python_artifacts,
        evidence_dir=(output_path.parent if output_path is not None else None),
        source_selection_manifest=args.source_selection_manifest,
    )
    text = json.dumps(payload, indent=2, sort_keys=True)
    if args.out:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(text + "\n", encoding="utf-8")
    print(text)
    if payload["failure_count"]:
        raise SystemExit(3)


if __name__ == "__main__":
    main()
