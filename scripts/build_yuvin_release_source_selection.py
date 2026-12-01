"""Build a deterministic allowlisted release-candidate delta manifest."""
from __future__ import annotations

import argparse
import ast
from collections import Counter, defaultdict
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from yuvin.kernel.action_proposal_intake_contracts import (  # noqa: E402
    sha256_payload,
)


SCHEMA_VERSION = "yuvin.release_source_selection.v1"
ACCEPTED_AUDIT_PROOF_PATHS = frozenset(
    {
        ".superpowers/sdd/2026-08-20-yuvin-only-extraction/"
        "canonical-remediation-deletion-manifest.json",
        ".superpowers/sdd/2026-08-21-yuvin-canonical-remediation/"
        "task-3-report.md",
    }
)
ROOT_PRODUCT_PATHS = frozenset(
    {
        ".gitignore",
        "AGENTS.md",
        "ARCHITECTURE.md",
        "CHANGELOG.md",
        "DIRECTORY_MAP.md",
        "PRODUCT.md",
        "README.md",
        "WORKLOG.md",
        "pyproject.toml",
    }
)
EXCLUDED_PREFIXES: tuple[tuple[str, str], ...] = (
    (".superpowers/", "audit_proof"),
    (".pytest_tmp/", "cache_or_test_output"),
    (".superdesign/", "design_working_artifact"),
    (".yuvin/", "local_state_or_secret"),
    ("build/", "generated_build"),
    ("artifacts/", "historical_product_tree"),
    ("bench/", "historical_product_tree"),
    ("benchmarks/", "historical_product_tree"),
    ("core/", "historical_product_tree"),
    ("dashboard/", "historical_product_tree"),
    ("datasets/", "historical_product_tree"),
    ("evals/", "historical_product_tree"),
    ("extensions/", "historical_product_tree"),
    ("igm/", "historical_product_tree"),
    ("tools/", "historical_product_tree"),
    ("validation/", "historical_product_tree"),
)
REQUIRED_SELECTED_PATHS = frozenset(
    {
        ".gitignore",
        "README.md",
        "PRODUCT.md",
        "WORKLOG.md",
        "pyproject.toml",
        "yuvin/app.py",
        "yuvin/service_container.py",
        "yuvin/kernel/action_lifecycle.py",
        "yuvin/connectors/github/connector.package.v1.json",
        "yuvin/connectors/github/definitions/github.connector.v2.yaml",
        "yuvin/connectors/stripe/connector.package.v1.json",
        "yuvin/connectors/stripe/definitions/stripe.connector.v2.yaml",
        "yuvin/operator/static/console/index.html",
        "yuvin_passport/__init__.py",
        "scripts/build_yuvin_release.py",
        "scripts/build_yuvin_release_source_selection.py",
        "scripts/check_yuvin_product_boundary.py",
        "tests/test_yuvin_only_composition.py",
        *ACCEPTED_AUDIT_PROOF_PATHS,
    }
)
RETAINED_VERIFICATION_SCRIPT_PATHS = frozenset(
    {
        "scripts/build_yuvin_console_route_inventory.py",
        "scripts/build_yuvin_dependency_closure.py",
        "scripts/build_yuvin_document_inventory.py",
        "scripts/build_yuvin_release.py",
        "scripts/build_yuvin_release_source_selection.py",
        "scripts/check_yuvin_product_boundary.py",
        "scripts/inventory_yuvin_product_surfaces.py",
    }
)
_CREDENTIAL_SUFFIXES = (
    ".key",
    ".pem",
    ".p12",
    ".pfx",
    ".secret",
)
_REVIEWED_DELETION_PREFIXES: tuple[str, ...] = (
    "yuvin/connectors/stripe/definitions/stripe_platform.connector.v3.yaml",
    "yuvin/connectors/stripe/external_matrix_capture.py",
    "yuvin/connectors/stripe/platform_contracts_v3.py",
    "yuvin/operator/static/console/assets/index-Dlpep5_O.js",
    "yuvin/operator/static/console/assets/index-DtAT8wk7.css",
)
_RETAINED_NON_PRODUCT_PREFIXES: tuple[str, ...] = ()


def _run_git_bytes(*args: str) -> bytes:
    return subprocess.check_output(["git", *args], cwd=ROOT)


def _git_text(*args: str) -> str:
    return _run_git_bytes(*args).decode("utf-8", errors="replace").strip()


def _normalize(path: str) -> str:
    normalized = str(path).replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return normalized


def classify_path(path: str) -> tuple[str, str]:
    normalized = _normalize(path)
    lower = normalized.lower()
    parts = tuple(part.lower() for part in normalized.split("/"))
    if normalized in ACCEPTED_AUDIT_PROOF_PATHS:
        return "include", "accepted_audit_proof"
    for prefix, reason in EXCLUDED_PREFIXES:
        if normalized.startswith(prefix):
            return "exclude", reason
    if (
        normalized == ".env.example"
        or any(part == ".env" or part.startswith(".env.") for part in parts)
        or any(part in {"credentials", "private_credentials"} for part in parts)
        or lower.endswith(_CREDENTIAL_SUFFIXES)
    ):
        return "exclude", "credential_or_environment_file"
    if (
        "__pycache__" in parts
        or "node_modules" in parts
        or any(part.endswith(".egg-info") for part in parts)
        or lower.endswith((".pyc", ".pyo"))
    ):
        return "exclude", "cache_or_package_artifact"
    if normalized in ROOT_PRODUCT_PATHS:
        return "include", "product_root"
    if normalized.startswith(".github/"):
        return "exclude", "non_product_repository_configuration"
    if normalized.startswith("yuvin/operator/static/"):
        return "include", "operator_asset"
    if normalized.startswith("yuvin/connectors/") and normalized.endswith(
        (".json", ".yaml", ".yml")
    ):
        return "include", "connector_asset"
    if normalized.startswith("yuvin/"):
        return "include", "public_runtime"
    if normalized.startswith("yuvin_passport/"):
        return "include", "passport_runtime"
    if normalized.startswith("docs/"):
        return "include", "product_documentation"
    if normalized in RETAINED_VERIFICATION_SCRIPT_PATHS:
        return "include", "verification_tool"
    if normalized.startswith("tests/") and normalized.endswith(".py"):
        return "include", "product_test"
    return "unclassified", "no_release_selection_rule"


def required_missing_paths(tracked_paths: set[str]) -> list[str]:
    """Return required current-layout paths absent from a tracked path set."""

    return sorted(REQUIRED_SELECTED_PATHS - set(tracked_paths))


def _status_entries() -> list[dict[str, str]]:
    raw = _run_git_bytes(
        "status",
        "--porcelain=v1",
        "-z",
        "--untracked-files=all",
    )
    tokens = raw.split(b"\0")
    rows: list[dict[str, str]] = []
    index = 0
    while index < len(tokens):
        token = tokens[index]
        index += 1
        if not token:
            continue
        decoded = token.decode("utf-8", errors="replace")
        if len(decoded) < 4:
            continue
        status = decoded[:2]
        path = _normalize(decoded[3:])
        row = {"status": status, "path": path}
        if "R" in status or "C" in status:
            if index < len(tokens) and tokens[index]:
                row["source_path"] = _normalize(
                    tokens[index].decode("utf-8", errors="replace")
                )
                index += 1
        rows.append(row)
    return sorted(rows, key=lambda item: item["path"])


def _commit_range_entries(
    base_commit: str,
    candidate_commit: str,
) -> list[dict[str, str]]:
    raw = _run_git_bytes(
        "diff",
        "--name-status",
        "-z",
        "--find-renames",
        base_commit,
        candidate_commit,
    )
    tokens = [token for token in raw.split(b"\0") if token]
    rows: list[dict[str, str]] = []
    index = 0
    while index < len(tokens):
        status = tokens[index].decode("ascii", errors="replace")
        index += 1
        if status.startswith(("R", "C")):
            if index + 1 >= len(tokens):
                raise ValueError("invalid rename/copy entry in commit range")
            source_path = _normalize(
                tokens[index].decode("utf-8", errors="replace")
            )
            path = _normalize(
                tokens[index + 1].decode("utf-8", errors="replace")
            )
            index += 2
            rows.append(
                {
                    "status": status,
                    "path": path,
                    "source_path": source_path,
                }
            )
            continue
        if index >= len(tokens):
            raise ValueError("invalid path entry in commit range")
        path = _normalize(tokens[index].decode("utf-8", errors="replace"))
        index += 1
        rows.append({"status": status, "path": path})
    return sorted(rows, key=lambda item: item["path"])


def _sha256_bytes(payload: bytes) -> str:
    return "sha256:" + hashlib.sha256(payload).hexdigest()


def _included_entry(
    row: dict[str, str],
    selection_class: str,
    *,
    base_commit: str | None = None,
    candidate_commit: str | None = None,
) -> dict[str, Any]:
    path = row["path"]
    target = ROOT / path
    if candidate_commit is not None and base_commit is not None:
        content_commit = base_commit if "D" in row["status"] else candidate_commit
        digest = _sha256_bytes(_run_git_bytes("show", f"{content_commit}:{path}"))
        content_source = (
            "base_commit_before_deletion"
            if "D" in row["status"]
            else "candidate_commit"
        )
    elif target.is_file():
        digest = _sha256_bytes(target.read_bytes())
        content_source = "worktree"
    elif "D" in row["status"]:
        digest = _sha256_bytes(_run_git_bytes("show", f"HEAD:{path}"))
        content_source = "head_before_deletion"
    else:
        digest = ""
        content_source = "missing"
    return {
        "path": path,
        "status": row["status"],
        "selection_class": selection_class,
        "content_source": content_source,
        "content_hash": digest,
    }


def _selection_hash(entries: list[dict[str, Any]]) -> str:
    stable = [
        {
            key: entry.get(key)
            for key in (
                "path",
                "status",
                "selection_class",
                "content_source",
                "content_hash",
            )
        }
        for entry in sorted(entries, key=lambda item: str(item.get("path")))
    ]
    return sha256_payload({"entries": stable})


def _selected_candidate_tree(included: list[dict[str, Any]]) -> str:
    with tempfile.TemporaryDirectory(
        prefix="yuvin-release-selection-"
    ) as tmp:
        index_path = Path(tmp) / "index"
        env = dict(os.environ)
        env["GIT_INDEX_FILE"] = str(index_path)
        subprocess.check_call(
            ["git", "read-tree", "HEAD"],
            cwd=ROOT,
            env=env,
        )
        paths = sorted(str(entry["path"]) for entry in included)
        for path in paths:
            subprocess.run(
                ["git", "add", "-A", "--", path],
                cwd=ROOT,
                env=env,
                check=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        return subprocess.check_output(
            ["git", "write-tree"],
            cwd=ROOT,
            env=env,
            text=True,
        ).strip()


def _stable_manifest_body(manifest: dict[str, Any]) -> dict[str, Any]:
    return {
        key: value
        for key, value in manifest.items()
        if key not in {"manifest_hash", "validation"}
    }


def _tree_entry(tree: str, path: str) -> dict[str, str] | None:
    raw = _run_git_bytes("ls-tree", "-z", tree, "--", path)
    rows = [token for token in raw.split(b"\0") if token]
    if len(rows) != 1:
        return None
    metadata, raw_path = rows[0].split(b"\t", 1)
    mode, object_type, object_id = metadata.decode("ascii").split(" ", 2)
    actual_path = _normalize(raw_path.decode("utf-8", errors="replace"))
    if actual_path != path:
        return None
    return {
        "path": actual_path,
        "mode": mode,
        "object_type": object_type,
        "object_id": object_id,
    }


def _tracked_non_product_baseline(commit: str) -> dict[str, Any]:
    entries: list[dict[str, str]] = []
    prefix_counts = {
        prefix.rstrip("/"): sum(
            entry["path"].startswith(prefix) for entry in entries
        )
        for prefix in _RETAINED_NON_PRODUCT_PREFIXES
    }
    return {
        "schema_version": "yuvin.retained_non_product_baseline.v1",
        "tested_git_commit": commit,
        "disposition": "retained_in_git_excluded_from_product",
        "prefixes": list(_RETAINED_NON_PRODUCT_PREFIXES),
        "prefix_counts": prefix_counts,
        "path_count": len(entries),
        "entries": entries,
        "inventory_hash": sha256_payload({"entries": entries}),
    }


def validate_source_selection_manifest(
    manifest: dict[str, Any],
    *,
    expected_commit: str | None = None,
    expected_tree: str | None = None,
) -> dict[str, Any]:
    failures: list[str] = []
    if manifest.get("schema_version") != SCHEMA_VERSION:
        failures.append("source_selection_schema_mismatch")
    manifest_hash = str(manifest.get("manifest_hash") or "")
    if manifest_hash != sha256_payload(
        _stable_manifest_body(manifest)
    ):
        failures.append("source_selection_manifest_hash_mismatch")
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", manifest_hash):
        failures.append("source_selection_manifest_hash_invalid")
    commit = str(
        manifest.get("tested_git_commit")
        or manifest.get("base_git_commit")
        or ""
    )
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        failures.append("source_selection_commit_invalid")
    if expected_commit is not None and commit != expected_commit:
        failures.append("source_selection_commit_mismatch")
    retained = manifest.get("retained_non_product_baseline")
    if not isinstance(retained, dict):
        retained = {}
        failures.append("retained_non_product_baseline_missing")
    entries = retained.get("entries")
    if not isinstance(entries, list):
        entries = []
        failures.append("retained_non_product_entries_invalid")
    if (
        retained.get("schema_version")
        != "yuvin.retained_non_product_baseline.v1"
    ):
        failures.append("retained_non_product_schema_mismatch")
    if retained.get("tested_git_commit") != commit:
        failures.append("retained_non_product_commit_mismatch")
    if (
        retained.get("disposition")
        != "retained_in_git_excluded_from_product"
    ):
        failures.append("retained_non_product_disposition_invalid")
    if retained.get("prefixes") != list(_RETAINED_NON_PRODUCT_PREFIXES):
        failures.append("retained_non_product_prefixes_mismatch")
    if retained.get("path_count") != len(entries):
        failures.append("retained_non_product_count_mismatch")
    if retained.get("inventory_hash") != sha256_payload(
        {"entries": entries}
    ):
        failures.append("retained_non_product_inventory_hash_mismatch")
    if any(
        not isinstance(entry, dict)
        or not str(entry.get("path") or "").startswith(
            _RETAINED_NON_PRODUCT_PREFIXES
        )
        for entry in entries
    ):
        failures.append("retained_non_product_path_invalid")
    prefix_counts = {
        prefix.rstrip("/"): sum(
            str(entry.get("path") or "").startswith(prefix)
            for entry in entries
            if isinstance(entry, dict)
        )
        for prefix in _RETAINED_NON_PRODUCT_PREFIXES
    }
    if retained.get("prefix_counts") != prefix_counts:
        failures.append("retained_non_product_prefix_counts_mismatch")
    if expected_commit is not None:
        try:
            expected_retained = _tracked_non_product_baseline(commit)
        except (subprocess.CalledProcessError, ValueError):
            failures.append("retained_non_product_baseline_unreadable")
        else:
            if retained != expected_retained:
                failures.append("retained_non_product_baseline_drift")
    included_paths = {
        str(entry.get("path") or "")
        for entry in (manifest.get("included_entries") or ())
        if isinstance(entry, dict)
    }
    if included_paths & {
        str(entry.get("path") or "")
        for entry in entries
        if isinstance(entry, dict)
    }:
        failures.append("retained_non_product_selected_for_release")
    resulting_tree = str(
        manifest.get("resulting_tree_hash")
        or manifest.get("selected_candidate_tree_hash")
        or ""
    )
    if not re.fullmatch(r"[0-9a-f]{40}", resulting_tree):
        failures.append("source_selection_tree_invalid")
    if expected_tree is not None and resulting_tree != expected_tree:
        failures.append("source_selection_tree_mismatch")
    required_paths = manifest.get("required_selected_paths")
    required_entries = manifest.get("required_candidate_entries")
    if not isinstance(required_paths, list):
        required_paths = []
        failures.append("required_selected_paths_invalid")
    elif sorted(str(path) for path in required_paths) != sorted(
        REQUIRED_SELECTED_PATHS
    ):
        failures.append("required_selected_paths_mismatch")
    if manifest.get("accepted_audit_proof_paths") != sorted(
        ACCEPTED_AUDIT_PROOF_PATHS
    ):
        failures.append("accepted_audit_proof_paths_mismatch")
    if not isinstance(required_entries, list):
        required_entries = []
        failures.append("required_candidate_entries_invalid")
    if manifest.get("required_candidate_path_count") != len(
        required_entries
    ):
        failures.append("required_candidate_path_count_mismatch")
    if manifest.get("required_candidate_inventory_hash") != sha256_payload(
        {"entries": required_entries}
    ):
        failures.append("required_candidate_inventory_hash_mismatch")
    required_entry_paths = [
        str(entry.get("path") or "")
        for entry in required_entries
        if isinstance(entry, dict)
    ]
    if (
        len(required_entry_paths) != len(required_entries)
        or sorted(required_entry_paths) != sorted(str(p) for p in required_paths)
    ):
        failures.append("required_candidate_path_set_mismatch")
    if resulting_tree and re.fullmatch(r"[0-9a-f]{40}", resulting_tree):
        for entry in required_entries:
            if not isinstance(entry, dict):
                continue
            path = str(entry.get("path") or "")
            try:
                actual = _tree_entry(resulting_tree, path)
            except (subprocess.CalledProcessError, ValueError):
                failures.append("required_candidate_tree_unreadable")
                break
            if actual != entry:
                failures.append("required_candidate_entry_mismatch")
                break
    staged_tree = str(manifest.get("staged_index_tree_hash") or "")
    if not re.fullmatch(r"[0-9a-f]{40}", staged_tree):
        failures.append("source_selection_staged_tree_invalid")
    elif staged_tree != resulting_tree:
        failures.append("source_selection_staged_tree_mismatch")
    if manifest.get("release_candidate_selection_ready") is not True:
        failures.append("source_selection_not_ready")
    for field in (
        "unclassified_path_count",
        "missing_required_path_count",
        "missing_transitive_dependency_count",
        "dependency_scan_failure_count",
        "unreviewed_selected_deletion_count",
        "referenced_deleted_console_asset_count",
    ):
        value = manifest.get(field)
        if isinstance(value, bool) or not isinstance(value, int) or value != 0:
            failures.append(f"source_selection_{field}_nonzero")
    return {
        "schema_version": "yuvin.release_source_selection.validation.v1",
        "valid": not failures,
        "failure_count": len(sorted(set(failures))),
        "failures": sorted(set(failures)),
    }


def _module_candidates(module: str) -> tuple[str, ...]:
    if not module:
        return ()
    base = module.replace(".", "/")
    return (f"{base}.py", f"{base}/__init__.py")


def _relative_module(path: str, module: str | None, level: int) -> str:
    source = Path(path)
    package = list(source.with_suffix("").parts[:-1])
    if source.name == "__init__.py":
        package = list(source.parent.parts)
    remove = max(0, int(level) - 1)
    if remove:
        package = package[:-remove]
    if module:
        package.extend(module.split("."))
    return ".".join(package)


def _missing_transitive_dependencies(
    *,
    included_paths: set[str],
    status_paths: set[str],
    source_commit: str | None = None,
) -> tuple[list[str], list[str]]:
    missing: set[str] = set()
    scan_failures: list[str] = []
    for path in sorted(included_paths):
        if not path.endswith(".py"):
            continue
        try:
            if source_commit is None:
                if not (ROOT / path).is_file():
                    continue
                source = (ROOT / path).read_text(encoding="utf-8")
            else:
                source = _run_git_bytes(
                    "show", f"{source_commit}:{path}"
                ).decode("utf-8")
            tree = ast.parse(source)
        except subprocess.CalledProcessError:
            continue
        except (OSError, SyntaxError, UnicodeDecodeError) as exc:
            scan_failures.append(f"{path}:{type(exc).__name__}")
            continue
        modules: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                modules.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                if node.level:
                    base = _relative_module(
                        path,
                        node.module,
                        node.level,
                    )
                else:
                    base = str(node.module or "")
                if base:
                    modules.add(base)
                    modules.update(
                        f"{base}.{alias.name}"
                        for alias in node.names
                        if alias.name != "*"
                    )
        for module in modules:
            for candidate in _module_candidates(module):
                if candidate in status_paths and candidate not in included_paths:
                    missing.add(candidate)
    return sorted(missing), sorted(scan_failures)


def build_source_selection_manifest(
    *,
    base_commit: str | None = None,
    candidate_commit: str | None = None,
) -> dict[str, Any]:
    if (base_commit is None) != (candidate_commit is None):
        raise ValueError("base and candidate commits must be provided together")
    commit_range_mode = base_commit is not None and candidate_commit is not None
    if commit_range_mode:
        resolved_base = _git_text("rev-parse", f"{base_commit}^{{commit}}")
        resolved_candidate = _git_text(
            "rev-parse", f"{candidate_commit}^{{commit}}"
        )
        rows = _commit_range_entries(resolved_base, resolved_candidate)
    else:
        resolved_base = _git_text("rev-parse", "HEAD")
        resolved_candidate = ""
        rows = _status_entries()
    included: list[dict[str, Any]] = []
    excluded: list[dict[str, str]] = []
    unclassified: list[dict[str, str]] = []
    for row in rows:
        disposition, reason = classify_path(row["path"])
        if disposition == "include":
            included.append(
                _included_entry(
                    row,
                    reason,
                    base_commit=resolved_base if commit_range_mode else None,
                    candidate_commit=(
                        resolved_candidate if commit_range_mode else None
                    ),
                )
            )
        elif disposition == "exclude":
            excluded.append(
                {
                    "path": row["path"],
                    "status": row["status"],
                    "reason": reason,
                }
            )
        else:
            unclassified.append(
                {
                    "path": row["path"],
                    "status": row["status"],
                    "reason": reason,
                }
            )
    included_paths = {entry["path"] for entry in included}
    status_paths = {row["path"] for row in rows}
    required = set(REQUIRED_SELECTED_PATHS)
    selected_candidate_tree = (
        _git_text("rev-parse", f"{resolved_candidate}^{{tree}}")
        if commit_range_mode
        else _selected_candidate_tree(included)
    )
    required_candidate_entries = [
        entry
        for path in sorted(required)
        if (entry := _tree_entry(selected_candidate_tree, path)) is not None
    ]
    required_candidate_paths = {
        entry["path"] for entry in required_candidate_entries
    }
    missing_required = sorted(required - required_candidate_paths)
    missing_transitive, dependency_scan_failures = (
        _missing_transitive_dependencies(
            included_paths=included_paths,
            status_paths=status_paths,
            source_commit=resolved_candidate if commit_range_mode else None,
        )
    )
    selected_deletions = sorted(
        entry["path"] for entry in included if "D" in entry["status"]
    )
    unreviewed_selected_deletions = sorted(
        path
        for path in selected_deletions
        if not path.startswith(_REVIEWED_DELETION_PREFIXES)
    )
    referenced_deleted_console_assets: list[str] = []
    grouped: dict[str, list[str]] = defaultdict(list)
    for entry in excluded:
        grouped[entry["reason"]].append(entry["path"])
    excluded_groups = [
        {
            "reason": reason,
            "path_count": len(paths),
            "path_set_hash": sha256_payload({"paths": sorted(paths)}),
            "path_samples": sorted(paths)[:10],
        }
        for reason, paths in sorted(grouped.items())
    ]
    ready = not (
        unclassified
        or missing_required
        or missing_transitive
        or dependency_scan_failures
        or unreviewed_selected_deletions
        or referenced_deleted_console_assets
    )
    tested_git_commit = resolved_base
    staged_index_tree = (
        selected_candidate_tree if commit_range_mode else _git_text("write-tree")
    )
    manifest: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "base_git_commit": tested_git_commit,
        "tested_git_commit": tested_git_commit,
        "candidate_git_commit": resolved_candidate,
        "selection_mode": "commit_range" if commit_range_mode else "staged_index",
        "base_tree_hash": _git_text("rev-parse", f"{tested_git_commit}^{{tree}}"),
        "staged_index_tree_hash": staged_index_tree,
        "selected_candidate_tree_hash": selected_candidate_tree,
        "resulting_tree_hash": selected_candidate_tree,
        "release_candidate_selection_ready": ready,
        "release_candidate_index_bound": (
            staged_index_tree == selected_candidate_tree
        ),
        "status_entry_count": len(rows),
        "status_counts": dict(
            sorted(Counter(row["status"] for row in rows).items())
        ),
        "included_path_count": len(included),
        "included_path_set_hash": sha256_payload(
            {"paths": sorted(included_paths)}
        ),
        "included_content_selection_hash": _selection_hash(included),
        "included_entries": sorted(included, key=lambda item: item["path"]),
        "excluded_path_count": len(excluded),
        "excluded_path_set_hash": sha256_payload(
            {"paths": sorted(entry["path"] for entry in excluded)}
        ),
        "excluded_entries": sorted(excluded, key=lambda item: item["path"]),
        "excluded_groups": excluded_groups,
        "unclassified_path_count": len(unclassified),
        "unclassified_entries": sorted(
            unclassified,
            key=lambda item: item["path"],
        ),
        "required_selected_paths": sorted(required),
        "accepted_audit_proof_paths": sorted(ACCEPTED_AUDIT_PROOF_PATHS),
        "required_candidate_path_count": len(required_candidate_entries),
        "required_candidate_entries": required_candidate_entries,
        "required_candidate_inventory_hash": sha256_payload(
            {"entries": required_candidate_entries}
        ),
        "missing_required_path_count": len(missing_required),
        "missing_required_paths": missing_required,
        "missing_transitive_dependency_count": len(missing_transitive),
        "missing_transitive_dependencies": missing_transitive,
        "dependency_scan_failure_count": len(dependency_scan_failures),
        "dependency_scan_failures": dependency_scan_failures,
        "selected_deletion_count": len(selected_deletions),
        "selected_deletions": selected_deletions,
        "unreviewed_selected_deletion_count": len(
            unreviewed_selected_deletions
        ),
        "unreviewed_selected_deletions": unreviewed_selected_deletions,
        "referenced_deleted_console_asset_count": len(
            referenced_deleted_console_assets
        ),
        "referenced_deleted_console_assets": (
            referenced_deleted_console_assets
        ),
        "retained_non_product_baseline": _tracked_non_product_baseline(
            tested_git_commit
        ),
        "selection_policy": {
            "accepted_audit_proof_paths": sorted(ACCEPTED_AUDIT_PROOF_PATHS),
            "excluded_prefixes": [
                {"prefix": prefix, "reason": reason}
                for prefix, reason in EXCLUDED_PREFIXES
            ],
            "benchmarks_included": False,
            "generated_reports_included": False,
            "credentials_included": False,
            "unclassified_paths_block_release": True,
            "reviewed_deletion_prefixes": list(
                _REVIEWED_DELETION_PREFIXES
            ),
        },
    }
    manifest["manifest_hash"] = sha256_payload(
        _stable_manifest_body(manifest)
    )
    manifest["validation"] = validate_source_selection_manifest(
        manifest,
        expected_commit=tested_git_commit,
    )
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--base-commit")
    parser.add_argument("--candidate-commit")
    args = parser.parse_args(argv)
    if (args.base_commit is None) != (args.candidate_commit is None):
        parser.error("--base-commit and --candidate-commit must be provided together")
    manifest = build_source_selection_manifest(
        base_commit=args.base_commit,
        candidate_commit=args.candidate_commit,
    )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(
        json.dumps(
            {
                "manifest_hash": manifest["manifest_hash"],
                "release_candidate_selection_ready": manifest[
                    "release_candidate_selection_ready"
                ],
                "release_candidate_index_bound": manifest[
                    "release_candidate_index_bound"
                ],
                "validation": manifest["validation"],
                "included_path_count": manifest["included_path_count"],
                "excluded_path_count": manifest["excluded_path_count"],
                "unclassified_path_count": manifest[
                    "unclassified_path_count"
                ],
                "missing_transitive_dependency_count": manifest[
                    "missing_transitive_dependency_count"
                ],
            },
            sort_keys=True,
        )
    )
    return 0 if manifest["validation"]["valid"] else 3


if __name__ == "__main__":
    raise SystemExit(main())
