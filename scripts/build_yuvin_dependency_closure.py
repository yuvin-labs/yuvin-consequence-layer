"""Build the immutable, AST-only retained Yuvin dependency closure."""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
from collections import deque
from collections.abc import Sequence
from pathlib import Path


ENTRY_MODULES = (
    "yuvin.app",
    "yuvin.app_settings",
    "yuvin.service_container",
    "yuvin.actions",
    "yuvin.cli",
    "yuvin.connectors",
    "yuvin.consequence_passport_operator",
    "yuvin.mcp_server",
    "yuvin.passport_api",
    "yuvin.operator.action_service",
    "yuvin.operator.console_command_descriptors",
    "yuvin.operator.product_control_command_descriptors",
    "yuvin.operator.routes.actions_v1",
    "yuvin.operator.routes.actions_v2",
    "yuvin.operator.routes.consequence_passports_v2",
    "yuvin.operator.routes.health",
    "yuvin.operator.routes.productization_v2",
    "yuvin.operator.routes.proposals_v1",
    "yuvin.operator.routes.runtime_profile",
    "yuvin.operator.routes.stripe_webhooks_v2",
)

TASK11_INTENTIONAL_SOURCE_RETIREMENTS = frozenset(
    {
        "core/__init__.py",
        "core/fluid/__init__.py",
        "core/idle/__init__.py",
        "core/universal/__init__.py",
    }
)
CANONICAL_REMEDIATION_DELETED_KERNEL_TARGETS = frozenset(
    {
        "yuvin/kernel/fluid/capability.py",
        "yuvin/kernel/idle/cap_reaper.py",
        "yuvin/kernel/operating_contracts.py",
        "yuvin/kernel/optional_provider_contracts.py",
        "yuvin/kernel/organ_registry.py",
        "yuvin/kernel/proposal_normalizer.py",
        "yuvin/kernel/security/authority_kernel.py",
        "yuvin/kernel/agent_proposals.py",
    }
)
CANONICAL_REMEDIATION_DELETED_CONNECTOR_TARGETS = frozenset(
    {
        "yuvin/connectors/stripe/definitions/stripe_platform.connector.v3.yaml",
        "yuvin/connectors/stripe/external_matrix_capture.py",
        "yuvin/connectors/stripe/platform_contracts_v3.py",
    }
)
CANONICAL_REMEDIATION_DELETED_TARGETS = (
    CANONICAL_REMEDIATION_DELETED_KERNEL_TARGETS
    | CANONICAL_REMEDIATION_DELETED_CONNECTOR_TARGETS
)

_PRODUCT_LOCAL_PREFIXES = (
    "yuvin",
    "yuvin_passport",
    "dashboard",
    "core.security",
    "core.universal.agent_os",
)
_HISTORICAL_PREFIXES = (
    "igm",
    "core.fluid",
    "core.idle",
    "core.runtime",
    "core.universal.operating_contracts",
    "core.universal.company_",
    "core.universal.organs",
    "benchmarks",
    "evals",
)
_IGNORED_SCAN_PARTS = frozenset(
    {
        ".git",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        ".venv",
        ".worktrees",
        "__pycache__",
        "build",
        "dist",
        "node_modules",
        "venv",
    }
)
_EXACT_PACKAGE_DATA_BINDINGS = {
    "yuvin/kernel/action_packs/starters.py": (
        "yuvin/kernel/action_packs/templates/github-issue.yaml",
    ),
    "yuvin/kernel/connector/catalog.py": (
        "yuvin/connectors/github/connector.package.v1.json",
        "yuvin/connectors/stripe/connector.package.v1.json",
    ),
    "yuvin/kernel/connector_contract_registry.py": (
        "yuvin/connectors/github/definitions/github.connector.v2.yaml",
        "yuvin/connectors/stripe/definitions/stripe.connector.v2.yaml",
    ),
    "yuvin/kernel/connector_path_inventory.py": (
        "yuvin/connectors/connector_path_inventory.v1.json",
    ),
    "yuvin/kernel/connector_definition_v2.py": (
        "yuvin/connectors/schemas/connector_compiled_v2.schema.json",
        "yuvin/connectors/schemas/connector_definition_v2.schema.json",
    ),
    "yuvin/kernel/connector_consequence_profiles.py": (
        "yuvin/connectors/schemas/connector_qualification_matrix_campaign_v1.schema.json",
    ),
    "yuvin/kernel/consequence_passport_validation_v2.py": (
        "yuvin/connectors/schemas/consequence_passport_envelope_v2.schema.json",
        "yuvin/connectors/schemas/consequence_passport_v2.schema.json",
    ),
}
_PACKAGE_DATA_DIRECTORY_BINDINGS = {
    "yuvin/app_settings.py": (
        ("yuvin/operator/static/console", "DEFAULT_CONSOLE_ASSET_ROOT"),
    ),
}
_PRE_RELOCATION_SOURCE_INVENTORY = Path("yuvin/pre_relocation_source_members.v1.json")
_PRE_RELOCATION_SOURCE_INVENTORY_SHA256 = (
    "e264e6d5b173c1406428f8af22a0ea1e67e6d0e8cf0718a036abd58da8e98f1a"
)
_PRE_RELOCATION_SOURCE_COMMIT = "749328cf99ca48998b5f143323da598a695bf971"
_PRE_RELOCATION_SOURCE_MANIFEST_BLOB = "0d274dc905e22a8ae70e342396e53577836fdc35"


def _module_name(path: Path, root: Path) -> str | None:
    relative = path.relative_to(root)
    parts = list(relative.with_suffix("").parts)
    if parts[-1] == "__init__":
        parts.pop()
    if not parts or not all(part.isidentifier() for part in parts):
        return None
    return ".".join(parts)


def _module_index(root: Path) -> tuple[dict[str, Path], frozenset[str]]:
    index: dict[str, Path] = {}
    package_names: set[str] = set()
    for path in sorted(root.rglob("*.py")):
        relative = path.relative_to(root)
        if any(part in _IGNORED_SCAN_PARTS for part in relative.parts):
            continue
        module = _module_name(path, root)
        if module is None:
            continue
        index.setdefault(module, path)
        parts = module.split(".")
        limit = len(parts) if path.name == "__init__.py" else len(parts) - 1
        package_names.update(".".join(parts[:end]) for end in range(1, limit + 1))
    return index, frozenset(package_names)


def _relative_module(
    *, importer_module: str, importer_is_package: bool, level: int, module: str | None
) -> str | None:
    package_parts = importer_module.split(".")
    if not importer_is_package:
        package_parts.pop()
    parents_to_remove = level - 1
    if parents_to_remove > len(package_parts):
        return None
    if parents_to_remove:
        package_parts = package_parts[:-parents_to_remove]
    if module:
        package_parts.extend(module.split("."))
    return ".".join(package_parts) or None


def _import_targets(
    tree: ast.AST, *, importer_module: str, importer_is_package: bool
) -> list[tuple[str | None, tuple[str, ...], bool]]:
    targets: list[tuple[str | None, tuple[str, ...], bool]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            targets.extend((alias.name, (), False) for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                base = _relative_module(
                    importer_module=importer_module,
                    importer_is_package=importer_is_package,
                    level=node.level,
                    module=node.module,
                )
            else:
                base = node.module
            aliases = tuple(alias.name for alias in node.names if alias.name != "*")
            targets.append((base, aliases, bool(node.level and node.module is None)))
    return targets


def _matches_prefix(module: str, prefix: str) -> bool:
    if prefix.endswith("_"):
        return module.startswith(prefix)
    return module == prefix or module.startswith(prefix + ".")


def _is_historical(module: str) -> bool:
    return any(_matches_prefix(module, prefix) for prefix in _HISTORICAL_PREFIXES)


def _is_product_local(module: str) -> bool:
    return any(_matches_prefix(module, prefix) for prefix in _PRODUCT_LOCAL_PREFIXES)


def _edge(importer: str, imported_module: str) -> dict[str, str]:
    return {"imported_module": imported_module, "importer": importer}


def _classify_module(relative: str, report: dict[str, list[object]]) -> None:
    if relative.startswith(
        (
            "yuvin/connectors/github/",
            "yuvin/connectors/stripe/",
        )
    ):
        report["connector_modules"].append(relative)
    elif relative.startswith("yuvin/kernel/"):
        report["kernel_modules"].append(relative)
    elif relative.startswith("yuvin/operator/"):
        report["operator_modules"].append(relative)
    elif relative.startswith("yuvin/decision/"):
        report["decision_modules"].append(relative)


def _static_paths(
    node: ast.AST,
    *,
    environment: dict[str, set[Path]],
    source_path: Path,
    root: Path,
) -> set[Path]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return {Path(node.value)}
    if isinstance(node, ast.Name):
        if node.id == "__file__":
            return {source_path}
        return set(environment.get(node.id, ()))
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Name) and node.func.id == "Path" and node.args:
            return _static_paths(
                node.args[0],
                environment=environment,
                source_path=source_path,
                root=root,
            )
        if isinstance(node.func, ast.Attribute):
            base = _static_paths(
                node.func.value,
                environment=environment,
                source_path=source_path,
                root=root,
            )
            if node.func.attr in {"absolute", "expanduser", "resolve"}:
                return {
                    path.resolve() if path.is_absolute() else (root / path).resolve()
                    for path in base
                }
            if node.func.attr == "joinpath":
                values = [base]
                values.extend(
                    _static_paths(
                        argument,
                        environment=environment,
                        source_path=source_path,
                        root=root,
                    )
                    for argument in node.args
                )
                if any(not value for value in values):
                    return set()
                combined = values[0]
                for additions in values[1:]:
                    combined = {
                        left / right for left in combined for right in additions
                    }
                return combined
        return set()
    if isinstance(node, ast.Attribute) and node.attr == "parent":
        return {
            path.parent
            for path in _static_paths(
                node.value,
                environment=environment,
                source_path=source_path,
                root=root,
            )
        }
    if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Attribute):
        if node.value.attr != "parents":
            return set()
        indexes = (
            {int(node.slice.value)}
            if isinstance(node.slice, ast.Constant)
            and isinstance(node.slice.value, int)
            else set()
        )
        bases = _static_paths(
            node.value.value,
            environment=environment,
            source_path=source_path,
            root=root,
        )
        return {path.parents[index] for path in bases for index in indexes}
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        left = _static_paths(
            node.left,
            environment=environment,
            source_path=source_path,
            root=root,
        )
        right = _static_paths(
            node.right,
            environment=environment,
            source_path=source_path,
            root=root,
        )
        if not left:
            return right
        return {parent / child for parent in left for child in right}
    return set()


def _existing_package_path(root: Path, source_path: Path, value: Path) -> str | None:
    candidates = (
        (value,) if value.is_absolute() else (root / value, source_path.parent / value)
    )
    for candidate in candidates:
        resolved = candidate.resolve()
        try:
            relative = resolved.relative_to(root)
        except ValueError:
            continue
        if resolved.is_file():
            return relative.as_posix()
    return None


def _ast_relative_reads(root: Path, retained_paths: set[str]) -> set[str]:
    discovered: set[str] = set()
    for relative in sorted(retained_paths):
        source_path = root / relative
        if source_path.suffix != ".py":
            continue
        tree = ast.parse(source_path.read_text(encoding="utf-8"), filename=relative)
        environment: dict[str, set[Path]] = {}
        for statement in tree.body:
            target: ast.AST | None = None
            value: ast.AST | None = None
            if isinstance(statement, ast.Assign) and len(statement.targets) == 1:
                target, value = statement.targets[0], statement.value
            elif isinstance(statement, ast.AnnAssign):
                target, value = statement.target, statement.value
            if isinstance(target, ast.Name) and value is not None:
                paths = _static_paths(
                    value,
                    environment=environment,
                    source_path=source_path,
                    root=root,
                )
                if paths:
                    environment[target.id] = paths
        for node in ast.walk(tree):
            expression: ast.AST | None = None
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if node.func.attr in {"open", "read_bytes", "read_text"}:
                    expression = node.func.value
            elif (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "open"
                and node.args
            ):
                expression = node.args[0]
            if expression is None:
                continue
            for value in _static_paths(
                expression,
                environment=environment,
                source_path=source_path,
                root=root,
            ):
                package_path = _existing_package_path(root, source_path, value)
                if package_path is not None:
                    discovered.add(package_path)
    return discovered


def _require_package_file(root: Path, relative: str) -> str:
    path = root / relative
    if not path.is_file():
        raise FileNotFoundError(f"retained package data missing: {relative}")
    return relative


def _discover_package_data(root: Path, retained_paths: set[str]) -> list[str]:
    data = set(_ast_relative_reads(root, retained_paths))
    for reader, bindings in _EXACT_PACKAGE_DATA_BINDINGS.items():
        if reader not in retained_paths:
            continue
        data.update(_require_package_file(root, relative) for relative in bindings)
    for reader, bindings in _PACKAGE_DATA_DIRECTORY_BINDINGS.items():
        if reader not in retained_paths:
            continue
        source = (root / reader).read_text(encoding="utf-8")
        for relative, evidence in bindings:
            if evidence not in source:
                continue
            directory = root / relative
            if not directory.is_dir():
                raise FileNotFoundError(
                    f"retained package data directory missing: {relative}"
                )
            data.update(
                path.relative_to(root).as_posix()
                for path in sorted(directory.rglob("*"))
                if path.is_file() and "__pycache__" not in path.parts
            )
    for manifest in sorted(
        path for path in data if path.endswith("connector.package.v1.json")
    ):
        payload = json.loads((root / manifest).read_text(encoding="utf-8"))
        for item in payload.get("documentation") or []:
            if isinstance(item, dict) and item.get("path"):
                data.add(_require_package_file(root, str(item["path"])))
    return sorted(data)


def build_closure(root: Path) -> dict[str, list[object]]:
    """Return the deterministic retained closure without importing product code."""

    root = Path(root).resolve()
    module_index, package_names = _module_index(root)
    report: dict[str, list[object]] = {
        "kernel_modules": [],
        "connector_modules": [],
        "operator_modules": [],
        "decision_modules": [],
        "package_data": [],
        "external_dependencies": [],
        "unresolved_local_imports": [],
        "historical_dependencies": [],
    }
    external: set[str] = set()
    unresolved: set[tuple[str, str]] = set()
    historical: set[tuple[str, str]] = set()
    queue: deque[tuple[str, str]] = deque()
    scheduled_modules: set[str] = set()
    visited_modules: set[str] = set()
    retained_paths: set[str] = set()

    def enqueue_module(module: str, importer: str) -> None:
        parts = module.split(".")
        candidates = [".".join(parts[:end]) for end in range(1, len(parts))]
        candidates.append(module)
        for candidate in candidates:
            path = module_index.get(candidate)
            if path is None:
                continue
            if candidate != module and path.name != "__init__.py":
                continue
            if candidate in visited_modules or candidate in scheduled_modules:
                continue
            queue.append((candidate, importer))
            scheduled_modules.add(candidate)

    for entry in ENTRY_MODULES:
        if entry in module_index:
            enqueue_module(entry, "<entry>")
        else:
            unresolved.add(("<entry>", entry))

    def record_target(importer: str, module: str) -> bool:
        if _is_historical(module):
            historical.add((importer, module))
            return False
        if module in module_index or module in package_names:
            if not _is_product_local(module):
                historical.add((importer, module))
                return False
            if module in module_index and module not in visited_modules:
                enqueue_module(module, importer)
            return True
        top_level = module.split(".", 1)[0]
        if _is_product_local(module) or (root / top_level).exists():
            unresolved.add((importer, module))
        else:
            external.add(module)
        return False

    while queue:
        module, _source_importer = queue.popleft()
        if module in visited_modules:
            continue
        visited_modules.add(module)
        path = module_index[module]
        relative = path.relative_to(root).as_posix()
        retained_paths.add(relative)
        _classify_module(relative, report)
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=relative)
        is_package = path.name == "__init__.py"
        for base, aliases, aliases_are_relative_modules in _import_targets(
            tree,
            importer_module=module,
            importer_is_package=is_package,
        ):
            if base is None:
                unresolved.add((relative, "<invalid-relative-import>"))
                continue
            base_resolved = record_target(relative, base)
            if _is_historical(base):
                continue
            for alias in aliases:
                candidate = f"{base}.{alias}"
                if candidate in module_index or candidate in package_names:
                    record_target(relative, candidate)
                elif aliases_are_relative_modules:
                    unresolved.add((relative, candidate))
            if (
                not base_resolved
                and base not in module_index
                and base not in package_names
            ):
                continue

    for category in ("kernel_modules", "connector_modules", "operator_modules", "decision_modules"):
        report[category] = sorted(set(report[category]))
    report["package_data"] = _discover_package_data(root, retained_paths)
    report["external_dependencies"] = sorted(external)
    report["unresolved_local_imports"] = [
        _edge(importer, imported)
        for importer, imported in sorted(
            unresolved, key=lambda item: (item[1], item[0])
        )
    ]
    report["historical_dependencies"] = [
        _edge(importer, imported)
        for importer, imported in sorted(
            historical, key=lambda item: (item[1], item[0])
        )
    ]
    return report


def _relocation_target(
    source: str,
    *,
    exact_items: object,
    prefix_items: object,
) -> str | None:
    if isinstance(exact_items, list):
        for item in exact_items:
            if (
                isinstance(item, dict)
                and item.get("source") == source
                and isinstance(item.get("target"), str)
            ):
                return str(item["target"])
    if isinstance(prefix_items, list):
        for item in prefix_items:
            if not isinstance(item, dict):
                continue
            source_prefix = item.get("source_prefix")
            target_prefix = item.get("target_prefix")
            if (
                isinstance(source_prefix, str)
                and isinstance(target_prefix, str)
                and source.startswith(source_prefix)
            ):
                return target_prefix + source.removeprefix(source_prefix)
    return None


def _string_items(value: object, key: str) -> set[str]:
    if not isinstance(value, list):
        return set()
    return {
        str(item[key])
        for item in value
        if isinstance(item, dict) and isinstance(item.get(key), str)
    }


def validate_relocation_ledger(
    root: Path,
    manifest_path: Path | None = None,
    ledger_path: Path | None = None,
) -> list[str]:
    """Verify the frozen source inventory against real relocated files.

    ``build_closure`` intentionally reports only paths that exist and are
    reachable now.  This ledger is the separate proof that every path frozen
    before Tasks 6-8 was either relocated to a real target, explicitly
    deleted, or retained for the Task 11 historical-root prune.
    """

    root = Path(root).resolve()
    manifest_path = Path(
        manifest_path or root / "yuvin" / "retained_module_closure.v1.json"
    )
    ledger_path = Path(
        ledger_path or root / "yuvin" / "retained_module_relocation_ledger.v1.json"
    )
    findings: list[str] = []
    try:
        frozen = json.loads(manifest_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return ["relocation_manifest_missing"]
    except (OSError, json.JSONDecodeError):
        return ["relocation_manifest_invalid"]
    try:
        ledger = json.loads(ledger_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return ["relocation_ledger_missing"]
    except (OSError, json.JSONDecodeError):
        return ["relocation_ledger_invalid"]
    if not isinstance(frozen, dict) or not isinstance(ledger, dict):
        return ["relocation_ledger_invalid"]
    for target in sorted(CANONICAL_REMEDIATION_DELETED_TARGETS):
        if (root / target).exists():
            findings.append(f"canonical_remediation_deleted_target_present:{target}")
    inventory_path = root / _PRE_RELOCATION_SOURCE_INVENTORY
    source_member_hashes: dict[str, set[str]] = {}
    authenticated_prefix_mappings: dict[str, set[tuple[str, str]]] = {}
    try:
        inventory_raw = inventory_path.read_bytes()
        inventory_digest = hashlib.sha256(inventory_raw).hexdigest()
        inventory = json.loads(inventory_raw.decode("utf-8"))
    except FileNotFoundError:
        inventory = {}
        findings.append("relocation_source_inventory_missing")
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        inventory = {}
        findings.append("relocation_source_inventory_invalid")
    else:
        if inventory_digest != _PRE_RELOCATION_SOURCE_INVENTORY_SHA256:
            findings.append("relocation_source_inventory_digest_invalid")
        if (
            not isinstance(inventory, dict)
            or inventory.get("schema_version")
            != "yuvin.pre_relocation_source_members.v1"
            or inventory.get("source_commit") != _PRE_RELOCATION_SOURCE_COMMIT
            or inventory.get("source_manifest_git_blob")
            != _PRE_RELOCATION_SOURCE_MANIFEST_BLOB
        ):
            findings.append("relocation_source_inventory_provenance_invalid")
        members_raw = (
            inventory.get("source_member_sha256")
            if isinstance(inventory, dict)
            else None
        )
        counts_raw = (
            inventory.get("source_member_counts")
            if isinstance(inventory, dict)
            else None
        )
        mappings_raw = (
            inventory.get("prefix_mappings") if isinstance(inventory, dict) else None
        )
        if (
            not isinstance(members_raw, dict)
            or not isinstance(counts_raw, dict)
            or not isinstance(mappings_raw, dict)
        ):
            findings.append("relocation_source_inventory_shape_invalid")
        else:
            for category in ("kernel_modules", "connector_modules", "package_data"):
                values = members_raw.get(category)
                mappings = mappings_raw.get(category)
                if (
                    not isinstance(values, list)
                    or not values
                    or not all(
                        isinstance(value, str)
                        and len(value) == 64
                        and all(character in "0123456789abcdef" for character in value)
                        for value in values
                    )
                    or counts_raw.get(category) != len(values)
                    or not isinstance(mappings, list)
                    or not mappings
                ):
                    findings.append(
                        f"relocation_source_inventory_category_invalid:{category}"
                    )
                    continue
                parsed_mappings: set[tuple[str, str]] = set()
                for mapping in mappings:
                    if (
                        not isinstance(mapping, dict)
                        or not isinstance(mapping.get("source_prefix"), str)
                        or not isinstance(mapping.get("target_prefix"), str)
                    ):
                        findings.append(
                            f"relocation_source_inventory_mapping_invalid:{category}"
                        )
                        continue
                    parsed_mappings.add(
                        (mapping["source_prefix"], mapping["target_prefix"])
                    )
                source_member_hashes[category] = set(values)
                authenticated_prefix_mappings[category] = parsed_mappings
    if ledger.get("source_inventory") != _PRE_RELOCATION_SOURCE_INVENTORY.as_posix():
        findings.append("relocation_source_inventory_binding_invalid")
    if ledger.get("source_inventory_sha256") != (
        "sha256:" + _PRE_RELOCATION_SOURCE_INVENTORY_SHA256
    ):
        findings.append("relocation_source_inventory_digest_binding_invalid")
    if ledger.get("schema_version") != "yuvin.retained_module_relocation_ledger.v1":
        findings.append("relocation_ledger_schema_invalid")
    if ledger.get("source_manifest") != "yuvin/retained_module_closure.v1.json":
        findings.append("relocation_ledger_source_manifest_invalid")

    task6 = ledger.get("task6_kernel")
    task7 = ledger.get("task7_connectors")
    task8 = ledger.get("task8_operator")
    if not all(isinstance(task, dict) for task in (task6, task7, task8)):
        return sorted(set([*findings, "relocation_ledger_tasks_invalid"]))
    assert isinstance(task6, dict)
    assert isinstance(task7, dict)
    assert isinstance(task8, dict)

    task11_retirements_raw = task6.get("task11_intentional_source_retirements")
    task11_retirements = (
        set(task11_retirements_raw)
        if isinstance(task11_retirements_raw, list)
        and all(isinstance(path, str) for path in task11_retirements_raw)
        else set()
    )
    if (
        task11_retirements != TASK11_INTENTIONAL_SOURCE_RETIREMENTS
        or len(task11_retirements_raw or [])
        != len(TASK11_INTENTIONAL_SOURCE_RETIREMENTS)
    ):
        findings.append("task11_intentional_source_retirements_invalid")

    actual = build_closure(root)
    if ledger.get("manifest_basis") == "canonical_product_after_task9":
        for category, actual_values in actual.items():
            if actual_values != (frozen.get(category) or []):
                findings.append(f"canonical_manifest_{category}_mismatch")

        def validate_exact_relocations(
            task: str, value: object, *, source_key: str = "source"
        ) -> None:
            if not isinstance(value, list):
                findings.append(f"{task}_exact_relocations_invalid")
                return
            for item in value:
                if not isinstance(item, dict):
                    findings.append(f"{task}_exact_relocation_invalid")
                    continue
                source, target = item.get(source_key), item.get("target")
                if not isinstance(source, str) or not isinstance(target, str):
                    findings.append(f"{task}_exact_relocation_invalid")
                    continue
                if (root / source).exists():
                    findings.append(f"{task}_relocated_source_present:{source}")
                if (
                    task == "task6"
                    and target in CANONICAL_REMEDIATION_DELETED_KERNEL_TARGETS
                ):
                    if (root / target).exists():
                        findings.append(
                            f"canonical_remediation_deleted_target_present:{target}"
                        )
                    continue
                if not (root / target).is_file():
                    findings.append(f"{task}_target_missing:{target}")

        def validate_prefix_relocations(
            task: str,
            value: object,
            *,
            manifest_targets: set[str],
            inventory_category: str,
        ) -> None:
            if not isinstance(value, list) or not value:
                findings.append(f"{task}_prefix_relocations_invalid")
                return
            for item in value:
                if (
                    not isinstance(item, dict)
                    or not isinstance(item.get("source_prefix"), str)
                    or not isinstance(item.get("target_prefix"), str)
                ):
                    findings.append(f"{task}_prefix_relocation_invalid")
                    continue
                source_prefix = str(item["source_prefix"])
                target_prefix = str(item["target_prefix"])
                authenticated = (
                    source_prefix,
                    target_prefix,
                ) in authenticated_prefix_mappings.get(inventory_category, set())
                if not authenticated:
                    findings.append(
                        f"{task}_prefix_source_not_authenticated:{source_prefix}"
                    )
                mapped_targets = sorted(
                    target
                    for target in manifest_targets
                    if target.startswith(target_prefix)
                    and (
                        not authenticated
                        or target_prefix
                        == max(
                            candidate_target
                            for _, candidate_target in authenticated_prefix_mappings.get(
                                inventory_category, set()
                            )
                            if target.startswith(candidate_target)
                        )
                    )
                )
                if not mapped_targets:
                    findings.append(
                        f"{task}_prefix_no_manifest_targets:{target_prefix}"
                    )
                    continue
                if not authenticated:
                    continue
                for target in mapped_targets:
                    source = source_prefix + target.removeprefix(target_prefix)
                    source_hash = hashlib.sha256(source.encode("utf-8")).hexdigest()
                    if source_hash not in source_member_hashes.get(
                        inventory_category, set()
                    ):
                        findings.append(
                            f"{task}_prefix_source_member_not_authenticated:{source}"
                        )
                    if (root / source).exists():
                        findings.append(f"{task}_prefix_source_present:{source}")
                    if not (root / target).is_file():
                        findings.append(f"{task}_prefix_target_missing:{target}")

        validate_exact_relocations("task6", task6.get("exact_relocations"))
        validate_prefix_relocations(
            "task6",
            task6.get("prefix_relocations"),
            manifest_targets=set(frozen.get("kernel_modules") or []),
            inventory_category="kernel_modules",
        )
        validate_prefix_relocations(
            "task6_package_data",
            task6.get("package_data_relocations"),
            manifest_targets=set(frozen.get("package_data") or []),
            inventory_category="package_data",
        )
        for source in task6.get("retained_sources_until_task11") or []:
            if not isinstance(source, str):
                findings.append(f"task6_retained_source_missing:{source}")
            elif source in task11_retirements:
                if (root / source).is_file():
                    findings.append(f"task11_retired_source_present:{source}")
            elif not (root / source).is_file():
                findings.append(f"task6_retained_source_missing:{source}")
        for target in (
            task6.get("relocated_but_not_reachable_from_product_entries") or []
        ):
            if target in CANONICAL_REMEDIATION_DELETED_KERNEL_TARGETS:
                if (root / target).exists():
                    findings.append(
                        f"canonical_remediation_deleted_target_present:{target}"
                    )
            elif not isinstance(target, str) or not (root / target).is_file():
                findings.append(f"task6_nonreachable_target_missing:{target}")

        validate_prefix_relocations(
            "task7",
            task7.get("module_prefix_relocations"),
            manifest_targets=set(frozen.get("connector_modules") or []),
            inventory_category="connector_modules",
        )
        validate_prefix_relocations(
            "task7_package_data",
            task7.get("package_data_prefix_relocations"),
            manifest_targets=set(frozen.get("package_data") or []),
            inventory_category="package_data",
        )
        validate_exact_relocations(
            "task7_package_data", task7.get("package_data_exact_relocations")
        )

        relocations = task8.get("relocations")
        deletions = task8.get("deletions")
        relocation_sources = _string_items(relocations, "source")
        deletion_sources = _string_items(deletions, "source")
        if relocation_sources & deletion_sources:
            findings.append("task8_duplicate_source_accounting")
        validate_exact_relocations("task8", relocations)
        if not isinstance(deletions, list):
            findings.append("task8_deletions_invalid")
        else:
            for item in deletions:
                if not isinstance(item, dict):
                    findings.append("task8_deletion_invalid")
                    continue
                source, reason = item.get("source"), item.get("reason")
                if (
                    not isinstance(source, str)
                    or not isinstance(reason, str)
                    or not reason
                ):
                    findings.append("task8_deletion_invalid")
                    continue
                if (root / source).exists():
                    findings.append(f"task8_deleted_source_present:{source}")
        for target in _string_items(task8.get("additions"), "target"):
            if not (root / target).is_file():
                findings.append(f"task8_addition_missing:{target}")
        removed_dependencies = _string_items(
            task8.get("external_dependency_deletions"), "dependency"
        )
        for dependency in removed_dependencies:
            if dependency in actual["external_dependencies"]:
                findings.append(
                    f"task8_external_dependency_still_reachable:{dependency}"
                )
        return sorted(set(findings))

    frozen_kernel = set(frozen.get("kernel_modules") or [])
    retained_kernel = set(task6.get("retained_sources_until_task11") or [])
    if not retained_kernel <= frozen_kernel:
        findings.append("task6_retained_sources_not_frozen")
    for source in sorted(retained_kernel):
        if source in task11_retirements:
            if (root / source).is_file():
                findings.append(f"task11_retired_source_present:{source}")
        elif not isinstance(source, str) or not (root / source).is_file():
            findings.append(f"task6_retained_source_missing:{source}")
    kernel_targets: set[str] = set()
    for source in sorted(frozen_kernel - retained_kernel):
        target = _relocation_target(
            str(source),
            exact_items=task6.get("exact_relocations"),
            prefix_items=task6.get("prefix_relocations"),
        )
        if target is None:
            findings.append(f"task6_source_unaccounted:{source}")
            continue
        kernel_targets.add(target)
        if not (root / target).is_file():
            findings.append(f"task6_target_missing:{target}")
        if (root / str(source)).exists():
            findings.append(f"task6_relocated_source_present:{source}")
    nonreachable = set(
        task6.get("relocated_but_not_reachable_from_product_entries") or []
    )
    if not nonreachable <= kernel_targets:
        findings.append("task6_nonreachable_targets_invalid")
    if set(actual["kernel_modules"]) != kernel_targets - nonreachable:
        findings.append("task6_actual_kernel_mismatch")

    connector_targets: set[str] = set()
    for source in sorted(set(frozen.get("connector_modules") or [])):
        target = _relocation_target(
            str(source),
            exact_items=[],
            prefix_items=task7.get("module_prefix_relocations"),
        )
        if target is None:
            findings.append(f"task7_module_unaccounted:{source}")
            continue
        connector_targets.add(target)
        if not (root / target).is_file():
            findings.append(f"task7_module_target_missing:{target}")
        if (root / str(source)).exists():
            findings.append(f"task7_relocated_source_present:{source}")
    if set(actual["connector_modules"]) != connector_targets:
        findings.append("task7_actual_connector_mismatch")

    operator_sources = set(frozen.get("operator_modules") or [])
    dashboard_data = {
        str(path)
        for path in frozen.get("package_data") or []
        if isinstance(path, str) and path.startswith("dashboard/")
    }
    relocations = task8.get("relocations")
    deletions = task8.get("deletions")
    relocation_sources = _string_items(relocations, "source")
    deletion_sources = _string_items(deletions, "source")
    if relocation_sources & deletion_sources:
        findings.append("task8_duplicate_source_accounting")
    if relocation_sources | deletion_sources != operator_sources | dashboard_data:
        findings.append("task8_frozen_inventory_mismatch")
    task8_targets: set[str] = set()
    if isinstance(relocations, list):
        for item in relocations:
            if not isinstance(item, dict):
                findings.append("task8_relocation_invalid")
                continue
            source, target = item.get("source"), item.get("target")
            if not isinstance(source, str) or not isinstance(target, str):
                findings.append("task8_relocation_invalid")
                continue
            task8_targets.add(target)
            if not (root / target).is_file():
                findings.append(f"task8_target_missing:{target}")
            if (root / source).exists():
                findings.append(f"task8_relocated_source_present:{source}")
    if isinstance(deletions, list):
        for item in deletions:
            if not isinstance(item, dict):
                findings.append("task8_deletion_invalid")
                continue
            source, reason = item.get("source"), item.get("reason")
            if not isinstance(source, str) or not isinstance(reason, str) or not reason:
                findings.append("task8_deletion_invalid")
                continue
            if (root / source).exists():
                findings.append(f"task8_deleted_source_present:{source}")
    additions = _string_items(task8.get("additions"), "target")
    for target in sorted(additions):
        if not (root / target).is_file():
            findings.append(f"task8_addition_missing:{target}")
    expected_operator = {
        target for target in task8_targets | additions if target.endswith(".py")
    }
    if set(actual["operator_modules"]) != expected_operator:
        findings.append("task8_actual_operator_mismatch")

    package_targets = {target for target in task8_targets if not target.endswith(".py")}
    for source in sorted(set(frozen.get("package_data") or []) - dashboard_data):
        target = _relocation_target(
            str(source),
            exact_items=task7.get("package_data_exact_relocations"),
            prefix_items=task7.get("package_data_prefix_relocations"),
        )
        if target is None:
            target = _relocation_target(
                str(source),
                exact_items=[],
                prefix_items=task6.get("package_data_relocations"),
            )
        if target is None:
            findings.append(f"package_data_source_unaccounted:{source}")
            continue
        package_targets.add(target)
        if not (root / target).is_file():
            findings.append(f"package_data_target_missing:{target}")
        if (root / str(source)).exists():
            findings.append(f"package_data_relocated_source_present:{source}")
    if set(actual["package_data"]) != package_targets:
        findings.append("actual_package_data_mismatch")

    removed_dependencies = _string_items(
        task8.get("external_dependency_deletions"), "dependency"
    )
    expected_external = (
        set(frozen.get("external_dependencies") or []) - removed_dependencies
    )
    if set(actual["external_dependencies"]) != expected_external:
        findings.append("actual_external_dependencies_mismatch")
    for category in ("unresolved_local_imports", "historical_dependencies"):
        if actual[category] != (frozen.get(category) or []):
            findings.append(f"actual_{category}_mismatch")
    return sorted(set(findings))


def _clean(report: dict[str, list[object]]) -> bool:
    return (
        not report["unresolved_local_imports"] and not report["historical_dependencies"]
    )


def _render(report: dict[str, list[object]]) -> str:
    return json.dumps(report, indent=2, sort_keys=True) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build or verify the retained Yuvin dependency closure."
    )
    parser.add_argument(
        "--root", type=Path, default=Path(__file__).resolve().parents[1]
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--write", type=Path)
    mode.add_argument("--verify", type=Path)
    args = parser.parse_args(argv)

    report = build_closure(args.root)
    rendered = _render(report)
    if not _clean(report):
        print(rendered, end="")
        return 1
    if args.write is not None:
        args.write.parent.mkdir(parents=True, exist_ok=True)
        args.write.write_text(rendered, encoding="utf-8", newline="\n")
        return 0
    if args.verify is not None:
        findings = validate_relocation_ledger(args.root, args.verify)
        if findings:
            print("closure relocation ledger verification failed")
            print(json.dumps(findings, indent=2))
            return 1
        return 0
    print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = [
    "CANONICAL_REMEDIATION_DELETED_CONNECTOR_TARGETS",
    "CANONICAL_REMEDIATION_DELETED_KERNEL_TARGETS",
    "CANONICAL_REMEDIATION_DELETED_TARGETS",
    "ENTRY_MODULES",
    "build_closure",
    "main",
    "validate_relocation_ledger",
]
