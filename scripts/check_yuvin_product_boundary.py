"""Deterministic source and tree boundary checks for the Yuvin product."""
from __future__ import annotations

import argparse
import ast
import json
import re
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

import yaml


FORBIDDEN_IMPORT_PREFIXES = (
    "igm",
    "core.runtime",
    "core.universal.company_memory",
    "core.universal.company_os",
    "core.universal.organs",
    "benchmarks",
    "evals",
    "yuvin.connectors.stripe.external_matrix_capture",
    "yuvin.connectors.stripe.platform_contracts_v3",
    "yuvin.kernel.fluid.capability",
    "yuvin.kernel.idle.cap_reaper",
    "yuvin.kernel.operating_contracts",
    "yuvin.kernel.optional_provider_contracts",
    "yuvin.kernel.organ_registry",
    "yuvin.kernel.proposal_normalizer",
    "yuvin.kernel.security.authority_kernel",
)
FORBIDDEN_DYNAMIC_KERNEL_IMPORT_PREFIXES = (
    "core.universal.agent_os",
    "core.security",
)
FORBIDDEN_TOP_LEVEL_PATHS = frozenset(
    {
        "artifacts",
        "bench",
        "benchmarks",
        "core",
        "datasets",
        "dashboard",
        "evals",
        "extensions",
        "igm",
        "igm_data",
        "tools",
        "validation",
    }
)
FORBIDDEN_ROUTE_PREFIXES = (
    "/api/chat",
    "/api/task/",
    "/api/agent/",
    "/api/igm-control-room/",
)
FORBIDDEN_EXACT_ROUTES = frozenset(
    {
        "/api/v2/product-control/{resource_type}/{resource_id}/commands",
        "/api/v2/product-control/{resource_type}/{resource_id}/commands/{command}",
    }
)
FORBIDDEN_PRODUCT_PATHS = frozenset(
    {
        "yuvin/connectors/stripe/definitions/stripe_platform.connector.v3.yaml",
        "yuvin/connectors/stripe/external_matrix_capture.py",
        "yuvin/connectors/stripe/platform_contracts_v3.py",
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
FORBIDDEN_ARTIFACT_PATHS = frozenset(
    {"tests/test_optional_provider_agent_factory_integration.py"}
)
SELECTED_CONNECTOR_ACTIONS = frozenset(
    {
        ("github", "close_issue"),
        ("github", "create_issue"),
        ("stripe", "issue_refund"),
    }
)
_SOURCE_CONFIGURATION_SUFFIXES = frozenset(
    {".cfg", ".ini", ".json", ".md", ".py", ".toml", ".yaml", ".yml"}
)
_IGM_CONFIGURATION_PATTERN = re.compile(r"\bIGM_[A-Z0-9_]+\b")
_FORBIDDEN_PRODUCT_IDENTITY_PATTERNS = (
    re.compile(r"\bigm\.agent_os\b"),
    re.compile(r"\bigm-agent-os\b"),
    re.compile(r"\bigm-effect\b"),
    re.compile(r"\bAgentOS[A-Za-z0-9_]*\b"),
    re.compile(r"\b(?:Sub)?CellProposal[A-Za-z0-9_]*\b"),
    re.compile(r"\bAGENT_OS_[A-Z0-9_]+\b"),
    re.compile(r"\bAgent OS\b"),
)
_FILESYSTEM_READ_METHODS = frozenset({"open", "read_bytes", "read_text"})
_TASK11_RETIRED_MODULE_ROOTS = frozenset(
    {
        "abduction",
        "artifacts",
        "bench",
        "benchmarks",
        "core",
        "dashboard",
        "datasets",
        "embodiment",
        "evals",
        "extensions",
        "igm",
        "igm_data",
        "tools",
        "validation",
    }
)
_REPOSITORY_MODULE_ROOTS = _TASK11_RETIRED_MODULE_ROOTS | frozenset(
    {
        "scripts",
        "tests",
        "yuvin",
        "yuvin_passport",
    }
)
_REPOSITORY_PATH_PREFIXES = tuple(
    f"{name}/" for name in sorted(_REPOSITORY_MODULE_ROOTS | {"docs"})
)


def _forbidden_product_identities(source: str) -> list[str]:
    return sorted(
        {
            match.group(0)
            for pattern in _FORBIDDEN_PRODUCT_IDENTITY_PATTERNS
            for match in pattern.finditer(source)
        }
    )


def _tracked_top_level_paths(root: Path) -> set[str] | None:
    """Return indexed top-level paths when ``root`` is a Git repository root."""

    if not (root / ".git").exists():
        return None
    try:
        tracked = subprocess.run(
            ["git", "ls-files", "-z"],
            cwd=root,
            check=True,
            capture_output=True,
        ).stdout.decode("utf-8").split("\0")
    except (OSError, subprocess.CalledProcessError, UnicodeDecodeError):
        return None
    return {
        Path(path).parts[0]
        for path in tracked
        if path and Path(path).parts
    }


def _dynamic_import_aliases(tree: ast.AST) -> tuple[set[str], set[str]]:
    module_aliases = {"importlib"}
    function_aliases = {"import_module"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            module_aliases.update(
                alias.asname or alias.name
                for alias in node.names
                if alias.name == "importlib"
            )
        elif isinstance(node, ast.ImportFrom) and node.module == "importlib":
            function_aliases.update(
                alias.asname or alias.name
                for alias in node.names
                if alias.name == "import_module"
            )
    return module_aliases, function_aliases


def _literal_dynamic_import(
    node: ast.Call,
    *,
    module_aliases: set[str] | None = None,
    function_aliases: set[str] | None = None,
    literal_strings: dict[str, str] | None = None,
    environment: _LiteralEnvironment | None = None,
    substitutions: dict[str, str] | None = None,
) -> str | None:
    module_aliases = module_aliases or set()
    function_aliases = function_aliases or set()
    literal_strings = literal_strings or {}
    arguments = [*node.args[:1]]
    arguments.extend(
        keyword.value for keyword in node.keywords if keyword.arg == "name"
    )
    module = next(
        (
            (
                argument.value
                if isinstance(argument, ast.Constant)
                else (
                    substitutions.get(argument.id)
                    if substitutions is not None
                    and argument.id in substitutions
                    else (
                        environment.resolve_string(argument.id)
                        if environment is not None
                        else literal_strings.get(argument.id)
                    )
                )
            )
            for argument in arguments
            if (
                isinstance(argument, ast.Constant)
                and isinstance(argument.value, str)
            )
            or isinstance(argument, ast.Name)
        ),
        None,
    )
    if module is None:
        return None
    if isinstance(node.func, ast.Name):
        if node.func.id == "__import__":
            if environment is None or environment.is_unbound("__import__"):
                return module
        elif environment is not None:
            if environment.is_import_function_alias(node.func.id):
                return module
        elif node.func.id in function_aliases:
            return module
    if (
        isinstance(node.func, ast.Attribute)
        and node.func.attr == "import_module"
        and isinstance(node.func.value, ast.Name)
    ):
        if environment is not None:
            if environment.is_importlib_module_alias(node.func.value.id):
                return module
        elif node.func.value.id in module_aliases:
            return module
    return None


def _tracked_repository_paths(root: Path) -> set[str]:
    try:
        output = subprocess.run(
            ["git", "ls-files", "-z"],
            cwd=root,
            check=True,
            capture_output=True,
        ).stdout.decode("utf-8")
    except (OSError, subprocess.CalledProcessError, UnicodeDecodeError):
        return {
            path.relative_to(root).as_posix()
            for path in root.rglob("*")
            if path.is_file()
        }
    return {path for path in output.split("\0") if path}


def _module_is_tracked(module: str, tracked: set[str]) -> bool:
    base = module.replace(".", "/")
    return (
        f"{base}.py" in tracked
        or f"{base}/__init__.py" in tracked
        or any(path.startswith(f"{base}/") for path in tracked)
    )


def _is_repository_module(module: str) -> bool:
    root = module.split(".", 1)[0]
    return root in _REPOSITORY_MODULE_ROOTS


def _bound_names(node: ast.AST) -> set[str]:
    if isinstance(node, ast.Name):
        return {node.id}
    if isinstance(node, (ast.List, ast.Tuple)):
        return {
            name
            for element in node.elts
            for name in _bound_names(element)
        }
    return set()


_FUNCTION_SCOPE_NODES = (ast.AsyncFunctionDef, ast.FunctionDef)
_COMPREHENSION_SCOPE_NODES = (
    ast.DictComp,
    ast.GeneratorExp,
    ast.ListComp,
    ast.SetComp,
)


@dataclass(eq=False)
class _LexicalScope:
    node: ast.AST
    kind: str
    parent: _LexicalScope | None
    resolution_parent: _LexicalScope | None
    nodes: list[ast.AST] = field(default_factory=list)


class _ScopeGraph:
    """Assign expressions to the Python scope in which they are evaluated."""

    def __init__(self, tree: ast.Module) -> None:
        self.root = _LexicalScope(tree, "module", None, None)
        self.scopes = [self.root]
        self.owners: dict[ast.AST, _LexicalScope] = {}
        self._visit(tree, self.root)

    def _record(self, node: ast.AST, scope: _LexicalScope) -> None:
        self.owners[node] = scope
        scope.nodes.append(node)

    def _child_scope(
        self,
        node: ast.AST,
        kind: str,
        parent: _LexicalScope,
        *,
        skip_class_parent: bool = False,
    ) -> _LexicalScope:
        resolution_parent = parent
        if skip_class_parent:
            while (
                resolution_parent is not None
                and resolution_parent.kind == "class"
            ):
                resolution_parent = resolution_parent.resolution_parent
        scope = _LexicalScope(node, kind, parent, resolution_parent)
        self.scopes.append(scope)
        return scope

    def _visit(self, node: ast.AST, scope: _LexicalScope) -> None:
        self._record(node, scope)
        if isinstance(node, _FUNCTION_SCOPE_NODES):
            self._visit_function(node, scope)
            return
        if isinstance(node, ast.Lambda):
            self._visit_lambda(node, scope)
            return
        if isinstance(node, ast.ClassDef):
            self._visit_class(node, scope)
            return
        if isinstance(node, _COMPREHENSION_SCOPE_NODES):
            self._visit_comprehension(node, scope)
            return
        for child in ast.iter_child_nodes(node):
            self._visit(child, scope)

    def _visit_arguments(
        self,
        arguments: ast.arguments,
        definition_scope: _LexicalScope,
        body_scope: _LexicalScope,
    ) -> None:
        self._record(arguments, body_scope)
        parameters = [
            *arguments.posonlyargs,
            *arguments.args,
            *arguments.kwonlyargs,
        ]
        if arguments.vararg is not None:
            parameters.append(arguments.vararg)
        if arguments.kwarg is not None:
            parameters.append(arguments.kwarg)
        for parameter in parameters:
            self._record(parameter, body_scope)
            if parameter.annotation is not None:
                self._visit(parameter.annotation, definition_scope)
        for default in arguments.defaults:
            self._visit(default, definition_scope)
        for default in arguments.kw_defaults:
            if default is not None:
                self._visit(default, definition_scope)

    def _visit_function(
        self,
        node: ast.FunctionDef | ast.AsyncFunctionDef,
        definition_scope: _LexicalScope,
    ) -> None:
        body_scope = self._child_scope(
            node,
            "function",
            definition_scope,
            skip_class_parent=True,
        )
        for decorator in node.decorator_list:
            self._visit(decorator, definition_scope)
        for type_parameter in getattr(node, "type_params", ()):
            self._visit(type_parameter, definition_scope)
        if node.returns is not None:
            self._visit(node.returns, definition_scope)
        self._visit_arguments(node.args, definition_scope, body_scope)
        for statement in node.body:
            self._visit(statement, body_scope)

    def _visit_lambda(
        self,
        node: ast.Lambda,
        definition_scope: _LexicalScope,
    ) -> None:
        body_scope = self._child_scope(
            node,
            "lambda",
            definition_scope,
            skip_class_parent=True,
        )
        self._visit_arguments(node.args, definition_scope, body_scope)
        self._visit(node.body, body_scope)

    def _visit_class(
        self,
        node: ast.ClassDef,
        definition_scope: _LexicalScope,
    ) -> None:
        body_scope = self._child_scope(node, "class", definition_scope)
        for decorator in node.decorator_list:
            self._visit(decorator, definition_scope)
        for base in node.bases:
            self._visit(base, definition_scope)
        for keyword in node.keywords:
            self._visit(keyword, definition_scope)
        for type_parameter in getattr(node, "type_params", ()):
            self._visit(type_parameter, definition_scope)
        for statement in node.body:
            self._visit(statement, body_scope)

    def _visit_comprehension(
        self,
        node: ast.DictComp | ast.GeneratorExp | ast.ListComp | ast.SetComp,
        definition_scope: _LexicalScope,
    ) -> None:
        body_scope = self._child_scope(
            node,
            "comprehension",
            definition_scope,
            skip_class_parent=True,
        )
        for index, generator in enumerate(node.generators):
            self._record(generator, body_scope)
            self._visit(
                generator.iter,
                definition_scope if index == 0 else body_scope,
            )
            self._visit(generator.target, body_scope)
            for condition in generator.ifs:
                self._visit(condition, body_scope)
        if isinstance(node, ast.DictComp):
            self._visit(node.key, body_scope)
            self._visit(node.value, body_scope)
        else:
            self._visit(node.elt, body_scope)


@dataclass(frozen=True)
class _Binding:
    kind: str
    value: ast.AST | None = None


def _scope_bindings(scope: _LexicalScope) -> dict[str, tuple[_Binding, ...]]:
    collected: dict[str, list[_Binding]] = {}
    declared_external: dict[str, str] = {}

    def add(name: str, kind: str, value: ast.AST | None = None) -> None:
        collected.setdefault(name, []).append(_Binding(kind, value))

    def add_opaque_target(target: ast.AST) -> None:
        for name in _bound_names(target):
            add(name, "opaque")

    for node in scope.nodes:
        if isinstance(node, ast.arg):
            add(node.arg, "opaque")
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            add_opaque_target(node.target)
        elif isinstance(node, ast.comprehension):
            add_opaque_target(node.target)
        elif isinstance(node, ast.NamedExpr):
            add_opaque_target(node.target)
        elif isinstance(node, ast.AugAssign):
            add_opaque_target(node.target)
        elif isinstance(node, ast.Delete):
            for target in node.targets:
                add_opaque_target(target)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                if item.optional_vars is not None:
                    add_opaque_target(item.optional_vars)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            add(node.name, "opaque")
        elif isinstance(node, ast.Import):
            for alias in node.names:
                name = alias.asname or alias.name.split(".", 1)[0]
                kind = (
                    "importlib_module"
                    if alias.name == "importlib"
                    else "opaque"
                )
                add(name, kind)
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                if alias.name == "*":
                    continue
                name = alias.asname or alias.name
                kind = (
                    "import_module_function"
                    if node.module == "importlib"
                    and alias.name == "import_module"
                    else (
                        "path_constructor"
                        if node.module == "pathlib" and alias.name == "Path"
                        else "opaque"
                    )
                )
                add(name, kind)
        elif isinstance(node, (*_FUNCTION_SCOPE_NODES, ast.ClassDef)):
            add(node.name, "opaque")
        elif isinstance(node, ast.Global):
            if scope.kind != "module":
                declared_external.update((name, "global") for name in node.names)
        elif isinstance(node, ast.Nonlocal):
            declared_external.update((name, "nonlocal") for name in node.names)

        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    add(target.id, "assignment", node.value)
                else:
                    add_opaque_target(target)
        elif isinstance(node, ast.AnnAssign):
            if isinstance(node.target, ast.Name) and node.value is not None:
                add(node.target.id, "assignment", node.value)
            else:
                add_opaque_target(node.target)

    for name, kind in declared_external.items():
        collected[name] = [_Binding(kind)]
    return {name: tuple(bindings) for name, bindings in collected.items()}


@dataclass(eq=False)
class _LiteralEnvironment:
    scope: _LexicalScope
    parent: _LiteralEnvironment | None
    source_path: str
    bindings: dict[str, tuple[_Binding, ...]]

    def _local_binding(self, name: str) -> tuple[bool, _Binding | None]:
        bindings = self.bindings.get(name)
        if bindings is None:
            return False, None
        if len(bindings) != 1:
            return True, None
        return True, bindings[0]

    def _module_environment(self) -> _LiteralEnvironment:
        environment = self
        while environment.parent is not None:
            environment = environment.parent
        return environment

    def _nonlocal_environment(self, name: str) -> _LiteralEnvironment | None:
        environment = self.parent
        while environment is not None:
            if environment.scope.kind in {"function", "lambda"}:
                local, binding = environment._local_binding(name)
                if (
                    local
                    and (
                        binding is None
                        or binding.kind not in {"global", "nonlocal"}
                    )
                ):
                    return environment
            environment = environment.parent
        return None

    def _external_environment(
        self,
        name: str,
        binding: _Binding | None,
    ) -> _LiteralEnvironment | None:
        if binding is None:
            return None
        if binding.kind == "global":
            return self._module_environment()
        if binding.kind == "nonlocal":
            return self._nonlocal_environment(name)
        return None

    def is_unbound(self, name: str) -> bool:
        local, binding = self._local_binding(name)
        if local:
            external = self._external_environment(name, binding)
            if external is not None:
                return external.is_unbound(name)
            return False
        return self.parent is None or self.parent.is_unbound(name)

    def is_importlib_module_alias(self, name: str) -> bool:
        local, binding = self._local_binding(name)
        if local:
            external = self._external_environment(name, binding)
            if external is not None:
                return external.is_importlib_module_alias(name)
            return binding is not None and binding.kind == "importlib_module"
        return (
            self.parent is not None
            and self.parent.is_importlib_module_alias(name)
        )

    def is_import_function_alias(self, name: str) -> bool:
        local, binding = self._local_binding(name)
        if local:
            external = self._external_environment(name, binding)
            if external is not None:
                return external.is_import_function_alias(name)
            return binding is not None and binding.kind == "import_module_function"
        return (
            self.parent is not None
            and self.parent.is_import_function_alias(name)
        )

    def is_path_constructor_alias(self, name: str) -> bool:
        local, binding = self._local_binding(name)
        if local:
            external = self._external_environment(name, binding)
            if external is not None:
                return external.is_path_constructor_alias(name)
            return binding is not None and binding.kind == "path_constructor"
        return (
            self.parent is not None
            and self.parent.is_path_constructor_alias(name)
        )

    def resolve_string(
        self,
        name: str,
        resolving: frozenset[tuple[int, str, str]] = frozenset(),
    ) -> str | None:
        marker = (id(self.scope), "string", name)
        if marker in resolving:
            return None
        local, binding = self._local_binding(name)
        if local:
            external = self._external_environment(name, binding)
            if external is not None:
                return external.resolve_string(name, resolving | {marker})
            if binding is None or binding.kind != "assignment":
                return None
            value = binding.value
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                return value.value
            return None
        if self.parent is not None:
            return self.parent.resolve_string(name, resolving | {marker})
        return None

    def resolve_path(
        self,
        name: str,
        resolving: frozenset[tuple[int, str, str]] = frozenset(),
    ) -> str | None:
        marker = (id(self.scope), "path", name)
        if marker in resolving:
            return None
        local, binding = self._local_binding(name)
        if local:
            external = self._external_environment(name, binding)
            if external is not None:
                return external.resolve_path(name, resolving | {marker})
            if binding is None or binding.kind != "assignment":
                return None
            return _literal_path_expression(
                binding.value,
                self,
                resolving=resolving | {marker},
            )
        if self.parent is not None:
            return self.parent.resolve_path(name, resolving | {marker})
        if name == "__file__":
            return self.source_path
        return None

    def resolve_sequence(
        self,
        name: str,
        resolving: frozenset[tuple[int, str, str]] = frozenset(),
    ) -> tuple[str, ...]:
        marker = (id(self.scope), "sequence", name)
        if marker in resolving:
            return ()
        local, binding = self._local_binding(name)
        if local:
            external = self._external_environment(name, binding)
            if external is not None:
                return external.resolve_sequence(name, resolving | {marker})
            if binding is None or binding.kind != "assignment":
                return ()
            return _literal_sequence_expression(
                binding.value,
                self,
                resolving=resolving | {marker},
            )
        if self.parent is not None:
            return self.parent.resolve_sequence(name, resolving | {marker})
        return ()


def _literal_environments(
    graph: _ScopeGraph,
    source_path: str,
) -> dict[_LexicalScope, _LiteralEnvironment]:
    environments: dict[_LexicalScope, _LiteralEnvironment] = {}
    for scope in graph.scopes:
        parent = environments.get(scope.resolution_parent)
        environments[scope] = _LiteralEnvironment(
            scope,
            parent,
            source_path,
            _scope_bindings(scope),
        )
    return environments


def _parent_path(path: str) -> str:
    parent = PurePosixPath(path).parent.as_posix()
    return "" if parent == "." else parent


def _literal_path_expression(
    node: ast.AST | None,
    environment: _LiteralEnvironment,
    substitutions: dict[str, str] | None = None,
    resolving: frozenset[tuple[int, str, str]] = frozenset(),
) -> str | None:
    substitutions = substitutions or {}
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        if node.id in substitutions:
            return substitutions[node.id]
        return environment.resolve_path(node.id, resolving)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        left = _literal_path_expression(
            node.left,
            environment,
            substitutions,
            resolving,
        )
        right = _literal_path_expression(
            node.right,
            environment,
            substitutions,
            resolving,
        )
        if left is None or right is None:
            return None
        return f"{left.rstrip('/')}/{right.lstrip('/')}".lstrip("/")
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and environment.is_path_constructor_alias(node.func.id)
        and len(node.args) == 1
        and not node.keywords
    ):
        return _literal_path_expression(
            node.args[0],
            environment,
            substitutions,
            resolving,
        )
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "resolve"
        and not node.args
        and not node.keywords
    ):
        return _literal_path_expression(
            node.func.value,
            environment,
            substitutions,
            resolving,
        )
    if isinstance(node, ast.Attribute) and node.attr == "parent":
        base = _literal_path_expression(
            node.value,
            environment,
            substitutions,
            resolving,
        )
        return None if base is None else _parent_path(base)
    if (
        isinstance(node, ast.Subscript)
        and isinstance(node.value, ast.Attribute)
        and node.value.attr == "parents"
        and isinstance(node.slice, ast.Constant)
        and isinstance(node.slice.value, int)
        and not isinstance(node.slice.value, bool)
        and node.slice.value >= 0
    ):
        base = _literal_path_expression(
            node.value.value,
            environment,
            substitutions,
            resolving,
        )
        if base is None:
            return None
        for _ in range(node.slice.value + 1):
            base = _parent_path(base)
        return base
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "joinpath"
        and not node.keywords
    ):
        base = _literal_path_expression(
            node.func.value,
            environment,
            substitutions,
            resolving,
        )
        parts = [
            _literal_path_expression(
                argument,
                environment,
                substitutions,
                resolving,
            )
            for argument in node.args
        ]
        if base is None or any(part is None for part in parts):
            return None
        return "/".join(
            part.strip("/")
            for part in (base, *parts)
            if part and part.strip("/")
        )
    return None


def _literal_sequence_expression(
    node: ast.AST | None,
    environment: _LiteralEnvironment,
    *,
    resolving: frozenset[tuple[int, str, str]] = frozenset(),
) -> tuple[str, ...]:
    if isinstance(node, ast.Name):
        return environment.resolve_sequence(node.id, resolving)
    if not isinstance(node, (ast.List, ast.Set, ast.Tuple)):
        return ()
    values = tuple(
        _literal_path_expression(element, environment, resolving=resolving)
        for element in node.elts
    )
    return tuple(value for value in values if value is not None)


def _package_exports(
    root: Path,
    module: str,
    tracked: set[str],
    cache: dict[str, set[str] | None],
) -> set[str] | None:
    """Return statically declared package exports, or None when opaque."""

    if module in cache:
        return cache[module]
    base = module.replace(".", "/")
    initializer = f"{base}/__init__.py"
    if initializer not in tracked:
        exports = set() if any(
            path.startswith(f"{base}/") for path in tracked
        ) else None
        cache[module] = exports
        return exports
    try:
        tree = ast.parse(
            (root / initializer).read_text(encoding="utf-8"),
            filename=initializer,
        )
    except (OSError, SyntaxError, UnicodeDecodeError):
        cache[module] = None
        return None
    exports: set[str] = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.name == "__getattr__":
                cache[module] = None
                return None
            exports.add(node.name)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                exports.update(_bound_names(target))
        elif isinstance(node, ast.Import):
            exports.update(
                alias.asname or alias.name.split(".", 1)[0]
                for alias in node.names
            )
        elif isinstance(node, ast.ImportFrom):
            exports.update(alias.asname or alias.name for alias in node.names)
    cache[module] = exports
    return exports


def _relative_import_module(
    source_path: str,
    node: ast.ImportFrom,
    tracked: set[str],
) -> str | None:
    package_parts = list(PurePosixPath(source_path).parent.parts)
    if not package_parts or node.level <= 0:
        return node.module
    for index in range(1, len(package_parts) + 1):
        initializer = "/".join((*package_parts[:index], "__init__.py"))
        if initializer not in tracked:
            return None
    ascents = node.level - 1
    if ascents >= len(package_parts):
        return None
    resolved = package_parts[: len(package_parts) - ascents]
    if node.module:
        resolved.extend(node.module.split("."))
    return ".".join(resolved)


def _filesystem_read_path(
    node: ast.Call,
    environment: _LiteralEnvironment,
    substitutions: dict[str, str] | None = None,
) -> str | None:
    if (
        isinstance(node.func, ast.Attribute)
        and node.func.attr in _FILESYSTEM_READ_METHODS
    ):
        return _literal_path_expression(
            node.func.value,
            environment,
            substitutions,
        )
    if (
        isinstance(node.func, ast.Name)
        and node.func.id == "open"
        and environment.is_unbound("open")
        and node.args
    ):
        return _literal_path_expression(
            node.args[0],
            environment,
            substitutions,
        )
    return None


def scan_retained_test_dependencies(root: Path) -> list[str]:
    """Find retained tests that import or read repository paths not in Git."""

    root = Path(root).resolve()
    tracked = _tracked_repository_paths(root)
    findings: set[str] = set()
    test_paths = sorted(
        path for path in tracked if path.startswith("tests/") and path.endswith(".py")
    )
    for relative in test_paths:
        path = root / relative
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=relative)
        except (OSError, SyntaxError, UnicodeDecodeError) as exc:
            findings.add(f"{relative}:unreadable:{type(exc).__name__}")
            continue
        graph = _ScopeGraph(tree)
        environments = _literal_environments(graph, relative)
        package_exports: dict[str, set[str] | None] = {}
        for node in ast.walk(tree):
            modules: list[str] = []
            import_from_module: str | None = None
            if isinstance(node, ast.Import):
                modules = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                import_from_module = _relative_import_module(
                    relative,
                    node,
                    tracked,
                )
                if import_from_module:
                    modules = [import_from_module]
            for module in modules:
                if _is_repository_module(module) and not _module_is_tracked(
                    module, tracked
                ):
                    findings.add(
                        f"{relative}:{node.lineno}:missing_test_import:{module}"
                    )
            if (
                isinstance(node, ast.ImportFrom)
                and import_from_module
                and _is_repository_module(import_from_module)
                and _module_is_tracked(import_from_module, tracked)
            ):
                exports = _package_exports(
                    root,
                    import_from_module,
                    tracked,
                    package_exports,
                )
                if exports is not None:
                    for alias in node.names:
                        if alias.name == "*":
                            continue
                        candidate = f"{import_from_module}.{alias.name}"
                        if (
                            alias.name not in exports
                            and not _module_is_tracked(candidate, tracked)
                        ):
                            findings.add(
                                f"{relative}:{node.lineno}:"
                                f"missing_test_import:{candidate}"
                            )
            if isinstance(node, ast.Call):
                environment = environments[graph.owners[node]]
                module = _literal_dynamic_import(
                    node,
                    environment=environment,
                )
                if (
                    module
                    and _is_repository_module(module)
                    and not _module_is_tracked(module, tracked)
                ):
                    findings.add(
                        f"{relative}:{node.lineno}:missing_dynamic_import:{module}"
                    )
                read_path = _filesystem_read_path(
                    node,
                    environment,
                )
                if read_path:
                    normalized = read_path.replace("\\", "/").lstrip("./")
                    if (
                        normalized.startswith(_REPOSITORY_PATH_PREFIXES)
                        and normalized not in tracked
                    ):
                        findings.add(
                            f"{relative}:{node.lineno}:missing_read_path:{normalized}"
                        )
        for loop in (node for node in ast.walk(tree) if isinstance(node, ast.For)):
            if not isinstance(loop.target, ast.Name):
                continue
            scope = graph.owners[loop]
            environment = environments[scope]
            values = _literal_sequence_expression(
                loop.iter,
                environment,
            )
            for value in values:
                substitutions = {loop.target.id: value}
                loop_nodes = (
                    node
                    for statement in (*loop.body, *loop.orelse)
                    for node in ast.walk(statement)
                )
                for node in loop_nodes:
                    if (
                        not isinstance(node, ast.Call)
                        or graph.owners[node] is not scope
                    ):
                        continue
                    module = _literal_dynamic_import(
                        node,
                        environment=environment,
                        substitutions=substitutions,
                    )
                    if (
                        module
                        and _is_repository_module(module)
                        and not _module_is_tracked(module, tracked)
                    ):
                        findings.add(
                            f"{relative}:{node.lineno}:"
                            f"missing_dynamic_import:{module}"
                        )
                    read_path = _filesystem_read_path(
                        node,
                        environment,
                        substitutions,
                    )
                    if not read_path:
                        continue
                    normalized = read_path.replace("\\", "/").lstrip("./")
                    if (
                        normalized.startswith(_REPOSITORY_PATH_PREFIXES)
                        and normalized not in tracked
                    ):
                        findings.add(
                            f"{relative}:{node.lineno}:missing_read_path:{normalized}"
                        )
    return sorted(findings)


def validate_retained_closure(
    root: Path,
    manifest_path: Path | None = None,
) -> list[str]:
    """Validate the actual AST closure and the frozen relocation ledger."""

    try:
        from scripts.build_yuvin_dependency_closure import (
            build_closure,
            validate_relocation_ledger,
        )
    except ModuleNotFoundError:  # Direct ``python scripts/...`` execution.
        from build_yuvin_dependency_closure import (  # type: ignore[no-redef]
            build_closure,
            validate_relocation_ledger,
        )

    root = Path(root).resolve()
    canonical_manifest = root / "yuvin" / "retained_module_closure.v1.json"
    manifest_path = Path(manifest_path or canonical_manifest)
    report = build_closure(root)
    findings: list[str] = []
    unresolved = report.get("unresolved_local_imports") or []
    historical = report.get("historical_dependencies") or []
    if unresolved:
        findings.append(f"retained_closure_unresolved_local_imports:{len(unresolved)}")
    if historical:
        findings.append(f"retained_closure_historical_dependencies:{len(historical)}")
    try:
        stored = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        findings.append("retained_closure_manifest_missing")
    except (OSError, json.JSONDecodeError):
        findings.append("retained_closure_manifest_invalid")
    else:
        try:
            canonical = json.loads(canonical_manifest.read_text(encoding="utf-8"))
        except FileNotFoundError:
            findings.append("retained_closure_manifest_missing")
        except (OSError, json.JSONDecodeError):
            findings.append("retained_closure_manifest_invalid")
        else:
            if stored != canonical:
                findings.append("retained_closure_manifest_mismatch")
            else:
                findings.extend(
                    f"retained_closure_relocation_ledger:{finding}"
                    for finding in validate_relocation_ledger(root, manifest_path)
                )
    return sorted(set(findings))


def _scan_connector_actions(root: Path) -> list[str]:
    connectors = root / "yuvin" / "connectors"
    if not connectors.is_dir():
        return []
    paths = sorted(connectors.glob("*/definitions/*")) + sorted(
        connectors.glob("*/connector.package.v1.json")
    )
    findings: set[str] = set()
    for path in paths:
        if not path.is_file() or path.suffix.lower() not in {".json", ".yaml", ".yml"}:
            continue
        relative = path.relative_to(root).as_posix()
        try:
            payload = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, yaml.YAMLError):
            findings.add(f"{relative}:invalid_connector_metadata")
            continue
        if not isinstance(payload, dict):
            findings.add(f"{relative}:invalid_connector_metadata")
            continue
        connector = payload.get("connector")
        connector_id = (
            str(connector.get("id") or "")
            if isinstance(connector, dict)
            else str(payload.get("connector_id") or "")
        )
        action_ids: set[str] = set()
        spec_identity = (
            connector.get("spec_identity") if isinstance(connector, dict) else None
        )
        spec_actions = (
            spec_identity.get("actions")
            if isinstance(spec_identity, dict)
            else None
        )
        if isinstance(spec_actions, list):
            action_ids.update(
                action_id for action_id in spec_actions if isinstance(action_id, str)
            )
        actions = payload.get("actions")
        if isinstance(actions, list):
            action_ids.update(
                str(action.get("id") or "")
                for action in actions
                if isinstance(action, dict)
            )
        groups = payload.get("action_groups")
        if isinstance(groups, dict):
            action_ids.update(
                str(action_id)
                for values in groups.values()
                if isinstance(values, list)
                for action_id in values
                if isinstance(action_id, str)
            )
        for action_id in sorted(action_ids - {""}):
            if (connector_id, action_id) not in SELECTED_CONNECTOR_ACTIONS:
                findings.add(f"{relative}:{connector_id}:{action_id}")
    return sorted(findings)


def scan_product_boundary(
    root: Path,
    *,
    source_roots: tuple[str, ...] = ("yuvin", "yuvin_passport"),
) -> dict[str, object]:
    root = Path(root).resolve()
    forbidden_imports: list[str] = []
    forbidden_routes: list[str] = []
    forbidden_configuration_spellings: list[str] = []
    forbidden_product_identities: list[str] = []
    for source_root in source_roots:
        package_root = root / source_root
        if not package_root.is_dir():
            continue
        for path in sorted(package_root.rglob("*.py")):
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(path))
            module_aliases, function_aliases = _dynamic_import_aliases(tree)
            modules: list[str] = []
            dynamic_modules: list[str] = []
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    modules.extend(alias.name for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    modules.append(node.module)
                elif isinstance(node, ast.Call):
                    module = _literal_dynamic_import(
                        node,
                        module_aliases=module_aliases,
                        function_aliases=function_aliases,
                    )
                    if module:
                        dynamic_modules.append(module)
            relative = path.relative_to(root).as_posix()
            forbidden_product_identities.extend(
                f"{relative}:{identity}"
                for identity in _forbidden_product_identities(source)
            )
            forbidden_configuration_spellings.extend(
                f"{relative}:{match.group(0)}"
                for match in _IGM_CONFIGURATION_PATTERN.finditer(source)
            )
            for node in ast.walk(tree):
                if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
                    continue
                value = node.value
                if value in FORBIDDEN_EXACT_ROUTES or value.startswith(
                    FORBIDDEN_ROUTE_PREFIXES
                ):
                    forbidden_routes.append(f"{relative}:{value}")
            forbidden_imports.extend(
                f"{relative}:{module}"
                for module in modules
                if module.startswith(FORBIDDEN_IMPORT_PREFIXES)
            )
            forbidden_imports.extend(
                f"{relative}:{module}"
                for module in dynamic_modules
                if module.startswith(
                    FORBIDDEN_IMPORT_PREFIXES
                    + FORBIDDEN_DYNAMIC_KERNEL_IMPORT_PREFIXES
                )
            )
        for path in sorted(package_root.rglob("*")):
            if (
                not path.is_file()
                or path.suffix.lower() not in _SOURCE_CONFIGURATION_SUFFIXES
                or path.suffix.lower() == ".py"
            ):
                continue
            source = path.read_text(encoding="utf-8", errors="replace")
            relative = path.relative_to(root).as_posix()
            forbidden_product_identities.extend(
                f"{relative}:{identity}"
                for identity in _forbidden_product_identities(source)
            )
            forbidden_configuration_spellings.extend(
                f"{relative}:{match.group(0)}"
                for match in _IGM_CONFIGURATION_PATTERN.finditer(source)
            )
    top_level_paths = _tracked_top_level_paths(root)
    if top_level_paths is None:
        top_level_paths = {path.name for path in root.iterdir()}
    forbidden_paths = sorted(top_level_paths & FORBIDDEN_TOP_LEVEL_PATHS)
    forbidden_product_paths = sorted(
        path for path in FORBIDDEN_PRODUCT_PATHS if (root / path).exists()
    )
    pyproject = root / "pyproject.toml"
    if pyproject.is_file():
        source = pyproject.read_text(encoding="utf-8")
        forbidden_configuration_spellings.extend(
            f"pyproject.toml:{match.group(0)}"
            for match in _IGM_CONFIGURATION_PATTERN.finditer(source)
        )
    closure_artifacts_present = (
        (root / "scripts" / "build_yuvin_dependency_closure.py").is_file()
        or (root / "yuvin" / "retained_module_closure.v1.json").is_file()
    )
    report: dict[str, object] = {
        "forbidden_imports": sorted(set(forbidden_imports)),
        "forbidden_paths": forbidden_paths,
        "forbidden_product_paths": forbidden_product_paths,
        "forbidden_configuration_spellings": sorted(
            set(forbidden_configuration_spellings)
        ),
        "forbidden_product_identities": sorted(
            set(forbidden_product_identities)
        ),
        "forbidden_connector_actions": _scan_connector_actions(root),
        "forbidden_routes": sorted(set(forbidden_routes)),
        "forbidden_artifact_paths": sorted(
            path for path in FORBIDDEN_ARTIFACT_PATHS if (root / path).exists()
        ),
        "retained_closure_findings": (
            validate_retained_closure(root) if closure_artifacts_present else []
        ),
        "retained_test_dependency_findings": (
            scan_retained_test_dependencies(root)
            if (root / "tests").is_dir()
            else []
        ),
    }
    report["failure_count"] = sum(
        len(value) for value in report.values() if isinstance(value, list)
    )
    return report


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check the permanent Yuvin-only product boundary."
    )
    parser.add_argument(
        "root",
        nargs="?",
        type=Path,
        default=Path(__file__).resolve().parents[1],
    )
    args = parser.parse_args(argv)
    report = scan_product_boundary(args.root)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 1 if int(report["failure_count"]) else 0


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = [
    "FORBIDDEN_ARTIFACT_PATHS",
    "FORBIDDEN_IMPORT_PREFIXES",
    "FORBIDDEN_EXACT_ROUTES",
    "FORBIDDEN_PRODUCT_PATHS",
    "FORBIDDEN_ROUTE_PREFIXES",
    "FORBIDDEN_TOP_LEVEL_PATHS",
    "SELECTED_CONNECTOR_ACTIONS",
    "main",
    "scan_product_boundary",
    "scan_retained_test_dependencies",
    "validate_retained_closure",
]
