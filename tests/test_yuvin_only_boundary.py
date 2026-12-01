from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]

ALLOWED_TOP_LEVEL = frozenset(
    {
        ".gitignore",
        "AGENTS.md",
        "ARCHITECTURE.md",
        "CHANGELOG.md",
        "DIRECTORY_MAP.md",
        "LICENSE",
        "PRODUCT.md",
        "README.md",
        "WORKLOG.md",
        "pyproject.toml",
        "scripts",
        "tests",
        "docs",
        "yuvin",
        "yuvin_passport",
    }
)
ALLOWED_TRACKED_SUPERPOWERS_PATHS = frozenset(
    {
        ".superpowers/sdd/2026-08-20-yuvin-only-extraction/progress.md",
        ".superpowers/sdd/2026-08-20-yuvin-only-extraction/task-10-report.md",
        ".superpowers/sdd/2026-08-20-yuvin-only-extraction/task-11-deletion-manifest.json",
        ".superpowers/sdd/2026-08-20-yuvin-only-extraction/task-11-report.md",
        ".superpowers/sdd/2026-08-20-yuvin-only-extraction/task-12-report.md",
        ".superpowers/sdd/2026-08-20-yuvin-only-extraction/"
        "canonical-remediation-deletion-manifest.json",
        ".superpowers/sdd/2026-08-20-yuvin-only-extraction/task-7-report.md",
        ".superpowers/sdd/2026-08-20-yuvin-only-extraction/task-8-report.md",
        ".superpowers/sdd/2026-08-21-yuvin-canonical-remediation/task-3-report.md",
        ".superpowers/sdd/2026-08-21-yuvin-sealed-state-export-remediation/progress.md",
        ".superpowers/sdd/2026-08-21-yuvin-sealed-state-export-remediation/task-1-report.md",
        ".superpowers/sdd/2026-08-21-yuvin-sealed-state-export-remediation/task-2-brief.md",
        ".superpowers/sdd/2026-08-21-yuvin-sealed-state-export-remediation/task-2-report.md",
        ".superpowers/sdd/2026-08-21-yuvin-sealed-state-export-remediation/task-3-report.md",
        ".superpowers/sdd/cp9-pilot-integration-plan/task-1-report.md",
        ".superpowers/sdd/cp9-pilot-integration-plan/task-3-report.md",
    }
)


def test_repository_has_only_yuvin_product_top_level_paths():
    tracked = subprocess.run(
        ["git", "ls-files", "-z"],
        cwd=ROOT,
        check=True,
        capture_output=True,
    ).stdout.decode("utf-8").split("\0")
    tracked = {path for path in tracked if path}
    proof_paths = {
        path for path in tracked if Path(path).parts[0] == ".superpowers"
    }
    actual = {
        Path(path).parts[0]
        for path in tracked
        if Path(path).parts[0] != ".superpowers"
    }

    assert proof_paths == ALLOWED_TRACKED_SUPERPOWERS_PATHS
    assert actual <= ALLOWED_TOP_LEVEL


def test_retained_tests_reference_only_tracked_modules_and_readable_paths():
    from scripts.check_yuvin_product_boundary import (
        scan_retained_test_dependencies,
    )

    assert scan_retained_test_dependencies(ROOT) == []


def test_retained_test_dependency_audit_detects_all_literal_reference_forms(
    tmp_path,
):
    from scripts.check_yuvin_product_boundary import (
        scan_retained_test_dependencies,
    )

    (tmp_path / "tests").mkdir()
    source = (
        "from pathlib import Path\n"
        "import importlib as il\n"
        "from importlib import import_module as direct_import\n"
        "import core.missing\n"
        "import validation.deleted_module\n"
        "import extensions.deleted_module\n"
        "from tests import deleted_fixture\n"
        "ALIASED_MODULE = 'validation.constant_dynamic'\n"
        "DIRECT_MODULE = 'extensions.direct_constant_dynamic'\n"
        "BUILTIN_MODULE = 'igm_data.builtin_constant_dynamic'\n"
        "il.import_module(ALIASED_MODULE)\n"
        "direct_import(DIRECT_MODULE)\n"
        "__import__(BUILTIN_MODULE)\n"
        "ROOT = Path(__file__).resolve().parents[1]\n"
        "(ROOT / 'core/deleted.py').read_text(encoding='utf-8')\n"
        "ROOT.joinpath('validation', 'joined.py').read_text(encoding='utf-8')\n"
        "assigned_relative = 'extensions/assigned.py'\n"
        "(ROOT / assigned_relative).read_text(encoding='utf-8')\n"
        "assigned_path = ROOT.joinpath('validation', 'assigned_path.py')\n"
        "assigned_path.read_text(encoding='utf-8')\n"
        "for relative in ('validation/inline_tuple.py', 'extensions/inline_tuple.py'):\n"
        "    (ROOT / relative).read_text(encoding='utf-8')\n"
        "for relative in ['validation/inline_list.py']:\n"
        "    ROOT.joinpath(relative).read_text(encoding='utf-8')\n"
        "def opaque(module_name, path_name):\n"
        "    il.import_module(module_name)\n"
        "    (ROOT / path_name).read_text(encoding='utf-8')\n"
    )
    (tmp_path / "tests" / "test_bad.py").write_text(
        source,
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "--quiet"], cwd=tmp_path, check=True)
    subprocess.run(
        ["git", "add", "--", "tests/test_bad.py"],
        cwd=tmp_path,
        check=True,
    )

    findings = scan_retained_test_dependencies(tmp_path)
    assert len(findings) == 14
    assert {finding.split(":", 2)[-1] for finding in findings} == {
        "missing_test_import:core.missing",
        "missing_test_import:extensions.deleted_module",
        "missing_test_import:tests.deleted_fixture",
        "missing_test_import:validation.deleted_module",
        "missing_dynamic_import:extensions.direct_constant_dynamic",
        "missing_dynamic_import:igm_data.builtin_constant_dynamic",
        "missing_dynamic_import:validation.constant_dynamic",
        "missing_read_path:core/deleted.py",
        "missing_read_path:extensions/assigned.py",
        "missing_read_path:extensions/inline_tuple.py",
        "missing_read_path:validation/assigned_path.py",
        "missing_read_path:validation/inline_list.py",
        "missing_read_path:validation/inline_tuple.py",
        "missing_read_path:validation/joined.py",
    }


def test_retained_test_dependency_audit_covers_all_retired_source_roots(
    tmp_path,
):
    from scripts.check_yuvin_product_boundary import (
        scan_retained_test_dependencies,
    )

    retired_roots = {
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
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_retired_roots.py").write_text(
        "\n".join(
            f"import {root}.deleted_module" for root in sorted(retired_roots)
        )
        + "\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "--quiet"], cwd=tmp_path, check=True)
    subprocess.run(
        ["git", "add", "--", "tests/test_retired_roots.py"],
        cwd=tmp_path,
        check=True,
    )

    findings = scan_retained_test_dependencies(tmp_path)
    assert len(findings) == len(retired_roots)
    assert {finding.rsplit(":", 1)[-1] for finding in findings} == {
        f"{root}.deleted_module" for root in retired_roots
    }


def test_retained_test_dependency_audit_keeps_literal_items_in_mixed_loops(
    tmp_path,
):
    from scripts.check_yuvin_product_boundary import (
        scan_retained_test_dependencies,
    )

    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_mixed_loop.py").write_text(
        "from pathlib import Path\n"
        "ROOT = Path(__file__).resolve().parents[1]\n"
        "def opaque_path():\n"
        "    return object()\n"
        "for relative in ('validation/mixed_tuple.py', opaque_path()):\n"
        "    (ROOT / relative).read_text(encoding='utf-8')\n"
        "for relative in [opaque_path(), 'extensions/mixed_list.py']:\n"
        "    ROOT.joinpath(relative).read_text(encoding='utf-8')\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "--quiet"], cwd=tmp_path, check=True)
    subprocess.run(
        ["git", "add", "--", "tests/test_mixed_loop.py"],
        cwd=tmp_path,
        check=True,
    )

    findings = scan_retained_test_dependencies(tmp_path)
    assert {finding.split(":", 2)[-1] for finding in findings} == {
        "missing_read_path:extensions/mixed_list.py",
        "missing_read_path:validation/mixed_tuple.py",
    }


def test_retained_test_dependency_audit_resolves_names_in_lexical_scope(
    tmp_path,
):
    from scripts.check_yuvin_product_boundary import (
        scan_retained_test_dependencies,
    )

    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_scopes.py").write_text(
        "from pathlib import Path\n"
        "import importlib\n"
        "MODULE = 'validation.module_scope_dynamic'\n"
        "READ_PATH = 'extensions/module_scope_path.py'\n"
        "ROOT = Path(__file__).resolve().parents[1]\n"
        "importlib.import_module(MODULE)\n"
        "(ROOT / READ_PATH).read_text(encoding='utf-8')\n"
        "def unrelated(MODULE, READ_PATH):\n"
        "    importlib.import_module(MODULE)\n"
        "    (ROOT / READ_PATH).read_text(encoding='utf-8')\n"
        "def locally_shadowed():\n"
        "    MODULE = object()\n"
        "    READ_PATH = object()\n"
        "    importlib.import_module(MODULE)\n"
        "    (ROOT / READ_PATH).read_text(encoding='utf-8')\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "--quiet"], cwd=tmp_path, check=True)
    subprocess.run(
        ["git", "add", "--", "tests/test_scopes.py"],
        cwd=tmp_path,
        check=True,
    )

    findings = scan_retained_test_dependencies(tmp_path)
    assert findings == [
        "tests/test_scopes.py:6:missing_dynamic_import:"
        "validation.module_scope_dynamic",
        "tests/test_scopes.py:7:missing_read_path:"
        "extensions/module_scope_path.py",
    ]


def test_retained_test_dependency_audit_inherits_mixed_literal_sequences(
    tmp_path,
):
    from scripts.check_yuvin_product_boundary import (
        scan_retained_test_dependencies,
    )

    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_inherited_sequence.py").write_text(
        "from pathlib import Path\n"
        "ROOT = Path(__file__).resolve().parents[1]\n"
        "def opaque():\n"
        "    return object()\n"
        "PATHS = ('validation/inherited_literal.py', opaque())\n"
        "def check_paths():\n"
        "    for relative in PATHS:\n"
        "        (ROOT / relative).read_text(encoding='utf-8')\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "--quiet"], cwd=tmp_path, check=True)
    subprocess.run(
        ["git", "add", "--", "tests/test_inherited_sequence.py"],
        cwd=tmp_path,
        check=True,
    )

    assert scan_retained_test_dependencies(tmp_path) == [
        "tests/test_inherited_sequence.py:8:missing_read_path:"
        "validation/inherited_literal.py"
    ]


def test_retained_test_dependency_audit_isolates_comprehension_targets(
    tmp_path,
):
    from scripts.check_yuvin_product_boundary import (
        scan_retained_test_dependencies,
    )

    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_comprehension_scope.py").write_text(
        "import importlib\n"
        "MODULE = 'validation.after_comprehension'\n"
        "def opaque():\n"
        "    return object()\n"
        "ignored = [MODULE for MODULE in opaque()]\n"
        "importlib.import_module(MODULE)\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "--quiet"], cwd=tmp_path, check=True)
    subprocess.run(
        ["git", "add", "--", "tests/test_comprehension_scope.py"],
        cwd=tmp_path,
        check=True,
    )

    assert scan_retained_test_dependencies(tmp_path) == [
        "tests/test_comprehension_scope.py:6:missing_dynamic_import:"
        "validation.after_comprehension"
    ]


def test_retained_test_dependency_audit_uses_parent_scope_for_definitions(
    tmp_path,
):
    from scripts.check_yuvin_product_boundary import (
        scan_retained_test_dependencies,
    )

    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_definition_scope.py").write_text(
        "from pathlib import Path\n"
        "import importlib\n"
        "MODULE = 'validation.definition_module'\n"
        "ROOT = Path(__file__).resolve().parents[1]\n"
        "def decorator(value):\n"
        "    return lambda function: function\n"
        "@decorator(importlib.import_module(MODULE))\n"
        "def checked(MODULE=importlib.import_module(MODULE), "
        "ROOT=(ROOT / 'extensions/default_path.py').read_text()):\n"
        "    importlib.import_module(MODULE)\n"
        "    (ROOT / 'validation/body_path.py').read_text()\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "--quiet"], cwd=tmp_path, check=True)
    subprocess.run(
        ["git", "add", "--", "tests/test_definition_scope.py"],
        cwd=tmp_path,
        check=True,
    )

    assert scan_retained_test_dependencies(tmp_path) == [
        "tests/test_definition_scope.py:7:missing_dynamic_import:"
        "validation.definition_module",
        "tests/test_definition_scope.py:8:missing_dynamic_import:"
        "validation.definition_module",
        "tests/test_definition_scope.py:8:missing_read_path:"
        "extensions/default_path.py",
    ]


def test_retained_test_dependency_audit_respects_opaque_alias_and_root_bindings(
    tmp_path,
):
    from scripts.check_yuvin_product_boundary import (
        scan_retained_test_dependencies,
    )

    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_opaque_bindings.py").write_text(
        "import importlib\n"
        "def shadowed_importlib(importlib):\n"
        "    importlib.import_module('validation.shadowed_alias')\n"
        "def shadowed_root():\n"
        "    ROOT = object()\n"
        "    (ROOT / 'extensions/shadowed_root.py').read_text()\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "--quiet"], cwd=tmp_path, check=True)
    subprocess.run(
        ["git", "add", "--", "tests/test_opaque_bindings.py"],
        cwd=tmp_path,
        check=True,
    )

    assert scan_retained_test_dependencies(tmp_path) == []


def test_retained_test_dependency_audit_resolves_global_and_nonlocal_bindings(
    tmp_path,
):
    from scripts.check_yuvin_product_boundary import (
        scan_retained_test_dependencies,
    )

    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_external_bindings.py").write_text(
        "from pathlib import Path\n"
        "import importlib as imported\n"
        "GLOBAL_MODULE = 'validation.global_module'\n"
        "GLOBAL_PATH = 'extensions/global_path.py'\n"
        "ROOT = Path(__file__).resolve().parents[1]\n"
        "def use_global_bindings():\n"
        "    global imported, GLOBAL_MODULE, GLOBAL_PATH, ROOT\n"
        "    imported.import_module(GLOBAL_MODULE)\n"
        "    (ROOT / GLOBAL_PATH).read_text(encoding='utf-8')\n"
        "def outer():\n"
        "    import importlib as local_importlib\n"
        "    NONLOCAL_MODULE = 'validation.nonlocal_module'\n"
        "    NONLOCAL_PATH = 'extensions/nonlocal_path.py'\n"
        "    NONLOCAL_ROOT = Path(__file__).resolve().parents[1]\n"
        "    class SkippedNamespace:\n"
        "        local_importlib = object()\n"
        "        NONLOCAL_MODULE = object()\n"
        "        NONLOCAL_PATH = object()\n"
        "        NONLOCAL_ROOT = object()\n"
        "        def use_nonlocal_bindings():\n"
        "            nonlocal local_importlib, NONLOCAL_MODULE, NONLOCAL_PATH, NONLOCAL_ROOT\n"
        "            local_importlib.import_module(NONLOCAL_MODULE)\n"
        "            (NONLOCAL_ROOT / NONLOCAL_PATH).read_text(encoding='utf-8')\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "--quiet"], cwd=tmp_path, check=True)
    subprocess.run(
        ["git", "add", "--", "tests/test_external_bindings.py"],
        cwd=tmp_path,
        check=True,
    )

    assert scan_retained_test_dependencies(tmp_path) == [
        "tests/test_external_bindings.py:22:missing_dynamic_import:"
        "validation.nonlocal_module",
        "tests/test_external_bindings.py:23:missing_read_path:"
        "extensions/nonlocal_path.py",
        "tests/test_external_bindings.py:8:missing_dynamic_import:"
        "validation.global_module",
        "tests/test_external_bindings.py:9:missing_read_path:"
        "extensions/global_path.py",
    ]


def test_retained_test_dependency_audit_replays_all_mixed_literal_loops(
    tmp_path,
):
    from scripts.check_yuvin_product_boundary import (
        scan_retained_test_dependencies,
    )

    (tmp_path / "tests").mkdir()
    source = (
        "from pathlib import Path\n"
        "import importlib\n"
        "ROOT = Path(__file__).resolve().parents[1]\n"
        "def opaque():\n"
        "    return object()\n"
        "NAMED_TUPLE = ('validation.named_tuple', 'extensions/named_tuple.py', opaque())\n"
        "NAMED_LIST = ['validation.named_list', opaque(), 'extensions/named_list.py']\n"
        "NAMED_SET = {opaque(), 'validation.named_set', 'extensions/named_set.py'}\n"
        "for item in NAMED_TUPLE:\n"
        "    importlib.import_module(item)\n"
        "    (ROOT / item).read_text(encoding='utf-8')\n"
        "    def unrelated(item):\n"
        "        importlib.import_module(item)\n"
        "        (ROOT / item).read_text(encoding='utf-8')\n"
        "for item in NAMED_LIST:\n"
        "    importlib.import_module(item)\n"
        "    (ROOT / item).read_text(encoding='utf-8')\n"
        "for item in NAMED_SET:\n"
        "    importlib.import_module(item)\n"
        "    (ROOT / item).read_text(encoding='utf-8')\n"
        "for item in ('validation.inline_tuple', opaque(), 'extensions/inline_tuple.py'):\n"
        "    importlib.import_module(item)\n"
        "    (ROOT / item).read_text(encoding='utf-8')\n"
        "for item in ['validation.inline_list', 'extensions/inline_list.py', opaque()]:\n"
        "    importlib.import_module(item)\n"
        "    (ROOT / item).read_text(encoding='utf-8')\n"
        "for item in {'validation.inline_set', opaque(), 'extensions/inline_set.py'}:\n"
        "    importlib.import_module(item)\n"
        "    (ROOT / item).read_text(encoding='utf-8')\n"
    )
    (tmp_path / "tests" / "test_all_mixed_loops.py").write_text(
        source,
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "--quiet"], cwd=tmp_path, check=True)
    subprocess.run(
        ["git", "add", "--", "tests/test_all_mixed_loops.py"],
        cwd=tmp_path,
        check=True,
    )

    findings = scan_retained_test_dependencies(tmp_path)
    assert len(findings) == 12
    assert {finding.split(":", 2)[-1] for finding in findings} == {
        "missing_dynamic_import:validation.inline_list",
        "missing_dynamic_import:validation.inline_set",
        "missing_dynamic_import:validation.inline_tuple",
        "missing_dynamic_import:validation.named_list",
        "missing_dynamic_import:validation.named_set",
        "missing_dynamic_import:validation.named_tuple",
        "missing_read_path:extensions/inline_list.py",
        "missing_read_path:extensions/inline_set.py",
        "missing_read_path:extensions/inline_tuple.py",
        "missing_read_path:extensions/named_list.py",
        "missing_read_path:extensions/named_set.py",
        "missing_read_path:extensions/named_tuple.py",
    }


def test_retained_test_dependency_audit_treats_del_as_a_local_binding(tmp_path):
    from scripts.check_yuvin_product_boundary import (
        scan_retained_test_dependencies,
    )

    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_deleted_bindings.py").write_text(
        "from pathlib import Path\n"
        "import importlib as loader\n"
        "ROOT = Path(__file__).resolve().parents[1]\n"
        "def deleted_alias():\n"
        "    del loader\n"
        "    loader.import_module('validation.deleted_alias')\n"
        "def deleted_root():\n"
        "    del ROOT\n"
        "    (ROOT / 'extensions/deleted_root.py').read_text(encoding='utf-8')\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "--quiet"], cwd=tmp_path, check=True)
    subprocess.run(
        ["git", "add", "--", "tests/test_deleted_bindings.py"],
        cwd=tmp_path,
        check=True,
    )

    assert scan_retained_test_dependencies(tmp_path) == []


def test_retained_test_dependency_audit_resolves_relative_imports(tmp_path):
    from scripts.check_yuvin_product_boundary import (
        scan_retained_test_dependencies,
    )

    package = tmp_path / "tests" / "package"
    helpers = package / "helpers"
    lazy_external = package / "lazy_external"
    support = tmp_path / "tests" / "support"
    helpers.mkdir(parents=True)
    lazy_external.mkdir()
    support.mkdir()
    for path, source in {
        tmp_path / "tests" / "__init__.py": "",
        package / "__init__.py": "",
        package / "existing_sibling.py": "",
        helpers / "__init__.py": "exported_name = object()\n",
        helpers / "existing_child.py": "",
        lazy_external / "__init__.py": "def __getattr__(name):\n    return object()\n",
        support / "__init__.py": "exported_parent = object()\n",
        support / "existing_parent.py": "",
        package / "test_relative.py": (
            "from . import existing_sibling\n"
            "from . import missing_sibling\n"
            "from .helpers import exported_name\n"
            "from .helpers import existing_child\n"
            "from .helpers import missing_child\n"
            "from ..support import exported_parent\n"
            "from ..support import existing_parent\n"
            "from ..support import missing_parent_child\n"
            "from .lazy_external import external_name\n"
        ),
    }.items():
        path.write_text(source, encoding="utf-8")
    subprocess.run(["git", "init", "--quiet"], cwd=tmp_path, check=True)
    subprocess.run(["git", "add", "--", "tests"], cwd=tmp_path, check=True)

    assert scan_retained_test_dependencies(tmp_path) == [
        "tests/package/test_relative.py:2:missing_test_import:"
        "tests.package.missing_sibling",
        "tests/package/test_relative.py:5:missing_test_import:"
        "tests.package.helpers.missing_child",
        "tests/package/test_relative.py:8:missing_test_import:"
        "tests.support.missing_parent_child",
    ]


def test_product_boundary_scan_rejects_historical_import_and_tree_names(tmp_path):
    from scripts.check_yuvin_product_boundary import scan_product_boundary

    (tmp_path / "yuvin").mkdir()
    (tmp_path / "yuvin" / "bad.py").write_text(
        "from igm.tools import load_policy\n",
        encoding="utf-8",
    )
    (tmp_path / "igm").mkdir()

    report = scan_product_boundary(tmp_path, source_roots=("yuvin",))

    assert report["failure_count"] == 2
    assert report["forbidden_imports"] == ["yuvin/bad.py:igm.tools"]
    assert report["forbidden_paths"] == ["igm"]


def test_product_boundary_scan_rejects_every_removed_historical_root(tmp_path):
    from scripts.check_yuvin_product_boundary import scan_product_boundary

    removed_roots = {
        "artifacts",
        "bench",
        "benchmarks",
        "core",
        "datasets",
        "dashboard",
        "evals",
        "extensions",
        "igm",
        "tools",
        "validation",
    }
    (tmp_path / "yuvin").mkdir()
    for name in removed_roots:
        (tmp_path / name).mkdir()

    report = scan_product_boundary(tmp_path, source_roots=("yuvin",))

    assert report["forbidden_paths"] == sorted(removed_roots)


def test_product_boundary_scan_uses_tracked_paths_at_repository_root(tmp_path):
    from scripts.check_yuvin_product_boundary import scan_product_boundary

    (tmp_path / "yuvin").mkdir()
    (tmp_path / ".gitignore").write_text("igm/\n", encoding="utf-8")
    subprocess.run(
        ["git", "init", "--quiet"],
        cwd=tmp_path,
        check=True,
    )
    subprocess.run(
        ["git", "add", "--", ".gitignore"],
        cwd=tmp_path,
        check=True,
    )
    (tmp_path / "igm").mkdir()
    (tmp_path / "igm" / "ignored-runtime-state.json").write_text(
        "{}",
        encoding="utf-8",
    )

    report = scan_product_boundary(tmp_path, source_roots=("yuvin",))

    assert report["forbidden_paths"] == []

    (tmp_path / "core").mkdir()
    (tmp_path / "core" / "tracked.py").write_text("", encoding="utf-8")
    subprocess.run(
        ["git", "add", "--", "core/tracked.py"],
        cwd=tmp_path,
        check=True,
    )

    report = scan_product_boundary(tmp_path, source_roots=("yuvin",))

    assert report["forbidden_paths"] == ["core"]


def test_product_boundary_scan_rejects_literal_dynamic_old_kernel_imports(tmp_path):
    from scripts.check_yuvin_product_boundary import scan_product_boundary

    (tmp_path / "yuvin").mkdir()
    (tmp_path / "yuvin" / "bad.py").write_text(
        "import importlib\n"
        "from importlib import import_module\n"
        "__import__('core.universal.agent_os.agent_blueprints')\n"
        "importlib.import_module('core.security.authority_kernel')\n"
        "import_module('core.security.local_secret_storage')\n",
        encoding="utf-8",
    )

    report = scan_product_boundary(tmp_path, source_roots=("yuvin",))

    assert report["forbidden_imports"] == [
        "yuvin/bad.py:core.security.authority_kernel",
        "yuvin/bad.py:core.security.local_secret_storage",
        "yuvin/bad.py:core.universal.agent_os.agent_blueprints",
    ]


def test_product_boundary_scan_resolves_dynamic_import_aliases_and_name_keyword(
    tmp_path,
):
    from scripts.check_yuvin_product_boundary import scan_product_boundary

    (tmp_path / "yuvin").mkdir()
    (tmp_path / "yuvin" / "aliased.py").write_text(
        "import importlib as il\n"
        "from importlib import import_module as im\n"
        "module_name = 'core.universal.agent_os.nonliteral'\n"
        "il.import_module('core.universal.agent_os.agent_supervisor')\n"
        "im('core.security.authority_kernel')\n"
        "__import__(name='core.universal.agent_os.agent_blueprints')\n"
        "il.import_module(module_name)\n"
        "im(module_name)\n"
        "__import__(name=module_name)\n"
        "def load_local_aliases():\n"
        "    import importlib as local_il\n"
        "    from importlib import import_module as local_im\n"
        "    local_il.import_module('core.universal.agent_os.agent_context')\n"
        "    local_im('core.security.local_secret_storage')\n",
        encoding="utf-8",
    )

    report = scan_product_boundary(tmp_path, source_roots=("yuvin",))

    assert report["forbidden_imports"] == [
        "yuvin/aliased.py:core.security.authority_kernel",
        "yuvin/aliased.py:core.security.local_secret_storage",
        "yuvin/aliased.py:core.universal.agent_os.agent_blueprints",
        "yuvin/aliased.py:core.universal.agent_os.agent_context",
        "yuvin/aliased.py:core.universal.agent_os.agent_supervisor",
    ]


def test_governance_app_exposes_no_legacy_or_unclassified_route(tmp_path):
    from yuvin.app import create_yuvin_app
    from yuvin.app_settings import YuvinAppSettings

    console = tmp_path / "console"
    console.mkdir()
    (console / "index.html").write_text("<html></html>", encoding="utf-8")
    settings = YuvinAppSettings.resolve(
        {
            "state_root": str(tmp_path / "state"),
            "action_db_path": str(tmp_path / "state" / "actions.sqlite3"),
            "console_asset_root": str(console),
        },
        environ={},
    )

    rows = create_yuvin_app(settings=settings).state.yuvin_route_inventory["routes"]
    paths = {row["path"] for row in rows}
    assert not any(
        path.startswith(
            ("/api/chat", "/api/task/", "/api/agent/", "/api/igm-control-room/")
        )
        for path in paths
    )
    assert {row["surface_class"] for row in rows} == {"canonical"}


def test_retained_product_sources_import_kernel_only():
    from scripts.check_yuvin_product_boundary import scan_product_boundary

    report = scan_product_boundary(ROOT)

    assert report["forbidden_imports"] == []


def test_historical_agent_os_directory_is_absent():
    tracked = subprocess.run(
        ["git", "ls-files", "--", "core/universal/agent_os"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.splitlines()

    assert tracked == []


def test_task11_deletion_manifest_bytes_remain_frozen():
    manifest = (
        ROOT
        / ".superpowers"
        / "sdd"
        / "2026-08-20-yuvin-only-extraction"
        / "task-11-deletion-manifest.json"
    )

    assert hashlib.sha256(manifest.read_bytes()).hexdigest() == (
        "0b604188b19772be46994c055db727dd3840a6033c68b56ffbecc39dd2e90092"
    )


def test_canonical_remediation_deletion_manifest_is_exact():
    manifest = json.loads(
        (
            ROOT
            / ".superpowers"
            / "sdd"
            / "2026-08-20-yuvin-only-extraction"
            / "canonical-remediation-deletion-manifest.json"
        ).read_text(encoding="utf-8")
    )

    assert manifest == {
        "schema_version": "yuvin.canonical_remediation_deletions.v1",
        "remediation_base_commit": "c199e6222dcc71d31e030309f8bc98cffb751e43",
        "remediation_product_head": "ad7feb9562e1562dc612e9321a84af94b51bd6ab",
        "deleted_paths": [
            "tests/test_optional_provider_agent_factory_integration.py",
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
        ],
        "removed_routes": [
            "/api/v2/product-control/{resource_type}/{resource_id}/commands",
            "/api/v2/product-control/{resource_type}/{resource_id}/commands/{command}",
        ],
        "selected_connector_actions": [
            "github:close_issue",
            "github:create_issue",
            "stripe:issue_refund",
        ],
        "task11_deletion_manifest_sha256": (
            "0b604188b19772be46994c055db727dd3840a6033c68b56ffbecc39dd2e90092"
        ),
    }


def test_product_boundary_rejects_deleted_modules_and_igm_configuration(tmp_path):
    from scripts.check_yuvin_product_boundary import scan_product_boundary

    source = tmp_path / "yuvin" / "kernel" / "bad.py"
    source.parent.mkdir(parents=True)
    source.write_text(
        "from yuvin.kernel.organ_registry import registry\n"
        "ENVIRONMENT_KEY = 'IGM_RUNTIME_MODE'\n",
        encoding="utf-8",
    )
    retired = tmp_path / "yuvin" / "kernel" / "organ_registry.py"
    retired.write_text("registry = object()\n", encoding="utf-8")

    report = scan_product_boundary(tmp_path, source_roots=("yuvin",))

    assert report["forbidden_imports"] == [
        "yuvin/kernel/bad.py:yuvin.kernel.organ_registry"
    ]
    assert report["forbidden_product_paths"] == [
        "yuvin/kernel/organ_registry.py"
    ]
    assert report["forbidden_configuration_spellings"] == [
        "yuvin/kernel/bad.py:IGM_RUNTIME_MODE"
    ]


def test_product_boundary_rejects_igm_spelling_in_product_configuration(tmp_path):
    from scripts.check_yuvin_product_boundary import scan_product_boundary

    configuration = tmp_path / "yuvin" / "connectors" / "bad.yaml"
    configuration.parent.mkdir(parents=True)
    configuration.write_text("environment: IGM_PROVIDER_MODE\n", encoding="utf-8")

    report = scan_product_boundary(tmp_path, source_roots=("yuvin",))

    assert report["forbidden_configuration_spellings"] == [
        "yuvin/connectors/bad.yaml:IGM_PROVIDER_MODE"
    ]


def test_product_boundary_rejects_active_agent_os_and_cell_proposal_identities(
    tmp_path,
):
    from scripts.check_yuvin_product_boundary import scan_product_boundary

    source = tmp_path / "yuvin" / "kernel" / "bad.py"
    source.parent.mkdir(parents=True)
    source.write_text(
        "SCHEMA = 'igm.agent_os.readback.v1'\n"
        "USER_AGENT = 'igm-agent-os-github-proof'\n"
        "EFFECT_MARKER = 'igm-effect:'\n"
        "class AgentOSProcess: pass\n"
        "class CellProposal: pass\n"
        "class SubCellProposal: pass\n"
        "AGENT_OS_RESULT_SCHEMA_VERSION = 'bad'\n",
        encoding="utf-8",
    )

    report = scan_product_boundary(tmp_path, source_roots=("yuvin",))

    assert report.get("forbidden_product_identities") == [
        "yuvin/kernel/bad.py:AGENT_OS_RESULT_SCHEMA_VERSION",
        "yuvin/kernel/bad.py:AgentOSProcess",
        "yuvin/kernel/bad.py:CellProposal",
        "yuvin/kernel/bad.py:SubCellProposal",
        "yuvin/kernel/bad.py:igm-agent-os",
        "yuvin/kernel/bad.py:igm-effect",
        "yuvin/kernel/bad.py:igm.agent_os",
    ]


def test_product_boundary_rejects_unselected_action_and_v3_package_data(tmp_path):
    from scripts.check_yuvin_product_boundary import scan_product_boundary

    definition = (
        tmp_path
        / "yuvin"
        / "connectors"
        / "stripe"
        / "definitions"
        / "stripe_platform.connector.v3.yaml"
    )
    definition.parent.mkdir(parents=True)
    definition.write_text(
        "connector:\n"
        "  id: stripe\n"
        "  spec_identity:\n"
        "    actions: [issue_refund]\n"
        "actions:\n"
        "  - id: issue_refund\n"
        "  - id: customer.create\n",
        encoding="utf-8",
    )

    report = scan_product_boundary(tmp_path, source_roots=("yuvin",))

    assert report["forbidden_connector_actions"] == [
        "yuvin/connectors/stripe/definitions/"
        "stripe_platform.connector.v3.yaml:stripe:customer.create"
    ]
    assert report["forbidden_product_paths"] == [
        "yuvin/connectors/stripe/definitions/stripe_platform.connector.v3.yaml"
    ]


def test_product_boundary_rejects_unselected_spec_identity_action_alone(tmp_path):
    from scripts.check_yuvin_product_boundary import scan_product_boundary

    definition = (
        tmp_path
        / "yuvin"
        / "connectors"
        / "stripe"
        / "definitions"
        / "stripe.connector.v2.yaml"
    )
    definition.parent.mkdir(parents=True)
    definition.write_text(
        "connector:\n"
        "  id: stripe\n"
        "  spec_identity:\n"
        "    actions: [customer.create]\n",
        encoding="utf-8",
    )

    report = scan_product_boundary(tmp_path, source_roots=("yuvin",))

    assert report["forbidden_connector_actions"] == [
        "yuvin/connectors/stripe/definitions/"
        "stripe.connector.v2.yaml:stripe:customer.create"
    ]
    assert report["failure_count"] == 1


def test_product_boundary_rejects_unselected_package_action_group_alone(tmp_path):
    from scripts.check_yuvin_product_boundary import scan_product_boundary

    package = (
        tmp_path
        / "yuvin"
        / "connectors"
        / "stripe"
        / "connector.package.v1.json"
    )
    package.parent.mkdir(parents=True)
    package.write_text(
        '{"connector_id":"stripe","action_groups":'
        '{"customers":["customer.create"]}}\n',
        encoding="utf-8",
    )

    report = scan_product_boundary(tmp_path, source_roots=("yuvin",))

    assert report["forbidden_connector_actions"] == [
        "yuvin/connectors/stripe/connector.package.v1.json:"
        "stripe:customer.create"
    ]
    assert report["failure_count"] == 1


def test_product_boundary_rejects_restored_agent_factory_test_artifact(tmp_path):
    from scripts.check_yuvin_product_boundary import scan_product_boundary

    artifact = tmp_path / "tests" / "test_optional_provider_agent_factory_integration.py"
    artifact.parent.mkdir(parents=True)
    artifact.write_text("", encoding="utf-8")

    report = scan_product_boundary(tmp_path, source_roots=("yuvin",))

    assert report["forbidden_artifact_paths"] == [
        "tests/test_optional_provider_agent_factory_integration.py"
    ]
    assert report["failure_count"] == 1


def test_product_boundary_rejects_retired_product_control_route(tmp_path):
    from scripts.check_yuvin_product_boundary import scan_product_boundary

    route = tmp_path / "yuvin" / "operator" / "routes" / "retired.py"
    route.parent.mkdir(parents=True)
    route.write_text(
        "ROUTE = '/api/v2/product-control/{resource_type}/{resource_id}/commands'\n",
        encoding="utf-8",
    )

    report = scan_product_boundary(tmp_path, source_roots=("yuvin",))

    assert report["forbidden_routes"] == [
        "yuvin/operator/routes/retired.py:"
        "/api/v2/product-control/{resource_type}/{resource_id}/commands"
    ]


def test_current_product_boundary_has_no_canonical_remediation_residue():
    from scripts.check_yuvin_product_boundary import scan_product_boundary

    report = scan_product_boundary(ROOT)

    assert report["failure_count"] == 0
    for field in (
        "forbidden_artifact_paths",
        "forbidden_configuration_spellings",
        "forbidden_connector_actions",
        "forbidden_imports",
        "forbidden_paths",
        "forbidden_product_identities",
        "forbidden_product_paths",
        "forbidden_routes",
        "retained_closure_findings",
        "retained_test_dependency_findings",
    ):
        assert report[field] == []


def test_pytest_configuration_has_no_retired_igm_data_collection_root():
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")

    assert '"igm_data"' not in pyproject


def test_known_nested_loop_probe_remains_a_separate_conservative_finding(tmp_path):
    from scripts.check_yuvin_product_boundary import scan_retained_test_dependencies

    tests = tmp_path / "tests"
    tests.mkdir()
    (tests / "test_nested_loop_probe.py").write_text(
        "import importlib\n"
        "def opaque():\n"
        "    return ()\n"
        "for module_name in ('validation.outer_literal',):\n"
        "    for module_name in opaque():\n"
        "        importlib.import_module(module_name)\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "--quiet"], cwd=tmp_path, check=True)
    subprocess.run(
        ["git", "add", "--", "tests/test_nested_loop_probe.py"],
        cwd=tmp_path,
        check=True,
    )

    assert scan_retained_test_dependencies(tmp_path) == [
        "tests/test_nested_loop_probe.py:6:missing_dynamic_import:"
        "validation.outer_literal"
    ]
