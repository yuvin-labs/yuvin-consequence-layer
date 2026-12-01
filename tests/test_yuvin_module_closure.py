from __future__ import annotations

import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


EXPECTED_ENTRY_MODULES = (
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

AUDIT_ONLY_INITIALIZERS = frozenset(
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


def _write_entry_stubs(root: Path, *, app_source: str) -> None:
    from scripts.build_yuvin_dependency_closure import ENTRY_MODULES

    for module in ENTRY_MODULES:
        path = root.joinpath(*module.split(".")).with_suffix(".py")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(app_source if module == "yuvin.app" else "", encoding="utf-8")


def test_retained_module_closure_is_complete_and_has_no_historical_dependency():
    from scripts.build_yuvin_dependency_closure import build_closure

    report = build_closure(ROOT)

    assert report["unresolved_local_imports"] == []
    assert report["historical_dependencies"] == []
    assert "yuvin/kernel/action_lifecycle.py" in report["kernel_modules"]
    assert "yuvin/connectors/github/runtime_binding.py" in report["connector_modules"]
    assert all(
        not str(path).startswith(("core/", "dashboard/"))
        for category in (
            "kernel_modules",
            "connector_modules",
            "operator_modules",
            "package_data",
        )
        for path in report[category]
    )


def test_entry_roots_are_immutable_and_exact():
    from scripts.build_yuvin_dependency_closure import ENTRY_MODULES

    assert ENTRY_MODULES == EXPECTED_ENTRY_MODULES


def test_closure_accounts_for_reachable_decision_modules_outside_kernel(tmp_path):
    from scripts.build_yuvin_dependency_closure import build_closure

    _write_entry_stubs(tmp_path, app_source="from yuvin.decision.integration import inspect\n")
    decision = tmp_path / "yuvin" / "decision"
    decision.mkdir()
    (decision / "__init__.py").write_text("", encoding="utf-8")
    (decision / "integration.py").write_text(
        "from .runbook import inspect\n", encoding="utf-8"
    )
    (decision / "runbook.py").write_text("def inspect(): pass\n", encoding="utf-8")
    (decision / "unreachable.py").write_text("", encoding="utf-8")

    report = build_closure(tmp_path)
    expected = ["yuvin/decision/__init__.py", "yuvin/decision/integration.py",
                "yuvin/decision/runbook.py"]
    assert report.get("decision_modules") == expected
    assert not set(expected) & set(report["kernel_modules"])
    assert not set(expected) & set(report["operator_modules"])
    assert report["unresolved_local_imports"] == []


def test_closure_reports_historical_and_unresolved_edges_without_suppressing_them(
    tmp_path,
):
    from scripts.build_yuvin_dependency_closure import build_closure

    _write_entry_stubs(
        tmp_path,
        app_source="from . import absent\nfrom igm.worker import run\n",
    )
    historical = tmp_path / "igm" / "worker.py"
    historical.parent.mkdir()
    historical.write_text("", encoding="utf-8")

    report = build_closure(tmp_path)

    assert report["historical_dependencies"] == [
        {"imported_module": "igm.worker", "importer": "yuvin/app.py"}
    ]
    assert report["unresolved_local_imports"] == [
        {"imported_module": "yuvin.absent", "importer": "yuvin/app.py"}
    ]


def test_deleted_kernel_relocations_are_historical_dependencies(tmp_path):
    from scripts.build_yuvin_dependency_closure import build_closure

    _write_entry_stubs(
        tmp_path,
        app_source=(
            "from core.fluid.capability import value\n"
            "from core.idle.cap_reaper import run\n"
            "from core.universal.operating_contracts import report\n"
        ),
    )
    for relative in (
        "core/fluid/capability.py",
        "core/idle/cap_reaper.py",
        "core/universal/operating_contracts.py",
    ):
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("value = run = report = None\n", encoding="utf-8")

    report = build_closure(tmp_path)

    assert report["historical_dependencies"] == [
        {
            "imported_module": "core.fluid.capability",
            "importer": "yuvin/app.py",
        },
        {
            "imported_module": "core.idle.cap_reaper",
            "importer": "yuvin/app.py",
        },
        {
            "imported_module": "core.universal.operating_contracts",
            "importer": "yuvin/app.py",
        },
    ]


def test_entry_submodule_traverses_historical_ancestor_package_initializer(tmp_path):
    from scripts.build_yuvin_dependency_closure import build_closure

    _write_entry_stubs(tmp_path, app_source="")
    initializer = tmp_path / "yuvin" / "__init__.py"
    initializer.write_text("from igm.hidden import value\n", encoding="utf-8")
    historical = tmp_path / "igm" / "hidden.py"
    historical.parent.mkdir()
    historical.write_text("value = 1\n", encoding="utf-8")

    report = build_closure(tmp_path)

    assert report["historical_dependencies"] == [
        {"imported_module": "igm.hidden", "importer": "yuvin/__init__.py"}
    ]


def test_historical_core_initializers_are_ledger_only_not_computed_inventory():
    from scripts.build_yuvin_dependency_closure import (
        build_closure,
        validate_relocation_ledger,
    )

    report = build_closure(ROOT)

    assert not set(report["kernel_modules"]) & AUDIT_ONLY_INITIALIZERS
    assert validate_relocation_ledger(ROOT) == []


def test_write_refuses_to_publish_a_dirty_closure(tmp_path, capsys):
    from scripts.build_yuvin_dependency_closure import main

    _write_entry_stubs(tmp_path, app_source="from . import absent\n")
    output = tmp_path / "closure.json"

    assert main(["--root", str(tmp_path), "--write", str(output)]) == 1
    assert not output.exists()
    assert "yuvin.absent" in capsys.readouterr().out


def test_checked_in_manifest_is_exact_post_removal_ast_closure():
    from scripts.build_yuvin_dependency_closure import (
        build_closure,
        validate_relocation_ledger,
    )

    stored = json.loads(
        (ROOT / "yuvin" / "retained_module_closure.v1.json").read_text(encoding="utf-8")
    )

    actual = build_closure(ROOT)

    assert stored == actual
    assert validate_relocation_ledger(ROOT) == []
    assert all(
        not str(path).startswith(("core/", "dashboard/"))
        for category in (
            "kernel_modules",
            "connector_modules",
            "operator_modules",
            "package_data",
        )
        for path in actual[category]
    )


def test_task11_audit_is_preserved_while_canonical_remediation_targets_are_absent():
    from scripts.build_yuvin_dependency_closure import validate_relocation_ledger

    ledger = json.loads(
        (ROOT / "yuvin" / "retained_module_relocation_ledger.v1.json").read_text(
            encoding="utf-8"
        )
    )
    task6 = ledger["task6_kernel"]

    assert set(task6["task11_intentional_source_retirements"]) == set(
        AUDIT_ONLY_INITIALIZERS
    )
    assert all(not (ROOT / source).is_file() for source in AUDIT_ONLY_INITIALIZERS)
    assert all(
        not (ROOT / target).exists()
        for target in CANONICAL_REMEDIATION_DELETED_KERNEL_TARGETS
    )
    assert validate_relocation_ledger(ROOT) == []


def test_final_closure_excludes_every_canonical_remediation_product_deletion():
    from scripts.build_yuvin_dependency_closure import build_closure

    report = build_closure(ROOT)
    retained = {
        path
        for category in (
            "kernel_modules",
            "connector_modules",
            "operator_modules",
            "package_data",
        )
        for path in report[category]
    }
    deleted = (
        CANONICAL_REMEDIATION_DELETED_KERNEL_TARGETS
        | CANONICAL_REMEDIATION_DELETED_CONNECTOR_TARGETS
    )

    assert not retained & deleted
    assert all(not (ROOT / path).exists() for path in deleted)


def test_manifest_members_are_canonical_files_with_no_old_copy():
    stored = json.loads(
        (ROOT / "yuvin" / "retained_module_closure.v1.json").read_text(encoding="utf-8")
    )
    retained_paths = {
        path
        for category in (
            "kernel_modules",
            "connector_modules",
            "operator_modules",
            "package_data",
        )
        for path in stored[category]
    }

    assert retained_paths
    assert all(
        path.startswith(("yuvin/", "yuvin_passport/")) for path in retained_paths
    )
    assert all((ROOT / path).is_file() for path in retained_paths)
    assert not retained_paths & AUDIT_ONLY_INITIALIZERS


def test_kernel_owned_package_data_is_colocated_with_moved_readers():
    source_targets = {
        "core/universal/agent_os/action_packs/templates/github-issue.yaml": (
            "yuvin/kernel/action_packs/templates/github-issue.yaml"
        ),
        "core/universal/agent_os/connector/github/definitions/github.connector.v2.yaml": (
            "yuvin/connectors/github/definitions/github.connector.v2.yaml"
        ),
        "core/universal/agent_os/connector/stripe/definitions/stripe.connector.v2.yaml": (
            "yuvin/connectors/stripe/definitions/stripe.connector.v2.yaml"
        ),
    }

    assert all(not (ROOT / source).exists() for source in source_targets)
    assert all((ROOT / target).is_file() for target in source_targets.values())


def test_retained_relative_connector_inventory_read_is_package_data():
    from scripts.build_yuvin_dependency_closure import build_closure

    report = build_closure(ROOT)

    assert "yuvin/connectors/connector_path_inventory.v1.json" in report["package_data"]


def test_static_source_relative_read_is_discovered_as_package_data(tmp_path):
    from scripts.build_yuvin_dependency_closure import build_closure

    _write_entry_stubs(
        tmp_path,
        app_source=(
            "from pathlib import Path\n"
            "DATA_PATH = Path(__file__).parent / 'fixture.json'\n"
            "def read_fixture():\n"
            "    return DATA_PATH.read_text(encoding='utf-8')\n"
        ),
    )
    (tmp_path / "yuvin" / "fixture.json").write_text("{}\n", encoding="utf-8")

    report = build_closure(tmp_path)

    assert report["package_data"] == ["yuvin/fixture.json"]


def test_empty_entry_stubs_do_not_fabricate_deleted_operator_inventory(tmp_path):
    from scripts.build_yuvin_dependency_closure import build_closure

    _write_entry_stubs(tmp_path, app_source="")

    report = build_closure(tmp_path)

    assert all(
        not str(path).startswith("dashboard/")
        for path in report["operator_modules"] + report["package_data"]
    )
    assert "contextvars" not in report["external_dependencies"]


def test_task8_relocation_ledger_remains_auditable_after_canonical_rebaseline():
    import scripts.build_yuvin_dependency_closure as closure

    assert hasattr(closure, "validate_relocation_ledger")
    assert closure.validate_relocation_ledger(ROOT) == []

    ledger = json.loads(
        (ROOT / "yuvin" / "retained_module_relocation_ledger.v1.json").read_text(
            encoding="utf-8"
        )
    )
    assert ledger["manifest_basis"] == "canonical_product_after_task9"
    task8 = ledger["task8_operator"]
    accounted = {item["source"] for item in task8["relocations"]} | {
        item["source"] for item in task8["deletions"]
    }
    assert len(accounted) == len(task8["relocations"]) + len(task8["deletions"])
    assert all(not (ROOT / source).exists() for source in accounted)
    assert all((ROOT / item["target"]).is_file() for item in task8["relocations"])
    admin = next(
        item
        for item in task8["deletions"]
        if item["source"] == "dashboard/routes/admin_gate.py"
    )
    assert admin["reason"] == "legacy_admin_mutation_gate_retired"


def test_prefix_relocation_validation_rejects_unmapped_target_prefix(tmp_path):
    from scripts.build_yuvin_dependency_closure import validate_relocation_ledger

    ledger = json.loads(
        (ROOT / "yuvin" / "retained_module_relocation_ledger.v1.json").read_text(
            encoding="utf-8"
        )
    )
    ledger["task7_connectors"]["module_prefix_relocations"][0]["target_prefix"] = (
        "yuvin/connectors/absent/"
    )
    ledger_path = tmp_path / "relocation-ledger.json"
    ledger_path.write_text(json.dumps(ledger), encoding="utf-8")

    findings = validate_relocation_ledger(ROOT, ledger_path=ledger_path)

    assert "task7_prefix_no_manifest_targets:yuvin/connectors/absent/" in findings


def test_prefix_relocation_validation_rejects_forged_source_prefix(tmp_path):
    from scripts.build_yuvin_dependency_closure import validate_relocation_ledger

    ledger = json.loads(
        (ROOT / "yuvin" / "retained_module_relocation_ledger.v1.json").read_text(
            encoding="utf-8"
        )
    )
    ledger["task7_connectors"]["module_prefix_relocations"][0]["source_prefix"] = (
        "invented/nonexistent/source/"
    )
    ledger_path = tmp_path / "relocation-ledger.json"
    ledger_path.write_text(json.dumps(ledger), encoding="utf-8")

    findings = validate_relocation_ledger(ROOT, ledger_path=ledger_path)

    assert (
        "task7_prefix_source_not_authenticated:invented/nonexistent/source/" in findings
    )


def test_relocation_source_inventory_rejects_tampering(tmp_path):
    from scripts.build_yuvin_dependency_closure import validate_relocation_ledger

    target = tmp_path / "yuvin"
    target.mkdir(parents=True)
    for name in (
        "retained_module_closure.v1.json",
        "retained_module_relocation_ledger.v1.json",
        "pre_relocation_source_members.v1.json",
    ):
        (target / name).write_bytes((ROOT / "yuvin" / name).read_bytes())
    inventory_path = target / "pre_relocation_source_members.v1.json"
    inventory = json.loads(inventory_path.read_text(encoding="utf-8"))
    inventory["source_commit"] = "forged"
    inventory_path.write_text(json.dumps(inventory), encoding="utf-8")

    findings = validate_relocation_ledger(tmp_path)

    assert "relocation_source_inventory_digest_invalid" in findings


def test_prefix_relocation_validation_rejects_missing_manifest_target(tmp_path):
    from scripts.build_yuvin_dependency_closure import validate_relocation_ledger

    manifest = json.loads(
        (ROOT / "yuvin" / "retained_module_closure.v1.json").read_text(encoding="utf-8")
    )
    manifest["connector_modules"][0] = "yuvin/connectors/github/missing.py"
    manifest_path = tmp_path / "retained.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    findings = validate_relocation_ledger(ROOT, manifest_path=manifest_path)

    assert "task7_prefix_target_missing:yuvin/connectors/github/missing.py" in findings


def test_boundary_validation_rejects_a_stale_retained_manifest(tmp_path):
    from scripts.build_yuvin_dependency_closure import build_closure
    from scripts.check_yuvin_product_boundary import validate_retained_closure

    stale = build_closure(ROOT)
    stale["kernel_modules"] = stale["kernel_modules"][1:]
    manifest = tmp_path / "retained.json"
    manifest.write_text(json.dumps(stale), encoding="utf-8")

    assert validate_retained_closure(ROOT, manifest) == [
        "retained_closure_manifest_mismatch"
    ]
