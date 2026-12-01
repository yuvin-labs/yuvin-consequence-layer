from __future__ import annotations

import ast
import importlib.util
from pathlib import Path
import subprocess


ROOT = Path(__file__).resolve().parents[1]
RETAINED_VERIFICATION_SCRIPTS = (
    "build_yuvin_console_route_inventory.py",
    "build_yuvin_dependency_closure.py",
    "build_yuvin_document_inventory.py",
    "build_yuvin_release.py",
    "build_yuvin_release_source_selection.py",
    "check_yuvin_product_boundary.py",
    "inventory_yuvin_product_surfaces.py",
)


def test_yuvin_composition_has_no_mixed_runtime_dependencies():
    sources = [
        ROOT / "yuvin" / "__init__.py",
        ROOT / "yuvin" / "service_container.py",
        ROOT / "yuvin" / "runtime.py",
        ROOT / "yuvin" / "actions.py",
        ROOT / "yuvin" / "connectors" / "__init__.py",
        ROOT / "yuvin" / "cli.py",
        ROOT / "yuvin" / "production_doctor.py",
    ]
    forbidden = (
        "core.runtime",
        "igm",
        "company_os",
        "company_memory",
        "capability_pack",
        "legacy_action",
        "RuntimeProfile",
        "resolve_runtime_profile",
        "derive_action_state",
    )

    assert all(
        not any(token in source.read_text(encoding="utf-8") for token in forbidden)
        for source in sources
    )


def test_public_connector_broker_exposes_selected_provider_types_only():
    from yuvin.connectors import supported_connector_ids

    assert supported_connector_ids() == ("github", "stripe")


def test_historical_yuvin_facades_are_not_importable():
    for module_name in (
        "yuvin.compatibility_replacements",
        "yuvin.legacy_operator",
        "yuvin.legacy_paths",
        "yuvin.legacy_path_inventory",
        "yuvin.legacy_path_observations",
        "yuvin.legacy_path_static_audit",
        "yuvin.deprecation",
        "yuvin.connectors.github.repository_adapter_v2",
        "yuvin.connectors.stripe.platform_adapter_v3",
        "yuvin.kernel.agent_factory",
        "yuvin.kernel.process_runtime",
        "yuvin.kernel.truth_kernel",
    ):
        assert importlib.util.find_spec(module_name) is None


def test_retained_product_tree_contains_no_historical_or_direct_effect_tokens():
    forbidden = (
        "legacy_runtime",
        "company_os",
        "capability_runtime",
        "IGMRuntime",
        "run_agent_os_task",
        "execute_agent_os_action",
        "legacy_action",
    )
    violations = []
    for product_root in (ROOT / "yuvin", ROOT / "yuvin_passport"):
        for path in product_root.rglob("*"):
            if not path.is_file() or "__pycache__" in path.parts:
                continue
            source = path.read_text(encoding="utf-8", errors="ignore")
            for token in forbidden:
                if token in source:
                    violations.append((path.relative_to(ROOT).as_posix(), token))

    assert violations == []


def test_kernel_has_no_historical_projection_or_direct_effect_api():
    for module_name in (
        "yuvin.kernel.api",
        "yuvin.kernel.action_compatibility_projection",
        "yuvin.kernel.action_writer_compatibility",
        "yuvin.kernel.legacy_action_status",
        "yuvin.receipts",
    ):
        assert importlib.util.find_spec(module_name) is None


def test_public_contracts_expose_canonical_governance_types_only():
    import yuvin
    from yuvin import contracts, proposals

    forbidden = {"ActionProposal", "AgentOSReceipt", "AgentOSResult", "OrganProposal"}
    assert forbidden.isdisjoint(vars(yuvin))
    assert forbidden.isdisjoint(vars(contracts))
    assert forbidden.isdisjoint(contracts.__all__)
    assert forbidden.isdisjoint(vars(proposals))
    assert forbidden.isdisjoint(proposals.__all__)


def test_kernel_and_provider_modules_hide_agent_os_and_effect_adapter_symbols():
    import importlib

    forbidden_by_module = {
        "yuvin.kernel.contracts": {
            "AgentOSReceipt",
            "AgentOSResult",
            "OrganProposal",
        },
        "yuvin.kernel.receipt_ledger": {"AgentOSReceiptLedger"},
        "yuvin.connectors.github": {"GitHubRepositoryAdapterV2"},
        "yuvin.connectors.stripe": {
            "StripePaymentsAdapterV2",
            "StripePlatformAdapterV3",
        },
        "yuvin.connectors.stripe.payments_adapter_v2": {"StripePaymentsAdapterV2"},
        "yuvin.kernel.connector_reference_adapters_v2": {
            "GitHubIssueAdapterV2",
            "StripeRefundAdapterV2",
        },
    }

    for module_name, forbidden in forbidden_by_module.items():
        module = importlib.import_module(module_name)
        assert forbidden.isdisjoint(vars(module)), module_name
        assert forbidden.isdisjoint(getattr(module, "__all__", ())), module_name


def test_broken_historical_facade_scripts_are_absent():
    historical_scripts = {
        "audit_yuvin_phase8_route_equivalence.py",
        "audit_yuvin_phase8_static_usage.py",
        "build_yuvin_kernel_repository.py",
        "build_yuvin_phase8_closeout_receipt.py",
        "build_yuvin_phase8_observation_epoch.py",
        "build_yuvin_phase8_removal_decision.py",
        "inventory_yuvin_phase8_legacy_paths.py",
        "run_yuvin_phase8_canonical_effect_campaign.py",
        "run_yuvin_phase8_gates.py",
        "run_yuvin_phase8_usage_observation.py",
        "run_yuvin_phase8_write_retirement.py",
        "run_yuvin_github_repository_probe.py",
        "run_yuvin_github_repository_qualification.py",
        "run_yuvin_stripe_payments_probe.py",
        "run_yuvin_stripe_payments_qualification.py",
        "run_yuvin_stripe_platform_probe.py",
        "run_yuvin_stripe_platform_qualification.py",
        "validate_yuvin_phase8_removal_diff.py",
    }

    assert not {
        path.name
        for path in (ROOT / "scripts").iterdir()
        if path.name in historical_scripts
    }


def test_retained_scripts_import_only_present_yuvin_modules():
    missing = []
    for name in RETAINED_VERIFICATION_SCRIPTS:
        path = ROOT / "scripts" / name
        tree = ast.parse(path.read_text(encoding="utf-8-sig"), filename=str(path))
        modules = {
            node.module
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom)
            and node.module
            and node.module.startswith("yuvin.")
        }
        modules.update(
            alias.name
            for node in ast.walk(tree)
            if isinstance(node, ast.Import)
            for alias in node.names
            if alias.name.startswith("yuvin.")
        )
        for module in sorted(modules):
            if importlib.util.find_spec(module) is None:
                missing.append((path.name, module))

    assert missing == []


def test_script_tree_contains_only_retained_verification_tools():
    tracked = set(
        subprocess.run(
            ["git", "ls-files", "--", "scripts"],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.splitlines()
    )

    assert tracked == {
        f"scripts/{name}" for name in RETAINED_VERIFICATION_SCRIPTS
    }


def test_release_source_selection_has_no_positive_historical_dependencies():
    from scripts.build_yuvin_release_source_selection import (
        REQUIRED_SELECTED_PATHS,
        ROOT_PRODUCT_PATHS,
        classify_path,
        required_missing_paths,
    )

    retired_product_roots = {
        ".gitattributes",
        "FUTURE.md",
    }
    retired_required_paths = {
        path
        for path in REQUIRED_SELECTED_PATHS
        if path.startswith(("core/", "dashboard/", "evals/", "benchmarks/"))
    }
    tracked = set(
        subprocess.run(
            ["git", "ls-files"],
            cwd=ROOT,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.splitlines()
    )

    assert retired_product_roots.isdisjoint(ROOT_PRODUCT_PATHS)
    assert retired_required_paths == set()
    assert required_missing_paths(tracked) == []
    assert classify_path("yuvin/kernel/action_lifecycle.py") == (
        "include",
        "public_runtime",
    )
    assert classify_path("yuvin_passport/contracts.py") == (
        "include",
        "passport_runtime",
    )
    assert classify_path("yuvin/operator/static/console/index.html") == (
        "include",
        "operator_asset",
    )
    assert classify_path(
        "yuvin/connectors/github/connector.package.v1.json"
    ) == ("include", "connector_asset")
    for retired_path in (
        "core/universal/agent_os/action_kernel.py",
        "dashboard/static/console/index.html",
        "evals/yuvin_realops/run_scenario.py",
        "benchmarks/beam/runner.py",
    ):
        assert classify_path(retired_path)[0] == "exclude"
    assert classify_path(".env.example") == (
        "exclude",
        "credential_or_environment_file",
    )


def test_canonical_pytest_configuration_has_no_historical_runtime_hooks():
    text = (ROOT / "tests" / "conftest.py").read_text(encoding="utf-8")

    assert all(
        token not in text
        for token in ("dashboard", "IGM_", "core.config", "core.experience")
    )
