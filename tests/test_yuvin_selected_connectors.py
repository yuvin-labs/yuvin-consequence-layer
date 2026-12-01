from __future__ import annotations

import json
from importlib.util import find_spec
from pathlib import Path
import subprocess
import sys

import pytest


ROOT = Path(__file__).resolve().parents[1]
EXPECTED_SELECTED_ACTION_KEYS = frozenset(
    {
        ("github", "close_issue"),
        ("github", "create_issue"),
        ("stripe", "issue_refund"),
    }
)


def _module_is_importable(module_name: str) -> bool:
    try:
        return find_spec(module_name) is not None
    except ModuleNotFoundError:
        return False


def test_public_connector_surface_imports_cold_without_direct_effect_exports():
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import yuvin.connectors as connectors; "
                "assert connectors.supported_connector_ids() == ('github', 'stripe'); "
                "assert not hasattr(connectors, 'execute_connector_action')"
            ),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )

    assert result.returncode == 0, result.stderr


def test_connector_contract_registry_exposes_only_selected_real_actions(
    fake_connector_contract_registry,
):
    import yuvin.kernel.connector_contract_registry as registry_module
    from yuvin.kernel.connector_contract_registry import (
        production_connector_contract_registry,
    )

    assert registry_module.PRODUCTION_CONNECTOR_ACTION_KEYS == (
        EXPECTED_SELECTED_ACTION_KEYS
    )
    for broad_export in (
        "ALL_DECLARED_CONNECTOR_ACTION_KEYS",
        "GITHUB_GOVERNED_ACTIONS",
        "STRIPE_GOVERNED_ACTIONS",
        "default_phase9_connector_contract_registry",
        "incubation_connector_contract_registry",
        "TEST_CONNECTOR_ACTION_KEYS",
        "test_connector_contract_registry",
    ):
        assert not hasattr(registry_module, broad_export)

    production = production_connector_contract_registry()
    production_keys = {
        (snapshot.connector_id, snapshot.action_type)
        for snapshot in production.snapshots()
    }
    explicit_test_keys = {
        (snapshot.connector_id, snapshot.action_type)
        for snapshot in fake_connector_contract_registry.snapshots()
    }

    assert production_keys == EXPECTED_SELECTED_ACTION_KEYS
    assert explicit_test_keys == {
        ("fake_payment", "issue_refund"),
        ("fake_travel", "book_ticket"),
    }
    for connector_id, action_type in (
        ("github", "pull_request.merge"),
        ("stripe", "payment_intent.create"),
        ("stripe", "customer.create"),
    ):
        with pytest.raises(
            ValueError,
            match="^connector.action_not_declared$",
        ):
            production.resolve(connector_id, action_type)
    with pytest.raises(ValueError, match="^connector.unknown$"):
        production.resolve("fake_payment", "issue_refund")


def test_public_connector_catalog_is_exactly_github_and_stripe():
    from yuvin.connectors import supported_connector_ids
    from yuvin.kernel.connector.catalog import (
        BUILT_IN_CONNECTOR_IDS,
        PRODUCTION_BUILT_IN_CONNECTOR_IDS,
        built_in_connector_summaries,
    )

    assert supported_connector_ids() == ("github", "stripe")
    assert BUILT_IN_CONNECTOR_IDS == ("github", "stripe")
    assert PRODUCTION_BUILT_IN_CONNECTOR_IDS == ("github", "stripe")
    assert tuple(
        row["connector_id"]
        for row in built_in_connector_summaries()
    ) == ("github", "stripe")
    with pytest.raises(ValueError, match="^connector_catalog.scope_invalid$"):
        built_in_connector_summaries(catalog_scope="complete")


def test_selected_connector_package_tree_contains_only_retained_providers():
    connector_root = ROOT / "yuvin" / "connectors"

    assert (connector_root / "__init__.py").is_file()
    assert (connector_root / "github" / "runtime_binding.py").is_file()
    assert (connector_root / "github" / "connector.package.v1.json").is_file()
    assert (connector_root / "stripe" / "runtime_binding.py").is_file()
    assert (connector_root / "stripe" / "webhook_ingress_v2.py").is_file()
    assert (connector_root / "stripe" / "connector.package.v1.json").is_file()
    assert (
        connector_root / "schemas" / "connector_definition_v2.schema.json"
    ).is_file()
    assert not (
        connector_root
        / "stripe"
        / "definitions"
        / "stripe_platform.connector.v3.yaml"
    ).exists()
    assert not (connector_root / "stripe" / "platform_contracts_v3.py").exists()
    assert not (connector_root / "stripe" / "external_matrix_capture.py").exists()
    assert not (connector_root / "cloud_iam").exists()
    assert not (connector_root / "jira").exists()


def test_retained_provider_clients_expose_no_unselected_effect_methods():
    from yuvin.connectors.github.client import GitHubConnector
    from yuvin.connectors.stripe.payments_adapter_v2 import (
        _StripePaymentsEffectPort,
    )

    for method_name in (
        "merge_pr",
        "create_release",
        "delete_release",
        "lock_issue",
        "delete_issue_via_close_lock",
        "read_release",
        "read_pr_state",
    ):
        assert not hasattr(GitHubConnector, method_name)
    for method_name in (
        "create_payment_intent",
        "confirm_payment_intent",
        "capture_payment_intent",
        "cancel_payment_intent",
        "stage_dispute_evidence",
        "submit_dispute_evidence",
        "close_dispute",
    ):
        assert not hasattr(_StripePaymentsEffectPort, method_name)


def test_unselected_and_pre_extraction_connector_modules_are_not_importable():
    forbidden_modules = (
        "core.universal.agent_os.connector.cloud_iam",
        "core.universal.agent_os.connector.jira",
        "core.universal.agent_os.connector.github.runtime_binding",
        "core.universal.agent_os.connector.stripe.runtime_binding",
        "core.universal.agent_os.connector.stripe.webhook_ingress_v2",
        "yuvin.connectors.stripe.external_matrix_capture",
        "yuvin.connectors.stripe.platform_contracts_v3",
    )

    assert not {
        module_name
        for module_name in forbidden_modules
        if _module_is_importable(module_name)
    }


def test_qualification_schema_names_only_selected_connector_counts():
    schema_path = (
        ROOT
        / "yuvin"
        / "connectors"
        / "schemas"
        / "connector_qualification_matrix_campaign_v1.schema.json"
    )
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    counts = schema["properties"]["connector_action_counts"]

    assert counts["required"] == ["github", "stripe"]
    assert set(counts["properties"]) == {"github", "stripe"}
    assert schema["properties"]["connector_count"] == {"const": 2}
    assert counts["properties"] == {
        "github": {"const": 2},
        "stripe": {"const": 1},
    }
    assert schema["properties"]["action_count"] == {"const": 3}
    assert schema["properties"]["expected_case_count"] == {"const": 39}
    assert schema["properties"]["case_count"] == {"const": 39}
