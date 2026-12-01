from __future__ import annotations

from dataclasses import FrozenInstanceError, fields
import json
from pathlib import Path
import subprocess
import sys
import re

import pytest
from fastapi.testclient import TestClient


MUTATION_CAPABILITY_STATE_NAMES = frozenset(
    {
        "yuvin_action_pack_qualification_runner",
        "yuvin_connector_action_qualification_registry",
        "yuvin_connector_bundle_registry",
        "yuvin_console_command_descriptor_issuer",
        "yuvin_container",
        "yuvin_governed_configuration_mutation_service",
        "yuvin_product_control_command_descriptor_issuer",
        "yuvin_product_trust_service",
        "yuvin_productization_service",
        "yuvin_proof_carrying_memory_bridge",
        "yuvin_stripe_webhook_binding_provider",
        "yuvin_stripe_webhook_ingress",
        "yuvin_tenant_governance_constitution_store",
    }
)


def _settings(tmp_path: Path):
    from yuvin.app_settings import YuvinAppSettings

    console = tmp_path / "console"
    console.mkdir()
    (console / "index.html").write_text('<main id="root">Yuvin</main>', encoding="utf-8")
    return YuvinAppSettings.resolve(
        {
            "state_root": str(tmp_path / "state"),
            "action_db_path": str(tmp_path / "state" / "actions.sqlite3"),
            "console_asset_root": str(console),
            "auth_mode": "test",
        },
        environ={},
    )


def test_operator_service_boundary_is_frozen_and_exact(tmp_path):
    """Removing or adding operator authority must break this ownership boundary."""
    from yuvin.app import create_yuvin_app

    app = create_yuvin_app(settings=_settings(tmp_path))
    services = app.state.yuvin_operator_services

    assert [field.name for field in fields(services)] == [
        "action_services",
        "proposal_intake_service",
        "canonical_action_flow_service",
        "product_control_plane",
        "consequence_passport_service",
        "principal_provider",
    ]
    with pytest.raises(FrozenInstanceError):
        services.action_services = None


def test_operator_mount_exposes_only_canonical_console_routes(tmp_path):
    """Reintroducing a retired console/chat route must become observable as non-404."""
    from yuvin.app import create_yuvin_app

    app = create_yuvin_app(settings=_settings(tmp_path))
    with TestClient(app) as client:
        assert client.get("/console").status_code == 200
        for path in (
            "/console-compat",
            "/console-next",
            "/api/console/legacy",
            "/api/chat",
        ):
            assert client.get(path).status_code == 404

    owned_modules = {
        route.endpoint.__module__
        for route in app.routes
        if str(getattr(route, "path", "")).startswith(("/console", "/api/"))
    }
    assert owned_modules
    assert all(module.startswith("yuvin.operator") for module in owned_modules)


def test_cold_yuvin_app_import_does_not_load_dashboard_package():
    """A dashboard import in the product application must fail the package cutover."""
    code = """
import json
import sys
import yuvin.app
print(json.dumps(sorted(name for name in sys.modules if name == 'dashboard' or name.startswith('dashboard.'))))
"""
    result = subprocess.run(
        [sys.executable, "-c", code],
        cwd=Path(__file__).resolve().parents[1],
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout.strip()) == []


def test_operator_routes_have_no_mutation_capability_state_side_channels():
    """Only the frozen operator-services object may carry command authority."""
    root = Path(__file__).resolve().parents[1]
    sources = [
        root / "yuvin" / "app.py",
        root / "yuvin" / "operator" / "action_service.py",
        root / "yuvin" / "operator" / "middleware.py",
        root / "yuvin" / "operator" / "services.py",
        *sorted((root / "yuvin" / "operator" / "routes").rglob("*.py")),
    ]
    findings = {
        name: path.relative_to(root).as_posix()
        for path in sources
        for name in MUTATION_CAPABILITY_STATE_NAMES
        if re.search(rf"\b{re.escape(name)}\b", path.read_text(encoding="utf-8"))
    }
    assert findings == {}


def test_real_product_control_command_ignores_poisoned_state_capabilities(
    tmp_path,
    monkeypatch,
):
    """Descriptor issuance and command execution must use product_control_plane."""
    from yuvin.app import create_yuvin_app

    monkeypatch.setenv("YUVIN_TRUSTED_OPERATOR_TOKEN", "task8-boundary-token")
    monkeypatch.setenv(
        "YUVIN_TRUSTED_OPERATOR_ROLES",
        "policy_author,policy_approver,operator_command",
    )
    app = create_yuvin_app(settings=_settings(tmp_path))

    class PoisonCapability:
        def __getattr__(self, name):
            raise RuntimeError(f"state_side_channel_used:{name}")

    for name in MUTATION_CAPABILITY_STATE_NAMES - {"yuvin_container"}:
        setattr(app.state, name, PoisonCapability())
    client = TestClient(app, raise_server_exceptions=False)
    headers = {
        "x-yuvin-operator-token": "task8-boundary-token",
        "Idempotency-Key": "task8-compile-policy",
    }
    candidate = {
        "schema_version": "yuvin.policy_ir.v1",
        "tenant_id": app.state.yuvin_settings.tenant_id,
        "environment": "development",
        "workflow_id": "task8-boundary-workflow",
        "policy_id": "task8-boundary-policy",
        "revision_id": "rev-1",
        "default_decision": "require_approval",
        "rules": [
            {
                "rule_id": "require-review",
                "kind": "amount_limit",
                "effect_field": "amount_minor",
                "currency_field": "currency",
                "currency": "usd",
                "max_amount_minor": 5000,
                "on_violation": "deny",
            }
        ],
        "test_report": {"passed": True},
        "temporal_semantics": "REAUTHORIZE_NOT_DISPATCHED",
    }
    descriptor = client.post(
        "/api/v2/product-control/policy/commands/compile/descriptor",
        headers=headers,
        json={"candidate": candidate},
    )
    assert descriptor.status_code == 200, descriptor.text
    command_descriptor = descriptor.json()["data"]["command_descriptor"]
    executed = client.post(
        "/api/v2/product-control/policy/commands/compile",
        headers=headers,
        json={"candidate": candidate, "command_descriptor": command_descriptor},
    )
    assert executed.status_code == 202, executed.text
    result = executed.json()["data"]["product_control_command_result"]
    assert result["mutation_target"] == "none_compile_only"
    assert result["writer"] == "product_control_plane"
