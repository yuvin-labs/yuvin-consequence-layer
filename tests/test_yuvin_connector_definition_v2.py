from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[1]
DEFINITIONS = ROOT / "yuvin" / "connectors"


def _valid_definition() -> dict:
    return {
        "schema_version": "yuvin.connector_definition.v2",
        "connector": {
            "id": "acme_crm",
            "release": "acme-crm@2",
            "provider": "Acme CRM",
            "source_system": "acme_crm",
            "category": "crm",
            "api_family": "rest",
            "api_version": "2026-07-01",
            "implementation_identity": {
                "connector": "acme_crm",
                "implementation": "acme_crm_adapter_v2",
            },
            "spec_identity": {
                "connector": "acme_crm",
                "release": "acme-crm@2",
                "actions": ["note.create"],
            },
        },
        "auth": {
            "schemes": [
                {
                    "id": "oauth_client_credentials",
                    "kind": "oauth_client_credentials",
                    "preferred": True,
                    "credential_refs": ["acme_client_secret_ref"],
                    "discovered_identity": ["account_id"],
                    "short_lived_token": True,
                }
            ]
        },
        "connection": {
            "resource_selectors": ["account_id"],
            "probe": "acme_crm.connection_identity",
            "egress_hosts": ["api.acme.example"],
            "network_policy_ref": "acme_crm.network.default",
        },
        "rate_limit": {
            "mode": "provider_headers",
            "max_attempts_per_minute": 60,
            "reserved_readback_capacity": 10,
        },
        "actions": [
            {
                "id": "note.create",
                "risk_tier": "high",
                "approval_required": True,
                "effect_bearing": True,
                "target_schema": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["account_id"],
                    "properties": {"account_id": {"type": "string", "minLength": 1}},
                },
                "parameter_schema": {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["account_id", "title", "body"],
                    "properties": {
                        "account_id": {"type": "string", "minLength": 1},
                        "title": {"type": "string", "minLength": 1, "maxLength": 200},
                        "body": {"type": "string", "maxLength": 10000},
                    },
                },
                "allowed_agent_supplied_fields": ["account_id", "title", "body"],
                "trusted_resolver_fields": ["account_id"],
                "kernel_generated_fields": ["effect_token", "idempotency_key"],
                "secret_reference_fields": ["acme_connection_ref"],
                "evidence_requirements": ["account_verified"],
                "scopes": {"notes": "write", "accounts": "read"},
                "effect_identity": {
                    "fields": ["account_id", "effect_token"],
                },
                "provider_operation": "POST /v1/accounts/{account_id}/notes",
                "provider_idempotency": {
                    "kind": "provider_key",
                    "fields": ["account_id", "effect_token"],
                },
                "readback": {
                    "operation": "GET /v1/accounts/{account_id}/notes/{note_id}",
                    "identity_fields": ["account_id", "note_id"],
                    "source_identity_rules": {
                        "account_id": "$.account_id",
                        "note_id": "$.note_id",
                    },
                    "pending_states": ["pending"],
                    "terminal_states": ["active"],
                },
                "compensation": {
                    "kind": "semantic_reverse",
                    "action": "note.archive",
                    "residual_obligation": "preserve_audit_history",
                },
                "partial_effect": {
                    "classification": "fail_closed_until_source_readback",
                },
            }
        ],
    }


def test_connector_definition_v2_compiles_deterministically_to_current_kernel_contracts():
    from yuvin.kernel.connector_definition_v2 import (
        compile_connector_definition,
        load_connector_definition,
    )

    first = compile_connector_definition(
        _valid_definition(),
        tenant_id="tenant-a",
        environment_id="sandbox",
        effective_from="2026-07-26T00:00:00Z",
        expires_at="2027-07-26T00:00:00Z",
    )
    second = compile_connector_definition(
        json.loads(json.dumps(_valid_definition())),
        tenant_id="tenant-a",
        environment_id="sandbox",
        effective_from="2026-07-26T00:00:00Z",
        expires_at="2027-07-26T00:00:00Z",
    )

    assert first.definition_hash == second.definition_hash
    assert first.package_hash == second.package_hash
    assert first.to_dict() == second.to_dict()
    assert load_connector_definition(first.definition.to_dict()) == first.definition
    assert first.bundle.content_hash == second.bundle.content_hash
    assert first.bundle.tenant_id == "tenant-a"
    assert first.bundle.environment_id == "sandbox"
    assert first.bundle.qualification_tier == "development"
    assert first.bundle.activation_receipt == {}

    snapshot = first.action_contracts[0]
    assert snapshot.connector_id == "acme_crm"
    assert snapshot.action_type == "note.create"
    assert snapshot.readback_required is True
    assert snapshot.idempotency_fields == ("account_id", "effect_token")
    assert snapshot.readback_identity_fields == ("account_id", "note_id")
    assert snapshot.contract_hash.startswith("sha256:")
    assert first.agent_proposal_schemas["note.create"]["additionalProperties"] is False
    assert first.network_policy["egress_hosts"] == ["api.acme.example"]
    assert first.credential_manifest["credential_refs"] == [
        "acme_client_secret_ref",
        "acme_connection_ref",
    ]
    assert first.action_pack_manifest["actions"][0]["action_id"] == "note.create"
    assert first.ui_manifest["connection_probe"] == "acme_crm.connection_identity"
    assert "duplicate_dispatch" in first.test_manifest["required_campaigns"]


def test_selected_connector_definitions_are_closed_and_have_no_compatibility_escape():
    from yuvin.kernel.connector_definition_v2 import load_connector_definition

    selected_definitions = {
        DEFINITIONS / "github" / "definitions" / "github.connector.v2.yaml": {
            "create_issue",
            "close_issue",
        },
        DEFINITIONS / "stripe" / "definitions" / "stripe.connector.v2.yaml": {
            "issue_refund",
        },
    }
    for path, expected_actions in selected_definitions.items():
        payload = yaml.safe_load(path.read_text(encoding="utf-8"))
        assert {action["id"] for action in payload["actions"]} == expected_actions
        for action in payload["actions"]:
            assert "compatibility" not in action
            assert action["target_schema"]["additionalProperties"] is False
            assert action["parameter_schema"]["additionalProperties"] is False
        load_connector_definition(payload)

    payload = _valid_definition()
    payload["actions"][0]["compatibility"] = {"allow_legacy_open_schema": True}
    with pytest.raises(ValueError, match="unknown_fields"):
        load_connector_definition(payload)


@pytest.mark.parametrize(
    ("payload", "reason"),
    [
        (
            """
schema_version: yuvin.connector_definition.v2
schema_version: yuvin.connector_definition.v1
""",
            "duplicate_key",
        ),
        (
            '{"schema_version":"yuvin.connector_definition.v2","connector":{},'
            '"connector":{"id":"forged"}}',
            "duplicate_key",
        ),
    ],
)
def test_connector_definition_v2_rejects_duplicate_yaml_and_json_keys(payload: str, reason: str):
    from yuvin.kernel.connector_definition_v2 import load_connector_definition

    with pytest.raises(ValueError, match=reason):
        load_connector_definition(payload)


def test_connector_definition_v2_rejects_unknown_inline_secret_and_authority_fields():
    from yuvin.kernel.connector_definition_v2 import load_connector_definition

    unknown = _valid_definition()
    unknown["connector"]["surprise"] = True
    with pytest.raises(ValueError, match="unknown_fields"):
        load_connector_definition(unknown)

    secret = _valid_definition()
    secret["auth"]["schemes"][0]["client_secret"] = "not-allowed-inline"
    with pytest.raises(ValueError, match="unknown_fields|inline_secret"):
        load_connector_definition(secret)

    authority = _valid_definition()
    authority["actions"][0]["parameter_schema"]["properties"]["authorization_receipt"] = {
        "type": "string"
    }
    authority["actions"][0]["parameter_schema"]["required"].append("authorization_receipt")
    authority["actions"][0]["allowed_agent_supplied_fields"].append("authorization_receipt")
    with pytest.raises(ValueError, match="forbidden_authority_field"):
        load_connector_definition(authority)


def test_connector_definition_v2_binds_declared_hash_identities_to_definition():
    from yuvin.kernel.connector_definition_v2 import load_connector_definition

    wrong_connector = _valid_definition()
    wrong_connector["connector"]["implementation_identity"]["connector"] = "other"
    with pytest.raises(ValueError, match="implementation_identity"):
        load_connector_definition(wrong_connector)

    wrong_actions = _valid_definition()
    wrong_actions["connector"]["spec_identity"]["actions"] = ["other.action"]
    with pytest.raises(ValueError, match="spec_identity"):
        load_connector_definition(wrong_actions)


@pytest.mark.parametrize(
    ("mutator", "reason"),
    [
        (lambda action: action.pop("readback"), "readback_required"),
        (lambda action: action.pop("provider_idempotency"), "idempotency_required"),
        (lambda action: action.pop("compensation"), "compensation_required"),
        (lambda action: action["effect_identity"].update({"fields": []}), "effect_identity_required"),
    ],
)
def test_connector_definition_v2_effects_require_readback_idempotency_compensation_and_identity(mutator, reason):
    from yuvin.kernel.connector_definition_v2 import load_connector_definition

    payload = _valid_definition()
    mutator(payload["actions"][0])
    with pytest.raises(ValueError, match=reason):
        load_connector_definition(payload)


@pytest.mark.parametrize(
    "host",
    [
        "*",
        "*.example.com",
        "http://api.example.com",
        "{tenant}.example.com",
        "127.0.0.1",
        "169.254.169.254",
        "10.1.2.3",
    ],
)
def test_connector_definition_v2_rejects_unbounded_or_private_egress(host: str):
    from yuvin.kernel.connector_definition_v2 import load_connector_definition

    payload = _valid_definition()
    payload["connection"]["egress_hosts"] = [host]
    with pytest.raises(ValueError, match="egress_host"):
        load_connector_definition(payload)


def test_reference_definitions_compile_and_preserve_selected_action_semantics():
    from yuvin.kernel.connector_contract_registry import (
        production_connector_contract_registry,
    )
    from yuvin.kernel.connector_definition_v2 import (
        compile_connector_definition,
        load_connector_definition,
        semantic_diff_snapshots,
    )

    current = production_connector_contract_registry()
    for connector_id, filename, action_type in (
        ("github", "github/definitions/github.connector.v2.yaml", "create_issue"),
        ("github", "github/definitions/github.connector.v2.yaml", "close_issue"),
        ("stripe", "stripe/definitions/stripe.connector.v2.yaml", "issue_refund"),
    ):
        compiled = compile_connector_definition(
            load_connector_definition(DEFINITIONS / filename),
            tenant_id="shadow",
            environment_id="sandbox",
            effective_from="2026-07-26T00:00:00Z",
            expires_at="2027-07-26T00:00:00Z",
        )
        expected = current.resolve(connector_id, action_type)
        actual = compiled.action_contract_map[action_type]
        diff = semantic_diff_snapshots(expected, actual)

        assert diff.compatible is True, diff.to_dict()
        assert diff.critical_difference_count == 0
        assert actual.connector_spec_hash == expected.connector_spec_hash
        assert actual.connector_implementation_hash == expected.connector_implementation_hash


def test_public_yuvin_connector_facade_exports_v2_without_booting_runtime():
    import sys

    sys.modules.pop("yuvin.connectors", None)
    sys.modules.pop("core.runtime.daemon", None)

    import yuvin.connectors as connectors

    assert connectors.ConnectorDefinitionV2.__name__ == "ConnectorDefinitionV2"
    assert connectors.ConnectionBindingV1.__name__ == "ConnectionBindingV1"
    assert connectors.LocalConnectorWorker.__name__ == "LocalConnectorWorker"
    assert connectors.OAuthPkceCoordinator.__name__ == "OAuthPkceCoordinator"
    assert connectors.GitHubInstallationTokenMinter.__name__ == (
        "GitHubInstallationTokenMinter"
    )
    for effect_adapter in (
        "GitHubIssueAdapterV2",
        "StripeRefundAdapterV2",
        "GitHubRepositoryAdapterV2",
        "StripePaymentsAdapterV2",
        "StripePlatformAdapterV3",
    ):
        assert not hasattr(connectors, effect_adapter)
    assert callable(connectors.load_connector_definition)
    assert callable(connectors.compile_connector_definition)
    assert "core.runtime.daemon" not in sys.modules


def test_connector_definition_and_compiled_json_schemas_validate_reference():
    import jsonschema

    from yuvin.kernel.connector_definition_v2 import (
        compile_connector_definition,
    )

    schema_root = (
        ROOT / "yuvin" / "connectors" / "schemas"
    )
    definition_schema = json.loads(
        (schema_root / "connector_definition_v2.schema.json").read_text(
            encoding="utf-8"
        )
    )
    compiled_schema = json.loads(
        (schema_root / "connector_compiled_v2.schema.json").read_text(
            encoding="utf-8"
        )
    )
    jsonschema.Draft202012Validator.check_schema(definition_schema)
    jsonschema.Draft202012Validator.check_schema(compiled_schema)
    jsonschema.validate(_valid_definition(), definition_schema)
    compiled = compile_connector_definition(
        _valid_definition(),
        tenant_id="tenant-a",
        environment_id="sandbox",
        effective_from="2026-07-26T00:00:00Z",
        expires_at="2027-07-26T00:00:00Z",
    )
    jsonschema.validate(compiled.definition.to_dict(), definition_schema)
    jsonschema.validate(compiled.to_dict(), compiled_schema)
