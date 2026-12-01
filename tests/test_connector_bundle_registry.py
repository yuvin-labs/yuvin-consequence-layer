from __future__ import annotations

import pytest


def _github_bundle(*, tenant_id: str = "tenant-a", environment_id: str = "sandbox"):
    from yuvin.kernel.connector_bundle_registry import connector_bundles_from_snapshot_registry
    from yuvin.kernel.connector_contract_registry import production_connector_contract_registry

    source = production_connector_contract_registry()
    bundles = connector_bundles_from_snapshot_registry(
        source,
        tenant_id=tenant_id,
        environment_id=environment_id,
        qualification_tier="development",
    )
    bundle = next(item for item in bundles if item.connector_id == "github")
    legacy = tuple(item for item in source.snapshots() if item.connector_id == "github")
    return bundle, legacy


def test_connector_bundle_registry_activates_exact_legacy_snapshot_and_resolves_contract(tmp_path):
    from yuvin.kernel.connector_bundle_registry import SQLiteConnectorBundleRegistry

    registry = SQLiteConnectorBundleRegistry(tmp_path / "connectors.sqlite3")
    bundle, legacy = _github_bundle()

    receipt = registry.activate(
        bundle,
        activation_principal_id="operator:one",
        legacy_authority_snapshots=legacy,
    )
    active = registry.get_active(tenant_id="tenant-a", environment_id="sandbox", connector_id="github")
    contract = registry.resolve_contract(
        tenant_id="tenant-a",
        environment_id="sandbox",
        connector_id="github",
        action_type="create_issue",
    )

    assert receipt.activation_id.startswith("sha256:")
    assert receipt.migration_source_hash.startswith("sha256:")
    assert active.content_hash == bundle.content_hash
    expected = next(
        item for item in legacy if item.action_type == "create_issue"
    )
    assert contract.contract_hash == expected.contract_hash
    assert registry.list_active(tenant_id="tenant-b", environment_id="sandbox") == ()


def test_connector_bundle_registry_rejects_duplicate_ambiguous_and_disagreeing_authorities(tmp_path):
    from yuvin.kernel.connector_bundle_registry import ConnectorBundleV1, SQLiteConnectorBundleRegistry

    registry = SQLiteConnectorBundleRegistry(tmp_path / "connectors.sqlite3")
    bundle, legacy = _github_bundle()
    registry.activate(bundle, activation_principal_id="operator:one", legacy_authority_snapshots=legacy)

    with pytest.raises(ValueError, match="duplicate_active_bundle"):
        registry.activate(bundle, activation_principal_id="operator:one", legacy_authority_snapshots=legacy)

    drifted_payload = bundle.to_dict()
    drifted_payload["network_policy_ref"] = "github.network_policy.changed"
    drifted_payload.pop("content_hash", None)
    drifted_payload.pop("activation_receipt", None)
    drifted = ConnectorBundleV1.from_mapping(drifted_payload)
    with pytest.raises(ValueError, match="active_contract_ambiguous"):
        registry.activate(drifted, activation_principal_id="operator:one", legacy_authority_snapshots=legacy)

    forged_contract = legacy[0].with_updates(readback_required=not legacy[0].readback_required, contract_hash="")
    forged_payload = bundle.to_dict()
    forged_payload["action_contracts"] = [forged_contract.to_dict()]
    forged_payload.pop("content_hash", None)
    forged_payload.pop("activation_receipt", None)
    forged = ConnectorBundleV1.from_mapping(forged_payload)
    with pytest.raises(ValueError, match="legacy_authority_disagreement"):
        registry.activate(
            forged,
            activation_principal_id="operator:one",
            legacy_authority_snapshots=legacy,
            replace_active=True,
        )


def test_connector_bundle_registry_rejects_expired_or_overbroad_claims(tmp_path):
    from yuvin.kernel.connector_bundle_registry import ConnectorBundleV1, SQLiteConnectorBundleRegistry

    registry = SQLiteConnectorBundleRegistry(tmp_path / "connectors.sqlite3")
    bundle, legacy = _github_bundle()
    payload = bundle.to_dict()
    payload["qualification_tier"] = "universal_production"
    payload.pop("content_hash", None)
    payload.pop("activation_receipt", None)
    with pytest.raises(ValueError, match="unknown_qualification_tier"):
        ConnectorBundleV1.from_mapping(payload)

    expired_payload = bundle.to_dict()
    expired_payload["effective_from"] = "2026-01-01T00:00:00Z"
    expired_payload["expires_at"] = "2026-07-24T00:00:00Z"
    expired_payload.pop("content_hash", None)
    expired_payload.pop("activation_receipt", None)
    expired = ConnectorBundleV1.from_mapping(expired_payload)
    with pytest.raises(ValueError, match="expired"):
        registry.activate(expired, activation_principal_id="operator:one", legacy_authority_snapshots=legacy)
