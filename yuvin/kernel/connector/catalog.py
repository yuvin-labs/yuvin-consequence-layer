"""Secret-free product projections for built-in connector packages."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable

from yuvin.kernel.action_proposal_intake_contracts import (
    sha256_payload,
)
from yuvin.kernel.connector_contract_registry import (
    production_connector_contract_registry,
)
from yuvin.kernel.connector_consequence_profiles import (
    QUALIFICATION_MATRIX_DIMENSIONS,
)


PACKAGE_ROOT = Path(__file__).resolve().parents[2] / "connectors"
BUILT_IN_CONNECTOR_IDS = ("github", "stripe")
PRODUCTION_BUILT_IN_CONNECTOR_IDS = ("github", "stripe")


def _manifest_path(connector_id: str) -> Path:
    normalized = str(connector_id or "").strip().lower()
    if normalized not in BUILT_IN_CONNECTOR_IDS:
        raise KeyError(normalized)
    return PACKAGE_ROOT / normalized / "connector.package.v1.json"


def _load_manifest(connector_id: str) -> dict[str, Any]:
    path = _manifest_path(connector_id)
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("connector_package.manifest_invalid")
    if payload.get("schema_version") != "yuvin.connector_package.v1":
        raise ValueError("connector_package.schema_version_invalid")
    if payload.get("connector_id") != connector_id:
        raise ValueError("connector_package.identity_mismatch")
    groups = dict(payload.get("action_groups") or {})
    grouped = [
        str(action_id)
        for values in groups.values()
        for action_id in list(values or [])
    ]
    if len(grouped) != len(set(grouped)):
        raise ValueError("connector_package.action_group_duplicate")
    payload["manifest_hash"] = sha256_payload(
        {
            key: value
            for key, value in payload.items()
            if key != "manifest_hash"
        }
    )
    return payload


def _snapshots(connector_id: str) -> tuple[Any, ...]:
    registry = production_connector_contract_registry()
    return tuple(
        snapshot
        for snapshot in registry.snapshots()
        if snapshot.connector_id == connector_id
    )


def _group_index(groups: dict[str, Any]) -> dict[str, str]:
    return {
        str(action_id): str(group_id)
        for group_id, action_ids in groups.items()
        for action_id in list(action_ids or [])
    }


def built_in_connector_descriptor(
    connector_id: str,
    *,
    active_bundle: dict[str, Any] | None = None,
    catalog_scope: str = "production",
) -> dict[str, Any]:
    normalized = str(connector_id or "").strip().lower()
    normalized_scope = str(catalog_scope or "").strip().lower()
    if normalized_scope != "production":
        raise ValueError("connector_catalog.scope_invalid")
    if (
        normalized_scope == "production"
        and normalized not in PRODUCTION_BUILT_IN_CONNECTOR_IDS
    ):
        raise KeyError(normalized)
    manifest = _load_manifest(normalized)
    snapshots = _snapshots(normalized)
    snapshot_ids = {snapshot.action_type for snapshot in snapshots}
    groups = {
        str(group_id): [
            str(action_id)
            for action_id in list(action_ids or [])
            if str(action_id) in snapshot_ids
        ]
        for group_id, action_ids in dict(
            manifest.get("action_groups") or {}
        ).items()
    }
    groups = {key: value for key, value in groups.items() if value}
    group_by_action = _group_index(groups)
    grouped_ids = set(group_by_action)
    if snapshot_ids != grouped_ids:
        raise ValueError(
            "connector_package.action_catalog_drift:"
            + normalized
        )
    external_campaign = {
        str(value)
        for value in manifest.get(
            "external_campaign_action_ids",
            manifest.get("externally_qualified_action_ids", []),
        )
    } & snapshot_ids
    fully_qualified = {
        str(value)
        for value in manifest.get("full_matrix_qualified_action_ids", [])
    } & snapshot_ids
    matrix_by_action = {
        str(action_type): tuple(str(item) for item in values or ())
        for action_type, values in dict(
            manifest.get("matrix_passed_dimensions_by_action") or {}
        ).items()
        if str(action_type) in snapshot_ids
    }
    required_dimensions = tuple(QUALIFICATION_MATRIX_DIMENSIONS)
    required_dimension_set = set(required_dimensions)
    for action_type, dimensions in matrix_by_action.items():
        if action_type not in snapshot_ids:
            raise ValueError(
                "connector_package.matrix_action_unknown:" + action_type
            )
        if len(dimensions) != len(set(dimensions)):
            raise ValueError(
                "connector_package.matrix_dimension_duplicate:" + action_type
            )
        if not set(dimensions).issubset(required_dimension_set):
            raise ValueError(
                "connector_package.matrix_dimension_unknown:" + action_type
            )
    computed_full = {
        action_type
        for action_type, dimensions in matrix_by_action.items()
        if set(dimensions) == required_dimension_set
    }
    if fully_qualified != computed_full:
        raise ValueError("connector_package.full_matrix_claim_mismatch")
    actions = [
        {
            "action_type": snapshot.action_type,
            "group_id": group_by_action[snapshot.action_type],
            "risk_tier": snapshot.risk_tier,
            "approval_required": snapshot.approval_required,
            "effect_bearing": snapshot.effect_bearing,
            "readback_required": snapshot.readback_required,
            "qualification_status": (
                "full_matrix_qualified"
                if snapshot.action_type in fully_qualified
                else "external_campaign_observed"
                if snapshot.action_type in external_campaign
                else "implementation_verified"
            ),
            "external_campaign_observed": (
                snapshot.action_type in external_campaign
            ),
            "required_matrix_dimensions": list(required_dimensions),
            "matrix_passed_dimensions": list(
                matrix_by_action.get(snapshot.action_type, ())
            ),
            "matrix_passed_dimension_count": len(
                matrix_by_action.get(snapshot.action_type, ())
            ),
            "full_matrix_qualified": snapshot.action_type in fully_qualified,
            "runtime_authority_status": (
                "eligible"
                if snapshot.action_type in fully_qualified
                else "blocked"
            ),
            "connector_release_id": snapshot.connector_release_id,
            "evidence_requirement_ids": list(
                snapshot.evidence_requirements
            ),
            "contract_hash": snapshot.contract_hash,
        }
        for snapshot in sorted(
            snapshots, key=lambda item: item.action_type
        )
    ]
    implementation_count = len(actions)
    qualified_count = len(
        [
            action
            for action in actions
            if action["qualification_status"]
            == "full_matrix_qualified"
        ]
    )
    external_campaign_count = len(
        [action for action in actions if action["external_campaign_observed"]]
    )
    qualification = dict(manifest.get("qualification") or {})
    functional_count = (
        external_campaign_count
        if normalized_scope == "production"
        else int(
            qualification.get(
                "external_sandbox_functional_action_count",
                external_campaign_count,
            )
            or 0
        )
    )
    if (
        functional_count < external_campaign_count
        or functional_count > implementation_count
    ):
        raise ValueError(
            "connector_package.functional_qualification_count_invalid:"
            + normalized
        )
    blocked = list(
        manifest.get("external_blockers") or []
    )
    status = (
        "qualified"
        if qualified_count == implementation_count and not blocked
        else "partially_qualified"
    )
    result = {
        "schema_version": "yuvin.console.connector_detail.v1",
        "connector_id": normalized,
        "catalog_scope": normalized_scope,
        "display_name": str(manifest.get("display_name") or normalized),
        "provider": str(manifest.get("provider") or ""),
        "category": str(manifest.get("category") or ""),
        "summary": str(manifest.get("summary") or ""),
        "mode": str(manifest.get("mode") or ""),
        "status": status,
        "risk_tier": str(manifest.get("risk_tier") or "high"),
        "action_count": implementation_count,
        "externally_qualified_action_count": qualified_count,
        "external_campaign_action_count": external_campaign_count,
        "full_matrix_qualified_action_count": qualified_count,
        "required_matrix_dimension_count": len(required_dimensions),
        "external_sandbox_functional_action_count": functional_count,
        "implementation_verified_action_count": (
            implementation_count - qualified_count
        ),
        "action_groups": [
            {
                "group_id": group_id,
                "label": str(
                    dict(
                        manifest.get("action_group_labels") or {}
                    ).get(group_id)
                    or group_id.replace("_", " ").title()
                ),
                "action_count": len(list(action_ids or [])),
            }
            for group_id, action_ids in groups.items()
        ],
        "actions": actions,
        "qualification": qualification,
        "external_blockers": blocked,
        "connection": {
            "credential_authority": "server_managed_secret_reference",
            "credential_value_exposed": False,
            "active_bundle": active_bundle is not None,
            "active_bundle_release_hash": str(
                (active_bundle or {}).get("release_hash")
                or (active_bundle or {}).get("content_hash")
                or (active_bundle or {}).get("bundle_hash")
                or ""
            ),
            "environment_id": str(
                (active_bundle or {}).get("environment_id") or ""
            ),
        },
        "webhook": dict(manifest.get("webhook") or {}),
        "documentation": list(manifest.get("documentation") or []),
        "console_capabilities": list(
            manifest.get("console_capabilities") or []
        ),
        "manifest_hash": manifest["manifest_hash"],
        "secret_values": "<never emitted>",
    }
    result["descriptor_hash"] = sha256_payload(result)
    return result


def built_in_connector_summaries(
    *,
    active_bundles: Iterable[dict[str, Any]] = (),
    catalog_scope: str = "production",
) -> list[dict[str, Any]]:
    active = {
        str(bundle.get("connector_id") or ""): dict(bundle)
        for bundle in active_bundles
    }
    summaries = []
    normalized_scope = str(catalog_scope or "").strip().lower()
    if normalized_scope != "production":
        raise ValueError("connector_catalog.scope_invalid")
    connector_ids = PRODUCTION_BUILT_IN_CONNECTOR_IDS
    for connector_id in connector_ids:
        detail = built_in_connector_descriptor(
            connector_id,
            active_bundle=active.get(connector_id),
            catalog_scope=normalized_scope,
        )
        summaries.append(
            {
                key: detail[key]
                for key in (
                    "connector_id",
                    "display_name",
                    "provider",
                    "category",
                    "summary",
                    "mode",
                    "status",
                    "risk_tier",
                    "action_count",
                    "externally_qualified_action_count",
                    "external_campaign_action_count",
                    "full_matrix_qualified_action_count",
                    "required_matrix_dimension_count",
                    "external_sandbox_functional_action_count",
                    "implementation_verified_action_count",
                    "action_groups",
                    "external_blockers",
                    "connection",
                    "webhook",
                    "descriptor_hash",
                )
            }
        )
    return summaries


__all__ = [
    "BUILT_IN_CONNECTOR_IDS",
    "PRODUCTION_BUILT_IN_CONNECTOR_IDS",
    "built_in_connector_descriptor",
    "built_in_connector_summaries",
]
