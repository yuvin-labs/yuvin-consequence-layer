"""Consequence Layer API v2 product planes and descriptor-bound command envelopes.

The routes in this module are the product boundary for the `/console` product
shell. They project workflow packs, guardrails, approval routes, integrations,
safety cases, action cases, and operational posture without becoming a second
canonical action writer. Enabled commands require server-issued descriptors and
delegate to their owning service.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Mapping

from fastapi import APIRouter, Body, Header, HTTPException, Request

from yuvin.kernel.action_case_projection import (
    project_action_case_v1,
    project_intervention_case_v1,
    reason_code_catalog_v1,
)
from yuvin.kernel.connector.catalog import (
    built_in_connector_descriptor,
    built_in_connector_summaries,
)
from yuvin.kernel.productization_contracts import (
    ProductizationContractError,
    catalog_index,
    default_productization_catalog,
    productization_readiness_summary,
)
from yuvin.kernel.governed_configuration_mutations import (
    TenantGovernanceConstitutionV1,
)
from yuvin.kernel.product_control_plane import (
    ProductControlPlaneError,
)
from yuvin.operator.action_service import action_http_error, get_action_services, trusted_principal_from_request
from yuvin.operator.product_control_command_descriptors import (
    ProductControlCommandDescriptorError,
    ProductControlCommandDescriptorIssuer,
    execute_product_control_command,
    product_control_command_fingerprint,
    product_control_descriptor_http_error,
)
from yuvin.operator.services import operator_services_from_request


router = APIRouter()


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _envelope(name: str, data: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": f"yuvin.api.v2.{name}.v1",
        "generated_at": _now_iso(),
        "data": data,
    }


def _catalog() -> dict[str, Any]:
    return catalog_index(default_productization_catalog())


def _settings_snapshot(request: Request) -> dict[str, Any]:
    settings = getattr(request.app.state, "yuvin_settings", None)
    return {
        "profile_id": str(getattr(settings, "profile_id", "")),
        "surface_mode": str(getattr(settings, "surface_mode", "")),
        "reader_mode": str(getattr(settings, "reader_mode", "")),
        "dev_api_docs_enabled": bool(getattr(settings, "dev_api_docs_enabled", False)),
    }


def _configured_environment(request: Request, environment: str = "") -> str:
    selected = str(environment or "").strip().lower()
    if selected:
        return selected
    settings = getattr(request.app.state, "yuvin_settings", None)
    return str(
        getattr(settings, "qualification_environment_id", "")
        or "development"
    ).strip().lower()


def _container_ownership(request: Request) -> dict[str, Any]:
    return dict(getattr(request.app.state, "yuvin_container_ownership", {}) or {})


def _product_control_dependencies(request: Request) -> Any | None:
    control_plane = _product_control_plane(request)
    try:
        return control_plane.operator_dependencies if control_plane is not None else None
    except (AttributeError, RuntimeError):
        return None


def _productization_service(request: Request) -> Any | None:
    dependencies = _product_control_dependencies(request)
    return getattr(dependencies, "productization_service", None)


def _connector_bundle_registry(request: Request) -> Any | None:
    dependencies = _product_control_dependencies(request)
    return getattr(dependencies, "connector_bundle_registry", None)


def _connector_action_qualification_registry(request: Request) -> Any | None:
    dependencies = _product_control_dependencies(request)
    return getattr(dependencies, "connector_action_qualification_registry", None)


def _action_pack_qualification_runner(request: Request) -> Any | None:
    dependencies = _product_control_dependencies(request)
    return getattr(dependencies, "action_pack_qualification_runner", None)


def _product_control_plane(request: Request) -> Any | None:
    return operator_services_from_request(request).product_control_plane


def _governed_configuration_mutation_service(request: Request) -> Any | None:
    dependencies = _product_control_dependencies(request)
    return getattr(dependencies, "governed_configuration_mutation_service", None)


def _product_trust_service(request: Request) -> Any | None:
    dependencies = _product_control_dependencies(request)
    return getattr(dependencies, "product_trust_service", None)


def _tenant_governance_constitution_store(request: Request) -> Any | None:
    dependencies = _product_control_dependencies(request)
    return getattr(dependencies, "tenant_governance_constitution_store", None)


def _product_control_command_issuer(request: Request) -> ProductControlCommandDescriptorIssuer:
    dependencies = _product_control_dependencies(request)
    issuer = getattr(dependencies, "command_descriptor_issuer", None)
    if issuer is None:
        raise ProductControlCommandDescriptorError(
            "product_control_descriptor_issuer_unavailable",
            "Product-control descriptor authority is not configured.",
            status_code=503,
        )
    return issuer


def _environment_from_candidate(candidate: dict[str, Any]) -> str:
    return str(candidate.get("environment") or candidate.get("environment_id") or "development")


def _connector_bundle_registry_from_request(request: Request) -> Any | None:
    return _connector_bundle_registry(request)


def _raise_product_control_descriptor_error(exc: ProductControlCommandDescriptorError) -> None:
    raise HTTPException(status_code=exc.status_code, detail=product_control_descriptor_http_error(exc))


def _reject_direct_product_control_authority_receipts(body: Mapping[str, Any]) -> None:
    forbidden = sorted(
        key
        for key in ("approval_receipt_hash", "step_up_receipt_hash")
        if str(body.get(key) or "").strip()
    )
    if forbidden:
        raise HTTPException(
            status_code=400,
            detail={
                "error": "direct_authority_receipt_forbidden",
                "plain_reason": (
                    "Configuration authority is collected and resolved by the "
                    "canonical meta-action; caller-supplied receipt references are not trusted."
                ),
                "forbidden_fields": forbidden,
                "executed": False,
            },
        )


@router.get("/api/v2/governance/constitution")
def api_v2_tenant_governance_constitution(
    request: Request,
    environment: str = "development",
) -> dict[str, Any]:
    actor = trusted_principal_from_request(request)
    store = _tenant_governance_constitution_store(request)
    if store is None:
        raise HTTPException(
            status_code=503,
            detail={
                "error": "tenant_governance_constitution_store_unavailable",
                "executed": False,
            },
        )
    try:
        constitution = store.require_active(
            actor.tenant_id,
            str(environment or "development"),
        )
    except ValueError as exc:
        if "missing" not in str(exc):
            raise
        return _envelope(
            "tenant_governance_constitution",
            {
                "tenant_id": actor.tenant_id,
                "environment": str(environment or "development"),
                "bootstrapped": False,
                "ordinary_policy_can_modify_constitution": False,
            },
        )
    return _envelope(
        "tenant_governance_constitution",
        {
            "tenant_id": constitution.tenant_id,
            "environment": constitution.environment,
            "constitution_id": constitution.constitution_id,
            "revision_id": constitution.revision_id,
            "content_hash": constitution.content_hash,
            "deployment_key_id": constitution.deployment_key_id,
            "required_roles": list(constitution.required_roles),
            "quorum": constitution.quorum,
            "self_approval_allowed": constitution.self_approval_allowed,
            "bootstrapped": True,
            "ordinary_policy_can_modify_constitution": False,
        },
    )


@router.post("/api/v2/governance/constitution/bootstrap", status_code=201)
def api_v2_tenant_governance_constitution_bootstrap(
    request: Request,
    payload: dict[str, Any] | None = Body(None),
) -> dict[str, Any]:
    actor = trusted_principal_from_request(request)
    if not actor.has_role("governance_admin"):
        raise HTTPException(
            status_code=403,
            detail={
                "error": "governance_constitution_bootstrap_role_required",
                "executed": False,
            },
        )
    store = _tenant_governance_constitution_store(request)
    if store is None:
        raise HTTPException(
            status_code=503,
            detail={
                "error": "tenant_governance_constitution_store_unavailable",
                "executed": False,
            },
        )
    body = dict(payload or {})
    constitution_payload = body.get("constitution")
    if not isinstance(constitution_payload, dict):
        raise HTTPException(
            status_code=400,
            detail={
                "error": "signed_constitution_required",
                "executed": False,
            },
        )
    try:
        constitution = TenantGovernanceConstitutionV1(**constitution_payload)
        if constitution.tenant_id != actor.tenant_id:
            raise ValueError("constitution_tenant_mismatch")
        stored = store.bootstrap(
            constitution,
            bootstrap_principal_id=actor.principal_id,
            bootstrap_proof_hash=str(body.get("bootstrap_proof_hash") or ""),
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=409,
            detail={
                "error": str(exc),
                "plain_reason": str(exc),
                "executed": False,
            },
        ) from exc
    return _envelope(
        "tenant_governance_constitution_bootstrap",
        {
            "tenant_id": stored.tenant_id,
            "environment": stored.environment,
            "constitution_id": stored.constitution_id,
            "revision_id": stored.revision_id,
            "content_hash": stored.content_hash,
            "bootstrapped": True,
            "canonical_meta_action_required_for_change": True,
        },
    )


def _empty_product_control_rows() -> dict[str, list[dict[str, Any]]]:
    return {
        "policies": [],
        "approval_routes": [],
        "identity_providers": [],
        "evidence_sources": [],
        "outcome_verifications": [],
        "worker_topologies": [],
        "workflow_qualifications": [],
    }


def _product_trust_projection(item: Any) -> dict[str, Any]:
    payload = dict(getattr(item, "payload", {}) or {})
    receipt = dict(getattr(item, "activation_receipt", {}) or {})
    return {
        "schema_version": "yuvin.product_trust.active_projection.v1",
        "tenant_id": str(getattr(item, "tenant_id", "")),
        "environment": str(getattr(item, "environment", "")),
        "workflow_id": str(getattr(item, "workflow_id", "")),
        "record_type": str(getattr(item, "contract_kind", "")),
        "record_id": str(getattr(item, "contract_id", "")),
        "revision_id": str(getattr(item, "revision_id", "")),
        "content_hash": str(getattr(item, "content_hash", "")),
        "payload": payload,
        "activation_receipt": receipt,
        "authority": "product_trust_registry",
        "canonical_action_state_mutated": bool(receipt.get("canonical_action_state_mutated", False)),
    }


def _identity_readiness_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    readiness = []
    for row in rows:
        payload = dict(row.get("payload") or {})
        mode = str(payload.get("mode") or "")
        reason_codes = []
        if mode != "oidc_jwks":
            reason_codes.append("production_identity_not_configured")
        if mode == "oidc_jwks":
            reason_codes.extend(
                [
                    "jwks_reachability_unproven",
                    "jwks_rotation_unproven",
                    "session_revocation_unproven",
                ]
            )
        readiness.append(
            {
                "schema_version": "yuvin.identity_provider_readiness.v1",
                "provider_id": str(payload.get("provider_id") or row.get("record_id") or ""),
                "provider_hash": str(row.get("content_hash") or ""),
                "ready": not reason_codes,
                "reason_codes": reason_codes,
                "forwarded_header_authority_allowed": bool(payload.get("forwarded_header_authority_allowed", False)),
                "secret_values": "<never emitted>",
            }
        )
    return readiness


def _product_control_rows(request: Request, *, environment: str) -> dict[str, list[dict[str, Any]]]:
    actor = trusted_principal_from_request(request, require=False)
    service = _product_control_plane(request)
    rows = _empty_product_control_rows() if service is None else service.active_by_type(
        tenant_id=actor.tenant_id,
        environment=environment,
    )
    trust = _product_trust_service(request)
    if trust is None:
        return rows
    key_map = {
        "policy": "policies",
        "approval_route": "approval_routes",
        "identity_provider": "identity_providers",
        "evidence_source": "evidence_sources",
        "outcome_verification": "outcome_verifications",
    }
    for item in trust.list_contracts(tenant_id=actor.tenant_id, environment=environment):
        key = key_map.get(str(getattr(item, "contract_kind", "")))
        if key is not None:
            projection = _product_trust_projection(item)
            rows[key] = [
                row
                for row in rows.get(key, [])
                if str(row.get("record_id") or "") != projection["record_id"]
            ]
            rows[key].append(projection)
    return rows


def _product_readiness(request: Request, *, environment: str) -> dict[str, Any]:
    actor = trusted_principal_from_request(request, require=False)
    service = _product_control_plane(request)
    trust = _product_trust_service(request)
    if service is None and trust is None:
        return {
            "schema_version": "yuvin.product_readiness.v1",
            "ready": False,
            "blocking_node_ids": ["product_control_plane_unavailable"],
            "nodes": [
                {
                    "node_id": "product_control_plane",
                    "status": "blocked",
                    "required": True,
                    "reason_codes": ["product_control_plane_unavailable"],
                    "remediation": "Configure the container-owned product control plane.",
                }
            ],
            "local_scope_only": True,
            "scope_readiness": [
                {
                    "scope_id": scope_id,
                    "ready": False,
                    "blocking_reason_codes": ["product_control_plane_unavailable"],
                }
                for scope_id in (
                    "LOCAL_EVALUATION_READY",
                    "NAMED_CONNECTOR_ACTION_READY",
                    "BOUNDED_PILOT_READY",
                    "TEAM_SINGLE_REGION_READY",
                    "ENTERPRISE_MULTI_INSTANCE_READY",
                )
            ],
            "enterprise_production_certified": False,
        }
    rows = _product_control_rows(request, environment=environment)
    ownership = _container_ownership(request)
    leases = []
    if service is not None:
        leases = service.store.list_worker_leases(tenant_id=actor.tenant_id, environment=environment)
    reconciliation_reports = _configuration_reconciliation_reports(
        request,
        tenant_id=actor.tenant_id,
        environment=environment,
    )
    required = {
        "identity": bool(rows["identity_providers"]),
        "policy": bool(rows["policies"]),
        "approval": bool(rows["approval_routes"]),
        "evidence": bool(rows["evidence_sources"]),
        "outcome_verification": bool(rows["outcome_verifications"]),
        "authority_closure": bool(ownership.get("rich_authority_enforced", False)),
        "closure_workers": bool(ownership.get("closure_workers_production_ready", False)),
        "configuration_registry": not any(
            bool(report.get("authorization_blocked"))
            for report in reconciliation_reports
        ),
        "workers": any(item.get("active") for item in leases),
    }
    nodes = [
        {
            "node_id": key,
            "status": "ready" if ready else "blocked",
            "required": True,
            "reason_codes": [] if ready else [f"{key}_not_ready"],
            "remediation": "" if ready else f"Activate or prove the {key.replace('_', ' ')} dependency.",
        }
        for key, ready in sorted(required.items())
    ]
    blocking = [node["node_id"] for node in nodes if node["status"] != "ready"]
    qualification_registry = _connector_action_qualification_registry(request)
    qualified_actions = ()
    if qualification_registry is not None:
        try:
            qualified_actions = qualification_registry.list_current(
                tenant_id=actor.tenant_id,
                environment_id=environment,
                minimum_tier="external_sandbox",
            )
        except (KeyError, ValueError):
            qualified_actions = ()
    qualified_connector_actions = [
        {
            "connector_id": str(record.profile.connector_id),
            "action_type": str(record.profile.action_type),
            "qualification_tier": str(record.qualification_tier),
            "qualification_hash": str(record.qualification_hash),
        }
        for record in qualified_actions
    ]
    full_matrix_action_count = len(qualified_connector_actions)
    runtime_binding_keys = {
        (
            str(row.get("tenant_id") or "").strip(),
            str(row.get("connector_id") or "").strip(),
            str(row.get("action_type") or "").strip(),
        )
        for row in list(ownership.get("canonical_action_runtime_bindings") or ())
        if isinstance(row, Mapping)
    }
    runnable_qualified_connector_actions = [
        row
        for row in qualified_connector_actions
        if (
            actor.tenant_id,
            str(row["connector_id"]),
            str(row["action_type"]),
        )
        in runtime_binding_keys
    ]
    runnable_qualified_action_count = len(runnable_qualified_connector_actions)
    action_pack_runtime_readiness = [
        {
            "tenant_id": str(row.get("tenant_id") or ""),
            "environment_id": str(row.get("environment_id") or ""),
            "connector_id": str(row.get("connector_id") or ""),
            "action_type": str(row.get("action_type") or ""),
            "ready": bool(row.get("ready")),
            "reason_codes": [
                str(reason)
                for reason in (row.get("reason_codes") or ())
                if str(reason).strip()
            ],
            "bundle_hash": str(row.get("bundle_hash") or ""),
            "connection_binding_hash": str(row.get("connection_binding_hash") or ""),
            "qualification_hash": str(row.get("qualification_hash") or ""),
            "implementation_build_hash": str(row.get("implementation_build_hash") or ""),
        }
        for row in list(ownership.get("action_pack_runtime_readiness") or ())
        if isinstance(row, Mapping)
    ]
    settings = getattr(request.app.state, "yuvin_settings", None)
    storage_backend = str(
        getattr(settings, "storage_backend", "")
        or getattr(settings, "action_store_backend", "")
        or "sqlite"
    ).lower()
    local_ready = not blocking
    named_action_ready = runnable_qualified_action_count > 0
    bounded_pilot_ready = local_ready and named_action_ready
    team_single_region_ready = (
        bounded_pilot_ready
        and storage_backend == "postgresql"
        and bool(ownership.get("fenced_dispatch_production_ready", False))
    )
    scope_readiness = [
        {
            "scope_id": "LOCAL_EVALUATION_READY",
            "ready": local_ready,
            "blocking_reason_codes": [] if local_ready else list(blocking),
        },
        {
            "scope_id": "NAMED_CONNECTOR_ACTION_READY",
            "ready": named_action_ready,
            "qualified_action_count": full_matrix_action_count,
            "runnable_qualified_action_count": runnable_qualified_action_count,
            "blocking_reason_codes": (
                []
                if named_action_ready
                else ["no_fully_qualified_active_runtime_binding"]
            ),
        },
        {
            "scope_id": "BOUNDED_PILOT_READY",
            "ready": bounded_pilot_ready,
            "blocking_reason_codes": (
                []
                if bounded_pilot_ready
                else ["local_or_named_connector_action_not_ready"]
            ),
        },
        {
            "scope_id": "TEAM_SINGLE_REGION_READY",
            "ready": team_single_region_ready,
            "blocking_reason_codes": (
                []
                if team_single_region_ready
                else ["postgresql_fenced_single_region_deployment_not_qualified"]
            ),
        },
        {
            "scope_id": "ENTERPRISE_MULTI_INSTANCE_READY",
            "ready": False,
            "blocking_reason_codes": [
                "deployment_specific_ha_review_missing",
                "independent_security_review_missing",
                "named_customer_pilot_missing",
            ],
        },
    ]
    return {
        "schema_version": "yuvin.product_readiness.v1",
        "tenant_id": actor.tenant_id,
        "environment": environment,
        "ready": not blocking,
        "blocking_node_ids": blocking,
        "nodes": nodes,
        "worker_leases": leases,
        "local_scope_only": True,
        "product_trust_registry_configured": trust is not None,
        "configuration_registry_reconciliation": reconciliation_reports,
        "authority_enforcement_mode": str(ownership.get("authority_enforcement_mode") or "unconfigured"),
        "role_only_authority_active": bool(ownership.get("role_only_authority_active", False)),
        "real_readback_closure_owner": bool(
            ownership.get("real_readback_closure_owner", False)
        ),
        "real_compensation_closure_owner": bool(
            ownership.get("real_compensation_closure_owner", False)
        ),
        "trusted_source_reader_count": int(
            ownership.get("trusted_source_reader_count", 0) or 0
        ),
        "dynamic_runtime_source_reader_count": int(
            ownership.get("dynamic_runtime_source_reader_count", 0) or 0
        ),
        "available_source_reader_count": int(
            ownership.get("available_source_reader_count", 0) or 0
        ),
        "compensation_program_count": int(
            ownership.get("compensation_program_count", 0) or 0
        ),
        "storage_backend": storage_backend,
        "full_matrix_qualified_action_count": full_matrix_action_count,
        "qualified_connector_actions": qualified_connector_actions,
        "runnable_qualified_action_count": runnable_qualified_action_count,
        "runnable_qualified_connector_actions": runnable_qualified_connector_actions,
        "canonical_action_runtime_binding_count": len(runtime_binding_keys),
        "action_pack_runtime_factory_count": int(
            ownership.get("action_pack_runtime_factory_count", 0) or 0
        ),
        "action_pack_runtime_ready_count": int(
            ownership.get("action_pack_runtime_ready_count", 0) or 0
        ),
        "action_pack_qualification_runner_configured": bool(
            ownership.get("action_pack_qualification_runner_owned", False)
        ),
        "action_pack_runtime_readiness": action_pack_runtime_readiness,
        "qualification_registry_configured": qualification_registry is not None,
        "scope_readiness": scope_readiness,
        "enterprise_production_certified": False,
    }


def _configuration_reconciliation_reports(
    request: Request,
    *,
    tenant_id: str,
    environment: str,
) -> list[dict[str, Any]]:
    governed = _governed_configuration_mutation_service(request)
    if governed is None:
        return [
            {
                "schema_version": "yuvin.product_trust_reconciliation.v1",
                "tenant_id": tenant_id,
                "environment": environment,
                "status": "coordinator_unavailable",
                "authorization_blocked": True,
            }
        ]
    keys: set[tuple[str, str, str]] = set()
    for row in governed.product_trust_registry.list_active(
        tenant_id=tenant_id,
        environment=environment,
    ):
        if row.contract_kind in {
            "policy",
            "approval_route",
            "identity_provider",
            "evidence_source",
            "outcome_verification",
        }:
            keys.add((row.workflow_id, row.contract_kind, row.contract_id))
    for row in governed.product_control_plane.store.list_active(
        tenant_id=tenant_id,
        environment=environment,
    ):
        if row.record_type not in {
            "policy",
            "approval_route",
            "identity_provider",
            "evidence_source",
            "outcome_verification",
        }:
            continue
        workflow_id = str(
            row.payload.get("workflow_id")
            or row.payload.get("provider_id")
            or f"legacy-unscoped:{row.record_id}"
        )
        keys.add((workflow_id, row.record_type, row.record_id))
    return [
        governed.configuration_registry.reconcile(
            tenant_id=tenant_id,
            environment=environment,
            workflow_id=workflow_id,
            record_type=record_type,
            record_id=record_id,
        ).to_dict()
        for workflow_id, record_type, record_id in sorted(keys)
    ]


@router.get("/api/v2/governance/registry-reconciliation")
def api_v2_governance_registry_reconciliation(
    request: Request,
    environment: str = "development",
) -> dict[str, Any]:
    actor = trusted_principal_from_request(request)
    reports = _configuration_reconciliation_reports(
        request,
        tenant_id=actor.tenant_id,
        environment=str(environment or "development"),
    )
    blockers = [
        report
        for report in reports
        if bool(report.get("authorization_blocked"))
    ]
    return _envelope(
        "governance_registry_reconciliation",
        {
            "tenant_id": actor.tenant_id,
            "environment": str(environment or "development"),
            "reports": reports,
            "report_count": len(reports),
            "blocking_report_count": len(blockers),
            "runtime_authorization_allowed": not blockers,
            "canonical_authority_registry": "product_trust_registry",
            "product_control_role": "read_only_projection",
        },
    )


def _list_action_cases(request: Request, *, limit: int = 500) -> tuple[list[dict[str, Any]], list[dict[str, Any]], str]:
    actor = trusted_principal_from_request(request, require=False)
    services = get_action_services(request)
    try:
        page = services.query.list_actions(tenant_id=actor.tenant_id, limit=limit)
    except Exception as exc:
        raise action_http_error(exc) from exc
    action_cases = [project_action_case_v1(view).to_dict() for view in page.actions]
    interventions = []
    for view in page.actions:
        intervention = project_intervention_case_v1(view)
        if intervention is not None:
            interventions.append(intervention.to_dict())
    return action_cases, interventions, page.next_cursor


def _active_workflow_pack_rows(request: Request, *, environment: str) -> list[dict[str, Any]]:
    service = _productization_service(request)
    if service is None:
        return []
    actor = trusted_principal_from_request(request, require=False)
    return [_active_workflow_pack_row(pack) for pack in service.list_workflow_packs(
        tenant_id=actor.tenant_id,
        environment=environment,
    )]


def _active_workflow_pack_row(pack: Any) -> dict[str, Any]:
    normalized = dict(getattr(pack, "normalized_pack", {}) or {})
    connector = dict(normalized.get("connector_bundle") or {})
    return {
        "schema_version": "yuvin.workflow_pack.active_projection.v1",
        "pack_id": str(getattr(pack, "workflow_id", "")),
        "workflow_id": str(getattr(pack, "workflow_id", "")),
        "revision_id": str(getattr(pack, "revision_id", "")),
        "title": str(getattr(pack, "display_name", "")),
        "display_name": str(getattr(pack, "display_name", "")),
        "domain": str(connector.get("connector_id") or "tenant_configured"),
        "qualification_tier": str(connector.get("qualification_tier") or "tenant_active"),
        "activation_status": "active",
        "activation_allowed": False,
        "mutation_allowed": False,
        "reason_codes": ["safety_case_runtime_dependencies_unmeasured"],
        "pack_hash": str(getattr(pack, "pack_hash", "")),
        "dependency_refs": list(getattr(pack, "dependency_refs", ()) or ()),
    }


def _active_connector_bundles(request: Request, *, environment: str) -> list[dict[str, Any]]:
    actor = trusted_principal_from_request(request, require=False)
    control_plane = _product_control_plane(request)
    if control_plane is not None:
        canonical = control_plane.store.list_active(
            tenant_id=actor.tenant_id,
            environment=environment,
            record_type="connector_bundle",
        )
        if canonical:
            return [dict(record.payload) for record in canonical]
    registry = _connector_bundle_registry(request)
    if registry is None:
        return []
    return [
        bundle.to_dict()
        for bundle in registry.list_active(
            tenant_id=actor.tenant_id,
            environment_id=environment,
        )
    ]


def _active_safety_case_rows(request: Request, *, environment: str) -> list[dict[str, Any]]:
    service = _productization_service(request)
    if service is None:
        return []
    actor = trusted_principal_from_request(request, require=False)
    rows = []
    for pack in service.list_workflow_packs(tenant_id=actor.tenant_id, environment=environment):
        graph = service.safety_case(
            tenant_id=actor.tenant_id,
            environment=environment,
            workflow_id=pack.workflow_id,
            dependency_statuses={},
        )
        rows.append(_active_safety_case_row(graph))
    return rows


def _active_safety_case_row(graph: Any) -> dict[str, Any]:
    payload = graph.to_dict()
    nodes = []
    for node in dict(payload.get("nodes") or {}).values():
        nodes.append(
            {
                "node_id": str(node.get("node_id") or ""),
                "title": str(node.get("node_id") or "").replace(":", " "),
                "node_type": str(node.get("category") or "dependency"),
                "status": str(node.get("status") or "missing"),
                "remediation": str(node.get("remediation") or ""),
                "reason_codes": [str(node.get("status") or "missing")],
            }
        )
    return {
        "schema_version": "yuvin.safety_case.active_projection.v1",
        "safety_case_id": f"{payload.get('workflow_id')}.active_safety_case",
        "workflow_pack_id": str(payload.get("workflow_id") or ""),
        "status": "ready" if payload.get("ready") else "blocked",
        "activation_allowed": False,
        "ready": bool(payload.get("ready")),
        "mutation_allowed": False,
        "blocking_node_ids": list(payload.get("blocking_node_ids") or ()),
        "nodes": nodes,
        "pack_hash": str(payload.get("pack_hash") or ""),
    }


def _productization_http_error(exc: Exception) -> None:
    if isinstance(exc, (ProductizationContractError, ProductControlPlaneError)):
        status = 404 if exc.code == "workflow_pack_not_found" else 400
        raise HTTPException(
            status_code=status,
            detail={"error": exc.code, "plain_reason": str(exc), "executed": False},
        ) from exc
    raise HTTPException(
        status_code=503,
        detail={
            "error": "productization_projection_failed",
            "plain_reason": f"{type(exc).__name__}: {exc}",
            "executed": False,
        },
    ) from exc


@router.post("/api/v2/product-control/{record_type}/commands/{command}/descriptor")
def api_v2_product_control_command_descriptor(
    request: Request,
    record_type: str,
    command: str,
    payload: dict[str, Any] | None = Body(None),
    idempotency_key: str = Header("", alias="Idempotency-Key"),
) -> dict[str, Any]:
    actor = trusted_principal_from_request(request)
    body = dict(payload or {})
    _reject_direct_product_control_authority_receipts(body)
    candidate = body.get("candidate") if isinstance(body.get("candidate"), dict) else body
    dependency_hashes = body.get("dependency_hashes") if isinstance(body.get("dependency_hashes"), dict) else {}
    issuer = _product_control_command_issuer(request)
    control_plane = _product_control_plane(request)
    try:
        context = issuer.command_context(
            record_type=record_type,
            command=command,
            candidate=dict(candidate),
            product_control_plane=control_plane,
            productization_service=_productization_service(request),
            connector_bundle_registry=_connector_bundle_registry_from_request(request),
            dependency_hashes=dependency_hashes,
        )
        descriptor = issuer.issue(actor=actor, context=context, idempotency_key=idempotency_key)
    except ProductControlCommandDescriptorError as exc:
        _raise_product_control_descriptor_error(exc)
    return _envelope(
        "product_control_command_descriptor",
        {
            "record_type": context.record_type,
            "record_id": context.record_id,
            "revision_id": context.revision_id,
            "command": context.command,
            "environment": context.environment,
            "candidate_hash": context.candidate_hash,
            "compiled_content_hash": context.compiled_content_hash,
            "idempotency_key": descriptor["idempotency_key"],
            "command_descriptor": descriptor,
            "descriptor_issuance_mutates_canonical_action_state": False,
            "writer": "product_control_command_descriptor_issuer",
            "command_status_path": f"/api/v2/product-control/commands/{descriptor['idempotency_key']}",
            "product_control_store_required_for_recovery": control_plane is not None,
        },
    )


@router.post("/api/v2/product-control/{record_type}/commands/{command}", status_code=202)
def api_v2_product_control_command(
    request: Request,
    record_type: str,
    command: str,
    payload: dict[str, Any] | None = Body(None),
    idempotency_key: str = Header("", alias="Idempotency-Key"),
) -> dict[str, Any]:
    if not idempotency_key:
        raise HTTPException(
            status_code=400,
            detail={
                "error": "idempotency_key_required",
                "plain_reason": "Set Idempotency-Key before sending an API v2 product-control command.",
                "executed": False,
            },
        )
    actor = trusted_principal_from_request(request)
    control_plane = _product_control_plane(request)
    if control_plane is None:
        raise HTTPException(
            status_code=503,
            detail={
                "error": "product_control_plane_unavailable",
                "plain_reason": "Product-control commands require the product control plane for durable command recovery.",
                "executed": False,
            },
        )
    body = dict(payload or {})
    _reject_direct_product_control_authority_receipts(body)
    descriptor = body.get("command_descriptor")
    candidate = body.get("candidate") if isinstance(body.get("candidate"), dict) else {}
    dependency_hashes = body.get("dependency_hashes") if isinstance(body.get("dependency_hashes"), dict) else {}
    issuer = _product_control_command_issuer(request)
    try:
        context = issuer.command_context(
            record_type=record_type,
            command=command,
            candidate=dict(candidate),
            product_control_plane=control_plane,
            productization_service=_productization_service(request),
            connector_bundle_registry=_connector_bundle_registry_from_request(request),
            dependency_hashes=dependency_hashes,
        )
        fingerprint = product_control_command_fingerprint(
            descriptor=descriptor if isinstance(descriptor, dict) else {},
            candidate=context.candidate,
            dependency_hashes=context.dependency_hashes,
        )
        governed_configuration = _governed_configuration_mutation_service(request)
        governed_existing = (
            governed_configuration.command_store.get(
                tenant_id=actor.tenant_id,
                environment=context.environment,
                command_id=idempotency_key,
            )
            if governed_configuration is not None
            else None
        )
        if governed_existing is not None and (
            governed_existing["command_fingerprint"] != fingerprint
            or command != "activate"
        ):
            raise ProductControlCommandDescriptorError(
                "product_control_command_id_conflict",
                "Conflicting product-control command id reuse.",
            )
        existing = control_plane.store.get_command_journal(
            tenant_id=actor.tenant_id,
            environment=context.environment,
            command_id=idempotency_key,
        )
        if existing is not None:
            if existing.fingerprint != fingerprint:
                raise ProductControlCommandDescriptorError(
                    "product_control_command_id_conflict",
                    "Conflicting product-control command id reuse.",
                )
            validated = issuer.validate(
                descriptor=descriptor,
                actor=actor,
                context=context,
                idempotency_key=idempotency_key,
                replay_entry_exists=True,
            )
            return _envelope(
                "product_control_command",
                {
                    "product_control_command_result": dict(existing.result, idempotent_replay=True),
                    "command_descriptor": validated,
                    "writer": existing.result.get("writer", "product_control_command_journal"),
                    "api_v2_created_second_writer": False,
                    "canonical_action_state_mutated": False,
                },
            )
        validated = issuer.validate(
            descriptor=descriptor,
            actor=actor,
            context=context,
            idempotency_key=idempotency_key,
            replay_entry_exists=False,
        )
        if command in {"activate", "rollback", "revoke", "pause", "resume", "release"}:
            if command != "activate":
                raise ProductControlCommandDescriptorError(
                    "governed_configuration_command_not_implemented",
                    "This configuration mutation requires a dedicated canonical meta-action contract.",
                )
            if governed_configuration is None:
                raise ProductControlCommandDescriptorError(
                    "governed_configuration_service_required",
                    "Configuration activation requires the canonical governed-configuration service.",
                    status_code=503,
                )
            mutation = governed_configuration.submit(
                record_type=context.record_type,
                candidate=context.candidate,
                actor=actor,
                command_id=idempotency_key,
                command_fingerprint=fingerprint,
            )
            if mutation.record.state.value in {
                "AUTHORIZED",
                "RESERVED",
                "READBACK_PENDING",
                "VERIFIED",
            }:
                mutation = governed_configuration.resume(
                    tenant_id=actor.tenant_id,
                    action_id=mutation.record.identity.action_id,
                )
            result = {
                "schema_version": "yuvin.governed_configuration_submission.v1",
                "status": (
                    "verified"
                    if mutation.record.state.value == "VERIFIED"
                    else "pending_approval"
                ),
                "meta_action_id": mutation.record.identity.action_id,
                "canonical_action_state": mutation.record.state.value,
                "canonical_action_state_version": mutation.record.state_version,
                "compiled_content_hash": mutation.compiled_content_hash,
                "active_content_hash": mutation.active_content_hash,
                "source_readback_verified": mutation.source_readback_verified,
                "connector_invocation_count": mutation.connector_invocation_count,
                "idempotent_replay": mutation.idempotent_replay,
                "writer": "governed_configuration_mutation_service",
                "canonical_action_state_mutated": True,
            }
            return _envelope(
                "product_control_command",
                {
                    "product_control_command_result": result,
                    "command_descriptor": validated,
                    "writer": "governed_configuration_mutation_service",
                    "api_v2_created_second_writer": False,
                    "canonical_action_state_mutated": True,
                },
            )
        result = execute_product_control_command(
            context=context,
            descriptor=validated,
            actor=actor,
            product_control_plane=control_plane,
            productization_service=_productization_service(request),
            connector_bundle_registry=_connector_bundle_registry_from_request(request),
        )
        journal = control_plane.store.record_command_journal(
            tenant_id=actor.tenant_id,
            environment=context.environment,
            command_id=idempotency_key,
            fingerprint=fingerprint,
            result=result,
        )
    except ProductControlCommandDescriptorError as exc:
        _raise_product_control_descriptor_error(exc)
    except (ProductControlPlaneError, ProductizationContractError) as exc:
        error = getattr(exc, "code", "product_control_command_failed")
        raise HTTPException(
            status_code=400,
            detail={"error": error, "plain_reason": str(exc), "executed": False},
        ) from exc
    return _envelope(
        "product_control_command",
        {
            "product_control_command_result": dict(journal.result, idempotent_replay=False),
            "command_descriptor": validated,
            "writer": result.get("writer", "product_control_plane"),
            "api_v2_created_second_writer": False,
            "canonical_action_state_mutated": False,
        },
    )


@router.get("/api/v2/product-control/commands/{command_id}")
def api_v2_product_control_command_status(
    request: Request,
    command_id: str,
    environment: str = "development",
) -> dict[str, Any]:
    actor = trusted_principal_from_request(request)
    control_plane = _product_control_plane(request)
    if control_plane is None:
        raise HTTPException(
            status_code=503,
            detail={
                "error": "product_control_plane_unavailable",
                "plain_reason": "Product-control command status requires the product control plane.",
                "executed": False,
            },
        )
    entry = control_plane.store.get_command_journal(
        tenant_id=actor.tenant_id,
        environment=str(environment or "development"),
        command_id=command_id,
    )
    governed = _governed_configuration_mutation_service(request)
    governed_entry = (
        governed.command_store.get(
            tenant_id=actor.tenant_id,
            environment=str(environment or "development"),
            command_id=command_id,
        )
        if governed is not None
        else None
    )
    if governed_entry is not None:
        record = governed.transition_service.get_action(
            actor.tenant_id,
            governed_entry["action_id"],
        )
        product_result = dict(entry.result) if entry is not None else {}
        return _envelope(
            "product_control_command_status",
            {
                "command": {
                    "tenant_id": actor.tenant_id,
                    "environment": str(environment or "development"),
                    "command_id": command_id,
                    "created_at": governed_entry["created_at"],
                    "fingerprint": governed_entry["command_fingerprint"],
                    "status": (
                        record.state.value.lower()
                        if record is not None
                        else "recovery_required"
                    ),
                    "meta_action_id": governed_entry["action_id"],
                    "canonical_action_state": (
                        record.state.value if record is not None else "UNKNOWN"
                    ),
                    "canonical_action_state_version": (
                        record.state_version if record is not None else 0
                    ),
                    "recovery_available": record is not None,
                    "registry_commit_observed": entry is not None,
                },
                "product_control_command_result": product_result,
                "writer": "governed_configuration_command_store",
                "canonical_action_state_mutated": True,
            },
        )
    if entry is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error": "product_control_command_not_found",
                "plain_reason": "No product-control command journal entry exists for this tenant, environment, and command ID.",
                "executed": False,
            },
        )
    result = dict(entry.result)
    return _envelope(
        "product_control_command_status",
        {
            "command": {
                "tenant_id": actor.tenant_id,
                "environment": str(environment or "development"),
                "command_id": command_id,
                "created_at": entry.created_at,
                "fingerprint": entry.fingerprint,
                "status": result.get("status", "unknown"),
                "recovery_available": True,
            },
            "product_control_command_result": result,
            "writer": result.get("writer", "product_control_plane"),
            "canonical_action_state_mutated": False,
        },
    )


@router.get("/api/v2/session")
def api_v2_session(request: Request) -> dict[str, Any]:
    actor = trusted_principal_from_request(request, require=False)
    ownership = _container_ownership(request)
    control_plane = _product_control_plane(request)
    return _envelope(
        "session",
        {
            "principal": actor.to_dict(),
            "settings": _settings_snapshot(request),
            "console": {
                "browser_path": "/console",
                "read_only": False,
                "command_boundary": "/api/v2/action-cases/{action_id}/commands/{command}",
                "product_control_command_boundary": "/api/v2/product-control/{record_type}/commands/{command}",
            },
            "service_ownership": {
                "effect_commit_ready": bool(ownership.get("effect_commit_ready", False)),
                "duplicate_action_service_graph_count": int(
                    ownership.get("duplicate_action_service_graph_count", 0) or 0
                ),
                "service_ownership_hash": str(ownership.get("service_ownership_hash") or ""),
            },
            "product_control_plane": {
                "configured": control_plane is not None,
                "readiness_endpoint": "/api/v2/readiness",
                "production_certification_endpoint": "/api/v2/release-qualification",
            },
        },
    )


@router.get("/api/v2/whoami")
def api_v2_whoami(request: Request) -> dict[str, Any]:
    actor = trusted_principal_from_request(request, require=True)
    ownership = _container_ownership(request)
    return _envelope(
        "whoami",
        {
            "principal": actor.to_dict(),
            "trusted_principal_provider": ownership.get("trusted_principal_provider", {}),
            "caller_supplied_identity_headers_trusted": False,
            "secret_values": "<never emitted>",
        },
    )


@router.get("/api/v2/home")
def api_v2_home(request: Request) -> dict[str, Any]:
    action_cases, interventions, _cursor = _list_action_cases(request, limit=500)
    readiness = productization_readiness_summary(default_productization_catalog())
    product_readiness = _product_readiness(request, environment="development")
    verified_count = sum(1 for item in action_cases if item.get("canonical", {}).get("state") == "VERIFIED")
    false_success_count = sum(
        1
        for item in action_cases
        if item.get("canonical", {}).get("state") != "VERIFIED"
        and bool(item.get("canonical", {}).get("state_successful"))
    )
    return _envelope(
        "home",
        {
            "posture": {
                "status": "ready" if readiness["status"] == "ready" else "needs_configuration",
                "plain_reason": readiness["plain_reason"],
                "kernel_success_rule": "Only canonical VERIFIED is displayed as successful.",
            },
            "metrics": {
                "action_case_count": len(action_cases),
                "verified_action_case_count": verified_count,
                "intervention_count": len(interventions),
                "false_success_projection_count": false_success_count,
                "activation_allowed_workflow_pack_count": readiness["activation_allowed_count"],
                "blocked_workflow_pack_count": readiness["blocked_pack_count"],
            },
            "readiness": readiness,
            "product_control_readiness": product_readiness,
            "primary_links": {
                "work_queue": "/api/v2/work-queue",
                "action_cases": "/api/v2/action-cases",
                "workflow_packs": "/api/v2/workflow-packs",
                "safety_cases": "/api/v2/safety-cases",
                "release_qualification": "/api/v2/release-qualification",
            },
        },
    )


@router.get("/api/v2/work-queue")
def api_v2_work_queue(request: Request, limit: int = 100) -> dict[str, Any]:
    actor = trusted_principal_from_request(request, require=False)
    _action_cases, interventions, next_cursor = _list_action_cases(request, limit=limit)
    priority_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    sorted_items = sorted(
        interventions,
        key=lambda item: (
            priority_order.get(str(item.get("priority") or ""), 99),
            str(item.get("action_id") or ""),
        ),
    )
    return _envelope(
        "work_queue",
        {
            "tenant_id": actor.tenant_id,
            "intervention_cases": sorted_items,
            "empty_state": {
                "empty": not bool(sorted_items),
                "title": f"No interventions for tenant {actor.tenant_id}",
                "plain_reason": (
                    "No canonical action interventions are visible to the trusted tenant "
                    f"{actor.tenant_id}. This does not assert that other tenants have no interventions."
                ),
            },
            "next_cursor": next_cursor,
            "safe_command_boundary": "/api/v1/actions/{action_id}/commands/{command}",
            "plain_reason": "The queue is derived from canonical action cases and never mutates state.",
            "reason_code_catalog": reason_code_catalog_v1(),
        },
    )


@router.get("/api/v2/workflow-packs")
def api_v2_workflow_packs(request: Request, environment: str = "development") -> dict[str, Any]:
    trusted_principal_from_request(request, require=False)
    catalog = _catalog()
    try:
        active_packs = _active_workflow_pack_rows(request, environment=str(environment or "development"))
    except Exception as exc:
        _productization_http_error(exc)
    return _envelope(
        "workflow_packs",
        {
            "workflow_packs": active_packs or catalog["workflow_packs"],
            "catalog_workflow_packs": catalog["workflow_packs"],
            "active_workflow_packs": active_packs,
            "durable_registry_configured": _productization_service(request) is not None,
            "environment": str(environment or "development"),
            "catalog_hash": catalog["catalog_hash"],
            "activation_allowed_count": catalog["activation_allowed_count"],
            "blocked_pack_count": catalog["blocked_pack_count"],
        },
    )


@router.get("/api/v2/workflow-packs/{workflow_id}")
def api_v2_workflow_pack_detail(request: Request, workflow_id: str, environment: str = "development") -> dict[str, Any]:
    actor = trusted_principal_from_request(request, require=False)
    selected_environment = str(environment or "development")
    service = _productization_service(request)
    active = None
    if service is not None:
        active = service.get_workflow_pack(
            tenant_id=actor.tenant_id,
            environment=selected_environment,
            workflow_id=workflow_id,
        )
    catalog = _catalog()
    catalog_item = next((item for item in catalog["workflow_packs"] if item.get("workflow_id") == workflow_id), None)
    if active is None and catalog_item is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error": "workflow_pack_not_found",
                "plain_reason": "No active or catalog workflow pack matched this identifier.",
                "executed": False,
            },
        )
    return _envelope(
        "workflow_pack",
        {
            "workflow_pack": catalog_item,
            "active_workflow_pack": active.to_dict() if active is not None else None,
            "environment": selected_environment,
            "catalog_hash": catalog["catalog_hash"],
        },
    )


@router.get("/api/v2/guardrails")
def api_v2_guardrails(request: Request) -> dict[str, Any]:
    trusted_principal_from_request(request, require=False)
    catalog = _catalog()
    active = _product_control_rows(request, environment="development")
    return _envelope(
        "guardrails",
        {
            "policies": catalog["policies"],
            "active_policies": active["policies"],
            "policy_engine": "deterministic_contract_projection",
            "llm_policy_authoring": "draft_only",
            "catalog_hash": catalog["catalog_hash"],
        },
    )


@router.get("/api/v2/approval-routes")
def api_v2_approval_routes(request: Request) -> dict[str, Any]:
    trusted_principal_from_request(request, require=False)
    catalog = _catalog()
    active = _product_control_rows(request, environment="development")
    return _envelope(
        "approval_routes",
        {
            "approval_routes": catalog["approval_routes"],
            "active_approval_routes": active["approval_routes"],
            "command_boundary": "/api/v1/actions/{action_id}/commands/{command}",
            "catalog_hash": catalog["catalog_hash"],
        },
    )


@router.get("/api/v2/integrations")
def api_v2_integrations(request: Request) -> dict[str, Any]:
    trusted_principal_from_request(request, require=False)
    catalog = _catalog()
    active = _product_control_rows(request, environment="development")
    active_bundles = _active_connector_bundles(request, environment="development")
    return _envelope(
        "integrations",
        {
            "connector_bundles": catalog["connector_bundles"],
            "built_in_connectors": built_in_connector_summaries(
                active_bundles=active_bundles
            ),
            "evidence_sources": catalog["evidence_sources"],
            "active_evidence_sources": active["evidence_sources"],
            "outcome_verifications": catalog["outcome_verifications"],
            "active_outcome_verifications": active["outcome_verifications"],
            "catalog_hash": catalog["catalog_hash"],
        },
    )


@router.get("/api/v2/connectors")
def api_v2_connectors(request: Request, environment: str = "development") -> dict[str, Any]:
    trusted_principal_from_request(request, require=False)
    catalog = _catalog()
    active_bundles = _active_connector_bundles(request, environment=str(environment or "development"))
    return _envelope(
        "connectors",
        {
            "built_in_connectors": built_in_connector_summaries(
                active_bundles=active_bundles
            ),
            "connector_bundles": catalog["connector_bundles"],
            "active_connector_bundles": active_bundles,
            "durable_authority_configured": _connector_bundle_registry(request) is not None,
            "environment": str(environment or "development"),
            "catalog_hash": catalog["catalog_hash"],
        },
    )


@router.post(
    "/api/v2/connectors/{connector_id}/actions/{action_type}/qualification-campaigns",
    status_code=202,
)
def api_v2_connector_action_qualification_campaign(
    request: Request,
    connector_id: str,
    action_type: str,
    payload: dict[str, Any] | None = Body(None),
) -> dict[str, Any]:
    actor = trusted_principal_from_request(request)
    body = dict(payload or {})
    environment = str(body.get("environment") or "").strip().lower()
    if environment not in {"sandbox", "test", "testing"}:
        raise HTTPException(
            status_code=400,
            detail={
                "error": "external_qualification_sandbox_required",
                "plain_reason": "Selected-action qualification campaigns may run only in sandbox/test environments.",
                "executed": False,
            },
        )
    if body.get("confirm_external_effects") is not True:
        raise HTTPException(
            status_code=400,
            detail={
                "error": "external_effect_confirmation_required",
                "plain_reason": "Qualification may create bounded sandbox provider effects and requires explicit confirmation.",
                "executed": False,
            },
        )
    max_effect_count = int(body.get("max_effect_count") or 0)
    if max_effect_count <= 0 or max_effect_count > 10:
        raise HTTPException(
            status_code=400,
            detail={
                "error": "external_qualification_effect_bound_invalid",
                "plain_reason": "Set max_effect_count between 1 and 10.",
                "executed": False,
            },
        )
    if not str(body.get("resource") or "").strip():
        raise HTTPException(
            status_code=400,
            detail={
                "error": "external_qualification_resource_required",
                "plain_reason": "A bounded sandbox resource is required.",
                "executed": False,
            },
        )
    if not str(body.get("campaign_id") or "").strip():
        raise HTTPException(
            status_code=400,
            detail={
                "error": "external_qualification_campaign_id_required",
                "plain_reason": "A unique qualification campaign ID is required.",
                "executed": False,
            },
        )
    runner = _action_pack_qualification_runner(request)
    if runner is None or not callable(getattr(runner, "qualify_from_api", None)):
        raise HTTPException(
            status_code=501,
            detail={
                "error": "selected_action_qualification_runner_unavailable",
                "plain_reason": "This deployment has not configured a selected-action qualification runner.",
                "executed": False,
            },
        )
    runner_payload = {
        **body,
        "connector_id": str(connector_id or "").strip(),
        "action_type": str(action_type or "").strip(),
        "environment": environment,
        "max_effect_count": max_effect_count,
    }
    try:
        result = runner.qualify_from_api(runner_payload, actor=actor)
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail={
                "error": "selected_action_qualification_rejected",
                "plain_reason": str(exc),
                "executed": False,
            },
        ) from exc
    result_payload = result.to_dict() if hasattr(result, "to_dict") else dict(result)
    return _envelope(
        "connector_action_qualification_campaign",
        {
            "connector_id": str(connector_id or "").strip(),
            "action_type": str(action_type or "").strip(),
            "environment": environment,
            "qualification_result": result_payload,
            "connector_invoked": bool(result_payload.get("connector_invoked", False)),
            "canonical_action_state_mutated": False,
            "qualification_registry_mutated": bool(
                result_payload.get("qualification_registry_mutated", False)
            ),
            "secret_values": "<never emitted>",
        },
    )


@router.get("/api/v2/connectors/{connector_id}")
def api_v2_connector_detail(request: Request, connector_id: str, environment: str = "development") -> dict[str, Any]:
    actor = trusted_principal_from_request(request, require=False)
    selected_environment = str(environment or "development")
    registry = _connector_bundle_registry(request)
    active = None
    if registry is not None:
        try:
            active = registry.get_active(
                tenant_id=actor.tenant_id,
                environment_id=selected_environment,
                connector_id=connector_id,
            )
        except KeyError:
            active = None
    catalog = _catalog()
    catalog_item = next((item for item in catalog["connector_bundles"] if item.get("connector_id") == connector_id), None)
    active_dict = active.to_dict() if active is not None else None
    try:
        built_in = built_in_connector_descriptor(
            connector_id,
            active_bundle=active_dict,
        )
    except KeyError:
        built_in = None
    if active is None and catalog_item is None and built_in is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error": "connector_bundle_not_found",
                "plain_reason": "No active or catalog connector bundle matched this identifier.",
                "executed": False,
            },
        )
    return _envelope(
        "connector",
        {
            "built_in_connector": built_in,
            "connector_bundle": catalog_item,
            "active_connector_bundle": active_dict,
            "environment": selected_environment,
            "catalog_hash": catalog["catalog_hash"],
        },
    )


@router.get("/api/v2/evidence-sources")
def api_v2_evidence_sources(request: Request) -> dict[str, Any]:
    trusted_principal_from_request(request, require=False)
    catalog = _catalog()
    active = _product_control_rows(request, environment="development")
    return _envelope(
        "evidence_sources",
        {
            "evidence_sources": catalog["evidence_sources"],
            "active_evidence_sources": active["evidence_sources"],
            "outcome_verifications": catalog["outcome_verifications"],
            "active_outcome_verifications": active["outcome_verifications"],
            "catalog_hash": catalog["catalog_hash"],
        },
    )


@router.get("/api/v2/outcome-verifications")
def api_v2_outcome_verifications(request: Request, environment: str = "development") -> dict[str, Any]:
    trusted_principal_from_request(request, require=False)
    active = _product_control_rows(request, environment=str(environment or "development"))
    return _envelope(
        "outcome_verifications",
        {
            "outcome_verifications": active["outcome_verifications"],
            "environment": str(environment or "development"),
            "source_readback_required": True,
            "partial_effects_can_be_verified": False,
        },
    )


@router.get("/api/v2/identity")
def api_v2_identity(request: Request, environment: str = "development") -> dict[str, Any]:
    actor = trusted_principal_from_request(request, require=False)
    active = _product_control_rows(request, environment=str(environment or "development"))
    ownership = _container_ownership(request)
    return _envelope(
        "identity",
        {
            "principal": actor.to_dict(),
            "identity_providers": active["identity_providers"],
            "identity_provider_readiness": _identity_readiness_rows(active["identity_providers"]),
            "trusted_principal_provider": ownership.get("trusted_principal_provider", {}),
            "production_mode_requires_configured_provider": True,
            "browser_header_authority_allowed": False,
            "environment": str(environment or "development"),
        },
    )


@router.get("/api/v2/workers")
def api_v2_workers(request: Request, environment: str = "development") -> dict[str, Any]:
    actor = trusted_principal_from_request(request, require=False)
    service = _product_control_plane(request)
    leases = []
    worker_topologies = []
    if service is not None:
        leases = service.store.list_worker_leases(
            tenant_id=actor.tenant_id,
            environment=str(environment or "development"),
        )
        worker_topologies = service.active_by_type(
            tenant_id=actor.tenant_id,
            environment=str(environment or "development"),
        ).get("worker_topologies", [])
    required = ["outbox", "readback", "obligation", "settlement", "compensation"]
    active = {item.get("worker_id") for item in leases if item.get("active")}
    postgres_contract_supported = any(
        bool(dict(item.get("payload") or {}).get("postgres_contract_supported"))
        for item in worker_topologies
    )
    postgres_driver_available = any(
        bool(dict(item.get("payload") or {}).get("postgres_driver_available"))
        for item in worker_topologies
    )
    postgresql_ha_certification_complete = any(
        bool(dict(item.get("payload") or {}).get("postgresql_ha_certification_complete"))
        for item in worker_topologies
    )
    return _envelope(
        "workers",
        {
            "worker_leases": leases,
            "worker_topologies": worker_topologies,
            "required_workers": required,
            "missing_workers": [worker for worker in required if worker not in active],
            "durable_lease_protocol": service is not None,
            "postgres_contract_supported": postgres_contract_supported,
            "postgres_driver_available": postgres_driver_available,
            "postgresql_ha_certification_complete": postgresql_ha_certification_complete,
            "postgres_topology_supported": postgres_contract_supported
            and postgres_driver_available
            and postgresql_ha_certification_complete,
            "local_sqlite_worker_protocol_supported": service is not None,
            "environment": str(environment or "development"),
        },
    )


@router.get("/api/v2/readiness")
def api_v2_readiness(request: Request, environment: str = "") -> dict[str, Any]:
    selected_environment = _configured_environment(request, environment)
    return _envelope(
        "readiness",
        {
            "readiness": _product_readiness(
                request,
                environment=selected_environment,
            ),
            "environment": selected_environment,
            "invalid_readiness_pauses_only_affected_scope": True,
        },
    )


@router.get("/api/v2/onboarding")
def api_v2_onboarding(request: Request, environment: str = "development") -> dict[str, Any]:
    readiness = _product_readiness(request, environment=str(environment or "development"))
    return _envelope(
        "onboarding",
        {
            "steps": [
                "select_workflow_pack",
                "configure_identity",
                "bind_connector_bundle",
                "bind_trusted_evidence_source",
                "activate_policy",
                "activate_approval_route",
                "run_source_verified_sandbox_action",
                "enable_shadow_activation",
            ],
            "readiness": readiness,
            "production_before_sandbox_allowed": False,
            "llm_draft_auto_activation_allowed": False,
            "environment": str(environment or "development"),
        },
    )


@router.get("/api/v2/sdk")
def api_v2_sdk(request: Request) -> dict[str, Any]:
    trusted_principal_from_request(request, require=False)
    service = _product_control_plane(request)
    conformance = service.sdk_conformance() if service is not None else {
        "schema_version": "yuvin.sdk_conformance.v1",
        "python_proposal_sdk": "available",
        "http_proposal_endpoint": "/api/v1/action-proposals",
        "writer_capability_exposed_to_agent": False,
        "external_samples_import_internal_kernel": False,
    }
    return _envelope("sdk", {"sdk_conformance": conformance})


@router.get("/api/v2/workflow-qualifications")
def api_v2_workflow_qualifications(request: Request, environment: str = "development") -> dict[str, Any]:
    trusted_principal_from_request(request, require=False)
    active = _product_control_rows(request, environment=str(environment or "development"))
    return _envelope(
        "workflow_qualifications",
        {
            "workflow_qualifications": active["workflow_qualifications"],
            "generic_cross_domain_certification_claim_allowed": False,
            "environment": str(environment or "development"),
        },
    )


@router.get("/api/v2/release-qualification")
def api_v2_release_qualification(request: Request, environment: str = "development") -> dict[str, Any]:
    actor = trusted_principal_from_request(request, require=False)
    service = _product_control_plane(request)
    if service is None:
        payload = {
            "schema_version": "yuvin.product_release_qualification.v1",
            "local_productization_complete": False,
            "production_certification_complete": False,
            "external_blockers": ["product_control_plane_unavailable"],
        }
    else:
        payload = service.release_qualification(
            tenant_id=actor.tenant_id,
            environment=str(environment or "development"),
        )
    return _envelope(
        "release_qualification",
        {
            "release_qualification": payload,
            "environment": str(environment or "development"),
        },
    )


@router.get("/api/v2/safety-cases")
def api_v2_safety_cases(request: Request, environment: str = "development") -> dict[str, Any]:
    trusted_principal_from_request(request, require=False)
    catalog = _catalog()
    try:
        active_cases = _active_safety_case_rows(request, environment=str(environment or "development"))
    except Exception as exc:
        _productization_http_error(exc)
    return _envelope(
        "safety_cases",
        {
            "safety_cases": active_cases or catalog["safety_cases"],
            "catalog_safety_cases": catalog["safety_cases"],
            "active_safety_cases": active_cases,
            "readiness": productization_readiness_summary(default_productization_catalog()),
            "environment": str(environment or "development"),
            "catalog_hash": catalog["catalog_hash"],
        },
    )


@router.get("/api/v2/safety-cases/{workflow_id}")
def api_v2_safety_case_detail(request: Request, workflow_id: str, environment: str = "development") -> dict[str, Any]:
    actor = trusted_principal_from_request(request, require=False)
    selected_environment = str(environment or "development")
    service = _productization_service(request)
    if service is None:
        raise HTTPException(
            status_code=503,
            detail={
                "error": "productization_service_unavailable",
                "plain_reason": "The productization service is not configured for this Consequence Layer app.",
                "executed": False,
            },
        )
    try:
        safety_case = service.safety_case(
            tenant_id=actor.tenant_id,
            environment=selected_environment,
            workflow_id=workflow_id,
            dependency_statuses={},
        )
    except Exception as exc:
        _productization_http_error(exc)
    return _envelope(
        "safety_case",
        {
            "safety_case": safety_case.to_dict(),
            "environment": selected_environment,
        },
    )


@router.get("/api/v2/audit")
def api_v2_audit(request: Request) -> dict[str, Any]:
    trusted_principal_from_request(request, require=False)
    route_inventory = dict(getattr(request.app.state, "yuvin_route_inventory", {}) or {})
    ownership = _container_ownership(request)
    return _envelope(
        "audit",
        {
            "route_inventory_hash": str(route_inventory.get("route_inventory_hash") or ""),
            "unclassified_route_count": int(route_inventory.get("unclassified_route_count", 0) or 0),
            "duplicate_route_count": int(route_inventory.get("duplicate_route_count", 0) or 0),
            "service_ownership_hash": str(ownership.get("service_ownership_hash") or ""),
            "effect_commit_ready": bool(ownership.get("effect_commit_ready", False)),
            "connector_bundle_registry_container_owned": bool(
                ownership.get("connector_bundle_registry_container_owned", False)
            ),
            "audit_export_secret_policy": "schema_allowlist_and_redaction_required",
        },
    )


@router.get("/api/v2/operations")
def api_v2_operations(request: Request) -> dict[str, Any]:
    actor = trusted_principal_from_request(request)
    services = get_action_services(request)
    page = services.query.list_actions(tenant_id=actor.tenant_id, limit=500)
    state_counts: dict[str, int] = {}
    for view in page.actions:
        state = view.record.state.value
        state_counts[state] = state_counts.get(state, 0) + 1
    return _envelope(
        "operations",
        {
            "runtime_posture": "local_runtime_until_deployment_topology_qualified",
            "tenant_id": actor.tenant_id,
            "action_state_counts": dict(sorted(state_counts.items())),
            "action_case_count": len(page.actions),
            "verified_action_case_count": state_counts.get("VERIFIED", 0),
            "mandatory_drills": [
                "worker_crash",
                "lease_expiry",
                "database_failover",
                "backup_restore",
                "revocation_vs_dispatch",
                "source_outage",
                "compensation_recovery",
            ],
            "readiness": productization_readiness_summary(default_productization_catalog()),
            "product_control_readiness": _product_readiness(request, environment="development"),
            "plain_reason": "Operational certification is deployment-scoped and cannot be inferred from local tests alone.",
        },
    )


@router.get("/api/v2/developer")
def api_v2_developer(request: Request) -> dict[str, Any]:
    trusted_principal_from_request(request, require=False)
    service = _product_control_plane(request)
    return _envelope(
        "developer",
        {
            "proposal_sdk": {
                "python_import": "from yuvin.proposals import submit_action_proposal",
                "http_endpoint": "/api/v1/action-proposals",
                "writer_capability": "propose_only",
            },
            "connector_sdk": {
                "status": "contract_projection_available",
                "certification_required_before_activation": True,
            },
            "mcp_adapter": {
                "status": "adapter_contract_required",
                "tool_writer_bypass_allowed": False,
            },
            "sdk_conformance": service.sdk_conformance() if service is not None else {},
        },
    )


__all__ = ["router"]
