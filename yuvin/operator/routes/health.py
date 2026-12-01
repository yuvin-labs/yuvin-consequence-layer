"""Canonical liveness, readiness, and operator diagnostics."""
from __future__ import annotations

import os
import time
from typing import Any

from fastapi import APIRouter, Request, Response

from yuvin.operator.services import operator_services_from_request


router = APIRouter()


@router.get("/api/health")
def api_health(request: Request) -> dict[str, Any]:
    return {
        "status": "live",
        "schema_version": "yuvin.health_liveness.v1",
        "version": str(getattr(request.app, "version", "")),
        "pid": os.getpid(),
        "time": time.time(),
    }


@router.head("/api/health")
def api_health_head() -> Response:
    return Response(status_code=200)


@router.get("/api/ready")
def api_ready(request: Request) -> dict[str, Any]:
    from yuvin.production_doctor import production_doctor_report

    app_state = request.app.state
    settings = getattr(app_state, "yuvin_settings", None)
    report = production_doctor_report(settings=settings)
    runtime_mode = dict(report.get("runtime_mode") or {})
    route_inventory = getattr(app_state, "yuvin_route_inventory", {}) or {}
    container_ownership = getattr(app_state, "yuvin_container_ownership", {}) or {}
    startup_gate_report = getattr(app_state, "yuvin_startup_gate_report", {}) or {}
    startup_critical_count = len(list(startup_gate_report.get("failed") or ()))
    console_asset_root = getattr(settings, "console_asset_root", None)
    console_ready = bool(console_asset_root and (console_asset_root / "index.html").is_file())
    identity_ready = bool(
        dict(container_ownership.get("trusted_principal_provider") or {}).get("ready")
    )
    duplicate_graph_count = int(container_ownership.get("duplicate_action_service_graph_count", 0) or 0)
    effect_commit_ready = bool(container_ownership.get("effect_commit_ready", settings is None))
    passport_available = bool(container_ownership.get("consequence_passport_available", False))
    passport_unavailable_reason = str(
        container_ownership.get("consequence_passport_unavailable_reason") or ""
    )
    yuvin_ready = (
        settings is not None
        and bool(route_inventory)
        and duplicate_graph_count == 0
        and effect_commit_ready
        and console_ready
        and identity_ready
        and startup_critical_count == 0
    )
    return {
        "status": "ready" if bool(runtime_mode.get("allowed")) and yuvin_ready else "not_ready",
        "schema_version": "yuvin_readiness.v1",
        "runtime_mode": runtime_mode,
        "doctor_ok": bool(report.get("ok")),
        "checks": list(report.get("checks") or ()),
        "yuvin": {
            "configured": settings is not None,
            "surface_mode": str(getattr(settings, "surface_mode", "")),
            "profile_id": str(getattr(settings, "profile_id", "")),
            "reader_mode": str(getattr(settings, "reader_mode", "")),
            "console_build_present": console_ready,
            "route_inventory_valid": bool(route_inventory),
            "identity_provider_ready": identity_ready,
            "startup_critical_count": startup_critical_count,
            "duplicate_action_service_graph_count": duplicate_graph_count,
            "effect_commit_ready": effect_commit_ready,
            "effect_commit_block_reason_codes": list(
                container_ownership.get("effect_commit_block_reason_codes") or ()
            ),
            "action_writer_policy": dict(container_ownership.get("action_writer_policy") or {}),
            "service_ownership_hash": str(container_ownership.get("service_ownership_hash") or ""),
            "consequence_passport": {
                "available": passport_available,
                "ready": passport_available,
                "reason_code": passport_unavailable_reason,
                "assurance_level": "development",
                "managed": False,
                "issuance_permitted": passport_available,
            },
        },
    }


@router.get("/api/health/deep")
def api_health_deep(request: Request) -> dict[str, Any]:
    services = operator_services_from_request(request)
    ownership = getattr(request.app.state, "yuvin_container_ownership", {}) or {}
    routes = getattr(request.app.state, "yuvin_route_inventory", {}) or {}
    return {
        "status": "live",
        "schema_version": "yuvin.health_deep.v1",
        "operator_services": {
            "action_services": services.action_services is not None,
            "proposal_intake_service": services.proposal_intake_service is not None,
            "canonical_action_flow_service": services.canonical_action_flow_service is not None,
            "product_control_plane": services.product_control_plane is not None,
            "consequence_passport_service": services.consequence_passport_service is not None,
            "principal_provider": callable(services.principal_provider),
        },
        "effect_commit_ready": bool(ownership.get("effect_commit_ready", False)),
        "duplicate_action_service_graph_count": int(
            ownership.get("duplicate_action_service_graph_count", 0) or 0
        ),
        "route_inventory_hash": str(routes.get("route_inventory_hash") or ""),
        "unclassified_route_count": int(routes.get("unclassified_route_count", 0) or 0),
        "duplicate_route_count": int(routes.get("duplicate_route_count", 0) or 0),
    }


__all__ = ["api_health_deep", "router"]
