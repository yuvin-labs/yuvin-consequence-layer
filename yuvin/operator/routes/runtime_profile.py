"""Read-only Yuvin runtime profile decision routes."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request

from yuvin.installation_store import InstallationProfileStore
from yuvin.state_root_classifier import classify_state_root


router = APIRouter()


@router.get("/api/profile/status")
def api_profile_status(request: Request) -> dict[str, Any]:
    settings = getattr(request.app.state, "yuvin_settings", None)
    decision = getattr(settings, "profile_decision", None)
    state_root = getattr(settings, "state_root", None)
    observation = classify_state_root(state_root) if state_root is not None else None
    store_status = (
        InstallationProfileStore(state_root, created_by_release="api").status().to_dict()
        if state_root is not None
        else {}
    )
    return {
        "schema_version": "yuvin.profile_status.v1",
        "database_inspection_mode": "read_only",
        "bootstrap_recovery_intent_required": True,
        "orphan_bootstrap_sidecars_fail_closed": True,
        "profile_id": str(getattr(settings, "profile_id", "")),
        "profile_selection": decision.diagnostic_dict() if decision is not None else {},
        "state_root_observation": observation.to_dict() if observation is not None else {},
        "installation_profile": store_status,
        "mutation_available": False,
        "secret_values": "<never emitted>",
    }

__all__ = ["api_profile_status", "router"]
