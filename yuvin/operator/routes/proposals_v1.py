"""Versioned Phase 9 canonical proposal intake API routes."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, HTTPException, Request

from yuvin.operator.action_service import action_http_error, trusted_principal_from_request
from yuvin.operator.services import operator_services_from_request
from yuvin.kernel.action_proposal_intake_contracts import decode_untrusted_candidate_json


router = APIRouter()


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _envelope(name: str, data: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": f"yuvin.api.v1.{name}.v1",
        "generated_at": _now_iso(),
        "data": data,
    }


def _proposal_service(request: Request):
    service = operator_services_from_request(request).proposal_intake_service
    if service is None:
        raise HTTPException(
            status_code=503,
            detail={
                "error": "proposal_intake_not_configured",
                "plain_reason": "The canonical proposal intake service is not configured for this app.",
                "executed": False,
            },
        )
    return service


def _proposal_flow(request: Request):
    service = operator_services_from_request(request).canonical_action_flow_service
    if service is None:
        raise HTTPException(
            status_code=503,
            detail={
                "error": "canonical_action_flow_not_configured",
                "plain_reason": "The canonical action workflow is not configured for this app.",
                "executed": False,
            },
        )
    return service


@router.post("/api/v1/action-proposals", status_code=202)
async def api_v1_action_proposals_submit(request: Request) -> dict[str, Any]:
    actor = trusted_principal_from_request(request)
    flow = _proposal_flow(request)
    try:
        payload = decode_untrusted_candidate_json(await request.body())
        result = flow.submit(dict(payload or {}), principal=actor)
    except Exception as exc:
        raise action_http_error(exc) from exc
    return _envelope("action_proposal", result.to_dict())


@router.get("/api/v1/action-proposals/{proposal_id}")
def api_v1_action_proposal_detail(request: Request, proposal_id: str) -> dict[str, Any]:
    actor = trusted_principal_from_request(request)
    service = _proposal_service(request)
    try:
        envelope = service.query(proposal_id, tenant_id=actor.tenant_id)
    except Exception as exc:
        raise action_http_error(exc) from exc
    return _envelope("action_proposal_detail", envelope.to_dict())


__all__ = ["router"]
