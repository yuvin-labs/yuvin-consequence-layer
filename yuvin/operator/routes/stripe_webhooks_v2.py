"""Canonical Stripe webhook ingress; it never executes business effects."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Request

from yuvin.kernel.action_proposal_intake_contracts import (
    sha256_payload,
)
from yuvin.operator.services import operator_services_from_request


router = APIRouter()


@router.post("/api/v2/connectors/stripe/webhooks/{endpoint_id}")
async def stripe_webhook_ingress(
    request: Request, endpoint_id: str
) -> dict[str, Any]:
    try:
        control_plane = operator_services_from_request(request).product_control_plane
    except RuntimeError:
        control_plane = None
    try:
        dependencies = control_plane.operator_dependencies
    except (AttributeError, RuntimeError):
        dependencies = None
    ingress = getattr(dependencies, "stripe_webhook_ingress", None)
    binding_provider = getattr(dependencies, "stripe_webhook_binding_provider", None)
    if ingress is None or not callable(binding_provider):
        raise HTTPException(
            status_code=503,
            detail={
                "error": "stripe_webhook_not_configured",
                "executed": False,
            },
        )
    try:
        binding = dict(binding_provider(str(endpoint_id or "")) or {})
        tenant_id = str(binding.get("tenant_id") or "")
        secret = str(binding.get("webhook_secret") or "")
        bound_endpoint_id = str(
            binding.get("endpoint_id") or endpoint_id
        )
        if bound_endpoint_id != endpoint_id:
            raise ValueError("stripe_webhook.endpoint_binding_mismatch")
        receipt = ingress.ingest(
            tenant_id=tenant_id,
            endpoint_id=bound_endpoint_id,
            raw_payload=await request.body(),
            stripe_signature=str(
                request.headers.get("stripe-signature") or ""
            ),
            webhook_secret=secret,
        )
    except Exception as exc:
        raise HTTPException(
            status_code=400,
            detail={
                "error": (
                    str(exc)
                    if isinstance(exc, ValueError)
                    and str(exc).startswith("stripe_webhook.")
                    else "stripe_webhook.rejected"
                ),
                "executed": False,
            },
        ) from exc
    return {
        "schema_version": "yuvin.api.v2.stripe_webhook_ack.v1",
        "received": True,
        "event_id_hash": sha256_payload(
            {"event_id": receipt.event_id}
        ),
        "idempotent_replay": receipt.idempotent_replay,
        "out_of_order": receipt.out_of_order,
        "business_effect_count": 0,
    }


__all__ = ["router"]
