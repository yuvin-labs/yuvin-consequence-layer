"""Tenant-safe Consequence Passport v2 operator routes.

These routes only queue/read immutable Passport artifacts.  They do not accept
claims or key choices and never transition a canonical action.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Body, HTTPException, Request
from fastapi.responses import JSONResponse

from yuvin.operator.action_service import action_http_error, get_action_services, trusted_principal_from_request
from yuvin.operator.services import operator_services_from_request
from yuvin.consequence_passport_operator import (
    ConsequencePassportOperatorError,
    secret_free_projection,
)


router = APIRouter()
_REQUEST_FIELDS = frozenset({"action_id", "expected_state_version", "command_id"})
_READ_ROLES = frozenset({"passport_viewer", "passport_operator"})


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _envelope(name: str, data: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": f"yuvin.api.v2.consequence_passport_{name}.v1",
        "generated_at": _now_iso(),
        "data": secret_free_projection(data),
    }


def _service(request: Request):
    selected = operator_services_from_request(request).consequence_passport_service
    if selected is None:
        raise HTTPException(
            status_code=503,
            detail={
                "error": "passport_service_unavailable",
                "plain_reason": "Consequence Passport v2 is unavailable until PostgreSQL issuance parity is implemented; no SQLite sidecar is used.",
                "executed": False,
            },
        )
    return selected


def _require_role(request: Request, *, issue: bool):
    actor = trusted_principal_from_request(request)
    allowed = {"passport_operator"} if issue else _READ_ROLES
    if not any(actor.has_role(role) for role in allowed):
        raise HTTPException(
            status_code=403,
            detail={
                "error": "passport_role_required",
                "plain_reason": "The trusted principal lacks the tenant-scoped Passport operator role.",
                "executed": False,
            },
        )
    return actor


def _error(exc: Exception) -> HTTPException:
    if isinstance(exc, HTTPException):
        return exc
    text = str(exc)
    if isinstance(exc, ConsequencePassportOperatorError):
        code = exc.code
    elif "intent_not_found" in text:
        code = "intent_not_found"
    else:
        code = "passport_operation_rejected"
    return HTTPException(
        status_code=404 if code == "intent_not_found" else 400,
        detail={"error": code, "plain_reason": "The Passport operation was rejected without changing canonical action state.", "executed": False},
    )


@router.get("/api/v2/consequence-passports/trust-bundle")
def passport_trust_bundle_status(request: Request) -> dict[str, Any]:
    actor = _require_role(request, issue=False)
    try:
        result = _service(request).trust_bundle_status(tenant_id=actor.tenant_id)
    except Exception as exc:
        raise _error(exc) from exc
    return _envelope("trust_bundle_status", result)


@router.post("/api/v2/consequence-passports/issuance", status_code=202)
def passport_request_issuance(
    request: Request,
    payload: dict[str, Any] = Body(...),
) -> dict[str, Any]:
    actor = _require_role(request, issue=True)
    if set(payload) != _REQUEST_FIELDS:
        raise HTTPException(
            status_code=400,
            detail={
                "error": "passport_request_fields_invalid",
                "plain_reason": "Passport issuance accepts exactly action_id, expected_state_version, and command_id selectors.",
                "executed": False,
            },
        )
    try:
        result = _service(request).request(
            tenant_id=actor.tenant_id,
            action_id=payload["action_id"],
            expected_state_version=payload["expected_state_version"],
            command_id=payload["command_id"],
        )
    except Exception as exc:
        raise _error(exc) from exc
    return _envelope("issuance_request", result)


@router.get("/api/v2/action-cases/{action_id}/consequence-passport")
def passport_action_projection(request: Request, action_id: str) -> dict[str, Any]:
    """Read one canonical action plus its bounded Passport issuance posture."""

    actor = _require_role(request, issue=False)
    service = _service(request)
    services = get_action_services(request)
    try:
        view = services.query.get_action(tenant_id=actor.tenant_id, action_id=action_id)
    except Exception as exc:
        raise action_http_error(exc) from exc
    if getattr(view, "state_source", "") != "canonical":
        raise HTTPException(
            status_code=409,
            detail={
                "error": "passport_canonical_action_required",
                "plain_reason": "Consequence Passport inspection requires a canonical action record; legacy projections cannot be inspected or issued.",
                "executed": False,
            },
        )
    state = getattr(view.record, "state", "")
    state_value = getattr(state, "value", state)
    try:
        passport = service.action_passport_status(
            tenant_id=actor.tenant_id,
            action_id=action_id,
            canonical_state=str(state_value),
            canonical_state_version=getattr(view.record, "state_version", 0),
        )
    except Exception as exc:
        raise _error(exc) from exc
    return _envelope(
        "action_case_consequence_passport",
        {
            "action_id": action_id,
            "canonical": {
                "state": str(state_value),
                "state_version": int(getattr(view.record, "state_version", 0)),
            },
            "passport": passport,
            "read_only": True,
            "writer": "none",
        },
    )


@router.get("/api/v2/consequence-passports/operations")
def passport_operations(request: Request) -> dict[str, Any]:
    actor = _require_role(request, issue=False)
    try:
        result = _service(request).operations(tenant_id=actor.tenant_id)
    except Exception as exc:
        raise _error(exc) from exc
    return _envelope("operations", result)


@router.get("/api/v2/consequence-passports/{intent_id}")
def passport_status(request: Request, intent_id: str) -> dict[str, Any]:
    actor = _require_role(request, issue=False)
    try:
        result = _service(request).status(tenant_id=actor.tenant_id, intent_id=intent_id)
    except Exception as exc:
        raise _error(exc) from exc
    return _envelope("status", result)


@router.get("/api/v2/consequence-passports/{intent_id}/download")
def passport_download(request: Request, intent_id: str) -> JSONResponse:
    actor = _require_role(request, issue=False)
    try:
        document = _service(request).download(tenant_id=actor.tenant_id, intent_id=intent_id)
    except Exception as exc:
        raise _error(exc) from exc
    return JSONResponse(
        content=secret_free_projection(document),
        headers={
            "Cache-Control": "private, no-store",
            "Content-Disposition": f'attachment; filename="consequence-passport-{intent_id}.json"',
            "X-Content-Type-Options": "nosniff",
        },
    )


__all__ = ["router"]
