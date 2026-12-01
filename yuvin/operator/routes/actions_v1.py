"""Versioned Phase 5 canonical action API routes."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Body, Header, HTTPException, Request

from yuvin.kernel.action_command_contracts import parse_action_command_payload
from yuvin.operator.action_service import action_http_error, get_action_services, trusted_principal_from_request


router = APIRouter()


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _envelope(name: str, data: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": f"yuvin.api.v1.{name}.v1",
        "generated_at": _now_iso(),
        "data": data,
    }


@router.get("/api/v1/actions")
def api_v1_actions(
    request: Request,
    state: str = "",
    process_id: str = "",
    parent_action_id: str = "",
    limit: int = 100,
    cursor: str = "",
) -> dict[str, Any]:
    actor = trusted_principal_from_request(request)
    services = get_action_services(request)
    try:
        states = tuple(item.strip() for item in state.split(",") if item.strip())
        page = services.query.list_actions(
            tenant_id=actor.tenant_id,
            state_filter=states,
            process_id=process_id,
            parent_action_id=parent_action_id,
            limit=limit,
            cursor=cursor,
        )
    except Exception as exc:
        raise action_http_error(exc) from exc
    return _envelope("actions", page.to_dict())


@router.get("/api/v1/actions/{action_id}")
def api_v1_action_detail(request: Request, action_id: str) -> dict[str, Any]:
    actor = trusted_principal_from_request(request)
    services = get_action_services(request)
    try:
        view = services.query.get_action(tenant_id=actor.tenant_id, action_id=action_id)
    except Exception as exc:
        raise action_http_error(exc) from exc
    return _envelope("action", view.to_dict())


@router.get("/api/v1/actions/{action_id}/timeline")
def api_v1_action_timeline(request: Request, action_id: str) -> dict[str, Any]:
    actor = trusted_principal_from_request(request)
    services = get_action_services(request)
    try:
        view = services.query.get_action(tenant_id=actor.tenant_id, action_id=action_id, include_timeline=True)
    except Exception as exc:
        raise action_http_error(exc) from exc
    return _envelope(
        "action_timeline",
        {
            "action_id": view.identity.action_id,
            "tenant_id": view.identity.tenant_id,
            "state": view.record.state.value,
            "state_version": view.record.state_version,
            "timeline": [entry.to_dict() for entry in view.timeline],
        },
    )


def _command(
    request: Request,
    action_id: str,
    command: str,
    payload: dict[str, Any] | None,
    idempotency_key: str,
) -> dict[str, Any]:
    if not idempotency_key:
        raise HTTPException(
            status_code=400,
            detail={
                "error": "idempotency_key_required",
                "plain_reason": "Set the Idempotency-Key header before sending an action command.",
                "executed": False,
            },
        )
    actor = trusted_principal_from_request(request)
    services = get_action_services(request)
    try:
        command_request = parse_action_command_payload(
            dict(payload or {}),
            actor=actor,
            action_id=action_id,
            command=command,
            command_id=idempotency_key,
        )
        result = services.command.handle(command_request)
    except Exception as exc:
        raise action_http_error(exc) from exc
    return _envelope("action_command", result.to_dict())


@router.post("/api/v1/actions/{action_id}/commands/{command}", status_code=202)
def api_v1_action_command(
    request: Request,
    action_id: str,
    command: str,
    payload: dict[str, Any] | None = Body(None),
    idempotency_key: str = Header("", alias="Idempotency-Key"),
) -> dict[str, Any]:
    return _command(request, action_id, command, payload, idempotency_key)


@router.post("/api/v1/actions/{action_id}/approve", status_code=202)
def api_v1_action_approve(
    request: Request,
    action_id: str,
    payload: dict[str, Any] | None = Body(None),
    idempotency_key: str = Header("", alias="Idempotency-Key"),
) -> dict[str, Any]:
    return _command(request, action_id, "approve", payload, idempotency_key)


@router.post("/api/v1/actions/{action_id}/deny", status_code=202)
def api_v1_action_deny(
    request: Request,
    action_id: str,
    payload: dict[str, Any] | None = Body(None),
    idempotency_key: str = Header("", alias="Idempotency-Key"),
) -> dict[str, Any]:
    return _command(request, action_id, "deny", payload, idempotency_key)


@router.post("/api/v1/actions/{action_id}/request-proof", status_code=202)
def api_v1_action_request_proof(
    request: Request,
    action_id: str,
    payload: dict[str, Any] | None = Body(None),
    idempotency_key: str = Header("", alias="Idempotency-Key"),
) -> dict[str, Any]:
    return _command(request, action_id, "request_proof", payload, idempotency_key)


@router.post("/api/v1/actions/{action_id}/cancel", status_code=202)
def api_v1_action_cancel(
    request: Request,
    action_id: str,
    payload: dict[str, Any] | None = Body(None),
    idempotency_key: str = Header("", alias="Idempotency-Key"),
) -> dict[str, Any]:
    return _command(request, action_id, "cancel", payload, idempotency_key)


@router.post("/api/v1/actions/{action_id}/retry-readback", status_code=202)
def api_v1_action_retry_readback(
    request: Request,
    action_id: str,
    payload: dict[str, Any] | None = Body(None),
    idempotency_key: str = Header("", alias="Idempotency-Key"),
) -> dict[str, Any]:
    return _command(request, action_id, "retry_readback", payload, idempotency_key)


@router.post("/api/v1/actions/{action_id}/start-compensation", status_code=202)
def api_v1_action_start_compensation(
    request: Request,
    action_id: str,
    payload: dict[str, Any] | None = Body(None),
    idempotency_key: str = Header("", alias="Idempotency-Key"),
) -> dict[str, Any]:
    return _command(request, action_id, "start_compensation", payload, idempotency_key)


__all__ = ["router"]
