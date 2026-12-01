"""Canonical action services used by the Yuvin operator API."""
from __future__ import annotations

import hmac
import os
from dataclasses import dataclass
from collections.abc import Mapping
from typing import Any

from fastapi import HTTPException, Request

from yuvin.kernel.action_command_contracts import TrustedActionPrincipal
from yuvin.kernel.action_command_service import ActionCommandError, ActionCommandService
from yuvin.kernel.action_query_service import ActionQueryError, ActionQueryService
from yuvin.kernel.action_reader_policy import ActionReaderPolicy
from yuvin.tenant_configuration import resolve_yuvin_tenant


@dataclass
class YuvinActionServices:
    query: ActionQueryService
    command: ActionCommandService
    reader_policy: ActionReaderPolicy
    descriptor_store: Any
    proof_hold_store: Any
    action_store: Any = None
    authority_store: Any = None
    closure_evidence_store: Any = None
    recovery_case_store: Any = None
    command_descriptor_issuer: Any = None
    intelligence_bridge: Any = None


def resolve_action_reader_policy(
    mode: str | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> ActionReaderPolicy:
    source = os.environ if env is None else env
    selected = str(mode or source.get("YUVIN_ACTION_READER_MODE") or "required")
    return ActionReaderPolicy(selected)


def get_action_services(request: Request) -> YuvinActionServices:
    from yuvin.operator.services import operator_services_from_request

    return operator_services_from_request(request).action_services


def _principal_from_value(value: Any) -> TrustedActionPrincipal | None:
    if isinstance(value, TrustedActionPrincipal):
        return value
    if isinstance(value, dict):
        try:
            return TrustedActionPrincipal(
                tenant_id=str(value.get("tenant_id") or ""),
                principal_id=str(value.get("principal_id") or ""),
                roles=tuple(value.get("roles") or ()),
                display_name=str(value.get("display_name") or ""),
            )
        except (TypeError, ValueError):
            return None
    return None


def _header_principal(request: Request, *, default_tenant: str) -> TrustedActionPrincipal | None:
    allow = bool(getattr(request.app.state, "yuvin_allow_header_principal_for_tests", False))
    if not allow:
        return None
    headers = request.headers
    tenant_id = str(headers.get("x-yuvin-tenant") or "").strip() or default_tenant
    principal_id = str(headers.get("x-yuvin-principal") or "").strip()
    roles = tuple(
        item.strip()
        for item in str(headers.get("x-yuvin-roles") or "").replace(";", ",").split(",")
        if item.strip()
    )
    if not tenant_id or not principal_id or not roles:
        return None
    return TrustedActionPrincipal(
        tenant_id=tenant_id,
        principal_id=principal_id,
        roles=roles,
        display_name=str(headers.get("x-yuvin-display-name") or "").strip(),
    )


def trusted_principal_from_request(
    request: Request,
    *,
    require: bool = True,
    default_tenant: str = "default",
) -> TrustedActionPrincipal | None:
    principal = (
        _principal_from_value(getattr(request.state, "yuvin_trusted_principal", None))
        or _principal_from_value(getattr(request.app.state, "yuvin_trusted_principal", None))
        or _header_principal(request, default_tenant=default_tenant)
    )
    if principal is None:
        if require:
            raise HTTPException(
                status_code=401,
                detail={
                    "error": "trusted_principal_required",
                    "plain_reason": (
                        "Canonical action commands require a trusted principal resolved by server middleware. "
                        "Caller-supplied identity headers are display metadata only."
                    ),
                    "executed": False,
                },
            )
        return TrustedActionPrincipal(
            tenant_id=default_tenant,
            principal_id="anonymous:local",
            roles=("viewer",),
        )
    return principal


def install_trusted_principal_middleware(app: Any) -> None:
    if getattr(app.state, "yuvin_trusted_principal_middleware_installed", False):
        return
    settings = getattr(app.state, "yuvin_settings", None)
    configured_tenant = str(getattr(settings, "tenant_id", "") or "").strip()
    environment_tenant = resolve_yuvin_tenant()
    if (
        configured_tenant
        and environment_tenant.configured_names
        and configured_tenant != environment_tenant.tenant_id
    ):
        raise ValueError("tenant_configuration_mismatch")
    if not configured_tenant:
        configured_tenant = environment_tenant.tenant_id
    app.state.yuvin_trusted_principal_middleware_installed = True
    app.state.yuvin_tenant_id = configured_tenant

    @app.middleware("http")
    async def yuvin_trusted_principal_middleware(request: Request, call_next):
        operator_services = getattr(request.app.state, "yuvin_operator_services", None)
        resolver = getattr(operator_services, "principal_provider", None)
        if callable(resolver):
            resolved = _principal_from_value(resolver(request))
            if resolved is not None:
                request.state.yuvin_trusted_principal = resolved
        token = str(os.environ.get("YUVIN_TRUSTED_OPERATOR_TOKEN") or "")
        supplied = str(request.headers.get("x-yuvin-operator-token") or "")
        auth_mode = str(getattr(settings, "auth_mode", "") or "").strip().lower() or "local_token"
        allow_local_token_fallback = auth_mode in {"local_token", "test"}
        if (
            allow_local_token_fallback
            and not getattr(request.state, "yuvin_trusted_principal", None)
            and token
            and supplied
            and hmac.compare_digest(supplied, token)
        ):
            roles = tuple(
                item.strip()
                for item in str(
                    os.environ.get("YUVIN_TRUSTED_OPERATOR_ROLES")
                    or "operator_command,evidence_verifier"
                ).split(",")
                if item.strip()
            )
            request.state.yuvin_trusted_principal = TrustedActionPrincipal(
                tenant_id=str(request.app.state.yuvin_tenant_id),
                principal_id=str(os.environ.get("YUVIN_TRUSTED_PRINCIPAL") or "local:operator"),
                roles=roles,
                display_name=str(os.environ.get("YUVIN_TRUSTED_DISPLAY_NAME") or ""),
            )
        return await call_next(request)


def action_http_error(exc: Exception) -> HTTPException:
    code = "action_error"
    status = 400
    executed = False
    if isinstance(exc, ActionCommandError):
        code = exc.code
        executed = exc.executed
        if code in {"action_not_found"}:
            status = 404
        elif code in {"stale_action_state", "stale_action_version", "command_id_conflict", "proof_hold_open"}:
            status = 409
    elif isinstance(exc, ActionQueryError):
        code = "action_query_error"
        status = 404 if "not found" in str(exc).lower() else 503
    return HTTPException(
        status_code=status,
        detail={
            "error": code,
            "plain_reason": str(exc),
            "executed": executed,
        },
    )


__all__ = [
    "YuvinActionServices",
    "action_http_error",
    "get_action_services",
    "install_trusted_principal_middleware",
    "resolve_action_reader_policy",
    "trusted_principal_from_request",
]
