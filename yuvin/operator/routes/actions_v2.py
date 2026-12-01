"""API v2 product action-case projections and canonical command envelope.

Action-case reads are projections. The single v2 command route requires a
descriptor and idempotency key, then delegates to the canonical v1 action
command service instead of creating a second writer.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Body, Header, HTTPException, Request

from yuvin.decision.contracts import DecisionValidationError
from yuvin.decision.integration import investigate_view
from yuvin.kernel.action_command_contracts import parse_action_command_payload
from yuvin.kernel.action_case_projection import (
    project_action_case_v1,
    project_intervention_case_v1,
    reason_code_catalog_v1,
)
from yuvin.kernel.action_operator_proof import (
    build_action_operator_proof_graph,
)
from yuvin.operator.action_service import action_http_error, get_action_services, trusted_principal_from_request
from yuvin.operator.console_command_descriptors import (
    CONSOLE_COMMAND_DESCRIPTOR_SCHEMA_VERSION,
    ConsoleCommandDescriptorError,
    ConsoleCommandDescriptorIssuer,
    command_descriptor_http_error,
    principal_can_issue_action_command,
)


router = APIRouter()


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _envelope(name: str, data: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": f"yuvin.api.v2.{name}.v1",
        "generated_at": _now_iso(),
        "data": data,
    }


def _environment(request: Request) -> str:
    settings = getattr(request.app.state, "yuvin_settings", None)
    return str(getattr(settings, "environment", "") or getattr(settings, "environment_id", "") or "development")


def _active_profile_id(request: Request) -> str:
    settings = getattr(request.app.state, "yuvin_settings", None)
    return str(getattr(settings, "profile_id", "") or "")


def _descriptor_issuer(request: Request) -> ConsoleCommandDescriptorIssuer:
    issuer = get_action_services(request).command_descriptor_issuer
    if issuer is None:
        raise HTTPException(
            status_code=503,
            detail={
                "error": "console_command_descriptor_issuer_unavailable",
                "executed": False,
            },
        )
    return issuer


def _command_journal(services: Any) -> Any:
    return getattr(services, "command_journal", None) or getattr(services.command, "_journal", None)


def _journal_entry(services: Any, *, tenant_id: str, command_id: str) -> Any:
    journal = _command_journal(services)
    lookup = getattr(journal, "get", None)
    if not callable(lookup):
        return None
    return lookup(tenant_id, command_id)


def _raise_descriptor_error(exc: ConsoleCommandDescriptorError) -> None:
    raise HTTPException(status_code=exc.status_code, detail=command_descriptor_http_error(exc))


def _filter_safe_command_controls(
    projection: dict[str, Any],
    *,
    actor: Any,
) -> dict[str, Any]:
    filtered = dict(projection)
    filtered["safe_command_controls"] = [
        dict(control)
        for control in projection.get("safe_command_controls", ())
        if principal_can_issue_action_command(
            actor,
            str(control.get("command") or ""),
        )
    ]
    return filtered


def _project_action_case_for_actor(view: Any, actor: Any) -> dict[str, Any]:
    return _filter_safe_command_controls(
        project_action_case_v1(view).to_dict(),
        actor=actor,
    )


@router.get("/api/v2/action-cases")
def api_v2_action_cases(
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
    return _envelope(
        "action_cases",
        {
            "action_cases": [
                _project_action_case_for_actor(view, actor) for view in page.actions
            ],
            "tenant_id": actor.tenant_id,
            "empty_state": {
                "empty": not bool(page.actions),
                "title": f"No action cases for tenant {actor.tenant_id}",
                "plain_reason": (
                    f"No canonical actions are visible to the trusted tenant {actor.tenant_id}. "
                    "This does not assert that other tenants have no actions."
                ),
            },
            "next_cursor": page.next_cursor,
            "read_only": True,
            "safe_command_boundary": "/api/v1/actions/{action_id}/commands/{command}",
            "plain_reason": "Action cases are product-facing projections derived from canonical action state.",
            "reason_code_catalog": reason_code_catalog_v1(),
        },
    )


@router.get("/api/v2/action-cases/{action_id}")
def api_v2_action_case_detail(request: Request, action_id: str) -> dict[str, Any]:
    actor = trusted_principal_from_request(request)
    services = get_action_services(request)
    try:
        view = services.query.get_action(tenant_id=actor.tenant_id, action_id=action_id)
    except Exception as exc:
        raise action_http_error(exc) from exc
    return _envelope(
        "action_case",
        {
            "action_case": _project_action_case_for_actor(view, actor),
            "read_only": True,
            "safe_command_boundary": "/api/v1/actions/{action_id}/commands/{command}",
            "reason_code_catalog": reason_code_catalog_v1(),
        },
    )


@router.get("/api/v2/action-cases/{action_id}/investigation")
def api_v2_action_case_investigation(request: Request, action_id: str) -> dict[str, Any]:
    actor = trusted_principal_from_request(request, require=True)
    services = get_action_services(request)
    try:
        view = services.query.get_action(tenant_id=actor.tenant_id, action_id=action_id)
        as_of = _now_iso()
        settings = getattr(request.app.state, "yuvin_settings", None)
        data = investigate_view(view, as_of=as_of,
                                model_path=getattr(settings, "decision_model_path", None))
    except DecisionValidationError as exc:
        raise HTTPException(status_code=400, detail={"error": exc.code, "executed": False}) from None
    except Exception as exc:
        raise action_http_error(exc) from exc
    return {"schema_version": "yuvin.api.v2.investigation.v1", "generated_at": as_of, "data": data}


@router.get("/api/v2/action-cases/{action_id}/proof-graph")
def api_v2_action_case_proof_graph(
    request: Request,
    action_id: str,
) -> dict[str, Any]:
    actor = trusted_principal_from_request(request)
    services = get_action_services(request)
    try:
        view = services.query.get_action(
            tenant_id=actor.tenant_id,
            action_id=action_id,
        )
        graph = build_action_operator_proof_graph(
            view=view,
            action_store=services.action_store,
            authority_store=services.authority_store,
            closure_evidence_store=services.closure_evidence_store,
            recovery_case_store=services.recovery_case_store,
            intelligence_bridge=services.intelligence_bridge,
        )
    except Exception as exc:
        raise action_http_error(exc) from exc
    return _envelope(
        "action_proof_graph",
        {
            "proof_graph": graph,
            "read_only": True,
            "writer": "none",
        },
    )


@router.get("/api/v2/action-cases/{action_id}/commands")
def api_v2_action_case_command_descriptors(
    request: Request,
    action_id: str,
    idempotency_key: str = "",
) -> dict[str, Any]:
    actor = trusted_principal_from_request(request)
    services = get_action_services(request)
    try:
        view = services.query.get_action(tenant_id=actor.tenant_id, action_id=action_id)
        issuer = _descriptor_issuer(request)
        descriptors = []
        for command in view.available_commands:
            try:
                descriptor = issuer.issue(
                    view=view,
                    actor=actor,
                    command=command,
                    environment=_environment(request),
                    idempotency_key=idempotency_key if len(view.available_commands) == 1 else "",
                )
            except ConsoleCommandDescriptorError:
                continue
            descriptors.append(
                {
                    "command": command,
                    "method": "POST",
                    "path": f"/api/v2/action-cases/{action_id}/commands/{command}",
                    "idempotency_key": descriptor["idempotency_key"],
                    "command_descriptor": descriptor,
                }
            )
    except ConsoleCommandDescriptorError as exc:
        _raise_descriptor_error(exc)
    except Exception as exc:
        raise action_http_error(exc) from exc
    return _envelope(
        "action_case_command_descriptors",
        {
            "action_id": action_id,
            "environment": _environment(request),
            "session": issuer.session_context(
                actor=actor,
                environment=_environment(request),
                active_profile_id=_active_profile_id(request),
            ).to_dict(),
            "capabilities": issuer.capabilities(
                actor=actor,
                environment=_environment(request),
                active_profile_id=_active_profile_id(request),
            ).to_dict(),
            "command_descriptors": descriptors,
            "descriptor_issuance_mutates_canonical_state": False,
            "writer": "canonical_action_command_service",
        },
    )


@router.post("/api/v2/action-cases/{action_id}/commands/{command}", status_code=202)
def api_v2_action_case_command(
    request: Request,
    action_id: str,
    command: str,
    payload: dict[str, Any] | None = Body(None),
    idempotency_key: str = Header("", alias="Idempotency-Key"),
) -> dict[str, Any]:
    if not idempotency_key:
        raise HTTPException(
            status_code=400,
            detail={
                "error": "idempotency_key_required",
                "plain_reason": "Set Idempotency-Key before sending an API v2 action command.",
                "executed": False,
            },
        )
    body = dict(payload or {})
    actor = trusted_principal_from_request(request)
    services = get_action_services(request)
    descriptor = body.get("command_descriptor")
    command_body = {key: value for key, value in body.items() if key != "command_descriptor"}
    try:
        view = services.query.get_action(tenant_id=actor.tenant_id, action_id=action_id)
        if not isinstance(descriptor, dict):
            raise ConsoleCommandDescriptorError(
                "command_descriptor_required",
                "API v2 action commands require a server-issued command_descriptor.",
                status_code=400,
            )
        if descriptor.get("schema_version") != CONSOLE_COMMAND_DESCRIPTOR_SCHEMA_VERSION:
            raise ConsoleCommandDescriptorError(
                "command_descriptor_untrusted",
                "The command descriptor was not issued by the Consequence Layer console descriptor service.",
            )
        issuer = _descriptor_issuer(request)
        descriptor = issuer.validate(
            descriptor=descriptor,
            view=view,
            actor=actor,
            command=command,
            action_id=action_id,
            idempotency_key=idempotency_key,
            environment=_environment(request),
            command_payload=command_body,
            replay_entry_exists=_journal_entry(services, tenant_id=actor.tenant_id, command_id=idempotency_key) is not None,
        )
        command_payload = {
            **command_body,
            "expected_state": descriptor["expected_state"],
            "expected_state_version": descriptor["expected_state_version"],
        }
        result = services.command.handle(
            parse_action_command_payload(
                command_payload,
                actor=actor,
                action_id=action_id,
                command=command,
                command_id=idempotency_key,
            )
        )
    except ConsoleCommandDescriptorError as exc:
        _raise_descriptor_error(exc)
    except Exception as exc:
        raise action_http_error(exc) from exc
    return _envelope(
        "action_case_command",
        {
            "canonical_command_result": result.to_dict(),
            "command_descriptor": descriptor,
            "writer": "canonical_action_command_service",
            "api_v2_created_second_writer": False,
        },
    )


@router.get("/api/v2/commands/{command_id}")
def api_v2_action_command_status(request: Request, command_id: str) -> dict[str, Any]:
    actor = trusted_principal_from_request(request)
    services = get_action_services(request)
    entry = _journal_entry(services, tenant_id=actor.tenant_id, command_id=command_id)
    if entry is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error": "command_not_found",
                "plain_reason": "No canonical command journal entry exists for this trusted tenant and command ID.",
                "executed": False,
            },
        )
    result = dict(entry.result)
    return _envelope(
        "action_command_status",
        {
            "command": {
                "tenant_id": actor.tenant_id,
                "command_id": command_id,
                "created_at": entry.created_at,
                "fingerprint": entry.fingerprint,
                "status": result.get("status", "unknown"),
                "recovery_available": True,
            },
            "canonical_command_result": result,
            "writer": "canonical_action_command_service",
        },
    )


@router.get("/api/v2/intervention-cases")
def api_v2_intervention_cases(
    request: Request,
    limit: int = 100,
    cursor: str = "",
) -> dict[str, Any]:
    actor = trusted_principal_from_request(request)
    services = get_action_services(request)
    try:
        page = services.query.list_actions(
            tenant_id=actor.tenant_id,
            limit=limit,
            cursor=cursor,
        )
    except Exception as exc:
        raise action_http_error(exc) from exc
    interventions = []
    for view in page.actions:
        intervention = project_intervention_case_v1(view)
        if intervention is not None:
            projected = intervention.to_dict()
            projected["action_case"] = _filter_safe_command_controls(
                dict(projected.get("action_case") or {}),
                actor=actor,
            )
            interventions.append(projected)
    return _envelope(
        "intervention_cases",
        {
            "intervention_cases": interventions,
            "next_cursor": page.next_cursor,
            "read_only": True,
            "safe_command_boundary": "/api/v1/actions/{action_id}/commands/{command}",
            "plain_reason": "Intervention cases are derived from canonical action cases and never execute commands.",
            "reason_code_catalog": reason_code_catalog_v1(),
        },
    )


@router.get("/api/v2/reason-codes")
def api_v2_reason_codes(request: Request) -> dict[str, Any]:
    trusted_principal_from_request(request, require=False)
    return _envelope("reason_codes", {"reason_code_catalog": reason_code_catalog_v1(), "read_only": True})


__all__ = ["router"]
