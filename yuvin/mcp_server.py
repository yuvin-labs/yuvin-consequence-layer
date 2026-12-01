"""Inbound stdio MCP server for Consequence Layer's proposal-and-read boundary.

The server intentionally exposes only proposal creation and canonical status
reads. It never approves, executes, changes policy, or transitions an action
to success. Those operations remain owned by the canonical kernel and trusted
operator/worker paths.
"""
from __future__ import annotations

import json
import os
import re
import sys
import uuid
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any, TextIO

from yuvin.kernel.action_case_projection import reason_code_catalog_v1
from yuvin.kernel.action_command_contracts import TrustedActionPrincipal
from yuvin.kernel.action_proposal_intake_contracts import (
    compute_provider_payload_hash,
    sha256_payload,
)
from yuvin.app_settings import YuvinAppSettings
from yuvin.service_container import YuvinServiceContainer
from yuvin.tenant_configuration import resolve_yuvin_tenant


MCP_PROTOCOL_VERSIONS = frozenset(
    {"2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"}
)
MCP_DEFAULT_PROTOCOL_VERSION = "2025-11-25"
MCP_MAX_REQUEST_BYTES = 128 * 1024
_SAFE_ERROR_CODE = re.compile(r"^[a-zA-Z0-9_.:-]{1,160}$")
_SAFE_FIELD_NAME = re.compile(r"^[a-zA-Z0-9_.-]{1,128}$")
_STRUCTURED_FIELD_ERROR_CODES = frozenset(
    {
        "parameter.agent_field_not_allowed",
        "parameter.target_field_not_allowed",
    }
)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _json_response(request_id: Any, *, result: Mapping[str, Any] | None = None, error: Mapping[str, Any] | None = None) -> dict[str, Any]:
    response: dict[str, Any] = {"jsonrpc": "2.0", "id": request_id}
    if error is not None:
        response["error"] = dict(error)
    else:
        response["result"] = dict(result or {})
    return response


def _tool_result(payload: Mapping[str, Any], *, text: str, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": text}],
        "structuredContent": dict(payload),
        "isError": bool(is_error),
    }


def _error_code(exc: Exception) -> str:
    return str(_safe_error_payload(exc)["error"])


def _safe_error_payload(exc: Exception) -> dict[str, Any]:
    """Project known validation failures without reflecting raw exceptions."""

    candidate = str(exc or "").strip()
    code, separator, detail = candidate.partition(":")
    if code in _STRUCTURED_FIELD_ERROR_CODES and separator:
        invalid_fields = sorted(
            {
                field.strip()
                for field in detail.split(",")
                if _SAFE_FIELD_NAME.fullmatch(field.strip())
            }
        )
        if invalid_fields:
            return {
                "error": code,
                "invalid_fields": invalid_fields,
                "label": "Governance request rejected",
                "next_safe_step": "Remove fields that are not declared by the action contract.",
                "successful": False,
                "executed": False,
            }
    safe_code = (
        candidate
        if _SAFE_ERROR_CODE.fullmatch(candidate)
        else "governance_request_rejected"
    )
    next_safe_step = "Correct the request and submit a new proposal."
    if safe_code in {
        "connector.action_not_declared",
        "connector.unknown",
    }:
        next_safe_step = "Choose an action returned by yuvin_list_actions."
    elif "_below_minimum:" in safe_code:
        next_safe_step = "Use a value at or above the action contract minimum."
    return {
        "error": safe_code,
        "label": "Governance request rejected",
        "next_safe_step": next_safe_step,
        "successful": False,
        "executed": False,
    }


def _state_guidance(canonical_state: str) -> dict[str, Any]:
    entry = (
        reason_code_catalog_v1()
        .get("business_statuses", {})
        .get(str(canonical_state or "").strip())
    )
    if isinstance(entry, Mapping):
        return dict(entry)
    return {
        "business_status": "unknown",
        "label": "Unknown canonical state",
        "next_safe_step": "Stop and ask a Consequence Layer operator to inspect canonical state.",
        "successful": False,
    }


def _required_fields(schema: Mapping[str, Any]) -> list[str]:
    required = schema.get("required") if isinstance(schema, Mapping) else ()
    if not isinstance(required, (list, tuple)):
        return []
    return sorted({str(field).strip() for field in required if str(field).strip()})


def _mapping_argument(arguments: Mapping[str, Any], name: str) -> dict[str, Any]:
    value = arguments.get(name)
    if not isinstance(value, Mapping):
        raise ValueError(f"mcp.{name}_object_required")
    return dict(value)


def _text_argument(arguments: Mapping[str, Any], name: str, *, required: bool = True) -> str:
    value = str(arguments.get(name) or "").strip()
    if required and not value:
        raise ValueError(f"mcp.{name}_required")
    return value


def _mcp_principal_from_environment(environ: Mapping[str, str] | None = None) -> TrustedActionPrincipal:
    env = os.environ if environ is None else environ
    agent_id = str(env.get("YUVIN_MCP_AGENT_ID") or env.get("YUVIN_AGENT_ID") or "").strip()
    if not agent_id:
        raise ValueError("YUVIN_MCP_AGENT_ID is required")
    if len(agent_id) > 160 or any(ord(char) < 32 for char in agent_id):
        raise ValueError("YUVIN_MCP_AGENT_ID is invalid")
    tenant_id = resolve_yuvin_tenant(env, required=True).tenant_id
    roles = tuple(
        role.strip()
        for role in str(env.get("YUVIN_MCP_ROLES") or "proposal_submitter").split(",")
        if role.strip()
    )
    if "proposal_submitter" not in roles:
        raise ValueError("YUVIN_MCP_ROLES must include proposal_submitter")
    return TrustedActionPrincipal(
        tenant_id=tenant_id,
        principal_id=f"mcp:{agent_id}",
        roles=roles,
        display_name=f"MCP agent {agent_id}",
        trust_source="local_mcp_stdio_host_configuration",
    )


class YuvinMCPService:
    """Thin MCP-facing projection over the canonical Consequence Layer service graph."""

    def __init__(self, *, container: YuvinServiceContainer, principal: TrustedActionPrincipal) -> None:
        if not principal.has_role("proposal_submitter"):
            raise ValueError("mcp.principal_must_be_proposal_submitter")
        self._container = container
        self._principal = principal

    @property
    def proposed_by(self) -> str:
        return self._principal.principal_id

    def list_actions(self) -> dict[str, Any]:
        actions = []
        for snapshot in self._container.connector_contract_registry.snapshots():
            actions.append(
                {
                    "connector_id": snapshot.connector_id,
                    "action_type": snapshot.action_type,
                    "target_required_fields": _required_fields(snapshot.target_schema),
                    "parameter_required_fields": _required_fields(snapshot.parameter_schema),
                    "risk_tier": snapshot.risk_tier,
                    "approval_required": snapshot.approval_required,
                    "effect_bearing": snapshot.effect_bearing,
                    "readback_required": snapshot.readback_required,
                    "admission_note": "A listed action is only a proposal contract. Policy, evidence, approval, qualification, reservation, execution, and source verification remain required.",
                }
            )
        return {
            "actions": actions,
            "proposed_by": self.proposed_by,
            "executed": False,
        }

    def propose_action(self, arguments: Mapping[str, Any]) -> dict[str, Any]:
        connector_id = _text_argument(arguments, "connector_id")
        action_type = _text_argument(arguments, "action_type")
        idempotency_key = _text_argument(arguments, "idempotency_key")
        target = _mapping_argument(arguments, "target")
        parameters = _mapping_argument(arguments, "parameters")
        reason = _text_argument(arguments, "reason", required=False)
        snapshot = self._container.connector_contract_registry.resolve(connector_id, action_type)
        proposal_nonce = uuid.uuid4().hex
        candidate = {
            "provider_id": "mcp",
            "provider_model_id": "mcp-client",
            "provider_request_id": f"mcp-request:{proposal_nonce}",
            "provider_proposal_id": f"mcp-proposal:{proposal_nonce}",
            "idempotency_key": idempotency_key,
            "connector_id": snapshot.connector_id,
            "action_type": snapshot.action_type,
            "target_claim": target,
            "parameters_claim": parameters,
            "claimed_evidence_handles": (),
            "expected_external_mutation": snapshot.effect_bearing,
            "proposal_created_at": _now_iso(),
            "framework_id": "mcp",
            "declared_rationale_hash": sha256_payload(reason) if reason else "",
        }
        candidate["provider_payload_hash"] = compute_provider_payload_hash(candidate)
        result = self._container.canonical_action_flow_service.accept_proposal(
            candidate,
            principal=self._principal,
        )
        return {
            **result.to_dict(),
            **_state_guidance(result.canonical_state),
            "proposed_by": self.proposed_by,
            "executed": False,
            "plain_reason": "The action was durably queued in Consequence Layer's canonical workflow. No approval or external effect was executed by this MCP call.",
        }

    def get_action_status(self, arguments: Mapping[str, Any]) -> dict[str, Any]:
        proposal_id = _text_argument(arguments, "canonical_proposal_id")
        envelope = self._container.proposal_intake_service.query(
            proposal_id,
            tenant_id=self._principal.tenant_id,
        )
        view = self._container.action_services.query.get_action(
            tenant_id=self._principal.tenant_id,
            action_id=envelope.canonical_action_id,
            include_timeline=False,
        )
        return {
            "canonical_proposal_id": envelope.canonical_proposal_id,
            "canonical_action_id": envelope.canonical_action_id,
            "canonical_state": view.record.state.value,
            "state_version": view.record.state_version,
            "action_type": envelope.action_type,
            "connector_id": envelope.connector_id,
            "proof_hold_open": view.proof_hold_open,
            **_state_guidance(view.record.state.value),
            "proposed_by": self.proposed_by,
            "executed": False,
        }

    def get_consequence_passport_status(self, arguments: Mapping[str, Any]) -> dict[str, Any]:
        if arguments:
            raise ValueError("mcp.consequence_passport_status_arguments_not_allowed")
        if not (
            self._principal.has_role("passport_operator")
            or self._principal.has_role("passport_viewer")
        ):
            raise ValueError("mcp.passport_role_required")
        service = self._container.consequence_passport_service
        if service is None:
            raise ValueError("mcp.passport_service_unavailable")
        return service.mcp_status(
            tenant_id=self._principal.tenant_id,
        )


class YuvinMCPServer:
    """Minimal, interoperable JSON-RPC stdio server for standard MCP clients."""

    def __init__(self, service: YuvinMCPService) -> None:
        self._service = service
        self._initialized = False

    @staticmethod
    def tools() -> list[dict[str, Any]]:
        return [
            {
                "name": "yuvin_list_actions",
                "description": "List Consequence Layer action contracts that may be proposed. Listing is not permission to execute.",
                "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
                "annotations": {"readOnlyHint": True, "destructiveHint": False},
            },
            {
                "name": "yuvin_propose_action",
                "description": "Submit a consequential action proposal to Consequence Layer. This never approves, executes, or verifies an external effect.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "connector_id": {"type": "string", "minLength": 1},
                        "action_type": {"type": "string", "minLength": 1},
                        "target": {"type": "object"},
                        "parameters": {"type": "object"},
                        "idempotency_key": {"type": "string", "minLength": 1},
                        "reason": {"type": "string"},
                    },
                    "required": ["connector_id", "action_type", "target", "parameters", "idempotency_key"],
                    "additionalProperties": False,
                },
                "annotations": {"readOnlyHint": False, "destructiveHint": False, "idempotentHint": True},
            },
            {
                "name": "yuvin_get_action_status",
                "description": "Read the canonical status of an action proposal. Only VERIFIED is successful.",
                "inputSchema": {
                    "type": "object",
                    "properties": {"canonical_proposal_id": {"type": "string", "minLength": 1}},
                    "required": ["canonical_proposal_id"],
                    "additionalProperties": False,
                },
                "annotations": {"readOnlyHint": True, "destructiveHint": False},
            },
            {
                "name": "yuvin_get_consequence_passport_status",
                "description": "Read bounded Consequence Passport service status. This never issues or signs a Passport.",
                "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
                "annotations": {"readOnlyHint": True, "destructiveHint": False},
            },
        ]

    def handle(self, request: Mapping[str, Any]) -> dict[str, Any] | None:
        request_id = request.get("id")
        method = str(request.get("method") or "")
        params = request.get("params") or {}
        if not isinstance(params, Mapping):
            return _json_response(request_id, error={"code": -32602, "message": "params must be an object"})
        if "id" not in request and method.startswith("notifications/"):
            if method == "notifications/initialized":
                self._initialized = True
            return None
        if request.get("jsonrpc") != "2.0":
            return _json_response(request_id, error={"code": -32600, "message": "JSON-RPC 2.0 is required"})
        if method == "initialize":
            requested_version = str(params.get("protocolVersion") or "").strip()
            negotiated_version = requested_version if requested_version in MCP_PROTOCOL_VERSIONS else MCP_DEFAULT_PROTOCOL_VERSION
            self._initialized = True
            return _json_response(
                request_id,
                result={
                    "protocolVersion": negotiated_version,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "yuvin", "version": "0.1.0"},
                    "instructions": "Consequence Layer accepts proposals and reports canonical status. It never grants MCP clients approval or execution authority.",
                },
            )
        if method == "ping":
            return _json_response(request_id, result={})
        if not self._initialized:
            return _json_response(request_id, error={"code": -32002, "message": "initialize is required before this request"})
        if method == "tools/list":
            return _json_response(request_id, result={"tools": self.tools()})
        if method != "tools/call":
            return _json_response(request_id, error={"code": -32601, "message": f"method not found: {method}"})
        tool_name = str(params.get("name") or "").strip()
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, Mapping):
            return _json_response(
                request_id,
                result=_tool_result(
                    {
                        "error": "mcp.arguments_object_required",
                        "label": "Governance request rejected",
                        "next_safe_step": "Pass tool arguments as a JSON object.",
                        "successful": False,
                        "executed": False,
                    },
                    text="Tool arguments must be an object.",
                    is_error=True,
                ),
            )
        if tool_name not in {tool["name"] for tool in self.tools()}:
            return _json_response(request_id, error={"code": -32601, "message": f"method not found: {tool_name}"})
        try:
            if tool_name == "yuvin_list_actions":
                payload = self._service.list_actions()
                return _json_response(request_id, result=_tool_result(payload, text="Listed proposal contracts."))
            if tool_name == "yuvin_propose_action":
                payload = self._service.propose_action(arguments)
                return _json_response(request_id, result=_tool_result(payload, text=payload["plain_reason"]))
            if tool_name == "yuvin_get_consequence_passport_status":
                payload = self._service.get_consequence_passport_status(arguments)
                return _json_response(request_id, result=_tool_result(payload, text=payload["plain_reason"]))
            payload = self._service.get_action_status(arguments)
            return _json_response(request_id, result=_tool_result(payload, text=f"Canonical state: {payload['canonical_state']}."))
        except Exception as exc:
            payload = _safe_error_payload(exc)
            return _json_response(
                request_id,
                result=_tool_result(
                    payload,
                    text="Consequence Layer did not accept this governance request.",
                    is_error=True,
                ),
            )

    def serve(self, input_stream: TextIO = sys.stdin, output_stream: TextIO = sys.stdout) -> None:
        for raw_line in input_stream:
            if len(raw_line.encode("utf-8", errors="ignore")) > MCP_MAX_REQUEST_BYTES:
                response = _json_response(None, error={"code": -32600, "message": "request exceeds the server size limit"})
            else:
                try:
                    request = json.loads(raw_line)
                    if not isinstance(request, Mapping):
                        raise ValueError("request must be an object")
                    response = self.handle(request)
                except Exception:
                    response = _json_response(None, error={"code": -32600, "message": "invalid JSON-RPC request"})
            if response is not None:
                output_stream.write(json.dumps(response, ensure_ascii=True, separators=(",", ":")) + "\n")
                output_stream.flush()


def build_server_from_environment(environ: Mapping[str, str] | None = None) -> YuvinMCPServer:
    env = os.environ if environ is None else environ
    principal = _mcp_principal_from_environment(env)
    settings = YuvinAppSettings.resolve(environ=env)
    container = YuvinServiceContainer.build(settings)
    return YuvinMCPServer(YuvinMCPService(container=container, principal=principal))


def main() -> int:
    try:
        build_server_from_environment().serve()
        return 0
    except Exception as exc:
        detail = str(exc or "").strip()
        if not detail.startswith("YUVIN_MCP_"):
            detail = _error_code(exc)
        sys.stderr.write(f"Consequence Layer MCP server configuration error: {detail}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = [
    "MCP_DEFAULT_PROTOCOL_VERSION",
    "MCP_PROTOCOL_VERSIONS",
    "YuvinMCPServer",
    "YuvinMCPService",
    "build_server_from_environment",
    "main",
]
