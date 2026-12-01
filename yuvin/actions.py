"""Public action lifecycle exports and Phase 5 API-backed CLI helpers."""
from __future__ import annotations

import json
import os
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

from yuvin.kernel.action_lifecycle import (
    ACTION_LIFECYCLE_SCHEMA_VERSION,
    ActionRecord,
    ActionState,
    ActionTransition,
    ActionTransitionResult,
    InMemoryActionTransitionStore,
    action_state_is_success,
    action_state_is_terminal,
    action_state_transition_receipt_payload,
    allowed_action_transition,
    normalize_action_state,
    validate_action_transition,
    validate_transition_artifacts,
)


DEFAULT_YUVIN_API_URL = "http://127.0.0.1:8765"


class YuvinActionApiError(RuntimeError):
    def __init__(self, status_code: int, payload: Any) -> None:
        self.status_code = int(status_code)
        self.payload = payload
        super().__init__(f"Consequence Layer action API returned {status_code}")


def _api_base(base_url: str = "") -> str:
    return str(base_url or os.environ.get("YUVIN_API_URL") or DEFAULT_YUVIN_API_URL).rstrip("/")


def trusted_action_headers(
    *,
    tenant: str = "",
    principal: str = "",
    roles: str = "",
    idempotency_key: str = "",
) -> dict[str, str]:
    headers = {
        "X-Yuvin-Tenant": str(tenant or os.environ.get("YUVIN_TENANT") or "default").strip(),
        "X-Yuvin-Principal": str(principal or os.environ.get("YUVIN_PRINCIPAL") or "cli:operator").strip(),
        "X-Yuvin-Roles": str(roles or os.environ.get("YUVIN_ROLES") or "viewer,operator_command").strip(),
    }
    if idempotency_key:
        headers["Idempotency-Key"] = str(idempotency_key)
    operator_token = str(os.environ.get("YUVIN_TRUSTED_OPERATOR_TOKEN") or "").strip()
    if operator_token:
        headers["X-Yuvin-Operator-Token"] = operator_token
    return headers


def _decode_response(body: bytes) -> Any:
    text = body.decode("utf-8")
    if not text.strip():
        return {}
    return json.loads(text)


def _request_json(method: str, base_url: str, path: str, *, headers: dict[str, str], body: Any = None) -> Any:
    data = None
    request_headers = dict(headers)
    if body is not None:
        request_headers["Content-Type"] = "application/json"
        data = json.dumps(body, sort_keys=True).encode("utf-8")
    req = Request(f"{_api_base(base_url)}{path}", data=data, headers=request_headers, method=method)
    try:
        with urlopen(req, timeout=30) as response:
            return _decode_response(response.read())
    except HTTPError as exc:
        payload = _decode_response(exc.read())
        raise YuvinActionApiError(exc.code, payload) from exc
    except URLError as exc:
        raise YuvinActionApiError(0, {"error": "yuvin_api_unreachable", "plain_reason": str(exc)}) from exc


def list_actions_api(
    *,
    base_url: str = "",
    tenant: str = "",
    principal: str = "",
    roles: str = "",
    state: str = "",
    process_id: str = "",
    limit: int = 100,
) -> Any:
    query = urlencode(
        {
            key: value
            for key, value in {
                "state": state,
                "process_id": process_id,
                "limit": str(limit),
            }.items()
            if value
        }
    )
    path = "/api/v1/actions" + (f"?{query}" if query else "")
    return _request_json("GET", base_url, path, headers=trusted_action_headers(tenant=tenant, principal=principal, roles=roles))


def get_action_api(
    action_id: str,
    *,
    base_url: str = "",
    tenant: str = "",
    principal: str = "",
    roles: str = "",
) -> Any:
    path = f"/api/v1/actions/{quote(str(action_id), safe='')}"
    return _request_json("GET", base_url, path, headers=trusted_action_headers(tenant=tenant, principal=principal, roles=roles))


def send_action_command_api(
    action_id: str,
    command: str,
    *,
    expected_state: str,
    expected_state_version: int,
    command_id: str,
    base_url: str = "",
    tenant: str = "",
    principal: str = "",
    roles: str = "",
    note: str = "",
) -> Any:
    path = f"/api/v1/actions/{quote(str(action_id), safe='')}/commands/{quote(str(command), safe='')}"
    payload = {
        "expected_state": expected_state,
        "expected_state_version": int(expected_state_version),
        "note": note,
    }
    headers = trusted_action_headers(
        tenant=tenant,
        principal=principal,
        roles=roles or "operator_command",
        idempotency_key=command_id,
    )
    return _request_json("POST", base_url, path, headers=headers, body=payload)


__all__ = [
    "ACTION_LIFECYCLE_SCHEMA_VERSION",
    "ActionRecord",
    "ActionState",
    "ActionTransition",
    "ActionTransitionResult",
    "InMemoryActionTransitionStore",
    "YuvinActionApiError",
    "action_state_is_success",
    "action_state_is_terminal",
    "action_state_transition_receipt_payload",
    "allowed_action_transition",
    "get_action_api",
    "list_actions_api",
    "normalize_action_state",
    "send_action_command_api",
    "trusted_action_headers",
    "validate_action_transition",
    "validate_transition_artifacts",
]
