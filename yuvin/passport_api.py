"""Trusted-operator API client for Passport CLI commands."""
from __future__ import annotations

import json
import os
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen


DEFAULT_YUVIN_API_URL = "http://127.0.0.1:8765"


class YuvinPassportApiError(RuntimeError):
    def __init__(self, status_code: int, payload: Any) -> None:
        self.status_code = int(status_code)
        self.payload = payload
        super().__init__(f"Consequence Layer Passport API returned {status_code}")


def _base_url(base_url: str = "") -> str:
    return str(base_url or os.environ.get("YUVIN_API_URL") or DEFAULT_YUVIN_API_URL).rstrip("/")


def _operator_headers() -> dict[str, str]:
    token = str(os.environ.get("YUVIN_TRUSTED_OPERATOR_TOKEN") or "").strip()
    if not token:
        raise YuvinPassportApiError(0, {"error": "trusted_operator_token_required"})
    return {"X-Yuvin-Operator-Token": token}


def _decode(body: bytes) -> Any:
    return json.loads(body.decode("utf-8")) if body else {}


def _request(method: str, *, base_url: str, path: str, body: Any = None) -> Any:
    data = json.dumps(body, sort_keys=True).encode("utf-8") if body is not None else None
    headers = _operator_headers()
    if data is not None:
        headers["Content-Type"] = "application/json"
    request = Request(f"{_base_url(base_url)}{path}", data=data, headers=headers, method=method)
    try:
        with urlopen(request, timeout=30) as response:
            return _decode(response.read())
    except HTTPError as exc:
        raise YuvinPassportApiError(exc.code, _decode(exc.read())) from exc
    except URLError as exc:
        raise YuvinPassportApiError(0, {"error": "yuvin_api_unreachable"}) from exc


def passport_status_api(intent_id: str, *, base_url: str = "") -> Any:
    return _request("GET", base_url=base_url, path=f"/api/v2/consequence-passports/{quote(str(intent_id), safe='')}")


def passport_request_api(
    *, action_id: str, expected_state_version: int, command_id: str, base_url: str = ""
) -> Any:
    return _request(
        "POST",
        base_url=base_url,
        path="/api/v2/consequence-passports/issuance",
        body={"action_id": action_id, "expected_state_version": expected_state_version, "command_id": command_id},
    )


def passport_export_api(intent_id: str, *, base_url: str = "") -> Any:
    return _request("GET", base_url=base_url, path=f"/api/v2/consequence-passports/{quote(str(intent_id), safe='')}/download")


def passport_key_status_api(*, base_url: str = "") -> Any:
    return _request("GET", base_url=base_url, path="/api/v2/consequence-passports/trust-bundle")


__all__ = [
    "YuvinPassportApiError",
    "passport_export_api",
    "passport_key_status_api",
    "passport_request_api",
    "passport_status_api",
]
