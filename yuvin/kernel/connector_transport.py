"""Deny-by-default HTTPS transport for connector workers.

Host selection is definition-owned, DNS answers are checked before dispatch,
the validated address is pinned for the socket, redirects are never followed,
and public observations contain hashes rather than bodies or headers.
"""
from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping
from urllib.parse import urlsplit

from yuvin.kernel.action_proposal_intake_contracts import sha256_payload


CONNECTOR_NETWORK_POLICY_SCHEMA_VERSION = "yuvin.connector_network_policy.v1"
HARDENED_HTTP_REQUEST_SCHEMA_VERSION = "yuvin.connector_http_request.v1"
HARDENED_HTTP_RESPONSE_SCHEMA_VERSION = "yuvin.connector_http_response.v1"
_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"})
_FORBIDDEN_CALLER_HEADERS = frozenset(
    {"host", "content-length", "connection", "transfer-encoding"}
)


def _public_address(value: str) -> str:
    try:
        address = ipaddress.ip_address(str(value).strip())
    except ValueError as exc:
        raise ValueError("connector_transport.address_invalid") from exc
    if (
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
    ):
        raise ValueError(f"connector_transport.private_address:{address}")
    return str(address)


def resolve_public_addresses(host: str, port: int) -> tuple[str, ...]:
    try:
        rows = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError("connector_transport.dns_resolution_failed") from exc
    addresses = tuple(
        dict.fromkeys(_public_address(str(row[4][0])) for row in rows)
    )
    if not addresses:
        raise ValueError("connector_transport.dns_resolution_empty")
    return addresses


@dataclass(frozen=True)
class ConnectorNetworkPolicyV1:
    policy_id: str
    allowed_hosts: tuple[str, ...]
    allowed_ports: tuple[int, ...] = (443,)
    connect_timeout_seconds: float = 5.0
    read_timeout_seconds: float = 15.0
    max_request_bytes: int = 1_048_576
    max_response_bytes: int = 4_194_304
    schema_version: str = CONNECTOR_NETWORK_POLICY_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if not self.policy_id.strip():
            raise ValueError("connector_transport.policy_id_required")
        hosts = tuple(str(host).lower().rstrip(".") for host in self.allowed_hosts)
        if not hosts or len(hosts) != len(set(hosts)):
            raise ValueError("connector_transport.allowed_hosts_invalid")
        for host in hosts:
            if (
                "*" in host
                or "{" in host
                or "/" in host
                or "@" in host
                or "." not in host
            ):
                raise ValueError("connector_transport.allowed_host_invalid")
            try:
                ipaddress.ip_address(host)
            except ValueError:
                pass
            else:
                raise ValueError("connector_transport.ip_literal_host_rejected")
        if not self.allowed_ports or any(
            isinstance(port, bool) or port < 1 or port > 65535
            for port in self.allowed_ports
        ):
            raise ValueError("connector_transport.allowed_ports_invalid")
        if self.max_request_bytes < 1 or self.max_response_bytes < 1:
            raise ValueError("connector_transport.size_limit_invalid")


@dataclass(frozen=True, repr=False)
class HardenedHttpRequestV1:
    method: str
    url: str
    headers: Mapping[str, str]
    body: bytes
    schema_version: str = HARDENED_HTTP_REQUEST_SCHEMA_VERSION

    def __post_init__(self) -> None:
        method = str(self.method).upper()
        if method not in _METHODS:
            raise ValueError("connector_transport.method_invalid")
        if not isinstance(self.body, bytes):
            raise ValueError("connector_transport.body_bytes_required")
        for key, value in self.headers.items():
            name = str(key).strip()
            text = str(value)
            if not name or "\r" in name or "\n" in name:
                raise ValueError("connector_transport.header_name_invalid")
            if "\r" in text or "\n" in text:
                raise ValueError("connector_transport.header_value_invalid")
            if name.casefold() in _FORBIDDEN_CALLER_HEADERS:
                raise ValueError("connector_transport.header_forbidden")

    def __repr__(self) -> str:
        return (
            f"HardenedHttpRequestV1(method={self.method!r}, url={self.url!r}, "
            "headers=<redacted>, body=<redacted>)"
        )


@dataclass(frozen=True, repr=False)
class RawHttpResponseV1:
    status_code: int
    headers: Mapping[str, str]
    body: bytes = field(repr=False)


@dataclass(frozen=True, repr=False)
class HardenedHttpResponseV1:
    status_code: int
    response_hash: str
    body_size: int
    outcome_class: str
    body: bytes = field(repr=False, compare=False)
    schema_version: str = HARDENED_HTTP_RESPONSE_SCHEMA_VERSION

    def __repr__(self) -> str:
        return (
            "HardenedHttpResponseV1("
            f"status_code={self.status_code}, response_hash={self.response_hash!r}, "
            f"body_size={self.body_size}, outcome_class={self.outcome_class!r}, "
            "body=<redacted>)"
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "status_code": self.status_code,
            "response_hash": self.response_hash,
            "body_size": self.body_size,
            "outcome_class": self.outcome_class,
            "schema_version": self.schema_version,
        }


def classify_http_outcome(status_code: int) -> str:
    if 200 <= status_code < 300:
        return "response_success_class"
    if status_code in {408, 425, 429} or 500 <= status_code < 600:
        return "ambiguous_or_retryable_readback_first"
    if status_code in {401, 403}:
        return "credential_or_scope_failure"
    if status_code == 409:
        return "provider_conflict_reconcile"
    if 300 <= status_code < 400:
        return "redirect_rejected"
    return "provider_rejected"


class HardenedConnectorTransport:
    def __init__(
        self,
        *,
        policy: ConnectorNetworkPolicyV1,
        resolver: Callable[[str, int], tuple[str, ...]] = resolve_public_addresses,
        sender: Callable[
            [HardenedHttpRequestV1, str], RawHttpResponseV1
        ] | None = None,
    ) -> None:
        self.policy = policy
        self.resolver = resolver
        self.sender = sender or self._send_pinned_https

    def send(self, request: HardenedHttpRequestV1) -> HardenedHttpResponseV1:
        parts = urlsplit(request.url)
        if parts.scheme.casefold() != "https":
            raise ValueError("connector_transport.https_required")
        if parts.username is not None or parts.password is not None:
            raise ValueError("connector_transport.url_credentials_rejected")
        host = str(parts.hostname or "").casefold().rstrip(".")
        if host not in {item.casefold().rstrip(".") for item in self.policy.allowed_hosts}:
            raise ValueError("connector_transport.host_not_allowed")
        port = parts.port or 443
        if port not in self.policy.allowed_ports:
            raise ValueError("connector_transport.port_not_allowed")
        if parts.fragment:
            raise ValueError("connector_transport.url_fragment_rejected")
        if len(request.body) > self.policy.max_request_bytes:
            raise ValueError("connector_transport.request_too_large")
        addresses = tuple(
            dict.fromkeys(_public_address(item) for item in self.resolver(host, port))
        )
        if not addresses:
            raise ValueError("connector_transport.dns_resolution_empty")
        # Select a validated address and pass it to a sender that must pin it.
        raw = self.sender(request, addresses[0])
        if not isinstance(raw, RawHttpResponseV1):
            raise ValueError("connector_transport.response_type_invalid")
        if 300 <= raw.status_code < 400:
            raise ValueError("connector_transport.redirect_rejected")
        if len(raw.body) > self.policy.max_response_bytes:
            raise ValueError("connector_transport.response_too_large")
        return HardenedHttpResponseV1(
            status_code=int(raw.status_code),
            response_hash=sha256_payload(
                {
                    "status_code": int(raw.status_code),
                    "body_sha256": hashlib_sha256(raw.body),
                    "body_size": len(raw.body),
                }
            ),
            body_size=len(raw.body),
            outcome_class=classify_http_outcome(int(raw.status_code)),
            body=bytes(raw.body),
        )

    def _send_pinned_https(
        self, request: HardenedHttpRequestV1, address: str
    ) -> RawHttpResponseV1:
        parts = urlsplit(request.url)
        host = str(parts.hostname or "")
        port = parts.port or 443
        raw_socket = socket.create_connection(
            (address, port), timeout=self.policy.connect_timeout_seconds
        )
        try:
            context = ssl.create_default_context()
            tls_socket = context.wrap_socket(raw_socket, server_hostname=host)
            tls_socket.settimeout(self.policy.read_timeout_seconds)
            path = parts.path or "/"
            if parts.query:
                path += "?" + parts.query
            headers = {str(key): str(value) for key, value in request.headers.items()}
            headers["Host"] = host if port == 443 else f"{host}:{port}"
            headers["Content-Length"] = str(len(request.body))
            headers["Connection"] = "close"
            start = f"{request.method.upper()} {path} HTTP/1.1\r\n"
            lines = "".join(f"{key}: {value}\r\n" for key, value in headers.items())
            tls_socket.sendall(
                (start + lines + "\r\n").encode("iso-8859-1") + request.body
            )
            response = http.client.HTTPResponse(tls_socket)
            response.begin()
            body = response.read(self.policy.max_response_bytes + 1)
            return RawHttpResponseV1(
                status_code=int(response.status),
                headers={str(key).casefold(): str(value) for key, value in response.getheaders()},
                body=body,
            )
        finally:
            raw_socket.close()


def hashlib_sha256(value: bytes) -> str:
    import hashlib

    return "sha256:" + hashlib.sha256(value).hexdigest()


__all__ = [
    "CONNECTOR_NETWORK_POLICY_SCHEMA_VERSION",
    "HARDENED_HTTP_REQUEST_SCHEMA_VERSION",
    "HARDENED_HTTP_RESPONSE_SCHEMA_VERSION",
    "ConnectorNetworkPolicyV1",
    "HardenedConnectorTransport",
    "HardenedHttpRequestV1",
    "HardenedHttpResponseV1",
    "RawHttpResponseV1",
    "classify_http_outcome",
    "resolve_public_addresses",
]
