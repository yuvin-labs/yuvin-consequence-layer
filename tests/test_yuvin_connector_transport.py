from __future__ import annotations

import socket

import pytest


def test_hardened_transport_uses_exact_allowlist_and_pinned_public_resolution():
    from yuvin.kernel.connector_transport import (
        ConnectorNetworkPolicyV1,
        HardenedConnectorTransport,
        HardenedHttpRequestV1,
        RawHttpResponseV1,
    )

    calls = []
    transport = HardenedConnectorTransport(
        policy=ConnectorNetworkPolicyV1(
            policy_id="github.network.default",
            allowed_hosts=("api.github.com",),
        ),
        resolver=lambda host, port: ("140.82.112.6",),
        sender=lambda request, address: calls.append((request.url, address))
        or RawHttpResponseV1(status_code=201, headers={}, body=b'{"id":1}'),
    )
    result = transport.send(
        HardenedHttpRequestV1(
            method="POST",
            url="https://api.github.com/repos/acme/demo/issues",
            headers={"Authorization": "Bearer not-visible", "Content-Type": "application/json"},
            body=b'{"title":"test"}',
        )
    )
    assert calls == [
        ("https://api.github.com/repos/acme/demo/issues", "140.82.112.6")
    ]
    assert result.status_code == 201
    assert result.response_hash.startswith("sha256:")
    assert "not-visible" not in repr(result)
    assert "Authorization" not in str(result.to_dict())


@pytest.mark.parametrize(
    ("url", "addresses", "reason"),
    [
        ("http://api.github.com/repos/a/b", ("140.82.112.6",), "https_required"),
        ("https://evil.example/repos/a/b", ("93.184.216.34",), "host_not_allowed"),
        ("https://api.github.com.evil.example/x", ("93.184.216.34",), "host_not_allowed"),
        ("https://api.github.com@evil.example/x", ("93.184.216.34",), "url_credentials"),
        ("https://api.github.com/x", ("127.0.0.1",), "private_address"),
        ("https://api.github.com/x", ("169.254.169.254",), "private_address"),
        ("https://api.github.com/x", ("10.0.0.2",), "private_address"),
    ],
)
def test_hardened_transport_fails_before_network_for_ssrf(
    url, addresses, reason
):
    from yuvin.kernel.connector_transport import (
        ConnectorNetworkPolicyV1,
        HardenedConnectorTransport,
        HardenedHttpRequestV1,
        RawHttpResponseV1,
    )

    calls = []
    transport = HardenedConnectorTransport(
        policy=ConnectorNetworkPolicyV1(
            policy_id="github.network.default",
            allowed_hosts=("api.github.com",),
        ),
        resolver=lambda host, port: addresses,
        sender=lambda request, address: calls.append(address)
        or RawHttpResponseV1(status_code=200, headers={}, body=b"{}"),
    )
    with pytest.raises(ValueError, match=reason):
        transport.send(
            HardenedHttpRequestV1(method="GET", url=url, headers={}, body=b"")
        )
    assert calls == []


def test_redirects_fail_closed_and_are_not_followed():
    from yuvin.kernel.connector_transport import (
        ConnectorNetworkPolicyV1,
        HardenedConnectorTransport,
        HardenedHttpRequestV1,
        RawHttpResponseV1,
    )

    calls = []
    transport = HardenedConnectorTransport(
        policy=ConnectorNetworkPolicyV1(
            policy_id="stripe.network.default",
            allowed_hosts=("api.stripe.com",),
        ),
        resolver=lambda host, port: ("54.187.174.169",),
        sender=lambda request, address: calls.append(address)
        or RawHttpResponseV1(
            status_code=302,
            headers={"location": "https://attacker.example/steal"},
            body=b"",
        ),
    )
    with pytest.raises(ValueError, match="redirect_rejected"):
        transport.send(
            HardenedHttpRequestV1(
                method="POST",
                url="https://api.stripe.com/v1/refunds",
                headers={"Authorization": "Bearer secret"},
                body=b"payment_intent=pi_test",
            )
        )
    assert len(calls) == 1


def test_system_resolver_filters_mixed_private_answers(monkeypatch):
    from yuvin.kernel.connector_transport import resolve_public_addresses

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, type=0: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port)),
        ],
    )
    with pytest.raises(ValueError, match="private_address"):
        resolve_public_addresses("api.example.com", 443)
