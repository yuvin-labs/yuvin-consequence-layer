from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient


def _event(
    event_id: str,
    *,
    created: int,
    livemode: bool = False,
    status: str = "succeeded",
) -> bytes:
    return json.dumps(
        {
            "id": event_id,
            "object": "event",
            "type": "payment_intent.succeeded",
            "created": created,
            "livemode": livemode,
            "data": {
                "object": {
                    "id": "pi_webhook_1",
                    "object": "payment_intent",
                    "status": status,
                }
            },
        },
        separators=(",", ":"),
    ).encode("utf-8")


def _signature(payload: bytes, timestamp: int, secret: str) -> str:
    digest = hmac.new(
        secret.encode("utf-8"),
        str(timestamp).encode("ascii") + b"." + payload,
        hashlib.sha256,
    ).hexdigest()
    return f"t={timestamp},v1={digest}"


def _operator_services(*, ingress, binding_provider):
    from yuvin.operator.services import YuvinOperatorServices

    return YuvinOperatorServices(
        action_services=None,
        proposal_intake_service=None,
        canonical_action_flow_service=None,
        product_control_plane=SimpleNamespace(
            operator_dependencies=SimpleNamespace(
                stripe_webhook_ingress=ingress,
                stripe_webhook_binding_provider=binding_provider,
            )
        ),
        consequence_passport_service=None,
        principal_provider=lambda _request: None,
    )


def test_webhook_ingress_persists_replays_and_orders_events(tmp_path):
    """Removing the durable transaction or object head must break this test."""
    from yuvin.connectors.stripe.webhook_ingress_v2 import (
        SQLiteStripeWebhookIngressV2,
    )

    now = 1_700_000_100
    secret = "whsec_unit"
    database = tmp_path / "stripe-events.sqlite3"
    first_payload = _event("evt_first", created=100)

    first = SQLiteStripeWebhookIngressV2(
        database,
        trusted_now=now,
    ).ingest(
        tenant_id="tenant-a",
        endpoint_id="stripe-test",
        raw_payload=first_payload,
        stripe_signature=_signature(first_payload, now, secret),
        webhook_secret=secret,
    )
    restarted = SQLiteStripeWebhookIngressV2(database, trusted_now=now)
    replay = restarted.ingest(
        tenant_id="tenant-a",
        endpoint_id="stripe-test",
        raw_payload=first_payload,
        stripe_signature=_signature(first_payload, now, secret),
        webhook_secret=secret,
    )
    older_payload = _event("evt_older", created=99)
    older = restarted.ingest(
        tenant_id="tenant-a",
        endpoint_id="stripe-test",
        raw_payload=older_payload,
        stripe_signature=_signature(older_payload, now, secret),
        webhook_secret=secret,
    )

    with sqlite3.connect(database) as connection:
        persisted_event_count = connection.execute(
            "SELECT COUNT(*) FROM stripe_webhook_events_v2"
        ).fetchone()[0]
        persisted_outbox_count = connection.execute(
            "SELECT COUNT(*) FROM stripe_webhook_outbox_v2"
        ).fetchone()[0]

    assert first.durable is True
    assert first.business_effect_count == 0
    assert replay.idempotent_replay is True
    assert older.out_of_order is True
    assert persisted_event_count == 2
    assert persisted_outbox_count == 2


def test_webhook_ingress_rejects_stale_invalid_live_and_drifted_events(
    tmp_path,
):
    """Weakening signature, mode, or event-ID binding must break this test."""
    from yuvin.connectors.stripe.webhook_ingress_v2 import (
        SQLiteStripeWebhookIngressV2,
    )

    now = 1_700_000_100
    secret = "whsec_unit"
    ingress = SQLiteStripeWebhookIngressV2(
        tmp_path / "stripe-events.sqlite3",
        trusted_now=now,
    )
    payload = _event("evt_bound", created=100)

    with pytest.raises(ValueError, match="signature_stale"):
        ingress.ingest(
            tenant_id="tenant-a",
            endpoint_id="stripe-test",
            raw_payload=payload,
            stripe_signature=_signature(payload, now - 301, secret),
            webhook_secret=secret,
        )
    with pytest.raises(ValueError, match="signature_invalid"):
        ingress.ingest(
            tenant_id="tenant-a",
            endpoint_id="stripe-test",
            raw_payload=payload,
            stripe_signature=f"t={now},v1=00",
            webhook_secret=secret,
        )
    live = _event("evt_live", created=100, livemode=True)
    with pytest.raises(ValueError, match="live_event_rejected"):
        ingress.ingest(
            tenant_id="tenant-a",
            endpoint_id="stripe-test",
            raw_payload=live,
            stripe_signature=_signature(live, now, secret),
            webhook_secret=secret,
        )

    ingress.ingest(
        tenant_id="tenant-a",
        endpoint_id="stripe-test",
        raw_payload=payload,
        stripe_signature=_signature(payload, now, secret),
        webhook_secret=secret,
    )
    drift = _event("evt_bound", created=100, status="canceled")
    with pytest.raises(ValueError, match="event_id_drift"):
        ingress.ingest(
            tenant_id="tenant-a",
            endpoint_id="stripe-test",
            raw_payload=drift,
            stripe_signature=_signature(drift, now, secret),
            webhook_secret=secret,
        )


def test_webhook_http_route_fails_closed_then_acknowledges_durable_event(
    tmp_path,
):
    """Acknowledging without configured durable ingress must break this test."""
    from yuvin.connectors.stripe.webhook_ingress_v2 import (
        SQLiteStripeWebhookIngressV2,
    )
    from yuvin.operator.routes.stripe_webhooks_v2 import router

    app = FastAPI()
    app.include_router(router)
    client = TestClient(app)
    payload = _event("evt_http", created=100)

    unavailable = client.post(
        "/api/v2/connectors/stripe/webhooks/endpoint-a",
        content=payload,
    )
    assert unavailable.status_code == 503
    assert unavailable.json()["detail"] == {
        "error": "stripe_webhook_not_configured",
        "executed": False,
    }

    now = 1_700_000_100
    secret = "whsec_unit"
    ingress = SQLiteStripeWebhookIngressV2(
        tmp_path / "http-events.sqlite3",
        trusted_now=now,
    )
    app.state.yuvin_operator_services = _operator_services(
        ingress=ingress,
        binding_provider=lambda endpoint_id: {
            "tenant_id": "tenant-a",
            "webhook_secret": secret,
            "endpoint_id": endpoint_id,
        },
    )
    accepted = client.post(
        "/api/v2/connectors/stripe/webhooks/endpoint-a",
        content=payload,
        headers={"stripe-signature": _signature(payload, now, secret)},
    )

    assert accepted.status_code == 200
    body = accepted.json()
    assert body["received"] is True
    assert body["business_effect_count"] == 0
    assert body["event_id_hash"].startswith("sha256:")
    assert "evt_http" not in json.dumps(body)
    with sqlite3.connect(ingress.path) as connection:
        assert connection.execute(
            "SELECT COUNT(*) FROM stripe_webhook_events_v2"
        ).fetchone()[0] == 1


def test_webhook_route_is_mounted_by_the_canonical_operator():
    """Removing the Stripe router from the sole operator pack must fail."""
    from yuvin.operator.routes import mount_operator_routes

    app = FastAPI()
    mount_operator_routes(app)
    paths = {
        route.path
        for route in app.routes
        if hasattr(route, "path")
    }

    assert "/api/v2/connectors/stripe/webhooks/{endpoint_id}" in paths
