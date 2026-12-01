# Stripe Refund Connector Security

- Credentials and webhook secrets are server-held references.
- Live-mode credentials, objects, and events are rejected.
- Refunds bind exact PaymentIntent, Charge, amount, currency, and ceiling.
- Provider acceptance cannot produce `VERIFIED`.
- Unknown fields, stale evidence, identity drift, response ambiguity, and
  missing readback remain non-success.
- Webhook HMAC, timestamp, duplicate keys, mode, replay, ordering, and durable
  acknowledgement are checked without performing business effects.

No other Stripe mutation or universal provider qualification is packaged.
