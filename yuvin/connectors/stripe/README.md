# Stripe Refund Connector

The packaged Stripe connector contains exactly one governed provider action:
`issue_refund`. It also retains the separate authenticated webhook ingress,
which durably records events and performs zero business effects.

The refund contract binds PaymentIntent, Charge, amount, currency, refundable
ceiling, effect token, idempotency key, and source readback. The package is not
a generic Stripe proxy and declares no PaymentIntent, dispute, customer,
billing, Connect, payout, or Tax mutation.

## Source layout

- `payments_adapter_v2.py`: selected refund dispatch and source readers.
- `runtime_binding.py`: canonical refund dispatch/readback wiring.
- `webhook_ingress_v2.py`: signature-bound durable event ingestion.
- `definitions/stripe.connector.v2.yaml`: the single refund contract.
- `connector.package.v1.json`: console-safe catalog and qualification data.
- `docs/`: selected-action and webhook guidance.
