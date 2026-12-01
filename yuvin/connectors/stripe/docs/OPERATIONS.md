# Stripe Refund Connector Operations

## Configure

1. Use a Stripe test account and restricted test key.
2. Permit only the resources required to read PaymentIntents and Charges and
   create/read refunds.
3. Store the key through Consequence Layer's encrypted secret provider.
4. Bind tenant, environment, account identity, test mode, currency, and refund
   ceilings.
5. Register webhook endpoint bindings server-side when ingress is enabled.
6. Qualify and activate only `issue_refund`.

## Monitor and recover

Monitor canonical state, attempt ownership, idempotency, refund readback lag,
webhook replay/order status, and residual obligations. Reconcile exact effect
metadata and provider identity before retrying an ambiguous request. Live-mode
promotion requires separate controls and qualification.
