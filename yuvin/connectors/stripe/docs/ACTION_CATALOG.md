# Stripe Refund Action Catalog

| Action | Consequence | Required readback |
|---|---|---|
| `issue_refund` | Create one bounded test-mode refund against an exact Charge | Exact refund, PaymentIntent, Charge, amount, currency, and status |

The package manifest and runtime registry must contain this exact one-action
set. Any other Stripe action identifier is rejected as
`connector.action_not_declared`.

Webhook ingress is a selected non-action capability. It authenticates and
stores events but cannot dispatch a provider effect.
