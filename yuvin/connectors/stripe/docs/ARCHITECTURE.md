# Stripe Refund Connector Architecture

1. A proposal names `issue_refund` and the bound test-mode account.
2. Trusted evidence binds PaymentIntent, Charge, refundable ceiling, amount,
   and currency.
3. Policy and approval authorize the exact refund.
4. The kernel reserves the effect before provider dispatch.
5. The worker leases the server-held restricted key and submits one refund.
6. Independent Stripe refund readback verifies exact provider identity.
7. Only matching source evidence can move the action to `VERIFIED`.

Webhook ingress is a separate trusted boundary. It verifies and durably stores
events before acknowledgement and performs zero business effects.
