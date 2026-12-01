# Consequence Layer Product Definition

## Canonical product

Consequence Layer is the supported product identity.

Consequence Layer controls consequential actions proposed by AI systems. It requires
evidence, policy, authorization, controlled execution, source-of-truth
verification, and an auditable receipt before an action can be treated as
successful.

## Users and use cases

Consequence Layer serves platform, security, risk, operations, connector, and audit teams
that govern high-impact automation such as infrastructure changes, financial
operations, access control, regulated approvals, and customer-support effects.

## Supported product boundary

The product includes:

- the canonical action contract and lifecycle;
- evidence admission, policy, approval, revocation, and authorization leases;
- effect reservations, semantic locks, and dispatch capabilities;
- GitHub `create_issue`/`close_issue` and Stripe `issue_refund` definitions,
  governed runtime bindings, and the zero-business-effect Stripe webhook
  ingress;
- trusted source readback, settlement, obligations, and compensation;
- SQLite persistence and the optional PostgreSQL persistence extra;
- operator console, API, CLI, and the sole `governance` profile;
- secret-free Consequence Passport issuance and verification.

`VERIFIED` is the only successful terminal action state. All other terminal
states describe rejection, denial, cancellation, expiration, revocation,
duplicate prevention, execution failure, or compensation outcomes.

## Product principles

- One canonical transition service writes action state.
- Authorization permits an attempt; it does not prove execution or success.
- Effect-bearing dispatch requires current ownership and a prepared attempt.
- Verification requires identity-bound source readback.
- Unknown, stale, missing, or contradictory inputs fail closed.
- Receipts are secret-free and reconstructable without trusting agent prose.

## Qualification limits

GitHub and Stripe packages provide exactly three connector contracts, not
universal provider certification. Each deployed action still requires evidence
for its credentials, policy, identity, source readback, idempotency, rate
limits, compensation, and operating environment.

Consequence Passport signs a bounded record of governance evidence. It is not
a regulatory opinion, a guarantee that an external system is truthful, or a
substitute for deployment qualification.

Repository-local tests and release inspection do not establish independent
security, accessibility, legal, operational, or customer-pilot approval.

## Non-goals

Consequence Layer is not a foundation model, a prompt framework, a self-authorizing agent,
or a claim that every connector and topology is production-ready. It does not
guarantee that compensation can restore every external business state.
