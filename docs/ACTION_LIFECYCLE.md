# Consequence Layer Action Lifecycle

The governance kernel is the sole authority for canonical action state.
`VERIFIED` is the only successful terminal state.

## Successful path

```text
PROPOSED
  -> EVIDENCE_VERIFIED
  -> PENDING_APPROVAL
  -> AUTHORIZED
  -> RESERVED
  -> EXECUTING
  -> READBACK_PENDING
  -> VERIFIED
```

- `PROPOSED` records the bounded consequence request.
- `EVIDENCE_VERIFIED` means required evidence was admitted and validated.
- `PENDING_APPROVAL` waits for the bound approval route.
- `AUTHORIZED` permits an attempt; it does not prove an effect.
- `RESERVED` owns the exact effect and semantic lock.
- `EXECUTING` records a prepared connector attempt before dispatch.
- `READBACK_PENDING` separates provider response from trusted observation.
- `VERIFIED` requires identity-bound source readback of the intended result,
  including the exact requested consequence and, when a profile is bound, the
  required reconciliation conjunction.

## Other terminal and durable branches

Policy, approval, ownership, time, or operator decisions can end in
`REJECTED`, `DENIED`, `DUPLICATE_BLOCKED`, `EXPIRED`, `REVOKED`, or
`CANCELLED`. A proven no-effect execution can end in `EXECUTION_FAILED`.

Readback may enter `SETTLEMENT_PENDING` or `COMPENSATION_REQUIRED`.
Compensation is itself governed and ends in `COMPENSATED` or
`COMPENSATION_FAILED`; neither is success for the original action.

## Command contract

Commands bind the action ID, tenant, principal, descriptor, expected state,
expected state version, idempotency key, and required artifacts. A stale
version, identity mismatch, missing reservation, expired capability, or
ambiguous readback fails closed. A command binding is reserved before mutation,
and recovery matches the full request fingerprint rather than only the command
ID. A failed attempt can be retried with the same binding; a reserved binding
reconstructs its committed result and never accepts a changed request.

A readback transition and its attempt resolution are committed in one
persistence transaction. A failure after the transition rolls back both the
action state and the attempt status instead of leaving a false split.

Use `/api/v1/actions/{action_id}/commands/{command}` or the canonical `yuvin
actions command` CLI. Operator projections never write state independently.
