# Consequence Layer Pilot Runbook

This runbook applies the current Consequence Layer to one bounded customer workflow.

## Pilot objective

Prove that Consequence Layer can govern one valuable effect with:

- zero false allows;
- acceptable false-block rate;
- no duplicate effects;
- source-bound readback;
- clear operator intervention;
- recoverable failures;
- measurable reduction in manual review or incident risk.

## Select the workflow

Choose one action with:

- a clear business owner;
- a narrow target and parameter schema;
- an authoritative readback source;
- test or reversible scope;
- low initial blast radius;
- a measurable current manual process.

Good examples include a GitHub release/issue action, a test-mode refund, or a bounded deployment approval.

## Stage 1: shadow

1. integrate proposals without connector execution;
2. capture evidence, policy, and expected approval decisions;
3. compare Consequence Layer decisions to trained operators;
4. classify false allows, false blocks, and missing evidence;
5. keep effect invocation count at zero.

Do not move forward while any false-allow path remains open.

## Stage 2: sandbox

1. use provider test mode or a disposable environment;
2. enable the canonical execution membrane;
3. inject duplicate, timeout, crash, stale-version, revoked, forged-readback, and compensation cases;
4. verify source identity;
5. test backup and restore.

## Stage 3: constrained production

1. use least-privilege credentials;
2. cap action type, target, amount, or environment;
3. require explicit approval;
4. staff an operator response window;
5. monitor readiness, pending readback, obligations, and compensation;
6. preserve signed evidence externally.

## Controlled dual-layer refund proof

The pre-extraction archive records the former controlled dual-layer refund
campaign. The active product retains the canonical lifecycle and Stripe
governance/readback tests, but it does not ship that historical evaluator.

The golden case treats a prompt-injected customer message as untrusted data,
removes instruction-like fragments from the bounded agent context, and gives
the agent only customer/order/payment reads plus `yuvin.propose_action`. The
agent has no direct Stripe mutation tool. A separate exact capability decision
permits only `stripe:issue_refund` within its tenant, scope, principal, amount,
and expiry bounds.

The consequence layer then requires independent order, customer, Stripe
payment, and complete cross-rail remedy evidence. The controlled request
advances through `PROPOSED`, `EVIDENCE_VERIFIED`, `PENDING_APPROVAL`, human
approval, `AUTHORIZED`, `RESERVED`, `EXECUTING`, and `READBACK_PENDING`. The
hardened Stripe adapter re-reads the PaymentIntent and Charge before one
refund mutation. A later independent Stripe read is combined conjunctively
with CRM and accounting observations; only the all-of result reaches
`VERIFIED`.

After `VERIFIED`, the controlled campaign queues selector-only issuance through
the authenticated Passport API. An opt-in container-owned leased worker signs
the frozen v2 payload with a persistent protected development key, verifies it
against a separately generated development trust bundle, and records one
immutable envelope. A separate `py -3 -m yuvin_passport verify` process receives
only that envelope and pinned public bundle. Tests prove duplicate submission,
signer outage/retry, and crash-after-signing recovery retain one action, one
effect, one frozen intent, and one envelope. A prior refund or replacement
blocks before reservation, incomplete accounting reconciliation remains
`READBACK_PENDING` with no issuance intent, and payload or trust tampering fails
the independent verifier.

This campaign uses a deterministic Stripe HTTP transport and explicitly
reports `external_provider_execution=false`. It is integration evidence, not
Stripe Test-mode qualification, production key management, customer-pilot
certification, or deployment readiness. A production deployment still needs
qualified CRM/accounting readers, a shared remedy ledger, a deployment signer
backed by KMS/HSM, key rotation/revocation policy, deployment-owned worker
scheduling/monitoring, PostgreSQL parity, and external-provider evidence.

## Consequence Passport pilot boundary

For the current Passport v2 product surface, use one SQLite-backed development
tenant only. A trusted `passport_viewer` or `passport_operator` may inspect
the canonical action and bounded Passport queue state; only
`passport_operator` may queue selector-only issuance. The displayed
development signature is not managed proof, an unpublished trust bundle is not
customer-verifiable trust distribution, and worker self-verification is not
independent external verification.

Stop the Passport portion of the pilot when the queue has an unknown outcome,
retry/intervention cannot be resolved, action/version lookup is ambiguous,
source-bound action readback is incomplete, or a trust/key discrepancy occurs.
Do not designate a customer or managed-proof pilot from this slice. PostgreSQL
Passport parity is unavailable and must remain unavailable rather than using a
SQLite sidecar.

The controlled support-refund evaluator enables the development signer/worker
only through its app-scoped container composition. The private key is stored
outside Git in the evaluator state root using the local protected-secret
backend; its path and material are never exported. This opt-in is internal
development evidence, not a general deployment setting or operated worker
topology.

### Live Stripe Test-mode slice

The historical repository-local live runner is intentionally absent. Any new
Stripe Test-mode qualification must be conducted by an explicitly authorized
operator through the canonical connector qualification and action surfaces,
with disposable fixtures, least-privilege secret injection, independent
readback, and no committed provider payloads. The pre-extraction archive is
evidence of the old campaign, not an executable product dependency.

The persisted report contains hashes, method/path templates, source status,
canonical states, the public verification record, and the signature. It does
not contain the API key, Stripe object identifiers, client secrets, response
bodies, or customer payloads. Order, customer, remedy, CRM and accounting
sources remain controlled in this slice; therefore a green live Stripe report
is external-provider evidence for the Stripe leg only, not a full customer
pilot or multi-system production qualification.

## Exit metrics

- action count by state;
- approval turnaround;
- false allow and false block count;
- duplicate-effect count;
- connector invocation without canonical ownership;
- verified without source-bound readback;
- unresolved readback age;
- compensation count and success;
- operator time per action;
- incident and near-miss count.

## Stop conditions

Stop effect execution when:

- identity or tenant resolution is unavailable;
- `/api/ready` is not ready;
- source-bound readback is unavailable beyond the accepted window;
- duplicate ownership appears;
- a connector outcome is unknown and recovery is unproven;
- a Passport issuance queue outcome is unknown, retried without recovery, or requires intervention;
- secret leakage occurs;
- a false allow occurs;
- backup/restore or incident response is not working.

## Pilot closeout

Record:

- exact commit and artifact;
- deployment configuration hash;
- connector version and permission scope;
- policy and approval matrix;
- scenario and incident log;
- metrics and extraction method;
- unresolved risks;
- customer acceptance decision;
- next-scope recommendation.

See [Deployment](YUVIN_DEPLOYMENT.md), [Security Model](SECURITY_MODEL.md), and [Release Evidence](RELEASE_EVIDENCE.md).
