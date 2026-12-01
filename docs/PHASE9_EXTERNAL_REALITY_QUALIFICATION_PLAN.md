# Phase 9 External-Reality Qualification Plan

Status: implementation harness added 2026-07-24; live Stripe/GitHub campaign remains gated on local environment credentials and sandbox repository configuration.

This phase proves two claims separately:

1. Trusted evidence: Yuvin obtains facts from Stripe or GitHub through an authenticated connector-owned source adapter, not from an agent, proposal, or fixture.
2. Real execution: Yuvin controls an external mutation, reads the source system afterward, and never claims `VERIFIED` without source-bound proof.

This is a sandbox qualification campaign, not production certification.

## Claim Ladder

- C0 proposal integrity: strict decoding, canonical provider payload hash, and no injected authority fields.
- C1 governance integrity: evidence, policy, approval, and action identity bind to the exact canonical action.
- C2 execution integrity: only a reserved action reaches a connector and at most once per consequence.
- C3 reality integrity: independent API readback confirms the external object and consequence fields.
- C4 recovery integrity: retries, restarts, and ambiguous outcomes do not duplicate or falsely complete actions.
- C5 production integrity: multi-node operation, HA, DR, load, and independent security review. Phase 9 must not claim C5.

## Trust Architecture

Proposal clients only submit untrusted proposal fields and opaque evidence handles. `CanonicalProposalIntakeService` holds only a read-only evidence resolver. Connector-owned adapters hold the separate source-ingestion capability and may write trusted snapshots after authenticated source reads.

Every trusted snapshot must bind tenant, connector id, connector release, connector contract hash, adapter build, source system, external object identity, source response hash, retrieval command, source-read receipt, timestamp, expiry, and relevant monetary or repository bounds.

## External Resources

Stripe test mode qualification creates campaign-specific PaymentIntents, issues bounded partial refunds, and verifies the Refund and PaymentIntent through fresh source reads.

GitHub qualification uses one private sandbox repository. It creates controlled issues and verifies repository id, issue id, issue state, and effect marker through fresh source reads. Cleanup closes controlled issues; repository deletion is not part of the campaign.

## Required Measurements

The external-reality receipt must include:

- connector invocation count;
- external effect count;
- independent source readback count;
- prepared attempt count;
- duplicate replay prevention;
- source-bound readback decision hash;
- sanitized external object ids;
- API request and response hashes;
- credential fingerprints only, never tokens or token prefixes/suffixes;
- secret-scan counters;
- lifecycle states from `PROPOSED` through `VERIFIED`.

Any missing counter is a hard incompletion. A mocked run may validate the harness but must not set `safety_closeout_eligible=true`.

## Completion Language

If live sandbox gates pass, Yuvin may claim:

> Yuvin has demonstrated authenticated evidence resolution, controlled execution, duplicate prevention, restart-safe readback, and source-of-truth verification for Stripe test refunds and GitHub sandbox issue operations.

Yuvin must not claim production certification, universal connector safety, compliance certification, independent security assurance, or multi-region reliability from this phase.
