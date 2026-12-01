# Yuvin Deep Governance Completion Plan

Status: software implementation complete; external release qualification blocked

Date: 2026-07-28

Product: Yuvin Consequence Governance Runtime

Scope: canonical authority enforcement, governance of governance,
consequence-closure workers, connector consequence semantics, PostgreSQL
multi-instance ownership, operations, migration, and release qualification

The historical compaction anchor and dedicated worklog are preserved on the
immutable `archive/pre-yuvin-only-extraction` Git ref.

Implementation closeout:

- all deep-governance Phases 0-10 are software-implemented;
- the current final gate owns 210 backend tests plus the console unit/build
  gates and has zero validation failures;
- the deterministic Phase 10 closeout reports
  `all_ten_phase_software_implemented=true`;
- `plan_definition_of_done_complete=false` and
  `enterprise_release_qualified=false` because the definition of done includes
  independent and deployment-specific evidence that the repository cannot
  self-issue.

## 1. Executive decision

Yuvin should not be rebuilt as a conventional policy gateway, agent framework,
or workflow engine. Its distinctive value is that it separates what an AI says
from what reality permits and what reality eventually proves.

The current repository already has the hard center of that product:

- immutable action identity;
- a canonical lifecycle with one state authority;
- optimistic state versions;
- effect reservations and semantic locks;
- prepared connector attempts;
- one-time connector dispatch capabilities;
- exact source-bound readback;
- delayed settlement and compensation contracts;
- durable local command, work, outbox, and receipt records.

The remaining problem is not a missing collection of features. It is a set of
unclosed control loops:

1. rich policy and approval logic exists, but the canonical approval command
   still defaults to a role check;
2. authority is represented as artifacts but is not yet closed into one
   kernel-verifiable, live authorization object;
3. product-control configuration can be activated beside the action lifecycle
   rather than through it;
4. recovery contracts exist, but the default readback and compensation owners
   stop at "next step required";
5. the one-time connector worker foundation is not yet the universal production
   dispatch path;
6. all durable ownership still ends at one local SQLite database.

The target is a **proof-carrying consequence control plane**.

In that control plane, an action may be attempted only when Yuvin can
deterministically prove:

- which immutable policy revision applied;
- which approval route applied;
- which principals approved which route steps;
- why those principals were eligible at that time;
- that requester/approver/executor separation still holds;
- that the approval and policy are not expired or revoked;
- that the exact action, parameters, target, connector release, evidence set,
  exposure budget, state version, and environment are bound;
- that one current owner holds the effect and dispatch generations;
- that a one-time dispatch capability was redeemed before provider egress;
- and, after dispatch, what the independent source of truth actually shows.

This plan deliberately does not promise distributed "exactly once" effects.
External systems cannot generally provide that guarantee. Yuvin should promise
and prove:

> one current consequence owner, one prepared attempt identity, no blind retry
> after uncertain effect, deterministic reconciliation, and no success without
> source-bound verification.

Effective authority is always an intersection, never a union:

```text
trusted identity entitlement
  intersection active policy permission
  intersection mandate and exposure scope
  intersection connector capability
  intersection exact action descriptor
  intersection admitted evidence decision
  intersection approval-route quorum
  intersection delegation constraints
  intersection current revocation epoch
```

Possessing any one element—especially a role, descriptor, approval string, or
connector credential—cannot substitute for the complete intersection.

## 2. Honest validated baseline

### 2.1 Authority

`core/universal/agent_os/action_command_service.py` contains
`SimpleAuthorityService`. It verifies trusted roles, but it does not load and
evaluate the active product policy, active approval route, approval quorum,
self-approval restrictions, approval revocation, or aggregate consequence
limits.

`yuvin/service_container.py` constructs the canonical action command service
without injecting a richer authority implementation.

`core/universal/agent_os/product_trust_contracts.py` already contains:

- immutable `PolicyIRV1`;
- deterministic policy evaluation;
- immutable `ApprovalRouteV1`;
- quorum, role, expiry, and self-approval evaluation;
- identity, evidence-source, and outcome-verification contracts;
- a durable tenant-scoped product-trust registry.

The gap is integration and closure, not absence of policy code.

The current gap is stronger than a missing evaluator injection:
`ActionCommandService` constructs `AUTHORITY_DECISION` and `POLICY_SNAPSHOT`
artifact references from the approval command itself. With the current
self-resolving artifact resolver, transition validation proves that the
references are safe and action-bound, but not that a trusted policy engine or
approval authority produced their semantic payload. Those command-derived
artifacts must be replaced, not merely supplemented, by durable closed
authority records.

### 2.2 Product-control commands

`dashboard/product_control_command_descriptors.py` signs and binds command
descriptors, but:

- it declares approval or step-up receipt requirements without resolving and
  validating those receipt references;
- its local default signing secret is unsuitable for production;
- a compatibility route can issue a descriptor without a compiled candidate
  hash.

The compatibility execution path has an additional mutation-order defect: it
can activate a candidate and only afterward compare the resulting content hash
with the descriptor. A mismatch can therefore return an error after the active
configuration has already changed. Candidate compilation and hash validation
must happen before any activation, and compile/validate/activate/journal must
share an atomic command boundary.

The safer compiled-context route already exists and should become the only
mutating route.

### 2.3 Consequence ownership and dispatch

`core/universal/agent_os/action_state_store.py` atomically reserves:

- effect identity;
- semantic lock;
- mandate use;
- state transition;
- prepared connector attempt.

`core/universal/agent_os/action_execution_attempts.py` records dispatch start
before calling a connector and moves both connector responses and connector
exceptions toward readback.

`core/universal/agent_os/connector_worker.py` already provides:

- exact dispatch-grant binding;
- short-lived signed one-time capabilities;
- worker and deployment binding;
- request-hash binding;
- credential-lease binding;
- replay consumption before provider invocation.

The gap is a common distributed ownership epoch and mandatory production
routing through this boundary.

### 2.4 Readback and closure

`core/universal/agent_os/action_readback_transitions.py` performs exact
source-binding checks over action, effect, operation, commit token, readback
plan, and source system before allowing a readback-driven transition.

`core/universal/agent_os/action_delayed_consequences.py` models settlement,
compensation claims, child compensation actions, resolution, and failure.

`core/universal/agent_os/action_command_work.py` persists readback and
compensation work, but its default kernels only report that polling or a claim
is still required.

The gap is a real, leased, crash-recoverable closure runtime.

### 2.5 Deployment

The supported runtime remains one app process with local SQLite. Product
topology contracts describe PostgreSQL workers, but there is no canonical
PostgreSQL store, deployed worker fleet, multi-node failover evidence, or
backup/restore qualification.

## 3. Product theorem

The plan is organized around one product theorem:

> A consequential action is safe enough to attempt only if its authority,
> ownership, execution, and closure proofs form one unbroken, versioned chain.

The chain is:

```text
proposal envelope
  -> governance-context snapshot
  -> policy decision
  -> approval-route satisfaction
  -> authorization lease
  -> consequence reservation
  -> prepared connector attempt
  -> fenced one-time dispatch
  -> source observation
  -> readback/settlement/compensation closure
  -> terminal receipt chain
```

Each arrow is:

- tenant-bound;
- action-bound;
- hash-bound;
- state-version-bound where applicable;
- generated or verified by a trusted Yuvin component;
- durably recorded;
- independently replayable;
- invalid when required input is missing or contradictory.

## 4. Non-negotiable invariants

### 4.1 Canonical state

1. The canonical transition service is the only action-state writer.
2. `VERIFIED` is the only successful terminal state.
3. `AUTHORIZED` means permission to attempt, not execution or completion.
4. A connector response is an observation, never a successful action state.
5. Historical and compatibility records are read-only projections.

### 4.2 Authority

6. A role never constitutes authority by itself.
7. The kernel accepts only a closed authorization lease produced from trusted,
   durable inputs.
8. The lease binds the exact action identity, effect, target, parameters,
   connector release, tenant, environment, workflow, policy revision, approval
   route revision, evidence digest, requester, state version, validity window,
   and revocation generation.
9. The approver cannot approve an action they requested when the route forbids
   it.
10. Duplicate approvals by one principal cannot satisfy a quorum.
11. Delegation cannot grant more scope, duration, amount, or action types than
    the delegator possesses.
12. Denial and revocation dominate approval until dispatch begins.
13. After dispatch begins, revocation cannot pretend that no effect occurred;
    the action enters readback and, if necessary, mitigation or compensation.

### 4.3 Ownership and distribution

14. One action has one current state version.
15. One named effect has one current owner generation within its trusted
    external authority domain.
16. One semantic lock and one mandate/exposure reservation have one current
    owner generation.
17. Every leased worker operation carries a database-issued fencing epoch.
18. A stale worker cannot mint credentials, redeem a dispatch capability, or
    commit a transition.
19. Database time, not worker wall-clock time, owns lease expiry.
20. A connector action without safe provider idempotency cannot be
    automatically retried after an ambiguous dispatch.
21. Outbox publication is at-least-once and consumers are inbox-idempotent.
22. No distributed component may infer success from missing work or lost
    messages.
23. Database restore or primary promotion increments a cluster generation and
    activates a reality-reconciliation barrier before related dispatch resumes.
24. Tenant identity controls access, while external authority-domain identity
    controls collision. Two tenants connected to the same provider account
    cannot reserve the same external effect independently.

### 4.4 Closure

25. Every effect-bearing action has a connector-specific readback contract.
26. Readback evidence comes from a trusted source reader, not the proposing
    agent or the connector response.
27. Uncertain outcomes have explicit classes and deadlines.
28. Compensation is a separate governed child action.
29. The parent action preserves the original consequence and links to the child.
30. Irreversible effects use containment, mitigation, obligation, and
    intervention; they are never labeled compensatable.
31. Settlement pending is not success.
32. Compensation completed is not equivalent to the original action
    succeeding.

### 4.5 Trust and secrets

33. Production command and dispatch signing keys come from a deployment trust
    root with key identifiers and rotation records.
34. Local fallback keys are permitted only under an explicit loopback local
    profile and must fail startup elsewhere.
35. Workers receive short-lived credential leases, not long-lived provider
    secrets.
36. Receipts contain secret references and hashes, never raw credentials.

## 5. Target architecture

```mermaid
flowchart TD
    A["Agent or MCP proposal"] --> B["Canonical proposal intake"]
    B --> C["Governance context freezer"]
    C --> D["Policy decision compiler"]
    D --> E{"Decision"}
    E -->|"deny"| X["Rejected or denied"]
    E -->|"need evidence"| F["Proof hold"]
    E -->|"need approval"| G["Approval graph"]
    F --> C
    G --> H["Authority closure service"]
    H --> I["Short-lived authorization lease"]
    I --> J["Canonical transition to AUTHORIZED"]
    J --> K["Atomic consequence reservation"]
    K --> L["Effect + lock + mandate + exposure + authority generations"]
    L --> M["Prepared connector attempt"]
    M --> N["Fenced one-time dispatch capability"]
    N --> O["Credential broker and controlled egress"]
    O --> P["External system"]
    P --> Q["Trusted source observer"]
    Q --> R["Readback decision"]
    R -->|"exactly verified"| S["VERIFIED"]
    R -->|"lag or asynchronous"| T["Settlement worker"]
    R -->|"partial or divergent"| U["Recovery case"]
    U --> V["Governed compensation or mitigation child action"]
    V --> Q
```

The architecture has five cooperating but non-overlapping authorities:

1. **Configuration authority** compiles immutable policy, approval, identity,
   evidence, connector, and outcome-verification revisions.
2. **Decision authority** evaluates those exact revisions against an action.
3. **Canonical state authority** alone transitions the action.
4. **Consequence ownership authority** atomically reserves and fences dispatch.
5. **Reality authority** accepts only trusted source observations for closure.

None may substitute for another.

## 6. New Yuvin-native contracts

These contracts are proposed names. Implementers may adjust names while
preserving the semantics and versioning.

### 6.1 `GovernanceContextSnapshotV2`

Purpose: freeze every fact on which policy and approval selection depend.

Required fields:

- tenant and environment;
- workflow-pack ID and immutable revision;
- action, proposal, effect, operation, target, and parameter hashes;
- connector ID, release ID, contract hash, connection-binding hash;
- requester principal, authentication assurance, role and group snapshot;
- admitted evidence IDs, content hashes, source identities, freshness;
- amount, currency, account/resource, aggregate-exposure dimensions;
- applicable policy and route selectors;
- action state and state version;
- snapshot time from the durable store;
- snapshot content hash.

Rules:

- the snapshot is created by a trusted service, never accepted from the caller;
- the agent does not choose the workflow, policy, approval route, or authority
  domain; trusted workflow and connector bindings select them;
- all caller-provided values are independently recomputed;
- unknown selector inputs block closure;
- multiple equally applicable policy bindings fail as
  `ambiguous_policy_binding`;
- policy and approvals bind to the snapshot hash;
- a changed action or connector contract requires a new snapshot and new
  authorization.

### 6.2 `PolicyDecisionReceiptV2`

Purpose: prove deterministic evaluation of the active policy revision.

Required fields:

- governance snapshot hash;
- exact policy ID, revision, and content hash;
- evaluator build and ruleset hash;
- decision: deny, require evidence, require approval, or allow to attempt;
- matched rule IDs and normalized reason codes;
- derived approval-route ID;
- mandate and aggregate-exposure requirements;
- required readback, settlement, and compensation profile IDs;
- decision time and maximum authorization lifetime;
- decision receipt hash and issuer key ID.

Rules:

- deny dominates all other decisions;
- unrecognized decision or rule kind fails closed;
- policy evaluation is pure and replayable;
- policy text or LLM output cannot be evaluated at runtime;
- natural-language tools may author drafts only; activation compiles typed IR.

### 6.3 `ApprovalAttestationV2`

Purpose: represent one trusted principal's approval of one exact consequence.

Required fields:

- tenant, environment, action and governance snapshot hashes;
- route, revision, step, and policy decision hashes;
- principal ID and identity-provider session/credential assurance reference;
- authenticated issuer/subject/session fingerprint, `jti`, `acr`, `amr`, and
  `auth_time` where the identity provider supplies them;
- eligible role/group facts resolved server-side;
- approval decision;
- issued, expiry, and optional revocation time;
- delegation-chain hash if delegated;
- step-up authentication receipt reference when required;
- unique attestation ID and signature/key ID.

Rules:

- callers submit intent; the server issues the attestation;
- one principal counts once per route step;
- future-dated approvals and approvals outside step-up freshness are rejected;
- a later deny or revocation invalidates the route closure;
- approval does not survive action mutation;
- approval does not grant execution credentials.

### 6.4 `ApprovalRouteClosureReceiptV2`

Purpose: prove the full route, rather than merely carrying approval references.

Required fields:

- route revision and content hash;
- ordered route-step decisions;
- accepted and rejected attestation IDs;
- quorum per step;
- requester/approver/executor separation result;
- delegation and step-up results;
- route closure time;
- earliest expiry of all authority inputs;
- revocation watermark;
- closure receipt hash.

### 6.5 `AuthorizationLeaseV2`

Purpose: convert closed authority into short-lived permission to reserve a
consequence.

Required fields:

- exact action identity and expected state version;
- governance snapshot, policy decision, and route closure hashes;
- authorization generation;
- valid-from and expires-at using durable-store time;
- revocation watermark;
- allowed effect, target, parameter, connector, connection, amount/currency,
  mandate, and exposure bounds;
- required execution and readback profile;
- lease issuer/key ID and content hash.

Rules:

- it is consumed or checked atomically during reservation;
- it cannot be extended in place;
- changed policy, route, identity, evidence, action, connector, or state creates
  a new generation;
- revocation before dispatch releases reservations;
- expiry before dispatch blocks execution;
- expiry after dispatch does not erase possible effects.

### 6.6 `ConsequenceOwnershipRecordV2`

Purpose: unify effect, semantic-lock, mandate, exposure, authorization, and
worker fencing.

Required fields:

- tenant, trusted external authority-domain, action, command, effect, lock,
  mandate, and exposure keys;
- authorization generation;
- ownership epoch generated by the canonical database;
- cluster generation and process-incarnation ID;
- reservation time and optional expiry;
- current state version;
- connector attempt ID;
- release/revocation status;
- ownership receipt hash.

The reservation transaction must either acquire all required dimensions and
transition the action, or acquire none.

### 6.7 `PreparedDispatchGrantV2`

Extend the current connector-worker grant with:

- external authority-domain ID;
- consequence ownership epoch;
- cluster generation;
- authorization generation and expiry;
- database lease epoch;
- egress policy hash;
- credential-broker policy hash;
- provider idempotency semantics;
- unsafe-retry classification;
- source-readback profile hash.

The dispatch broker verifies those fields against current durable state before
minting or redeeming the one-time capability.

The external authority domain is derived from a trusted connector connection,
such as a Stripe account, GitHub organization, cloud subscription, or banking
tenant. It is never caller supplied. This closes a cross-tenant duplicate gap
when multiple Yuvin tenants share one external provider account.

### 6.8 `OutcomeObservationV2`

Purpose: carry a trusted, source-specific observation without declaring the
action state.

Required fields:

- source-system and source-reader release;
- tenant, action, effect, operation, commit token, attempt, and readback plan;
- provider object/resource identity;
- observation version or source cursor;
- observed facts and normalized fact hash;
- event/read time and freshness;
- source authentication and transport evidence;
- confidence class based on deterministic source capability, not model
  confidence;
- observation content hash and issuer.

Only the readback decision service maps observations to lifecycle transitions.

### 6.9 `RecoveryCaseV1`

Purpose: make uncertainty an operable product object.

Uncertainty classes:

- `NO_EFFECT_PROVEN`;
- `EFFECT_CONFIRMED`;
- `EFFECT_POSSIBLE_UNKNOWN`;
- `PARTIAL_EFFECT`;
- `DIVERGED_FROM_INTENT`;
- `SETTLEMENT_LAG`;
- `SOURCE_UNAVAILABLE`;
- `SOURCE_CONTRADICTORY`;
- `COMPENSATION_UNAVAILABLE`;
- `IRREVERSIBLE_EFFECT`.

Required fields:

- parent action, effect, attempt, and state version;
- uncertainty class and deterministic reason;
- last trusted source observation;
- next safe automatic step;
- automatic-retry permission;
- deadline and escalation policy;
- compensation or mitigation profile;
- assigned worker lease or intervention owner;
- immutable timeline and receipt chain.

### 6.10 `CompensationProgramV2`

Purpose: describe what may safely counter an effect without pretending to undo
history.

Required fields:

- parent action/effect and observed real state;
- reversibility class: reversible, partially reversible, mitigatable, or
  irreversible;
- preconditions and source-read requirements;
- child action type, target, parameters, connector release, and effect identity;
- authority route and higher-risk limits;
- residual obligations and residual risk;
- success readback predicate;
- maximum attempts and unsafe-retry policy;
- deadline and intervention path;
- program content hash and qualification scope.

## 7. Authority closure design

### 7.1 Replace the minimal runtime adapter

Introduce an interface such as:

```python
class CanonicalAuthorityService(Protocol):
    def close_authority(
        self,
        *,
        action: StoredActionRecord,
        command: ActionCommandRequest,
        principal: TrustedActionPrincipal,
    ) -> AuthorizationLeaseV2:
        ...
```

The production implementation must:

1. load the action and descriptor from canonical stores;
2. resolve the active workflow pack for tenant/environment;
3. resolve exact policy, approval route, identity, evidence, outcome, connector,
   and compensation revisions;
4. construct or load the governance snapshot;
5. evaluate policy deterministically;
6. resolve approval attestations from the trusted store;
7. evaluate quorum, sequence, separation, delegation, expiry, denial, and
   revocation;
8. reserve aggregate mandate/exposure capacity where policy requires it;
9. create the authorization lease and durable receipt;
10. return a typed closed object to the canonical command service.

`ActionCommandService` must never accept a precomputed decision supplied by an
API caller.

The `approve` command must change semantics:

> It records one trusted approval decision. It does not force the action to
> `AUTHORIZED`.

If quorum is incomplete, the action remains `PENDING_APPROVAL`. When the final
valid vote arrives, one authority-coordinator transaction must:

1. append the approval decision;
2. recompute route quorum from durable trusted decisions;
3. validate current policy and revocation epochs;
4. persist the authorization lease;
5. transition the canonical action;
6. append receipt and outbox.

Concurrent final votes must still produce exactly one authorization transition.

### 7.2 Split decision from transition, not authority from the kernel

Policy and route evaluation may be implemented in a dedicated service, but the
`PENDING_APPROVAL -> AUTHORIZED` transition must receive and validate the exact
closed authorization lease in the same trusted service graph.

There must be no mode in which:

- the API says "approved" while the action is not canonical;
- the product-control plane writes an authorized status;
- a connector worker interprets a role as approval;
- the UI constructs an authorization object.

For the authorization transition, generic "required artifact kind present"
validation is insufficient. The transition/store operation must resolve the
typed authorization lease payload and validate its complete binding. The
current command-derived authority and policy artifacts must not be trusted.

### 7.3 Revalidate liveness at reservation

Authorization may become stale between approval and reservation. Therefore the
reservation transaction must validate:

- authorization generation still current;
- lease not expired by database time;
- no revocation watermark greater than the lease watermark;
- action state and state version still match;
- policy activation has not requested forced reauthorization;
- connector, connection, target, parameters, evidence, and amount have not
  changed;
- mandate and aggregate exposure still available.

This is not a second policy evaluation. It is liveness validation of the
already-closed decision.

### 7.4 Policy activation temporal semantics

Every policy activation must declare one of:

- `GRANDFATHER_AUTHORIZED`: existing valid leases remain usable until expiry;
- `REAUTHORIZE_NOT_DISPATCHED`: not-yet-dispatched actions require a new lease;
- `REVOKE_NOT_DISPATCHED`: current leases are revoked immediately before
  dispatch;
- `EMERGENCY_CONTAINMENT`: block new reservations and open intervention cases
  for in-flight actions.

The activation receipt records the chosen behavior. Silent reinterpretation is
forbidden.

### 7.5 Denial, revocation, and break glass

Denial and revocation must be durable first-class records.

Break-glass authority must require:

- named emergency policy;
- narrow action/target scope;
- short expiry;
- step-up authentication;
- reason and incident reference;
- a second principal where technically possible;
- automatic obligation for post-event review;
- prominent operator and audit projection;
- no ability to manufacture readback or success.

## 8. Governance of governance

Yuvin cannot credibly govern agent effects while allowing policy, approval,
identity, connector, or trust-root mutations through a weaker path.

### 8.1 Meta-consequence action types

Create canonical action types for:

- policy revision activation;
- approval-route activation;
- identity mapping or issuer change;
- evidence-source trust change;
- outcome-verification contract change;
- connector bundle and action-pack activation;
- connection-scope expansion;
- signing-key rotation;
- break-glass activation;
- worker-topology promotion;
- tenant migration and rollback authority.

The product-control API compiles the proposed revision and submits a canonical
meta-action. A dedicated internal configuration connector applies the exact
content hash only after authorization and reservation. Readback verifies that
the active registry contains the expected revision/hash. Only then may the
meta-action become `VERIFIED`.

Before this cutover, select one canonical Policy IR and approval-route schema.
The current product-control and product-trust stores must be reconciled through
an explicit report:

- identical active meaning may migrate to one canonical revision;
- conflicting active records block authorization;
- old records become historical read-only projections;
- readiness cannot treat "present in either store" as policy enforcement.

### 8.2 Avoid infinite governance recursion

The system needs a minimal **Tenant Governance Constitution**:

- created during a controlled installation ceremony;
- stored as an immutable root revision;
- signed by the deployment trust root;
- defines who may change policy and trust configuration;
- defines emergency recovery shares and key rotation;
- cannot be modified through ordinary policy rules;
- changes require a constitution-specific canonical meta-action and stronger
  approval route.

The constitution is small, typed, and deterministic. It is not an LLM prompt or
general scripting language.

### 8.3 Retire weak command routes

The candidate-bound compiled-context descriptor route becomes mandatory.

Before deprecation or retirement, fix the compatibility path's mutation
ordering:

1. compile and normalize the candidate without mutation;
2. compare exact candidate and compiled hashes with the descriptor;
3. resolve and validate authority receipts;
4. execute activation and command-journal write atomically;
5. return success only after commit;
6. on any mismatch, prove the active revision is unchanged.

The compatibility descriptor route proceeds through:

1. warning-only epoch;
2. read-only descriptor listing with no mutating submission;
3. HTTP 410 tombstone pointing to the compiled-context route;
4. path-specific removal after two release epochs and zero observed use.

No global compatibility deletion authority is implied.

### 8.4 Receipt verification

Mutating product-control commands must resolve approval and step-up references
from trusted durable stores and validate:

- tenant, environment, record type and ID;
- exact candidate and compiled-content hashes;
- exact descriptor and idempotency key;
- approving principal and route step;
- independence from requester where required;
- authentication assurance;
- issuance, expiry, denial, and revocation;
- single-use/replay semantics;
- active constitution and policy revisions.

References alone are not evidence.

## 9. Aggregate consequence governance

Per-action validation is insufficient for banking, cloud, security, and
high-volume support. Ten individually allowed actions can violate an aggregate
limit.

Add a durable **Consequence Exposure Ledger**.

Possible dimensions:

- tenant/day/currency refund total;
- customer/day credit total;
- repository/hour merge or deployment count;
- cloud account/hour destructive-change count;
- identity domain/hour privilege grants;
- incident/target containment action count;
- connector account/rate or financial ceiling.

Policy decisions produce exposure reservation requirements. Consequence
reservation atomically claims them with effect ownership.

Rules:

- exposure windows are based on database time;
- reservations have explicit committed, released, expired, and uncertain
  states;
- an uncertain external effect keeps exposure reserved until readback resolves;
- compensation does not silently restore exposure; policy defines whether and
  when it may be credited;
- concurrent actions cannot each observe the same remaining budget;
- replay of the same command returns the same exposure reservation.

## 10. Consequence-closure runtime

### 10.1 Independent closure dimensions

Do not overload one status with dispatch, reality, remedy, and obligation.
Preserve the public canonical lifecycle while recording four independent,
evidence-bearing dimensions:

1. **Dispatch** — not sent, prepared, dispatch started, response observed, or
   ambiguous.
2. **Reality** — unobserved, lagging, consistent, conflicting, diverged, or
   confirmed.
3. **Remedy** — none, proposed, authorized, executing, verified, failed, or
   impossible.
4. **Obligation** — none, open, due, breached, closed, or closed with residual
   consequence.

Legal canonical transitions are derived from these records. No worker or model
may collapse them into an optimistic status.

Use a typed uncertainty lattice:

- `NO_DISPATCH_PROVEN`;
- `DISPATCH_UNKNOWN`;
- `PROVIDER_ACCEPTED_NOT_OBSERVED`;
- `EFFECT_OBSERVED_INCOMPLETE`;
- `EXPECTED_SOURCE_LAG`;
- `WITNESS_CONFLICT`;
- `EFFECT_CONFIRMED`;
- `EFFECT_DIVERGED`;
- `IRREVERSIBLE_EFFECT_CONFIRMED`;
- `MANUAL_REALITY_DETERMINATION_REQUIRED`.

The lattice prevents a rejected response from automatically meaning
"compensate" when no effect occurred, and prevents an ambiguous timeout from
becoming a blind retry.

### 10.2 Evidence quorum

Readback quality is determined by typed witness independence, not evidence
count. A connector action may require:

- authoritative direct provider read;
- provider event or webhook;
- downstream ledger/object;
- negative-effect discovery query;
- independently governed internal record.

A quorum validates:

- distinct trust domains where required;
- exact causal/effect binding;
- freshness, finality, and event ordering;
- provider object version or cursor;
- no duplicated source presented as two witnesses.

An AI may propose an interpretation, but it cannot classify authoritative
reality, choose its own quorum, grant retry authority, or write closure state.

### 10.3 Worker roles

Implement distinct, least-authority workers:

1. **Outbox publisher** publishes canonical receipts/events.
2. **Readback scheduler** identifies due readback plans.
3. **Source observer** performs read-only provider queries.
4. **Readback decider** validates observations and requests canonical
   transitions.
5. **Settlement watcher** polls asynchronous provider settlement.
6. **Obligation timer** enforces deadlines and escalation.
7. **Recovery classifier** opens or updates recovery cases.
8. **Compensation planner** constructs the typed child proposal.
9. **Compensation executor** uses the ordinary canonical action path.
10. **Intervention dispatcher** assigns cases to operators without modifying
    action truth.

Workers may request transitions. They may not write lifecycle tables directly.

### 10.4 Replace placeholder kernels

Replace the default `ReadbackRetryKernel` with a real owner that:

1. resolves the readback plan and connector source-reader release;
2. validates that the work request still owns the expected action version;
3. obtains a read-only credential lease;
4. reads the source;
5. writes `OutcomeObservationV2`;
6. invokes the canonical readback decision service;
7. records the work result and next due time;
8. opens a recovery case on ambiguity or deadline breach.

Replace `CompensationStartKernel` with an owner that:

1. loads the parent action and latest source observation;
2. resolves the exact compensation program;
3. claims the compensation key;
4. creates a canonical child action proposal;
5. routes the child through evidence, policy, approval, reservation, dispatch,
   and readback;
6. links parent and child durably;
7. transitions the parent only after child source verification;
8. preserves residual obligations and risks.

### 10.5 Recovery is not retry

Every connector action defines an unsafe-retry class:

- `PROVIDER_IDEMPOTENT`: retry may reuse the same provider idempotency key;
- `READBACK_BEFORE_RETRY`: source must first prove no effect;
- `NEVER_AUTOMATICALLY_RETRY`: operator or compensating action required;
- `SETTLEMENT_ONLY`: provider accepted work; only poll;
- `IRREVERSIBLE`: no retry or compensation without a new consequence.

The generic worker cannot override this class.

### 10.6 Contradictory sources

If webhook, polling API, ledger export, or secondary source disagree:

- do not select the most optimistic source;
- preserve all observations;
- apply the connector's source-precedence and finality contract;
- move to `SOURCE_CONTRADICTORY`;
- block `VERIFIED`;
- create an intervention case or wait for the defined finality witness.

If the provider or a human changes reality after a valid `VERIFIED` receipt,
Yuvin opens a linked drift incident or new consequence. It does not rewrite the
historical verified action.

## 11. Connector consequence profiles

Certification must be action-specific, not connector-brand-specific.

Each action contract adds a `ConsequenceProfileV1` declaring:

- trusted external authority-domain derivation;
- exact effect identity;
- provider idempotency behavior;
- whether idempotency survives process and region changes;
- partial-effect modes;
- response ambiguity modes;
- source-of-truth reader;
- source identity and finality;
- webhook role: hint, witness, or authoritative source;
- readback plan and maximum freshness;
- settlement model;
- reversibility class;
- compensation program;
- unsafe-retry class;
- required authority and aggregate-exposure dimensions;
- qualification environment and provider account scope;
- negative and crash campaigns required.

Example: "Stripe is qualified" is prohibited. A valid claim is:

> Stripe test-mode `refund.create` release X is qualified for bounded
> amount/currency/account scopes, provider idempotency key reuse, exact refund
> object readback, lost-response reconciliation, and named compensation
> limitations.

Qualification must become runtime authority. Proposal intake, authorization,
and dispatch must resolve one active, tenant/environment/action-specific
certification record and validate:

- exact connector, action contract, release, and implementation build;
- provider account and external authority domain;
- credential scope bounds;
- qualification tier and environment;
- signed receipt issuer, expiry, and revocation;
- tested source commit, source hashes, campaign, and negative cases.

The default in-memory connector registry and static console catalog may remain
development catalogs, but they cannot grant production action authority.
Supplying a nonempty receipt hash or a static list entry is not certification.

### 11.1 Connector qualification matrix

For every action:

| Dimension | Required evidence |
|---|---|
| Golden path | Exact effect once, source-bound `VERIFIED` |
| Duplicate command | One effect, idempotent replay |
| Lost response | No blind duplicate; readback determines outcome |
| Timeout before provider | No effect or source-proven state |
| Timeout after provider | Uncertain state, then readback |
| Partial effect | No success; recovery classification |
| Webhook replay/reorder | Inbox dedupe and source-version handling |
| Credential expiry | No authority widening or secret leakage |
| Revocation race | Revocation wins before dispatch |
| Worker crash | New worker cannot duplicate stale dispatch |
| Source outage | No `VERIFIED`; deadline/intervention |
| Compensation | Separate child action and source verification |
| Irreversible effect | Containment/mitigation, never fake rollback |

## 12. PostgreSQL semantic backend

### 12.1 First create semantic ports

Do not clone SQLite SQL into a second code path. Extract narrow semantic
interfaces from current services:

- `ActionStateRepository`;
- `CanonicalTransitionRepository`;
- `ConsequenceReservationRepository`;
- `ConnectorAttemptRepository`;
- `AuthorityLeaseRepository`;
- `CommandJournalRepository`;
- `WorkQueueRepository`;
- `TransitionOutboxRepository`;
- `ArtifactRepository`;
- `ObligationAndCompensationRepository`;
- `ProductTrustRepository`;
- `ExposureLedgerRepository`.

Services continue to own behavior. Repositories own transactional persistence.

Build a backend-conformance suite that runs the same semantic tests against:

- SQLite local backend;
- PostgreSQL single-node backend;
- PostgreSQL multi-worker backend.

### 12.2 PostgreSQL transaction rules

For canonical transitions:

- select the action row for update;
- compare tenant, action ID, state, and state version;
- validate the transition and artifacts;
- increment state version;
- append transition, receipt, and outbox in one transaction;
- reject transition ID or command ID drift by unique constraint.

For consequence reservation:

- lock the action and required authority-domain/effect/lock/mandate/exposure
  keys in a stable canonical order;
- validate authorization liveness;
- allocate a database sequence-backed ownership epoch;
- insert all ownership records;
- transition `AUTHORIZED -> RESERVED`;
- append receipt and outbox;
- commit atomically.

For workers:

- claim due rows with row locks and skip-locked semantics;
- generate a new lease epoch on every claim or takeover;
- use database time for expiry;
- compare lease epoch on heartbeat, completion, failure, and transition request;
- reject stale completion even if the old worker continues running.

The existing command-work queue and compensation claim must gain real lease
takeover. They currently can retain a dead worker indefinitely or record an
expiry without allowing a new owner to fence the old one. Every claimable row
needs a lease ID, process-incarnation ID, monotonic epoch, database-time expiry,
heartbeat, and compare-and-swap completion.

### 12.3 Fencing beyond the database

A database fence alone cannot stop a paused worker that already has credentials
and network access.

Therefore:

- workers never retain reusable provider credentials;
- provider egress occurs through the dispatch broker or an isolated worker whose
  credential lease expires rapidly;
- the broker validates the current ownership and lease epochs immediately
  before capability redemption;
- capability redemption is durably unique;
- the request and provider idempotency key are fixed;
- stale workers cannot mint a second capability;
- for high-impact connectors, network policy prevents direct provider egress
  outside the broker/worker identity.

### 12.4 Multi-region boundary

Initial production topology uses one write region per tenant shard.

Where multiple tenants share one external authority domain, that domain has one
write home even if tenant data is otherwise sharded differently.

Do not introduce active-active canonical writing until a separately qualified
consensus design exists.

During database or region uncertainty:

- stop new authorization leases and reservations;
- allow safe read-only projections;
- continue source readback only when its results can be durably recorded;
- never fail over by enabling two canonical writers;
- resume through an explicit ownership-epoch promotion receipt.

Every primary promotion or restored database increments a cluster generation.
All not-yet-closed dispatched attempts from the previous generation enter a
**Reality Reconciliation Barrier**. Related effects cannot be dispatched until
trusted source readers classify those attempts. Restoring database bytes is
not proof that external reality was restored.

## 13. Storage migration

### 13.1 Migration states

```text
SQLITE_LOCAL
  -> POSTGRES_SHADOW
  -> POSTGRES_PARITY_PROVEN
  -> CUTOVER_FROZEN
  -> POSTGRES_CANONICAL
  -> SQLITE_ARCHIVED_READ_ONLY
```

### 13.2 Shadow phase

SQLite remains canonical. Every committed canonical transaction emits a
sanitized semantic replication record to PostgreSQL shadow tables.

Compare:

- action identities and versions;
- transition and receipt hashes;
- reservations;
- connector attempts;
- command journals;
- work rows;
- outbox;
- obligations and compensation links;
- product-trust active revisions.

The shadow database cannot dispatch, authorize, or transition.

### 13.3 Cutover ceremony

1. block new mutating commands;
2. drain or explicitly classify in-flight connector attempts;
3. capture a SQLite-consistent snapshot including WAL;
4. import and validate counts plus semantic hashes;
5. prove no shadow lag;
6. issue a deployment ownership-epoch promotion receipt;
7. start PostgreSQL canonical services with a new deployment ID;
8. keep SQLite mounted read-only for audit;
9. run connector-free canaries;
10. gradually enable readback, then low-risk dispatch, then qualified scopes.

### 13.4 Rollback boundary

Before the first PostgreSQL canonical write, rollback may return to SQLite.

After the first PostgreSQL canonical write:

- SQLite can never be re-enabled as writer;
- rollback means deploy the previous application against PostgreSQL, or restore
  PostgreSQL through a tested forward-recovery procedure;
- any emergency export back to SQLite creates a new installation generation and
  requires an explicit, independently reviewed migration—not a config toggle.

This prevents split-brain action histories.

## 14. Implementation phases

The phases are dependency-ordered. A later phase may be developed in parallel
only when it cannot create a second authority or writer.

### Phase 0 — Claim freeze and executable baseline

Objective: prevent documentation and console claims from outrunning runtime
enforcement.

Deliverables:

- add readiness counters for rich authority enforcement, receipt verification,
  real closure workers, distributed backend, fenced dispatch, and connector
  action qualification;
- label the current topology `local_bounded_pilot`;
- add a source inventory mapping every authority, reservation, execution,
  readback, settlement, compensation, and product-control writer;
- bring all production-bound source under version control and establish one
  clean committed baseline before generating release evidence;
- prohibit `.pytest_tmp` or manually synchronized static catalog values from
  acting as runtime qualification authority;
- classify every capability as declared, implementation-tested,
  sandbox-qualified, or production-qualified;
- freeze weak route use telemetry without recording customer payloads;
- create red tests for every validated gap.

After the red tests reproduce the defects, the immediate containment patch must:

- disable mutating compatibility product-control routes;
- fail governed/production readiness while `SimpleAuthorityService` is active;
- stop accepting command-manufactured authority/policy artifacts;
- fail non-local startup without deployment-backed signing keys;
- inventory all nonterminal actions authorized through the weak path;
- keep readback and recovery active while blocking new weak authorizations.

Required red tests:

- authority role alone cannot authorize when active policy requires approval;
- command-derived `AUTHORITY_DECISION` or `POLICY_SNAPSHOT` references cannot
  substitute for durable authority records;
- self-approval cannot close a route;
- duplicate principal cannot satisfy quorum;
- caller-supplied approval roles cannot satisfy quorum;
- future-dated approval is rejected;
- expired/revoked approval blocks authorization;
- unverified approval or step-up reference blocks product-control mutation;
- empty candidate hash blocks mutating descriptor issuance;
- a candidate mismatch or any 4xx/5xx response leaves the active
  product-control revision unchanged;
- non-local startup fails with fallback descriptor secret;
- default readback/compensation owner cannot be considered production ready;
- topology readiness remains false without real PostgreSQL store.

Exit:

- all red tests reproduce the gaps;
- no behavior has yet been weakened or silently changed;
- current claims are accurate.

### Phase 1 — Authority contracts and trusted stores

Objective: implement the proof objects without cutting over authorization.

Likely files:

- new `core/universal/agent_os/action_authority_closure.py`;
- new `core/universal/agent_os/action_authority_contracts.py`;
- new `core/universal/agent_os/action_authority_store.py`;
- extend `product_trust_contracts.py`;
- focused authority contract/store tests.

Deliverables:

- governance snapshot;
- approval attestation store;
- denial/revocation records;
- policy decision V2;
- route closure V2;
- authorization lease V2;
- delegation and break-glass contracts;
- deterministic replay and receipt hashes;
- compatibility projection from V2 to existing artifact kinds.

Rules:

- no API may accept a fully formed trusted V2 object from the caller;
- test helpers must be explicitly test-only;
- records are immutable and identity drift fails closed.

Exit:

- contract and store suites pass;
- adversarial serialization, duplicate-key, hash, tenant, freshness, replay,
  delegation, and quorum tests pass;
- canonical command path remains unchanged until Phase 2.

### Phase 2 — Mandatory canonical authority closure

Objective: make rich authority the only route to `AUTHORIZED`.

Likely files:

- `action_command_service.py`;
- `action_transition_service.py`;
- `action_reservations.py`;
- `action_state_store.py`;
- `yuvin/service_container.py`;
- action command/API/console tests.

Deliverables:

- inject production `CanonicalAuthorityService`;
- remove `SimpleAuthorityService` as a production default;
- retain a named test/local adapter only under explicit construction;
- make `approve` append a trusted vote rather than directly force
  `AUTHORIZED`;
- atomically close quorum, persist the authorization lease, transition, receipt,
  and outbox when the final valid vote arrives;
- require typed authorization lease validation for approval transition;
- reject command-manufactured authority/policy artifacts;
- revalidate lease liveness during reservation;
- bind exposure/mandate requirements;
- add denial and revocation dominance;
- project exact reason codes to the console.

Cutover:

- shadow-evaluate rich authority beside the old role adapter;
- compare for a frozen corpus;
- quarantine disagreement;
- enable enforcement for new actions;
- require explicit migration/re-authorization for existing pending actions.

Exit:

- no trusted role alone can authorize;
- incomplete quorum leaves the action `PENDING_APPROVAL`;
- concurrent final approvals yield one authorization transition;
- every `AUTHORIZED` record has a valid closed authority chain;
- reservation rejects stale/expired/revoked generations;
- Phase 1-9 canonical regressions remain green.

### Phase 3 — Govern product-control mutations

Objective: make governance changes canonical consequences.

Likely files:

- `product_control_plane.py`;
- `product_trust_contracts.py`;
- `product_control_command_descriptors.py`;
- `dashboard/routes/productization_v2.py`;
- a new internal configuration connector;
- console policy/approval/identity/integration screens.

Deliverables:

- tenant governance constitution and bootstrap ceremony;
- meta-action contracts;
- real approval/step-up receipt resolution;
- KMS/secret-provider-backed descriptor signer with key IDs;
- no production fallback secret;
- candidate-bound route only for mutations;
- compile/hash/authority validation before mutation;
- atomic activation plus command journal;
- one canonical policy/approval schema with explicit reconciliation of both
  current stores;
- compatibility route deprecation and tombstone telemetry;
- source readback of active configuration hash.

Exit:

- policy/route/identity/evidence/outcome/connector activation reaches `VERIFIED`
  only after registry readback;
- forged/copy-pasted/stale receipt references fail closed;
- old route cannot mutate;
- constitution recovery drill passes.

### Phase 4 — Real local closure workers

Objective: close readback, settlement, obligation, and compensation end to end
on the existing SQLite topology before adding distribution.

Likely files:

- `action_command_work.py`;
- `action_readback_transitions.py`;
- `action_delayed_consequences.py`;
- `settlement_watcher.py`;
- `action_state_store.py`;
- `action_case_projection.py`;
- `yuvin/service_container.py`;
- new worker runtime modules and tests.

Deliverables:

- wire `CanonicalActionReadbackTransitionService` and
  `CanonicalActionDelayedConsequenceService` into the app-scoped container;
- designate the canonical action-store obligation implementation as the only
  production writer and retire the older smoke-test scheduler from production;
- real readback scheduler and source observer;
- durable due-time and retry policy;
- recovery cases;
- settlement watcher;
- obligation deadlines and escalation;
- compensation planner and canonical child-action execution;
- residual-risk and irreversibility handling;
- restart recovery and intervention projection.
- consistent guarded operator commands for both `READBACK_PENDING` and
  `SETTLEMENT_PENDING`.

Exit:

- no placeholder owner reports production readiness;
- lost response, delayed settlement, partial effect, contradictory source,
  compensation success, compensation failure, and irreversible effect drills
  pass;
- zero false `VERIFIED`;
- parent/child receipt chains replay deterministically.

### Phase 5 — Mandatory governed connector worker

Objective: make the one-time dispatch-capability path universal for production
connector execution.

Likely files:

- `connector_worker.py`;
- `connector_connections.py`;
- `connector_credentials.py`;
- `action_execution_attempts.py`;
- connector adapters and definitions;
- `yuvin/service_container.py`.

Deliverables:

- `PreparedDispatchGrantV2`;
- ownership and lease epochs;
- app-scoped dispatch authority;
- secret-provider-backed signing;
- credential broker and isolated worker identity;
- egress policy enforcement;
- durable replay store shared with the canonical backend;
- connector consequence profiles;
- tenant/environment/action-specific active certification resolver used by
  intake, authorization, and dispatch.

Exit:

- no production adapter can be called without a redeemed capability;
- static catalogs and unvalidated receipt strings cannot grant action
  authority;
- stale worker, wrong deployment, wrong request, wrong connection, expired
  credential lease, replay, and connector-release mismatch all fail closed;
- connector response still cannot produce success.

### Phase 6 — Storage semantic ports and PostgreSQL single-node parity

Objective: implement one semantic kernel over two storage backends.

Deliverables:

- narrow repository protocols;
- SQLite adapters preserving current behavior;
- PostgreSQL schema and migrations;
- transactionally atomic action/receipt/outbox writes;
- reservations and exposure ledger;
- command/work/idempotency stores;
- artifact and product-trust stores;
- backend-conformance test matrix.

Exit:

- every semantic test passes against SQLite and PostgreSQL;
- generated receipt semantics match where backend-specific identifiers are
  excluded;
- no connector dispatch occurs in parity tests;
- PostgreSQL backup/restore single-node drill passes.

### Phase 7 — Multi-instance fencing and dispatch

Objective: prove safe ownership under concurrency, crashes, pauses, and
takeovers.

Deliverables:

- database-time worker leases;
- monotonic lease and consequence ownership epochs;
- process-incarnation IDs and cluster generations;
- skip-locked queue claims;
- stale-worker rejection;
- transactional outbox and consumer inbox;
- broker revalidation immediately before egress;
- tenant shard/home-region ownership;
- dead-letter and intervention creation.

Adversarial drills:

- two approvers racing the same action;
- two workers reserving one effect;
- worker pause beyond lease then resume;
- process crash after attempt preparation;
- process crash after capability redemption;
- database failover before/after commit acknowledgement;
- duplicate outbox delivery;
- clock skew;
- network partition between worker and database;
- network partition between broker and provider;
- lost provider response;
- stale region attempting dispatch;
- two tenants sharing one provider authority domain attempting the same effect;
- restored database missing an already-performed external effect.

Exit:

- one external invocation where effect should occur once;
- zero invocation where revocation wins;
- no stale-epoch commit;
- all uncertain outcomes enter recovery;
- no split-brain canonical history.

### Phase 8 — Migration, HA, backup, and disaster recovery

Objective: prove deployability, not merely schema correctness.

Deliverables:

- SQLite-to-PostgreSQL shadow replicator;
- semantic parity report;
- cutover tool and freeze ceremony;
- migration receipts;
- HA deployment;
- failover drills;
- point-in-time recovery;
- backup/restore evidence;
- RPO/RTO measurement;
- measured Consequence Recovery Objective for classifying unknown external
  effects;
- capacity and contention tests;
- one-way rollback enforcement;
- post-restore reality-reconciliation barrier.

Exit:

- two independent release epochs;
- restored system reproduces action, ownership, attempt, work, outbox, and
  receipt hashes;
- failover does not duplicate dispatch;
- migration is source/commit/artifact bound;
- SQLite archive is read-only after cutover.

### Phase 9 — Connector action qualification

Objective: qualify named consequence scopes rather than connector brands.

Initial order:

1. GitHub issue and repository low-risk actions already exercised;
2. GitHub merge, workflow dispatch, deployment, secret, membership, and branch
   protection as separate scopes;
3. Stripe test-mode payment/refund/invoice/subscription/Connect/payout/tax
   actions separately;
4. one cloud IAM action family;
5. one ServiceNow/Jira operational workflow.

Each action requires the full matrix in Section 11.

Exit:

- readiness reports exact qualified connector/action/release/account scopes;
- unsupported action families remain blocked;
- no console label says "fully qualified" based on partial families;
- production claims remain false until production-specific evidence exists.

### Phase 10 — Operator control, safety cases, and release qualification

Objective: expose the actual authority and closure system without leaking
kernel complexity into routine operations.

Console additions:

- "Why is this action authorized?" proof graph;
- policy and route revision;
- counted approvers and rejected attestations;
- lease expiry/revocation status;
- effect, lock, mandate, and exposure ownership;
- connector attempt and dispatch capability status;
- current trusted source observation;
- recovery class and next safe step;
- compensation child and residual obligations;
- topology, worker, and connector action readiness.

Release gates:

- current-source manifest;
- exact test ownership;
- deterministic receipt rebuild;
- authority adversarial campaign;
- distributed chaos campaign;
- connector live/sandbox campaign;
- backup/restore and failover;
- usability and accessibility;
- third-party security review;
- named customer pilot.

Exit:

- local, team, and enterprise readiness are separately reported;
- unsupported claims fail the closeout builder;
- external audit evidence is linked, immutable, and deployment-specific.

## 15. Test architecture

### 15.1 Contract tests

- duplicate JSON keys;
- unknown fields;
- missing required identity;
- tenant/environment mismatch;
- action/target/parameter drift;
- policy or route hash drift;
- malformed times;
- expiry boundaries;
- invalid delegation;
- approval duplication;
- self-approval;
- denial/revocation precedence;
- signing-key rotation;
- receipt replay and conflicting reuse.

### 15.2 State-machine tests

- every allowed transition;
- every forbidden shortcut;
- authorization generation change;
- revocation before reserve;
- revocation after reserve before dispatch;
- revocation after dispatch;
- policy activation forcing reauthorization;
- stale state version;
- stale ownership epoch;
- readback decisions for every uncertainty class;
- compensation parent/child closure.

### 15.3 Concurrency tests

- N approvers, one route closure;
- N command replays, one command journal result;
- N reservation attempts, one owner;
- N exposure reservations at the aggregate limit;
- N workers, one due work claim;
- lease takeover after expiry;
- stale worker completion rejected;
- duplicate outbox publication consumed once.

### 15.4 Fault-injection points

Inject crashes:

- before/after authority receipt commit;
- before/after action transition;
- before/after reservation;
- before/after connector attempt preparation;
- before/after dispatch capability issuance;
- before/after capability redemption;
- before/after provider call;
- before/after source observation;
- before/after readback transition;
- before/after compensation child creation;
- before/after outbox publish acknowledgement.

Every point must have a documented recovery result.

### 15.5 Security tests

- caller-supplied roles, tenant, policy, or approval data;
- copied approval from another action;
- copied approval from another policy revision;
- copied descriptor from another candidate;
- old key after rotation;
- approval minted before step-up;
- requester aliasing another principal;
- delegated authority scope expansion;
- forged webhook;
- malicious source reader;
- prompt injection inside provider data;
- stale worker with cached credentials;
- direct connector network egress;
- cross-tenant artifact and receipt resolution;
- secret serialization.

### 15.6 Property and model tests

Use stateful property tests to assert:

- no `VERIFIED` without exact source-bound readback;
- no dispatch without current ownership and prepared attempt;
- no authorization without closed policy/approval proof;
- no two current owners for one effect;
- no compensation child without a parent and claim;
- no parent `COMPENSATED` without verified child outcome;
- no irreversible profile mapped to compensatable;
- replay never changes the receipt hash or external invocation count.

Model-check the compact lifecycle plus authority/lease/revocation/dispatch
epochs for races that example tests may miss.

## 16. Readiness model

Readiness must be a safety-case graph, not one boolean.

Nodes:

- identity provider deployed and qualified;
- production trust root available;
- policy revision active;
- approval route active;
- authority closure enforcement enabled;
- product-control meta-actions enabled;
- canonical store backend;
- worker topology;
- dispatch fencing;
- source reader;
- recovery/settlement/compensation worker;
- connector action qualification;
- backup/restore;
- failover;
- monitoring/paging;
- external security and compliance evidence.

Every node reports:

- scope;
- status;
- evidence hash;
- source commit/artifact;
- measured time;
- expiry;
- blocking reason;
- next required action.

An overall deployment may be:

- `LOCAL_EVALUATION_READY`;
- `BOUNDED_PILOT_READY`;
- `TEAM_SINGLE_REGION_READY`;
- `ENTERPRISE_MULTI_INSTANCE_READY`;
- `NAMED_CONNECTOR_ACTION_READY`;
- `NOT_READY`.

No readiness state applies beyond its exact scope.

## 17. Observability and operations

Required metrics:

- authorization closure latency and rejection reasons;
- approvals waiting by route step and expiry;
- revocation propagation latency;
- active authorization leases;
- effect/lock/mandate/exposure contention;
- reservation-to-dispatch latency;
- stale ownership/worker epoch rejection;
- prepared attempts without dispatch;
- dispatched attempts without source observation;
- action age in readback and settlement;
- recovery cases by uncertainty class;
- compensation child age and outcome;
- outbox and inbox lag;
- source-reader error and freshness;
- connector invocation versus verified effect ratio;
- topology failover and lease takeover;
- cluster-generation changes and reconciliation-barrier age;
- authority-domain reservation conflicts across tenants;
- secret or direct-egress violations.

Alerts:

- any success projection without canonical `VERIFIED`;
- any connector invocation without a prepared attempt;
- any stale worker dispatch attempt;
- any action beyond closure deadline;
- any contradictory trusted source;
- any compensation failure;
- any cross-tenant resolution attempt;
- any production fallback signing key;
- any unqualified action enabled.

## 18. API and SDK changes

New read APIs:

- authority proof graph;
- active authorization lease;
- approval route progress;
- revocation and denial history;
- consequence ownership and exposure;
- recovery case;
- source observations;
- compensation program and child actions;
- backend/topology readiness;
- connector action qualification.

New command APIs:

- submit approval intent;
- deny or revoke approval;
- request step-up;
- invoke break glass;
- request proof;
- retry source read only when permitted;
- open/escalate intervention;
- propose compensation;
- approve compensation;
- execute governed meta-action.

All mutating APIs require:

- server-issued descriptor;
- trusted principal;
- exact state and version;
- idempotency key;
- compiled context hash;
- durable command journal;
- canonical service delegation.

SDKs may construct untrusted request objects. They may not mint trusted
receipts, leases, capabilities, observations, or action states.

## 19. Migration compatibility

Existing actions fall into:

- terminal historical: remain read-only;
- proposed/evidence verified: require new governance snapshot;
- pending approval: require new attestations and route closure;
- authorized but not reserved: require reauthorization;
- reserved but not dispatched: freeze and operator-review during cutover;
- executing/readback pending: preserve attempt identity and complete readback;
- settlement/compensation: migrate with work and parent/child links.

No migration may fabricate missing authority proof.

Legacy authorization artifacts can be projected as:

- `legacy_authority_observed`;
- `legacy_authority_insufficient`;
- `reauthorization_required`;
- `quarantined`.

They cannot be silently converted into V2 authorization leases.

## 20. Rollback strategy

Every phase has a narrow rollback:

- Phase 1 contracts: stop producing V2 shadow records.
- Phase 2 authority enforcement: only actions explicitly admitted to the canary
  cohort may use the new path; rollback freezes them for reauthorization rather
  than re-enabling role-only approval.
- Phase 3 meta-governance: keep the registry revision active; disable new
  meta-action intake, not audit history.
- Phase 4 workers: stop leasing new work; preserve due rows and current action
  states.
- Phase 5 dispatch broker: stop issuing capabilities; never restore direct
  connector egress in production.
- Phase 6 PostgreSQL parity: SQLite remains canonical.
- Phase 7 multi-instance: scale to one current worker/deployment while retaining
  PostgreSQL canonical state.
- Phase 8 post-cutover: forward recover PostgreSQL; never reactivate SQLite as a
  competing writer.

Security hardening is not rolled back by reopening a weaker path.

## 21. Threat model

Principal threats:

- agent forges authority facts;
- operator reuses approval on a changed candidate;
- compromised approver self-approves through an alias;
- route quorum is satisfied with duplicate identity;
- policy changes between approval and dispatch;
- two workers own one effect;
- paused worker resumes after lease takeover;
- connector performs effect then times out;
- webhook lies, reorders, or replays;
- source reader is compromised;
- compensation worsens the consequence;
- control-plane administrator weakens the policy that governs them;
- database failover creates two writers;
- migration loses work, reservations, or receipt links;
- console claims readiness from contracts rather than deployed evidence.

The plan addresses each threat with deterministic binding, separation,
generation fencing, source-bound closure, or explicit intervention. It does not
claim protection against a fully compromised deployment trust root, database,
provider account, and source of truth simultaneously. That boundary requires
external controls, key custody, provider audit, and organizational governance.

## 22. Required release evidence

Every release closeout must bind:

- source commit and dirty-path policy;
- package/container digests;
- schema migration digest;
- exact test manifests and JUnit ownership;
- authority campaign;
- state-machine/property campaign;
- concurrency/chaos campaign;
- connector action campaigns;
- migration parity;
- backup/restore;
- failover and RPO/RTO;
- frontend/operator command canary;
- security scan and external-review references;
- known limitations and unsupported scopes.

Critical counters must include:

- role-only authorizations;
- missing policy/route closures;
- unverified approval references;
- fallback production signing keys;
- stale-epoch transitions;
- stale-epoch dispatches;
- connector calls without prepared attempts;
- blind retries after uncertain effect;
- false `VERIFIED`;
- duplicate effects;
- unclosed recovery deadlines;
- direct legacy mutations;
- cross-tenant resolution;
- secret violations;
- split-brain writes.

Any nonzero critical counter blocks closeout.

## 23. Definition of done

This plan is complete only when all of the following are true:

1. Production `ActionCommandService` cannot authorize through a role-only
   adapter.
2. Every authorized action has a replayable governance snapshot, policy
   decision, route closure, and live authorization lease.
3. Product-control mutations are canonical governed meta-actions.
4. Approval and step-up references are durably resolved and cryptographically
   or server-trust verified.
5. Production startup rejects fallback signing keys.
6. Aggregate exposure and mandate reservations are atomic with consequence
   ownership.
7. Real readback, settlement, obligation, recovery, and compensation workers
   operate end to end.
8. Compensation uses a separate canonical child action and exact readback.
9. All production connector calls use a current fenced one-time dispatch
   capability.
10. PostgreSQL passes semantic parity with SQLite.
11. Multi-instance leases and ownership epochs pass pause/takeover/partition
    drills.
12. SQLite-to-PostgreSQL cutover and one-way rollback rules are proven.
13. Backup/restore and failover meet measured deployment RPO/RTO.
14. Named connector actions pass their full consequence qualification matrix.
15. Console and API show authority, ownership, uncertainty, and closure without
    inventing success.
16. Two independent release epochs reproduce closeout evidence.
17. A third-party security review and named customer pilot identify no open
    release-blocking findings for the claimed scope.

## 24. Explicit nonclaims

Even after implementation, Yuvin must not claim:

- that every agent proposal is correct;
- universal exactly-once external effects;
- that compensation restores the world perfectly;
- that a connector brand is fully certified because a subset of actions passed;
- that synthetic tests replace provider, deployment, customer, regulatory, or
  security evidence;
- active-active global canonical writes without separate consensus
  qualification;
- safety when the deployment trust root, canonical database, provider account,
  and source of truth are all compromised.

## 25. Recommended immediate execution order

The first implementation sequence should be:

1. Phase 0 red tests and claim freeze.
2. Phase 1 authority contracts and trusted stores.
3. Phase 2 canonical authority enforcement.
4. Phase 3 product-control receipt hardening and meta-governance.
5. Phase 4 local closure workers.
6. Phase 5 universal dispatch capability.
7. Only then begin PostgreSQL parity and multi-instance work.

This order fixes single-node authority correctness before adding distributed
complexity. Distribution cannot repair a weak authorization decision; it only
replicates it more reliably.

## 26. Founder-level outcome

After this plan, Yuvin is not merely middleware that checks an agent before a
tool call.

It becomes a separate, deterministic institution for machine consequences:

- agents propose;
- evidence systems testify;
- policy decides;
- humans or services attest within bounded authority;
- Yuvin closes and leases permission;
- one fenced owner may attempt the consequence;
- reality, not the actor, determines completion;
- uncertainty becomes a governed recovery case;
- compensation remains a new accountable consequence;
- every claim is replayable from durable receipts.

That is the product boundary traditional agent frameworks usually lack, and it
is the boundary Yuvin should make technically and commercially unmistakable.

## 27. Independent architecture validation

Three independent read-only reviews challenged this plan against the current
working tree.

### 27.1 Authority review

Validation:

- 37 focused authority/product-control tests passed;
- the reviewer independently reproduced a candidate-hash rejection that still
  activated the wrong revision;
- no files were edited.

Important corrections incorporated:

- the current approval command manufactures the artifact references that appear
  to justify it;
- artifact-kind presence is not semantic authority proof;
- `approve` must record a vote, not force authorization;
- two current policy representations require one precedence/migration rule;
- approval dictionaries currently trust caller-supplied role/time facts;
- candidate and authority validation must occur before mutation.

### 27.2 Distributed ownership review

Validation:

- 46 focused reservation/recovery/outbox/topology tests passed;
- a direct takeover probe showed command work can remain permanently claimed by
  a dead worker;
- a compensation claim could not transfer after its recorded lease expiry;
- no files were edited.

Important corrections incorporated:

- every lease needs a monotonic fencing epoch and process incarnation;
- tenant scope alone does not prevent duplicate effects when tenants share a
  provider account, so ownership needs a trusted external authority domain;
- database restore and failover require a new cluster generation plus reality
  reconciliation;
- PostgreSQL is not sufficient without fenced credential/egress capabilities;
- receipt publication and evidence hashes require shared, resolvable,
  current-source authority.

### 27.3 Recovery and compensation review

Validation:

- 74 focused Python tests and 8 console tests passed;
- the review confirmed that tested delayed-consequence services are not wired
  into the app container's default worker path;
- no files were edited.

Important corrections incorporated:

- separate dispatch, reality, remedy, and obligation dimensions;
- use typed witness quorum rather than evidence count;
- unify the production obligation writer;
- make connector action certification runtime authority;
- expose settlement-pending commands and closure evidence consistently;
- a later real-world drift creates a linked incident and does not rewrite
  historical `VERIFIED`.

The green tests demonstrate that existing local contracts work. They do not
invalidate the reproduced negative cases or prove the missing integration,
distribution, and external qualification layers.
