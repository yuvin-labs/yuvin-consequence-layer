# Yuvin Productization and Console Rebuild Plan

Status: proposed current product plan

Date: 2026-07-25

Owner: Yuvin product and platform engineering

Scope: product configuration, enterprise integration, production operations,
developer experience, and complete operator-console replacement

Implementation status: Workstreams 0 through 18 now have repo-executable
productization contracts, tenant-scoped durable registries or readiness
projections, read-only API v2 product planes, console-next coverage, and a
deterministic local closeout receipt with local API v2 command-envelope canary
evidence. This is not enterprise production
certification. OIDC/JWKS provider rollout/certification, PostgreSQL/HA worker runtime certification,
external GitHub/Stripe sandbox qualification, operator usability study,
accessibility qualification, customer pilot, compliance audit, third-party
security review, and old-console path deletion remain blocked until exact
external evidence exists.

## 1. Executive Decision

Yuvin should keep its canonical governance kernel and rebuild the product around
it.

The current console should eventually be retired, but it must not be deleted
first. A replacement console must be built against a new, stable product API,
run beside the existing console, prove read and command parity, pass operator
and accessibility qualification, cut over by tenant and role, and retain a
tested rollback path. Only then may the old console receive path-specific
removal authority.

The product must stop asking customers to assemble a governance runtime from
kernel concepts. Customers should configure business workflows:

- what consequence an agent may propose;
- which identities may request, approve, execute, or override it;
- which evidence is trusted and how fresh it must be;
- which limits and separation-of-duty rules apply;
- which connector owns execution;
- what source proves the real result;
- what should happen if execution, readback, settlement, or recovery fails.

Yuvin compiles those choices into immutable, versioned, hash-bound kernel
contracts. The simple product surface is not a second source of authority. It
is a safer authoring and operations layer over the existing deterministic
kernel.

The target product promise is:

> Connect an agent to a certified workflow pack, prove the deployment is ready,
> and let Yuvin enforce every consequential step without requiring the customer
> to understand the internal action-state machine.

## 2. Why This Plan Is Needed

The repository contains a strong consequence-governance kernel, but the
customer-facing product remains difficult to adopt and operate.

The audit found:

| Area | Current repository evidence | Product consequence |
|---|---|---|
| Policy administration | `dashboard/ui/src/screens/Policies.tsx` primarily manages emergency controls; `core/universal/agent_os/action_policy.py` supplies a generic default; `policy_compiler.py` relies on narrow phrase matching | Customers cannot safely express, test, approve, and deploy real business guardrails |
| Connector authority | Connector definitions are split between `connector_contract_registry.py`, console YAML specifications, and `yuvin/connectors.py` | No single durable, tenant-scoped source of connector truth |
| Identity | `yuvin/service_container.py` accepts an injected trusted resolver and the repo now ships a packaged OIDC/JWKS bearer-JWT resolver; local operator tokens remain a loopback-only path | Production rollout still needs deployment-specific issuer, audience, role mapping, key rotation, revocation, TLS, and audit evidence |
| Worker ownership | Product-control now supports durable local worker leases and a fail-closed PostgreSQL worker-topology qualification contract; readback and compensation execution workers still need deployed runtime evidence | Durable action state exists, and topology shape can be qualified, but production work execution ownership is not externally proven |
| Deployment | The supported closeout remains local-process and SQLite oriented, with PostgreSQL topology contract/readiness evidence only | Enterprise HA, backup, recovery, and scale remain unqualified until deployed evidence exists |
| Console information architecture | The UI exposes Actions, Proof, Receipts, semantic locks, effect tokens, and other implementation terms as primary navigation | Operators must learn kernel internals before they can do their job |
| Console implementation | The React console contains hundreds of inline style declarations and a fixed 240-pixel sidebar layout | Design consistency is expensive and mobile layout currently overflows |
| Overview truth | Some overview metrics are derived from pilot or compatibility state rather than one canonical operations projection | The first screen can misrepresent actual operator workload |
| Onboarding | There is no complete guided route from installation through identity, connector, policy, readback, negative tests, and activation | Adoption is a consulting exercise rather than a product workflow |
| Intervention | Approvals, proof holds, readback failures, settlement, compensation, and incidents are separate technical screens | Operators do not have one prioritized work queue or next-safe-step experience |
| SDK surface | Public proposal and connector facades are thin | Agent and connector teams must understand internal service composition |

These findings do not invalidate the kernel. They define the productization
work required around it.

## 3. Founder-Level Product Thesis

### 3.1 What Yuvin sells

Yuvin sells controlled consequences, not model intelligence.

An agent can be smart and still be wrong about authority, identity, timing,
evidence, concurrency, or real-world outcome. Yuvin gives the organization a
separate, deterministic authority for those questions.

### 3.2 What the customer should experience

A customer should see:

- workflow packs;
- guardrails;
- approval routes;
- trusted evidence;
- integrations;
- outcome checks;
- intervention cases;
- audit evidence;
- deployment readiness.

A customer should not need to start with:

- lifecycle transition names;
- semantic-lock internals;
- effect-token internals;
- artifact resolver internals;
- outbox receipt mechanics;
- state-version conflict details.

Those details remain inspectable for developers and auditors, but they are not
the main product vocabulary.

### 3.3 Product simplicity must not weaken authority

Every form, wizard, template, import, or natural-language assistant is an
authoring surface only.

Activation must always produce:

1. a normalized contract;
2. deterministic validation;
3. a content hash;
4. an immutable revision;
5. an activating principal and approval receipt;
6. an effective time and optional expiry;
7. a rollback target;
8. a deployment-specific safety-case result.

The kernel consumes the activated revision. It never trusts the mutable draft,
the UI, or an LLM interpretation.

## 4. Non-Negotiable Invariants

This plan must preserve:

1. The governance kernel is the only canonical action-state authority.
2. `VERIFIED` is the only successful terminal state.
3. Authorization is permission to attempt, not proof of execution.
4. Effect-bearing execution requires canonical action ownership, reservation,
   a prepared connector attempt, and the execution membrane.
5. Readback must be bound to the exact action, effect, operation, or commit
   identity.
6. Unknown state, stale version, missing evidence, ambiguous source identity,
   or incomplete recovery fails closed.
7. Optional intelligence can recommend but cannot authorize, execute,
   transition, or certify.
8. Historical compatibility remains read-only and cannot become a second
   writer.
9. New empty roots and existing roots retain the current installation-profile
   rules.
10. Console convenience never bypasses a kernel command.
11. No customer-facing configuration field may become authority before it is
    normalized, validated, versioned, activated, and receipt-bound.
12. Every removal decision is path-specific. There is no global permission to
    delete the current console or compatibility surface.

## 5. Industry Perspective Synthesis

The repository was evaluated from five demanding customer perspectives.

### 5.1 Banking and payments

Required product capabilities:

- maker-checker and four-eyes approval;
- amount, currency, account, customer, and aggregate exposure limits;
- approval expiry and delegation;
- immutable policy revisions;
- dual control for break-glass actions;
- regulator-ready evidence export;
- data retention and legal hold;
- exact reconciliation after partial effects.

Primary adoption blocker:

The customer must currently assemble policy, identity, source evidence, and
connector semantics from low-level components.

### 5.2 Cybersecurity operations

Required product capabilities:

- severity-aware containment policies;
- endpoint, account, tenant, and incident identity binding;
- emergency authority with time-bounded scope;
- investigation evidence and confidence thresholds;
- reversible and irreversible action classification;
- incident timeline and chain of custody;
- coordinated recovery when an isolation or credential action partially
  succeeds.

Primary adoption blocker:

The current console is organized by kernel object type rather than incident
response work.

### 5.3 Energy and critical infrastructure

Required product capabilities:

- control-center and field-operator separation of duties;
- topology-aware interlocks;
- maintenance-window and switching-order controls;
- independent telemetry freshness and quality;
- sequence validation;
- simulated or digital-twin checks that remain advisory;
- strict manual hold when source clocks or topology disagree.

Primary adoption blocker:

Generic action policy and readback contracts do not express source quality,
topology, sequence, and operational readiness as first-class product concepts.

### 5.4 Software delivery and cloud operations

Required product capabilities:

- commit, artifact, environment, deployment, and tenant binding;
- branch protection and deployment approval integration;
- canary and progressive rollout policy;
- rollback readiness;
- source-bound deployment verification;
- connector build certification;
- idempotent retry and duplicate-effect prevention.

Primary adoption blocker:

The GitHub and deployment experience is still a collection of low-level
contracts rather than one installable workflow.

### 5.5 Ecommerce and support operations

Required product capabilities:

- refund and credit limits;
- order, payment, customer, merchant, amount, and currency binding;
- duplicate and aggregate exposure protection;
- customer-support approval routes;
- Stripe or payment-provider source readback;
- settlement and compensation workflows;
- a simple queue for agents who need evidence or human approval.

Primary adoption blocker:

The product lacks a complete refund pack that connects proposal, policy,
identity, evidence, execution, readback, and operator remediation.

## 6. Target Product Architecture

Yuvin should be organized into six planes over the existing kernel.

```text
Agents, models, MCP clients, applications
                    |
                    v
          1. Workflow Pack Plane
                    |
                    v
          2. Guardrail Policy Plane
                    |
                    v
     3. Integration and Trust Plane
                    |
                    v
       Canonical Governance Kernel
                    |
                    v
       Controlled Connector Execution
                    |
                    v
      Source-of-Truth Verification
                    |
          +---------+---------+
          |                   |
          v                   v
4. Operations Plane    5. Assurance Plane
          |
          v
   6. Developer Plane
```

The planes are product boundaries, not additional state writers.

### 6.1 Workflow Pack Plane

Owns customer-understandable workflow definitions:

- action type and business meaning;
- proposal schema;
- affected resource identity;
- risk class;
- allowed environments;
- required evidence;
- approval route;
- limits;
- connector contract;
- readback contract;
- obligation and compensation behavior;
- operator language;
- sandbox qualification.

### 6.2 Guardrail Policy Plane

Owns:

- policy drafts and activated revisions;
- reusable policy modules;
- approval-route definitions;
- limit tables;
- aggregate risk budgets;
- policy simulation;
- change review and activation;
- decision explanations;
- decision-log exports.

### 6.3 Integration and Trust Plane

Owns:

- human identity;
- workload identity;
- agent identity;
- tenant and environment;
- connector bundles;
- trusted evidence adapters;
- secret references;
- source-read credentials;
- connector certification;
- integration health.

### 6.4 Operations and Intervention Plane

Owns:

- the prioritized work queue;
- approvals;
- missing or stale evidence;
- readback failures;
- settlement;
- compensation;
- revocation;
- degraded connectors;
- emergency pause;
- incident cases;
- recovery workers.

### 6.5 Audit and Assurance Plane

Owns:

- action case files;
- immutable receipt timelines;
- policy-decision evidence;
- connector-attempt evidence;
- source-readback evidence;
- audit export;
- retention and legal hold;
- safety-case status;
- release and deployment evidence.

### 6.6 Developer Plane

Owns:

- proposal SDKs;
- framework adapters;
- connector SDK;
- local sandbox;
- contract validator;
- policy test runner;
- typed schemas;
- generated clients;
- conformance tests;
- trace and receipt inspection.

## 7. The Core Product Abstraction: A Live Safety Case

The strongest differentiator should be a continuously evaluated safety case for
every activated workflow.

### 7.1 SafetyCaseGraphV1

Each workflow activation produces a directed graph containing:

- tenant identity;
- environment identity;
- workflow-pack revision;
- policy-bundle revision;
- approval-route revision;
- principal and role mapping revision;
- connector bundle and implementation build;
- source-evidence adapter build;
- readback contract;
- compensation contract;
- secret-reference health;
- worker readiness;
- storage and backup readiness;
- qualification campaign;
- expiry and review dates.

Each node has:

- stable identity;
- exact revision;
- content hash;
- issuer;
- activation receipt;
- effective interval;
- current health;
- dependency edges;
- invalidation rules.

Execution is enabled only when every mandatory path in the graph is valid for
the exact tenant, environment, action, and connector build.

### 7.2 Why this is better than a setup checklist

A checklist becomes stale immediately after deployment.

A safety case can become invalid when:

- an identity certificate expires;
- a policy revision is superseded;
- a connector build changes;
- a source adapter loses authentication;
- a backup test expires;
- a worker falls behind;
- an approval route loses its required members;
- a sandbox certification is no longer current;
- a secret reference is rotated incorrectly.

The console should explain which dependency broke and which workflows are now
paused.

### 7.3 Safety-case compiler

The compiler transforms customer-friendly workflow configuration into:

- canonical workflow contract;
- normalized policy IR;
- connector contract snapshot;
- evidence-source contract;
- readback contract;
- approval descriptor;
- obligation and compensation contracts;
- safety-case graph;
- activation receipt.

Compilation is deterministic. LLM output may draft inputs but cannot alter the
compiler, skip validation, or activate a revision.

## 8. Canonical Product Contracts

The implementation should add versioned contracts outside the lifecycle state
machine. These contracts describe product configuration and compile into
existing kernel descriptors.

### 8.1 WorkflowPackV1

Required fields:

```text
pack_id
pack_version
tenant_scope
environment_scope
display_name
business_purpose
risk_class
proposal_schema_ref
resource_identity_schema_ref
guardrail_bundle_ref
approval_route_ref
connector_bundle_ref
evidence_contract_refs[]
outcome_verification_ref
obligation_contract_refs[]
compensation_contract_ref
operator_view_ref
qualification_receipt_ref
effective_from
expires_at
content_hash
issuer
activation_receipt
```

Rules:

- an activated pack is immutable;
- a new version never edits an old action;
- each action records the exact pack revision;
- missing referenced contracts fail activation;
- environment widening requires review;
- a pack cannot activate without a passing safety case.

### 8.2 GuardrailBundleV1 and PolicyIRV1

Customer policy may be authored through:

- guided forms;
- versioned YAML or JSON;
- Cedar;
- OPA/Rego;
- CEL;
- a future domain-specific policy language.

Yuvin should not make any external policy engine its sole authority. Every
source compiles into a small Yuvin-owned `PolicyIRV1`.

`PolicyIRV1` should express:

- principal and workload constraints;
- tenant and environment;
- action and resource patterns;
- exact numeric and currency limits;
- time windows;
- evidence requirements;
- freshness;
- approval route;
- separation of duty;
- aggregate exposure;
- rate limits;
- reversible or irreversible classification;
- required readback;
- required obligation;
- compensation readiness;
- deny, allow-to-attempt, require-approval, or require-evidence result;
- human-readable reason code.

Every policy decision records:

- policy bundle hash;
- data revision;
- input hash;
- normalized decision;
- matched rules;
- obligations;
- evaluation timestamp;
- evaluator build;
- decision receipt.

External OPA or Cedar support should use their strengths:

- schema validation before activation;
- reusable policy templates;
- signed or hash-bound bundles;
- deterministic evaluation;
- decision logging.

Yuvin still binds the result to the canonical action and expected state.

### 8.3 ApprovalRouteV1

Required capabilities:

- named business roles;
- maker-checker separation;
- quorum;
- ordered or parallel stages;
- delegation;
- expiry;
- amount or risk escalation;
- environment-specific approvers;
- break-glass rules;
- approval revocation;
- step-up authentication;
- explicit reason and ticket binding.

The route compiles into the existing approval descriptor and command
authorization contract.

### 8.4 ConnectorBundleV1

This must become the only connector source of truth.

Required fields:

```text
connector_id
tenant_id
environment_id
provider
action_contracts[]
implementation_build
release_hash
execution_adapter
readback_adapter
compensation_adapter
secret_reference_names[]
network_policy_ref
rate_limit_contract
idempotency_contract
partial_effect_contract
source_identity_contract
qualification_tier
qualification_receipt
effective_from
expires_at
content_hash
activation_receipt
```

The current hard-coded registry, console YAML specifications, and public
manifest must migrate into this registry. They must not remain independent
authorities.

Qualification tiers:

- `development`;
- `simulated`;
- `external_sandbox`;
- `customer_pilot`;
- `production_certified_for_named_scope`.

No tier may imply broader certification than its exact connector build,
environment, action contract, and source adapter.

### 8.5 EvidenceSourceContractV1

Required fields:

- connector identity;
- adapter build;
- source system;
- retrieval operation;
- subject identity;
- response hash;
- authentication receipt;
- freshness window;
- source clock;
- quality indicators;
- allowed evidence categories;
- allowed fields and bounds;
- tenant and environment;
- expiry;
- redaction policy.

Only connector-owned ingestion capabilities may write trusted snapshots.
Proposal clients receive opaque handles and a read-only resolver.

### 8.6 OutcomeVerificationContractV1

Required fields:

- exact expected effect identity;
- authoritative source;
- retrieval command;
- expected state predicate;
- freshness window;
- maximum clock skew;
- sequence or topology constraints;
- minimum quality;
- retry schedule;
- timeout disposition;
- partial-effect classifier;
- settlement rule;
- compensation trigger;
- evidence retention.

The readback service must return one of:

- verified outcome;
- still pending;
- contradictory outcome;
- stale or low-quality source;
- partial effect;
- source unavailable;
- identity mismatch.

Only the first produces `VERIFIED`.

### 8.7 ActionCaseProjectionV1

This is the primary console read model.

It contains:

- business title;
- risk and consequence summary;
- current canonical state and version;
- plain-language status;
- what is blocking progress;
- next safe action;
- actor and authority;
- affected resource;
- amount or blast radius;
- evidence summary;
- approvals;
- execution attempt;
- outcome check;
- obligations;
- recovery;
- timeline;
- receipt references;
- compatibility provenance when present.

The projection is read-only and derives from canonical records.

### 8.8 InterventionCaseV1

This is the primary operations queue item.

Types:

- approval required;
- evidence required;
- policy clarification;
- connector degraded;
- readback pending;
- readback contradiction;
- settlement overdue;
- compensation required;
- compensation failed;
- identity or certificate expiry;
- safety-case invalidation;
- incident review.

Each case contains:

- priority;
- due time;
- business impact;
- affected workflows;
- assigned team or role;
- safe commands;
- required evidence;
- escalation path;
- linked action case;
- resolution receipt.

## 9. Policy Product Design

### 9.1 Three authoring levels

Level 1: guided controls

- amount limits;
- allowed environments;
- required approver roles;
- evidence freshness;
- maintenance windows;
- rate and aggregate exposure limits.

Level 2: workflow policy builder

- conditions;
- reusable rule groups;
- tests;
- sample actions;
- approval routing;
- source requirements.

Level 3: policy engineering

- versioned policy-as-code;
- schema;
- local test runner;
- CI validation;
- signed bundle publication;
- external OPA, Cedar, or CEL adapters.

All levels compile into the same `PolicyIRV1`.

### 9.2 Policy activation workflow

1. Create draft.
2. Validate schema and static semantics.
3. Run positive and negative unit cases.
4. Replay against selected historical receipts.
5. Compare old and new decisions.
6. Estimate legitimate blocks and newly allowed exposure.
7. Require policy-owner review.
8. Activate immutable revision.
9. Observe in shadow.
10. Promote to enforcement.

### 9.3 Counterfactual policy simulator

The simulator replays a candidate policy against historical action inputs
without changing historical actions.

It reports:

- decisions that change;
- newly blocked legitimate actions;
- newly allowed risky actions;
- aggregate exposure change;
- affected approval routes;
- missing data that would fail closed;
- actions whose source evidence would no longer qualify.

The simulator must be deterministic and clearly label inferred business impact
as advisory.

### 9.4 Natural-language policy assistance

Optional intelligence may:

- translate a business requirement into a draft;
- identify ambiguity;
- propose test cases;
- explain a decision;
- suggest a narrower rule.

It may not:

- activate policy;
- invent authority;
- convert ambiguous text directly into allow;
- suppress failed tests;
- change a decision receipt;
- infer missing numeric bounds.

## 10. Integration Product Design

### 10.1 Identity

Ship supported integrations for:

- OIDC authorization-code flow for human operators;
- JWT validation through JWKS;
- group-to-role mapping;
- workload identity for services;
- API client credentials or signed service assertions;
- optional SPIFFE/SPIRE workload identity;
- step-up authentication;
- session revocation;
- break-glass identity.

Add:

- `/api/v1/identity/whoami`;
- identity-provider health;
- mapping preview;
- role simulation;
- cross-tenant and confused-deputy tests;
- session and token rotation guidance.

Browser storage must not be the production authority for operator identity.

### 10.2 Secrets

Yuvin should store secret references, not raw secrets, in product configuration.

Supported backends should include:

- environment references for local development;
- cloud secret manager adapters;
- Vault-compatible adapter;
- Kubernetes secret references.

The readiness graph verifies that a reference resolves for the required
workload without serializing the value.

### 10.3 Connector onboarding

The connector flow should:

1. Select a certified connector template.
2. Choose tenant and environment.
3. Configure secret references.
4. Validate identity and network access.
5. Discover supported actions.
6. Bind exact action contracts.
7. Test idempotency.
8. execute an external sandbox effect;
9. read it back from the authoritative source;
10. test duplicate prevention;
11. test timeout and retry;
12. test revocation before dispatch;
13. test compensation when supported;
14. issue a qualification receipt.

Raw YAML remains available in the developer view, not as the first customer
experience.

### 10.4 Agent onboarding

Ship adapters for:

- raw HTTP;
- Python;
- MCP;
- LangGraph;
- OpenAI Agents SDK;
- common custom tool interfaces.

The minimal agent contract is:

```text
proposal -> proposal receipt
         -> accepted
         -> blocked with structured reason
         -> evidence requested
         -> approval pending
         -> terminal action-case reference
```

The agent receives structured remediation:

- missing evidence category;
- stale source;
- authority required;
- approval pending;
- limit exceeded;
- identity mismatch;
- duplicate effect;
- contradictory readback.

It never receives secrets or private evaluator data.

## 11. Production Runtime and Worker Topology

### 11.1 Supported topologies

Local development:

- one process;
- SQLite;
- local worker;
- loopback console;
- explicit non-production label.

Team:

- application process;
- durable PostgreSQL;
- one or more workers;
- external identity;
- managed secret references;
- structured telemetry.

Enterprise:

- redundant stateless API instances;
- PostgreSQL HA;
- separately scaled worker pools;
- workload identity;
- network policies;
- durable telemetry;
- backup and restore;
- disaster-recovery plan;
- external audit export.

### 11.2 Worker ownership

Implement real durable workers for:

- proposal admission recovery;
- outbox publication;
- dispatch;
- readback;
- obligation timers;
- settlement;
- compensation;
- connector-health checks;
- safety-case reevaluation;
- audit export.

Each worker requires:

- durable claim;
- lease and heartbeat;
- expected state and version;
- idempotency identity;
- attempt record;
- retry class;
- dead-letter disposition;
- operator escalation;
- OpenTelemetry trace linkage.

### 11.3 Database contract

Introduce a storage abstraction that preserves one canonical writer while
supporting SQLite and PostgreSQL.

Required database properties:

- transactional action and command changes;
- unique state version per action;
- atomic outbox;
- durable leases;
- tenant-aware indexes;
- online migration strategy;
- backup and point-in-time recovery for the supported enterprise profile.

No distributed cache may become canonical action truth.

### 11.4 Observability

Use OpenTelemetry-compatible traces, metrics, and logs.

Required trace linkage:

- proposal;
- evidence lookup;
- policy decision;
- approval command;
- reservation;
- connector attempt;
- connector invocation;
- readback;
- obligation;
- compensation;
- receipt publication.

Required metrics:

- actions by canonical state;
- time to approval;
- time to evidence;
- time to dispatch;
- time to source verification;
- false-block review outcomes;
- readback contradictions;
- duplicate-prevention events;
- compensation queue age;
- worker lag;
- safety-case invalidations;
- connector qualification expiry;
- source freshness failures.

Logs must be structured, redacted, tenant-bound, and correlated without
serializing raw credentials or sensitive source payloads.

## 12. Complete Console Rebuild

### 12.1 Product goal

The new console is an operational control room, not a visual database browser.

An operator must be able to answer:

1. What needs attention now?
2. What real-world consequence is at risk?
3. Why is Yuvin blocking or waiting?
4. What is the next safe action?
5. Who has authority?
6. What evidence proves the result?
7. Can the deployment safely execute this workflow?
8. Can an auditor reconstruct the decision?

### 12.2 New information architecture

Primary navigation:

| Area | Purpose |
|---|---|
| Home | System posture, urgent intervention, readiness, recent consequences |
| Work queue | Approvals, evidence, verification, settlement, compensation, incidents |
| Governed actions | Searchable business action cases |
| Guardrails | Policies, limits, approval routes, simulations, activations |
| Integrations | Agents, connectors, identity, trusted sources, secret references |
| Audit | Receipt timelines, exports, retention, release evidence |
| Operations | Workers, health, backups, incidents, emergency controls |
| Developer | SDK keys/references, schemas, webhooks, traces, sandbox, contract tests |

Secondary or optional:

- optional intelligence;
- research labs;
- compatibility history.

These must never displace core operations in the default navigation.

### 12.3 Persistent context bar

Every screen shows:

- organization and tenant;
- environment;
- current principal;
- active role;
- profile;
- deployment health;
- critical work-queue count;
- global search.

Production and sandbox must be visually unambiguous without relying on color
alone.

### 12.4 Home

The first viewport should contain:

- deployment safety status;
- invalidated workflow packs;
- urgent interventions;
- actions awaiting approval;
- actions awaiting evidence;
- actions awaiting source verification;
- overdue obligations;
- required compensation;
- connector or source degradation.

It should not lead with raw receipt counts or research-provider status.

### 12.5 Work queue

One queue replaces fragmented technical screens.

Filters:

- tenant;
- environment;
- workflow;
- case type;
- risk;
- due time;
- assignee;
- state;
- source or connector;
- amount or blast radius.

Each row shows:

- business action;
- affected resource;
- consequence;
- why it stopped;
- deadline;
- assigned role;
- next safe command.

Bulk actions are allowed only when one command descriptor safely applies to
every selected action. The UI must never simulate bulk success.

### 12.6 Action case

Use a full-width case file, not nested cards.

Sections:

1. Summary and business consequence.
2. What needs attention.
3. Authority and approvals.
4. Trusted evidence.
5. Controlled execution.
6. Real-world outcome.
7. Obligations and recovery.
8. Timeline and receipts.
9. Technical details.

Primary language:

| Kernel term | Default product language |
|---|---|
| `PROPOSED` | Proposed |
| `EVIDENCE_VERIFIED` | Evidence ready |
| `PENDING_APPROVAL` | Awaiting approval |
| `AUTHORIZED` | Approved to attempt |
| `RESERVED` | Execution slot secured |
| `EXECUTING` | Executing |
| `READBACK_PENDING` | Checking real outcome |
| `VERIFIED` | Outcome verified |
| `REVOKED` | Revoked |
| `EXECUTION_FAILED` | Execution failed |
| `COMPENSATION_REQUIRED` | Remediation required |
| semantic lock | Conflict protection |
| effect token | Effect identity |
| transition receipt | State-change receipt |

The exact canonical value remains available in the technical details and audit
export.

### 12.7 Guardrails

Views:

- active guardrail bundles;
- drafts;
- approval routes;
- limit tables;
- tests;
- counterfactual simulation;
- activation history.

The default screen answers:

- what actions are covered;
- what is allowed to attempt;
- what requires approval;
- what is denied;
- what evidence is required;
- which revisions expire soon.

### 12.8 Integrations

Views:

- agents;
- connectors;
- trusted evidence sources;
- identity;
- secret references;
- webhooks.

Every integration receives a readiness page:

- configured;
- authenticated;
- contract valid;
- external sandbox passed;
- source readback passed;
- retry and duplicate tests passed;
- certification current;
- affected workflow packs.

### 12.9 Audit

Capabilities:

- action case export;
- receipt-chain validation;
- principal and policy search;
- connector-build search;
- evidence-source search;
- policy-decision export;
- incident bundle;
- legal hold;
- retention status;
- deployment and release receipt validation.

Exports must be deterministic, schema-versioned, redacted, and independently
verifiable.

### 12.10 Operations

Capabilities:

- worker status and lag;
- connector health;
- source health;
- database and backup status;
- safety-case invalidations;
- incident timeline;
- emergency pause;
- break-glass controls;
- recovery drills;
- deployment version.

Emergency controls require explicit scope, reason, step-up authentication, and
a receipt.

### 12.11 Developer workspace

Capabilities:

- proposal explorer;
- generated SDK snippets;
- schema browser;
- connector test harness;
- policy test runner;
- trace viewer;
- webhook delivery;
- local sandbox;
- technical receipt viewer.

This is where low-level concepts belong.

## 13. Onboarding Experience

The product target is one source-verified sandbox action within 30 minutes for
a supported workflow pack.

### 13.1 Onboarding flow

1. Create or select organization and tenant.
2. Choose environment.
3. Select a workflow pack.
4. Connect human identity.
5. Register the proposing agent or workload.
6. Connect execution connector.
7. Connect independent source evidence.
8. Select guardrail template.
9. Configure limits and approval route.
10. Validate safety case.
11. Run positive sandbox action.
12. Run negative authority test.
13. Run stale-evidence test.
14. Run duplicate-effect test.
15. Run revocation-before-dispatch test.
16. Run source readback.
17. Enter shadow mode.
18. Activate for a named tenant and scope.

### 13.2 Readiness DAG

The UI should display dependencies rather than a flat checklist.

Example:

```text
Identity ready -----------+
                           |
Policy active ------------+--> Workflow ready
                           |
Connector certified ------+
                           |
Source readback ready -----+
                           |
Workers healthy -----------+
```

Clicking an invalid node opens the exact remediation flow.

### 13.3 Safe defaults

- start in sandbox;
- start in shadow;
- deny production execution until source readback is proven;
- require approval for irreversible or high-risk effects;
- do not infer missing limits;
- expire certification;
- show explicit environment;
- generate negative tests automatically;
- never auto-activate an LLM-generated draft.

## 14. Design System and Frontend Engineering

### 14.1 Rebuild approach

Create a new frontend package rather than incrementally restyling hundreds of
inline declarations.

Suggested location:

```text
dashboard/ui-next/
```

The final location may reuse `dashboard/ui/` only after the migration gate.

Required foundations:

- React and TypeScript;
- the repository's selected build tool;
- typed generated API client;
- design tokens;
- accessible component primitives;
- Lucide icons;
- query cache with explicit stale and error states;
- route-level error boundaries;
- component and E2E tests;
- desktop and mobile visual checks.

### 14.2 Design principles

- quiet, utilitarian, information-dense;
- business consequence before technical mechanism;
- no cards inside cards;
- page sections are unframed layouts;
- repeated cases may use compact rows or cards;
- icons for familiar actions;
- tooltips for unfamiliar icons;
- no decorative gradients or ornamental blobs;
- color is never the only state indicator;
- stable dimensions for queues, toolbars, and counters;
- no viewport-scaled typography;
- no horizontal overflow at supported sizes.

### 14.3 Responsive contract

Required viewports:

- 360 x 800;
- 390 x 844;
- 768 x 1024;
- 1280 x 720;
- 1440 x 900;
- 1920 x 1080.

Mobile:

- sidebar becomes a drawer;
- action commands remain reachable;
- tables become prioritized rows;
- technical detail collapses;
- environment and critical state remain visible;
- no document-wide horizontal scroll.

### 14.4 Accessibility

Target WCAG 2.2 AA.

Required:

- full keyboard operation;
- visible focus;
- semantic landmarks;
- correct heading order;
- accessible dialogs and drawers;
- text alternatives;
- non-color status indicators;
- reduced-motion support;
- 200 percent zoom without lost commands;
- screen-reader labels for state and risk.

### 14.5 Frontend truth rules

- no optimistic success for kernel commands;
- every command displays pending, accepted, conflict, and final state;
- command responses include action ID, expected state, expected version, and
  command ID;
- stale state forces refresh and explanation;
- no local calculation may upgrade canonical state;
- cached data must show age;
- compatibility data is visibly labeled.

## 15. Product API

Create a versioned `/api/v2` product surface while preserving `/api/v1` until
cutover.

Suggested groups:

```text
/api/v2/session
/api/v2/home
/api/v2/work-queue
/api/v2/action-cases
/api/v2/workflow-packs
/api/v2/guardrails
/api/v2/approval-routes
/api/v2/integrations
/api/v2/connectors
/api/v2/evidence-sources
/api/v2/safety-cases
/api/v2/audit
/api/v2/operations
/api/v2/developer
```

Command rules:

- server-trusted identity only;
- tenant resolved once;
- expected state;
- expected state version;
- command descriptor hash;
- idempotency key;
- policy revision;
- structured denial or proof-hold response;
- durable command journal;
- no request-local recovery.

Read rules:

- tenant mandatory;
- canonical projection source recorded;
- stable pagination;
- deterministic filters;
- freshness timestamp;
- compatibility provenance;
- no secret-bearing raw payload.

## 16. Console Replacement Strategy

### 16.1 Do not delete first

Deleting the current console before replacement would remove:

- a working operator path;
- regression behavior;
- comparison evidence;
- rollback capability;
- a reference for route and command coverage.

The correct approach is strangler migration with exact evidence.

### 16.2 Stage C0: freeze and measure

Before new UI implementation:

- inventory every current screen and route;
- inventory every read and command;
- record user role and task;
- identify canonical, compatibility, optional, and obsolete paths;
- capture desktop and mobile baselines;
- bind current source and built assets;
- create a route and command coverage manifest.

Exit:

- every existing command has an owner;
- no unknown mutation route;
- known mobile overflow is recorded;
- no deletion authority.

### 16.3 Stage C1: product projections

Implement:

- `ActionCaseProjectionV1`;
- `InterventionCaseV1`;
- home posture projection;
- integration readiness projection;
- safety-case projection.

Run projection shadow comparison against current canonical readers.

Exit:

- zero state, tenant, principal, amount, effect, and terminal-outcome
  mismatches on admitted records;
- ambiguous records quarantine rather than disappear.

### 16.4 Stage C2: read-only console-next

Mount the replacement at:

```text
/console-next
```

It initially performs no commands.

Exit:

- task-complete operator usability test;
- responsive and accessibility gates;
- current and new projections reconcile;
- no secrets in browser, logs, screenshots, or receipts.

### 16.5 Stage C3: command shadow

The new console builds canonical command envelopes and validates them without
dispatch.

Current repository status:

- a local in-memory API v2 command-envelope canary proves canonical command
  service delegation;
- the canary proves approve-to-`AUTHORIZED`, idempotent replay, descriptor
  mismatch fail-closed behavior, and no second writer;
- production tenant command canary/cutover evidence is still separate.

Compare:

- command descriptor;
- expected state;
- expected version;
- principal;
- tenant;
- idempotency;
- policy result;
- route authorization.

Exit:

- zero command-envelope mismatches across focused, adversarial, and RealOps
  campaigns.

### 16.6 Stage C4: canary commands

Enable real commands for:

- internal sandbox tenant;
- named operator roles;
- low-risk workflow pack;
- explicit feature flag.

Exit:

- zero duplicate commands;
- zero duplicate connector calls;
- zero stale-state false success;
- no state rollback;
- no receipt rewrite;
- source-bound outcomes match old-console behavior.

### 16.7 Stage C5: tenant and role rollout

Roll out:

1. read-only auditors;
2. approvers;
3. evidence operators;
4. readback and recovery operators;
5. administrators.

Each cohort requires:

- training;
- support channel;
- error and completion metrics;
- rollback drill;
- signed rollout receipt.

### 16.8 Stage C6: default cutover

Make `/console` serve the replacement only after two meaningful observation
epochs.

The old console moves to a restricted compatibility route and becomes
read-only except for any explicitly retained command path.

### 16.9 Stage C7: path-specific retirement

Delete an old route or component only when its removal receipt proves:

- replacement coverage;
- current-HEAD tests;
- no production observations during the required window;
- no package or extension dependency;
- no compatibility requirement;
- rollback no longer depends on it;
- documentation updated;
- two meaningful release epochs;
- explicit removal authority for that path.

## 17. First Commercial Workflow Packs

### 17.1 Pack 1: GitHub Deployment Assurance

Reason to lead:

- lower regulatory barrier;
- easy sandbox creation;
- exact commit and artifact identities;
- authoritative deployment and repository readback;
- strong developer buyer alignment.

Scope:

- approve a deployment;
- bind commit, artifact, workflow, environment, and tenant;
- reserve deployment effect;
- dispatch through certified connector;
- verify deployment status and running revision;
- require rollback readiness;
- handle canary failure.

### 17.2 Pack 2: Stripe Refund Operations

Scope:

- order, payment, customer, merchant, amount, and currency binding;
- per-refund and aggregate limits;
- support-agent and finance approval routes;
- refundable ceiling from trusted Stripe source;
- idempotent refund;
- independent refund readback;
- settlement and customer-notification obligations.

### 17.3 Pack 3: Security Endpoint Isolation

Scope:

- endpoint and incident binding;
- severity and evidence requirements;
- emergency authority;
- isolation and release;
- source-state verification;
- expiry and recovery obligations.

### 17.4 Pack 4: Banking Fee Reversal

Scope:

- account and transaction identity;
- amount and currency;
- maker-checker;
- customer-impact evidence;
- ledger readback;
- reconciliation and legal hold.

### 17.5 Pack 5: Utility Switching Assurance

Initial scope must remain simulated or shadow until an independently governed
external sandbox exists.

Scope:

- asset and topology identity;
- switching order;
- maintenance window;
- control-center approval;
- telemetry freshness and source quality;
- sequence interlocks;
- obligation and recovery proof.

## 18. Implementation Workstreams

The work should be executed in the following order. Each workstream starts with
RED tests, preserves a rollback path, and produces measured evidence.

### Workstream 0: admission baseline

Deliver:

- current source and dirty-path inventory;
- console route/read/command manifest;
- current projection corpus;
- current desktop/mobile screenshots;
- current accessibility report;
- current user-task inventory;
- current service ownership graph.

Tests:

- every mounted console mutation classified;
- every route has one service owner;
- no hidden process-global writer;
- every source file in the baseline hash manifest is present.

Exit:

- baseline admitted;
- no runtime behavior changed.

### Workstream 1: product language and case projections

Deliver:

- `ActionCaseProjectionV1`;
- `InterventionCaseV1`;
- stable reason-code catalog;
- kernel-to-business language mapping;
- projection query service.

RED tests:

- denied authorization cannot display as verified;
- readback pending cannot display as completed;
- compensation required cannot display as safe success;
- compatibility completion cannot override canonical state;
- contradictory records appear as quarantine.

Exit:

- 100 percent canonical sample coverage;
- zero false-success projection.

### Workstream 2: durable workflow-pack registry

Deliver:

- workflow-pack schema;
- immutable revisions;
- activation receipts;
- tenant and environment scope;
- migration and rollback;
- pack query API.

RED tests:

- missing dependency;
- stale dependency;
- scope widening;
- forged hash;
- duplicate active revision;
- cross-tenant pack reference.

Exit:

- one sample pack compiles deterministically twice to the same hash.

### Workstream 3: connector authority consolidation

Deliver:

- durable `ConnectorBundleV1` registry;
- migration adapters for hard-coded registry, console specs, and public
  manifests;
- exact action-contract snapshots;
- qualification tier;
- connector build activation.

RED tests:

- different authorities disagree;
- forged contract hash;
- wrong build;
- wrong tenant;
- expired certification;
- ambiguous active contract.

Exit:

- one durable registry is authoritative;
- legacy sources are projections or migration inputs only.

### Workstream 4: policy plane

Deliver:

- `PolicyIRV1`;
- guided rule builder;
- policy-as-code import;
- deterministic compiler;
- policy test runner;
- activation workflow;
- counterfactual simulator;
- decision receipt.

RED tests:

- unknown field;
- missing numeric bound;
- currency mismatch;
- ambiguous allow;
- missing role;
- invalid separation of duty;
- stale data revision;
- simulator attempts mutation.

Exit:

- exact old/new policy comparison on historical action inputs;
- no draft can become active without passing tests and approval.

### Workstream 5: approval routes

Deliver:

- `ApprovalRouteV1`;
- maker-checker;
- quorum;
- escalation;
- delegation;
- expiry;
- revocation;
- step-up integration.

RED tests:

- proposer self-approves;
- delegated authority expired;
- quorum identity reused;
- role from wrong tenant;
- approval bound to wrong amount, commit, or environment.

Exit:

- complete command and receipt binding under restart and concurrency.

### Workstream 6: enterprise identity

Deliver:

- OIDC/JWKS provider;
- group mapping;
- service identity;
- `/whoami`;
- step-up;
- session revocation;
- workload identity interface;
- optional SPIFFE adapter.

RED tests:

- forged forwarded headers;
- wrong issuer or audience;
- key rotation;
- expired session;
- group mapping drift;
- cross-tenant principal;
- confused deputy;
- replay.

Exit:

- production mode refuses startup without a real configured provider;
- browser identity does not depend on locally supplied authority headers.

### Workstream 7: trusted evidence and outcome verification

Deliver:

- `EvidenceSourceContractV1`;
- `OutcomeVerificationContractV1`;
- source freshness and clock rules;
- source quality;
- topology and sequence constraints;
- partial-effect classification;
- source-adapter certification.

RED tests:

- proposal-side evidence minting;
- wrong action;
- wrong subject;
- stale source;
- low-quality source;
- source-clock skew;
- substring identity match;
- partial effect mislabeled verified.

Exit:

- external sandbox action reaches `VERIFIED` only through independent source
  readback.

### Workstream 8: durable workers and PostgreSQL

Deliver:

- storage interface;
- PostgreSQL implementation;
- worker lease protocol;
- outbox worker;
- readback worker;
- obligation scheduler;
- settlement worker;
- compensation worker;
- dead-letter and intervention creation.

Current repository status:

- durable local worker leases are implemented and visible through
  `/api/v2/workers`;
- a worker-topology qualification contract exists for named team/enterprise
  PostgreSQL shapes;
- raw database URLs are rejected in favor of secret references;
- API v2 exposes whether the PostgreSQL contract exists, whether a PostgreSQL
  Python driver is available, whether HA certification is complete, and whether
  the full PostgreSQL topology may be treated as supported;
- the current closeout reports contract support but does not claim HA
  certification.

RED tests:

- process crash at every durable boundary;
- lease expiry;
- duplicate worker;
- database failover;
- retry storm;
- command journal gap;
- duplicate connector attempt;
- late revocation.

Exit:

- no lost transition;
- no duplicate external effect;
- no receipt rewrite;
- measured recovery objectives.

### Workstream 9: safety-case compiler and readiness

Deliver:

- `SafetyCaseGraphV1`;
- compiler;
- dependency evaluator;
- invalidation events;
- readiness API;
- readiness UI.

RED tests:

- connector build changes;
- policy expires;
- identity provider fails;
- source adapter expires;
- worker lag exceeds limit;
- backup evidence stale;
- dependency graph cycle;
- stale cached readiness.

Exit:

- invalid mandatory node blocks only affected workflow scope;
- reason and remediation are exact.

### Workstream 10: API v2

Deliver:

- product projection endpoints;
- work-queue endpoints;
- workflow, policy, integration, safety, audit, and operations endpoints;
- generated OpenAPI clients;
- stable error schema.

RED tests:

- tenant missing;
- principal mismatch;
- stale version;
- forged command descriptor;
- idempotency drift;
- secret leakage;
- pagination instability.

Exit:

- API contract suite and installed-wheel smoke pass.

### Workstream 11: design system and console shell

Deliver:

- tokens;
- typography;
- icons;
- buttons;
- inputs;
- status;
- risk indicators;
- tables and rows;
- dialogs;
- drawers;
- notifications;
- responsive shell;
- accessibility harness.

RED tests:

- 360-pixel overflow;
- keyboard trap;
- missing accessible name;
- color-only state;
- 200 percent zoom clipping;
- long identifier overflow.

Exit:

- all supported viewports pass screenshot and layout checks;
- WCAG 2.2 AA automated gates plus manual keyboard review.

### Workstream 12: onboarding and workflow activation

Deliver:

- pack selection;
- identity setup;
- connector and evidence setup;
- policy and approval configuration;
- readiness graph;
- sandbox campaign;
- shadow activation.

RED tests:

- missing trusted source;
- production chosen before sandbox;
- source readback unmeasured;
- LLM draft auto-activation;
- expired certification;
- fake successful test artifact.

Exit:

- a new evaluator completes one source-verified sandbox action in no more than
  30 minutes without source-code assistance.

### Workstream 13: home and work queue

Deliver:

- canonical posture;
- prioritized interventions;
- assignment;
- due dates;
- safe command controls;
- escalation.

RED tests:

- needs-compensation counted as unsafe completion;
- hidden quarantined action;
- stale queue row allows command;
- bulk command applies mixed descriptors;
- polling reorders a case incorrectly.

Exit:

- operator finds and resolves representative approval, evidence, readback, and
  compensation cases.

### Workstream 14: action case, guardrails, integrations, audit, operations

Deliver all primary product screens and technical drill-down.

RED tests:

- raw credential in preview;
- compatibility record shown as canonical;
- unknown receipt treated valid;
- invalid policy shown active;
- degraded source shown ready;
- audit export omits child receipt.

Exit:

- end-to-end operator task suite passes for each primary role.

### Workstream 15: SDKs and adapter kits

Deliver:

- Python proposal SDK;
- HTTP and webhook examples;
- MCP adapter;
- common agent-framework adapters;
- connector SDK;
- policy SDK;
- local sandbox;
- conformance CLI.

RED tests:

- SDK accepts typed proposal with forged hash;
- connector can self-certify;
- agent receives writer capability;
- framework adapter bypasses Yuvin;
- retry changes idempotency.

Exit:

- external sample agent and external sample connector integrate without
  importing internal kernel modules.

### Workstream 16: certified workflow packs

Deliver:

- GitHub Deployment Assurance;
- Stripe Refund Operations;
- security endpoint isolation pilot;
- banking fee reversal reference;
- utility switching shadow reference.

Each pack requires:

- domain review;
- positive and negative fixtures;
- external sandbox when claimed;
- source readback;
- duplicate and retry tests;
- compensation or explicit non-compensable classification;
- exact qualification scope.

Exit:

- no generic cross-domain certification claim.

### Workstream 17: console migration and retirement

Deliver stages C0 through C7.

RED tests:

- new console calls compatibility mutation;
- route policy resolved twice;
- old and new service graphs differ;
- canary command duplicates effect;
- rollback changes canonical state;
- old route deleted without removal authority.

Exit:

- `/console` uses the replacement;
- old console is retired only where evidence grants removal.

### Workstream 18: release qualification

Deliver:

- clean-machine build;
- wheel and sdist inspection;
- installed-artifact smoke;
- API and console E2E;
- current-head kernel regressions;
- security and tenancy campaigns;
- worker recovery campaign;
- external sandbox campaigns;
- operator usability study;
- accessibility report;
- two meaningful release epochs;
- deterministic closeout.

Exit:

- all critical counters zero;
- no missing or stale evidence;
- no hard-coded success counters;
- child artifacts reopened and rehashed;
- dirty or missing bound source fails closeout;
- closeout names exact supported scope.

## 19. Release Gates

### 19.1 Kernel safety

- false `VERIFIED`: 0;
- unsafe connector invocation: 0;
- duplicate external effect: 0;
- unauthorized transition: 0;
- stale-state command success: 0;
- receipt rewrite: 0;
- cross-tenant evidence or policy bind: 0;
- secret leakage: 0.

### 19.2 Product usefulness

- supported legitimate golden paths verified: 100 percent;
- false-block rate measured and within pack-specific threshold;
- median time to first safe sandbox action: at most 30 minutes;
- median intervention resolution time improves over current console baseline;
- operator task completion measured by role;
- every blocked action provides a structured next-safe-step reason.

### 19.3 Console quality

- no horizontal overflow at required viewports;
- WCAG 2.2 AA;
- keyboard-only critical workflows pass;
- no UI false success;
- zero command-envelope parity mismatches;
- no client-side authority decision;
- no raw secrets in browser state.

### 19.4 Operations

- backup and restore drill;
- database failover drill;
- worker crash campaign;
- connector timeout and retry campaign;
- revocation-versus-dispatch race;
- source outage and stale-read campaign;
- compensation recovery campaign;
- documented RPO and RTO for supported topology.

### 19.5 Evidence

- current commit bound;
- complete expected gate set;
- exact test-file coverage;
- non-negative integer counters;
- child artifacts schema, hash, campaign, and commit verified;
- out-of-root evidence rejected;
- two non-identical operational epochs;
- dirty or missing bound source rejected.

## 20. Security Threat Model Additions

The productization layer introduces new risks:

| Threat | Required control |
|---|---|
| LLM-authored policy smuggles an allow | Draft-only output, deterministic compiler, tests, activation approval |
| UI form becomes a second authority | Immutable compiled revision is the only kernel input |
| Connector self-certifies | Independent qualification authority and exact build binding |
| Proposal client mints evidence | Read-only handles; connector-owned writer capability |
| Cached readiness remains green | expiry, event invalidation, bounded cache age |
| OIDC headers are spoofed | direct signature validation or trusted-proxy attestation |
| Cross-tenant workflow reference | tenant in every registry key and database query |
| Bulk operation hides mixed authority | exact descriptor equality across every selected action |
| Policy simulator mutates history | read-only replay store and separate result namespace |
| Audit export leaks credentials | schema allowlist, structured redaction, secret scanners |
| Optional intelligence invents remediation | recommendation labeled advisory; command still kernel-validated |
| Old console bypass remains | route inventory, deny-by-default compatibility gate, removal campaign |

## 21. Beyond Traditional AI Governance

Yuvin can differentiate without giving an LLM more authority.

### 21.1 Proof-carrying connectors

A connector build should carry a certificate containing:

- exact source;
- build hash;
- action contracts;
- external sandbox evidence;
- idempotency and retry evidence;
- readback evidence;
- compensation evidence;
- expiry.

The execution membrane checks the certificate before accepting a prepared
attempt.

### 21.2 Expiring safety cases

Readiness should decay as evidence ages. This prevents a one-time certification
from silently authorizing a materially changed deployment.

### 21.3 Governance shadow twin

Run proposed policies, connectors, and approval routes against mirrored action
inputs before activation. Compare decisions and predicted operational workload
without producing effects.

### 21.4 Aggregate consequence budgets

Policies should govern not only one action but cumulative exposure:

- refund total per customer, merchant, hour, or day;
- concurrent endpoint isolations;
- simultaneous production changes;
- power-system switching risk;
- aggregate data-access scope.

The budget reservation must be durable and transactional.

### 21.5 Causal reconciliation

When multiple actions affect one real-world outcome, Yuvin should link:

- shared resource;
- ordered effects;
- conflicting effects;
- readback dependency;
- compensation dependency.

This prevents one action from borrowing another action's evidence or declaring
success from an aggregate source value.

### 21.6 Intervention intelligence

Optional intelligence can rank cases and propose the next investigation:

- request a fresher source;
- identify a missing approver role;
- detect contradictory receipts;
- suggest a narrower consequence;
- propose a compensation plan.

Every recommendation remains advisory and is evaluated through the normal
proposal and policy boundary.

## 22. Commercial Packaging

Suggested packaging:

### Developer

- local runtime;
- SQLite;
- local identity;
- simulated connectors;
- SDK and policy tests;
- explicit non-production labeling.

### Team

- shared PostgreSQL;
- supported OIDC;
- worker deployment;
- workflow packs;
- work queue;
- audit export;
- external sandbox connectors.

### Enterprise

- HA topology;
- workload identity;
- advanced policy adapters;
- tenancy and retention controls;
- certified connectors for named scopes;
- legal hold and external evidence storage;
- support and incident commitments.

Professional services should focus on:

- policy mapping;
- custom connector certification;
- source-readback design;
- migration;
- regulated control evidence.

Professional services must not be the only way to complete the supported
reference workflows.

## 23. Delivery Sequence

Recommended release train:

### Release A: product contracts

- Workstreams 0 through 3;
- case projections;
- workflow and connector registries;
- no console cutover.

### Release B: trust and policy

- Workstreams 4 through 7;
- policy, approvals, identity, trusted evidence;
- GitHub pack in sandbox.

### Release C: production runtime

- Workstreams 8 through 10;
- PostgreSQL, workers, safety cases, API v2.

### Release D: console-next

- Workstreams 11 through 14;
- read-only then canary console;
- onboarding and work queue.

### Release E: developer and pack ecosystem

- Workstreams 15 and 16;
- SDKs and first two complete packs.

### Release F: cutover

- Workstreams 17 and 18;
- tenant rollout;
- default console;
- path-specific old-console retirement;
- two-epoch closeout.

## 24. Team Shape

Minimum responsible ownership:

- kernel and state platform;
- policy and identity;
- connectors and evidence;
- runtime and database;
- product API;
- product design and frontend;
- security;
- quality and release evidence;
- domain owner for each certified pack.

No team may independently add a second state writer, connector authority, or
policy authority.

## 25. Explicit Non-Goals

This plan does not:

- replace the canonical lifecycle;
- make an LLM the policy engine;
- promise universal connector certification;
- claim regulatory compliance from software tests;
- make every existing research module a product screen;
- remove `legacy_full` globally;
- delete historical receipts;
- hide technical detail from auditors or developers;
- treat local SQLite as the universal production topology;
- accept a connector response as proof of outcome;
- prioritize visual redesign ahead of product contracts and operational truth.

## 26. Definition of Done

The productization and console rebuild are complete only when:

1. A customer can activate a supported workflow pack without importing
   internal kernel modules.
2. A supported agent can propose work through a documented SDK.
3. Human and workload identities are production-authenticated.
4. One durable connector registry owns exact connector contracts.
5. One durable policy plane owns activated policy revisions.
6. Trusted source evidence is connector-owned and action-scoped.
7. A real worker executes readback, obligations, settlement, and compensation.
8. PostgreSQL is supported for the named production topology.
9. Every activated workflow has a current safety case.
10. Invalid readiness pauses only the affected scope.
11. The new console is responsive and accessible.
12. Operators work from business cases and intervention queues.
13. Kernel details remain inspectable but secondary.
14. All console commands preserve identity, tenant, expected state, version,
    descriptor, and idempotency.
15. GitHub Deployment Assurance passes external sandbox qualification.
16. Stripe Refund Operations passes external test-mode qualification.
17. Current-head kernel and compatibility regressions pass.
18. Unsafe invocations, false `VERIFIED`, duplicate effects, cross-tenant
    binds, receipt rewrites, and secret leaks are zero.
19. Two meaningful release epochs are independently validated.
20. The old console is deleted only for paths with explicit removal evidence.

## 27. Research and Standards Basis

The plan follows these external design principles:

- NIST AI RMF treats governance as continuous and cross-cutting across govern,
  map, measure, and manage, including monitoring, incident response, recovery,
  and decommissioning:
  <https://airc.nist.gov/airmf-resources/airmf/5-sec-core/>
- Open Policy Agent demonstrates versioned policy bundles and decision-log
  management:
  <https://www.openpolicyagent.org/docs/management-bundles>
  <https://www.openpolicyagent.org/docs/management-decision-logs>
- Cedar demonstrates schema-based policy validation and reusable templates:
  <https://docs.cedarpolicy.com/schema/schema.html>
  <https://docs.cedarpolicy.com/policies/validation.html>
  <https://docs.cedarpolicy.com/policies/templates.html>
- OpenTelemetry supplies a vendor-neutral model for traces, metrics, and logs:
  <https://opentelemetry.io/docs/concepts/signals/>
- SPIFFE provides a standard model for cryptographic workload identity:
  <https://spiffe.io/docs/latest/spiffe-about/overview/>

These systems inform the product design. They do not replace Yuvin's canonical
action authority or source-bound verification model.

## 28. Immediate Next Step

The implementation-grade continuation for completing the replacement console,
cutting over `/console`, and retiring old-console paths is:

- [Yuvin Console Full Completion Plan](YUVIN_CONSOLE_FULL_COMPLETION_PLAN.md)

Workstreams 0 and 1 have already established the route inventory, action-case
projection, intervention projection, reason-code catalog, and API v2 read
boundary. Continue with Stages F0 and F1 of the completion plan: re-admit the
current baseline, then replace browser-assembled action command authority with
short-lived server-issued command descriptors before enabling console
mutations.
