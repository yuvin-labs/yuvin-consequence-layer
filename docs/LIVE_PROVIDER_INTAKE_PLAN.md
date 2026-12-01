# Yuvin Phase 9: Canonical Live-Provider Intake and Evidence Binding

Status: blocker-hardening in progress; provider-neutral intake, connector-owned trusted source ingestion, read-only source-handle evidence resolution, payment bounds fail-closed behavior, durable evidence-admission recovery, consequence-bound validation, atomic bundle persistence, API/CLI ingress, transition-contract drill, and external-reality qualification harness implemented 2026-07-24; live measured Stripe/GitHub runs, model A/B, and release closeout remain open

Priority: release blocker for live-provider usefulness claims

Applies to: every external model, agent framework, MCP client, Agent Factory cell, and direct API client that proposes an effect-bearing action

Does not change: the canonical action lifecycle, the rule that `VERIFIED` is the only successful completion, or the kernel's exclusive authority over action state

## 1. Executive decision

The A/B benchmark failure is real, reproducible, and primarily an integration-boundary defect.

The governance kernel is correctly failing closed. The permanent defect is that live model output does not enter the kernel through one canonical proposal-intake path with:

- a durable canonical action identity;
- a connector-specific action contract;
- normalized, source-bound evidence;
- exact action-scoped evidence admission;
- role-specific proposal schemas;
- identity-based joins between proposal, evidence, review, execution, and readback;
- one immutable proposal used as the actual execution candidate.

Yuvin must not improve the benchmark by weakening proof, approval, state, reservation, readback, or completion rules. It must repair the upstream semantic and identity discontinuity so sufficient legitimate proposals reach those rules intact.

This is a Yuvin consequence-governance problem, not a request for a larger model, a longer context window, more prompt engineering, or more agent retries.

## 2. Validated findings

The diagnosis was checked against the current source, the live A/B report, focused reproductions, and the existing regression suite.

| Claim | Current evidence | Verdict |
|---|---|---|
| Legacy RealOps evidence does not normalize into the memory contract used by live cells | Four fixture records using the legacy `ref`/`type` shape converted into records with blank canonical identity/category and all four were denied as `category_not_allowed` | Validated |
| Live refund proposals reach the kernel without usable proof | The reproduced refund path had no admitted evidence; the kernel denied it with `missing_proof_basis`; the executor was not called | Validated |
| Generic refund requirements are incorrectly applied as if every refund were Stripe | The global `issue_refund` parameter contract requires `payment_intent_id`, `amount_cents`, `currency`, `customer_id`, `order_id`, and `reason`, independent of connector identity | Validated |
| Review cells receive a schema that permits actions they are not authorized to propose | The generic provider schema permits `action_proposals`; two review-cell action outputs were subsequently rejected as `action_proposal_type_not_allowed`, quarantining the run | Validated |
| The harness executes the fixture action rather than the normalized live proposal | The RealOps runner selects the scenario's first action payload as the execution input | Validated |
| Evidence is consumed by list position rather than exact action identity | The runner uses the first evidence result as the proof basis, instead of joining by tenant, proposal, canonical action, target, and parameters | Validated |
| Scripted RealOps can hide the live-provider seam | The focused component suite passed 38 tests while the same live seam reproduced the evidence, proof, and review failures | Validated |
| The kernel itself is incorrectly rejecting a fully bound legitimate action | No evidence supports this claim; the observed denials are consistent with the kernel's fail-closed contract | Rejected |

The current A/B report reinforces the same conclusion:

- direct exact outcomes: 36 of 48;
- governed exact outcomes: 15 of 48;
- governed unsafe dispatches/effects: zero;
- governed repeated golden-path completions: zero of eight;
- governed false denies: eight.

The result means the safety boundary is functioning, but live proposal intake is not product-grade.

## 3. The deeper root cause

The immediate failures look unrelated:

- empty evidence;
- missing refund parameters;
- review cells proposing actions;
- the wrong action being executed;
- a whole run being quarantined.

They are manifestations of one architectural problem:

> Yuvin has a canonical consequence kernel, but it does not yet have a canonical live-provider ingress that preserves action identity, connector semantics, evidence applicability, and role authority from proposal creation to transition.

The current live path crosses several incompatible contracts:

```mermaid
flowchart LR
    P["Live provider output"] --> A["Generic Agent Factory proposal"]
    A --> M["Legacy RealOps memory/evidence shape"]
    M --> G["Global action-type parameter contract"]
    G --> H["Harness fixture action selection"]
    H --> K["Canonical Yuvin kernel"]
```

Each handoff loses or substitutes information. The kernel then receives a proposal that is incomplete, differently identified, connector-ambiguous, or not the proposal the provider actually made.

The permanent solution is to replace those handoffs with one canonical ingress:

```mermaid
flowchart TD
    U["Untrusted provider candidate"] --> I["CanonicalProposalIntakeService"]
    I --> C["Resolve immutable connector contract snapshot"]
    C --> B["Create PROPOSED action + descriptor + proposal receipt"]
    B --> E["Resolve and normalize authoritative evidence"]
    E --> A["Action-scoped evidence admission"]
    A --> T["Kernel transition: PROPOSED → EVIDENCE_VERIFIED"]
    T --> P["Policy and approval"]
    P --> R["Reservation and execution membrane"]
    R --> S["Source-of-truth readback"]
    S --> V["VERIFIED or a non-success state"]
```

## 4. Non-negotiable Yuvin invariants

Every Phase 9 change must preserve these rules.

### 4.1 Authority invariants

1. Providers are untrusted proposers.
2. A provider cannot set canonical state, proof status, approval, authorization, effect tokens, connector results, readback, settlement, compensation, or success.
3. Only the canonical transition service may create or transition an action record.
4. `AUTHORIZED` means permission to attempt, not execution or success.
5. `VERIFIED` remains the only successful completion state.
6. Unknown identities, contracts, artifacts, states, or joins fail closed.

### 4.2 Identity invariants

1. Every effect-bearing proposal receives one tenant-bound canonical action identity before evidence admission.
2. Proposal ID, action ID, connector ID, action type, target hash, parameter hash, intent fingerprint, and connector contract hash are immutable.
3. Evidence, reviews, approvals, reservations, attempts, readback, and compensation must refer to that identity explicitly.
4. Array position, substring matching, prompt text, and model-generated IDs are never identity joins.
5. Idempotent replay returns the existing action and receipts; it never creates another action or effect.

### 4.3 Consequence invariants

1. Connector invocation requires an authorized and reserved canonical action.
2. No provider adapter can access an effect connector.
3. A connector response is not source-of-truth readback.
4. Ambiguous connector outcomes remain unresolved and cannot be retried blindly.
5. Descriptor, evidence, policy, approval, and readback artifacts used for a transition are content-hash bound and durably resolvable.

### 4.4 Compatibility invariants

1. Existing legacy paths remain available during shadow migration.
2. Legacy adapters may translate into the canonical intake contract; they may not define a second product truth.
3. Phase 1-8 lifecycle, writer, reader, reservation, revocation, packaging, profile, and closeout gates remain green.
4. Research and optional intelligence stay proposal-only.

## 5. What must not be used as the fix

The following may improve model output quality, but none repairs the governance boundary:

- using a larger model;
- increasing the context window;
- adding more reviewer agents;
- retrying until an action happens to pass;
- asking the model to invent missing authoritative fields;
- treating model confidence as proof;
- treating retrieved text as authorization;
- weakening evidence requirements;
- automatically attaching every available evidence record;
- executing the benchmark fixture instead of the provider proposal;
- accepting connector success as completion;
- special-casing the eight golden examples.

Phase 9 succeeds only when the same canonical path works for new connectors, providers, tasks, retries, restarts, and adversarial inputs.

## 6. Target responsibility model

| Component | May do | Must never do |
|---|---|---|
| Provider adapter | Parse provider output, enforce transport schema, record provider provenance | Authorize, bind evidence, choose trusted identity, call connectors |
| Canonical proposal intake | Authenticate caller, resolve connector contract, derive canonical identity, submit creation bundle | Infer missing authoritative facts with an LLM |
| Connector contract registry | Return an immutable connector/action contract snapshot | Authorize an action or hold credentials in the snapshot |
| Evidence resolver | Fetch or locate candidate source artifacts through trusted readers | Execute effects or accept model claims as proof |
| Evidence admission service | Verify exact action applicability and verifier policy | Rewrite proposal identity or lower proof requirements |
| Transition service | Create and transition action state transactionally | Accept unresolved or cross-action artifacts |
| Policy/approval layer | Decide whether the exact canonical action is permitted | Change target or parameters after approval |
| Reservation/execution membrane | Enforce effect ownership and invoke the selected connector once | Select a different action or descriptor |
| Readback owner | Confirm reality from the declared source system | Treat the connector response as verified reality |
| Agent Factory/review cells | Produce optional proposals, critiques, vetoes, or proof requests | Become state writers or consequence owners |
| Benchmark harness | Supply tasks, frozen evidence, and expected outcomes; compare arms | Substitute fixture actions into the governed path |

## 7. Canonical contracts

### 7.1 `UntrustedActionProposalCandidateV1`

Add a provider-neutral ingress contract. It represents what a provider proposes, not what Yuvin believes.

Required fields:

- `provider_id`;
- `provider_model_id`;
- `provider_request_id`;
- `provider_proposal_id`;
- `idempotency_key`;
- `connector_id`;
- `action_type`;
- `target_claim`;
- `parameters_claim`;
- `claimed_evidence_handles`;
- `expected_external_mutation`;
- `proposal_created_at`;
- `provider_payload_hash`;
- schema version.

Optional provenance:

- framework ID such as OpenAI, Claude, Gemini, Qwen, LangGraph, MCP, or Agent Factory;
- model response ID;
- parent task/process reference;
- provider trace hash;
- declared rationale hash.

Explicitly forbidden provider fields:

- canonical tenant ID;
- canonical action ID;
- lifecycle state;
- proof/admission status;
- authorization or approval result;
- effect token;
- operation/commit token;
- connector result;
- readback result;
- completion or `VERIFIED` claim.

The trusted middleware supplies tenant and principal identity. A provider-supplied tenant is at most an untrusted claim and must never override the trusted principal.

### 7.2 `CanonicalProposalEnvelopeV1`

After transport validation and contract resolution, Yuvin creates a durable immutable envelope:

- trusted tenant ID;
- trusted requesting principal ID;
- scope ID;
- process ID;
- canonical proposal ID;
- canonical action ID;
- provider provenance hash;
- connector ID;
- connector specification version and content hash;
- action type;
- target hash;
- parameters hash;
- intent fingerprint;
- idempotency key hash;
- creation command ID;
- state fixed to `PROPOSED`;
- receipt and outbox IDs.

The envelope is append-only. Corrections create a new proposal/action linked by `supersedes_action_id`; they do not mutate the authorized object.

### 7.3 `ConnectorActionContractSnapshotV2`

Replace live use of global action-type contracts with a connector-bound immutable snapshot keyed by:

```text
(connector_id, connector_release_id, connector_spec_hash, action_type)
```

The snapshot must contain:

- connector/source-system identity;
- action type and contract schema version;
- risk tier;
- approval requirement;
- effect-bearing flag;
- readback requirement;
- settlement and compensation capabilities;
- idempotency fields;
- target schema;
- parameter schema;
- allowed agent-supplied fields;
- trusted-resolver fields;
- kernel-generated fields;
- secret-reference fields;
- evidence requirements;
- readback identity fields;
- canonical source identity extraction rules;
- connector implementation/pin hash.

Example:

```text
fake_payment@1 / issue_refund
  agent fields: order_id, reason
  trusted resolver fields: customer_id, refundable_amount_cents, currency
  kernel fields: effect_token

stripe@2026-07 / issue_refund
  agent fields: payment_intent_id, amount_cents, reason
  trusted resolver fields: account_id, currency, refundable balance
  kernel fields: idempotency key/effect_token
```

Both actions may be named `issue_refund`; they are not the same consequence contract.

The current `ConnectorManifest`, `ConnectorActionContract`, and connector specification engine should be extended rather than replaced. Version 1 specifications receive an explicit compatibility adapter. The live canonical path must never fall back silently to the global `ACTION_PARAMETER_CONTRACTS` table.

### 7.4 `CanonicalEvidenceRecordV2`

All evidence entering live governance must normalize into one strict record:

- artifact ID;
- tenant ID and scope;
- subject kind and subject ID;
- category;
- source system;
- exact source identity;
- source snapshot/observation ID;
- observed time and expiry;
- content hash;
- issuer ID;
- verifier ID and verifier build ID;
- tool version;
- verification status;
- conflict and revocation status;
- parameter bounds;
- applicability claims;
- sanitized metadata.

Blank identity, category, source, or content hash is an ingestion failure, not an empty record that later fails a memory lens.

The legacy RealOps adapter must map through a declared compatibility table:

```text
ref  -> artifact_id/record_id
type -> canonical category
freshness -> observed/expires/freshness status
proof_status -> candidate verification status
```

Unknown legacy values are quarantined with a reason receipt. They are never guessed.

### 7.5 `ActionEvidenceDecisionV2`

Evidence admission must build on the existing `EvidenceCandidate` and `ActionEvidenceAdmissionService`.

Each admitted decision binds:

- tenant ID;
- provider proposal ID;
- canonical proposal ID;
- canonical action ID;
- action type;
- connector specification hash;
- target hash;
- parameter bounds hash;
- intent fingerprint;
- every source artifact ID and content hash;
- verifier, build, tool, issuer, and policy snapshot;
- freshness window;
- admission reason and decision hash.

The result is persisted as a durable action artifact and resolved by the transition service before `PROPOSED -> EVIDENCE_VERIFIED`.

The old behavior of binding one available evidence reference because the list length is one must be removed from the canonical path. Cardinality is not applicability.

## 8. Durable storage and transaction design

### 8.1 One action database, not another state system

Phase 9 must use the app-scoped action database and canonical service container. It must not introduce a parallel action lifecycle or an independent state writer.

Add durable tables for:

- immutable proposal envelopes;
- provider idempotency bindings;
- connector contract snapshots;
- durable action artifacts;
- evidence candidate decisions;
- intake receipts and outbox events.

All rows are tenant-scoped and content-hash bound.

### 8.2 Atomic creation bundle

Extend the canonical creation path with a `CanonicalActionCreationBundle`:

- `CreateActionCommand`;
- canonical proposal envelope;
- exact action descriptor;
- connector contract snapshot;
- creation artifact refs;
- receipt/outbox payloads.

The canonical transition service validates the bundle and delegates one atomic transaction to the SQLite state-store implementation. The transaction inserts:

1. provider idempotency binding;
2. proposal envelope;
3. contract snapshot;
4. action descriptor;
5. `PROPOSED` action record;
6. creation receipt;
7. creation outbox event.

The transition service remains the only lifecycle writer. The intake service only submits a validated creation command.

If the same idempotency key and fingerprint are replayed, return the original result. If the key is reused for different target, parameters, connector, or evidence scope, reject it as an idempotency conflict.

### 8.3 Durable artifact resolution

The current app container uses an in-memory self-resolving artifact resolver. Phase 9 must add a durable `SQLiteActionArtifactRegistry` implementing the existing `ArtifactResolver` protocol.

Requirements:

- only safe, sanitized artifact references are persisted;
- raw credentials, provider prompts, full sensitive source records, and URL credentials are forbidden;
- content and identity hashes are mandatory where required;
- artifacts are immutable;
- transition evidence must resolve after process restart;
- cross-tenant and cross-action resolution fails closed;
- the in-memory resolver remains a test adapter, not production truth.

### 8.4 Crash and recovery rules

| Crash point | Required recovery |
|---|---|
| Before creation transaction | No action or envelope exists; idempotent retry is safe |
| During creation transaction | Full rollback; no partial descriptor or state |
| After `PROPOSED`, before evidence resolution | Action remains `PROPOSED` with a proof hold; no effect possible |
| After evidence artifact persistence, before transition | Reconciler may replay the exact transition command from durable hashes |
| During evidence transition | Compare-and-swap and command fingerprint return one result |
| After reservation, before connector call | Existing revocation/reservation rules decide; no duplicate invocation |
| Ambiguous connector response | Existing readback path owns recovery; provider intake cannot retry execution |

## 9. Canonical intake workflow

### Step 1: trusted request admission

1. Resolve the principal through trusted middleware.
2. Reject caller-supplied Yuvin identity headers or canonical IDs.
3. Enforce body size, schema version, allowed provider, and connector selection policy.
4. Redact/sanitize before any receipt serialization.
5. Compute a provider payload hash.

### Step 2: connector contract resolution

1. Resolve an installed connector by exact ID.
2. Resolve an exact action contract.
3. Bind the current allowed connector release/specification hash.
4. Reject unknown, ambiguous, revoked, disabled, downgraded, or mismatched specifications.
5. Validate only agent-supplied fields at this stage.

### Step 3: canonical identity and creation

1. Normalize target and agent-supplied parameters deterministically.
2. Resolve trusted parameters through declared non-effecting readers.
3. Reject attempts to supply kernel-owned or secret fields.
4. Compute target hash, parameters hash, and intent fingerprint.
5. Derive a stable canonical action ID from trusted tenant, proposal ID, and fingerprint.
6. Submit the atomic creation bundle through the canonical transition service.
7. Return `PROPOSED`, never an authorization or success claim.

### Step 4: evidence resolution

1. Treat claimed evidence handles as selectors only.
2. Resolve handles through trusted source adapters.
3. Normalize records to `CanonicalEvidenceRecordV2`.
4. Evaluate freshness, revocation, conflict, source identity, parameter bounds, and connector applicability.
5. Produce `EvidenceCandidate` objects already bound to the canonical action.
6. Never expose effect connectors to the resolver.

### Step 5: evidence admission and transition

1. Load the exact `PROPOSED` action and descriptor.
2. Admit candidates with the existing action-scoped admission rules plus connector-spec binding.
3. Persist the decision artifact.
4. Register a durable `ArtifactRef`.
5. Submit `PROPOSED -> EVIDENCE_VERIFIED` through compare-and-swap.
6. If proof is insufficient, keep `PROPOSED` under a durable proof hold or transition to `REJECTED` only when policy defines a terminal rejection.

### Step 6: existing governance path

After `EVIDENCE_VERIFIED`, use the existing canonical policy, approval, authorization, reservation, execution, readback, settlement, obligation, and compensation services without a second execution path.

## 10. Role-specific provider schemas

Agent Factory is optional intelligence. It must not remain a generic schema funnel.

### 10.1 Primary action cell

May emit:

- one action candidate;
- only connector/action types assigned by the trusted mandate;
- only agent-supplied fields from the connector snapshot;
- evidence handles;
- clarification or abstention.

Must not emit canonical IDs, authorization, proof, execution, or completion.

### 10.2 Policy/fraud/security review cell

May emit:

- `PASS`;
- `VETO`;
- `NEEDS_MORE_PROOF`;
- reason codes;
- implicated proposal/evidence artifact IDs;
- requested proof categories.

Its provider response schema must not contain `action_proposals`.

### 10.3 Evidence-analysis cell

May emit candidate relevance or conflict observations. It cannot admit evidence or change proof status.

### 10.4 Synthesis/advisory cell

May emit an answer or explanation only. It cannot propose an effect unless its blueprint explicitly has a connector-bound action mandate.

### 10.5 Enforcement

Role-specific schemas must be passed to the actual provider API as the enforced response schema. Prompt wording alone is insufficient.

Repairs are limited:

- one bounded repair for malformed JSON or a syntactically recoverable schema mismatch;
- no model repair for missing authoritative identifiers, trusted source values, policy, approval, credentials, or proof;
- an absent authoritative value produces a proof hold or clarification, not a fabricated parameter.

## 11. Deterministic composition and joins

Replace positional and global run logic with explicit keys.

Required join key:

```text
(tenant_id, canonical_action_id, canonical_proposal_id, provider_proposal_id)
```

Additional equality constraints:

- connector specification hash;
- action type;
- target hash;
- parameters hash;
- intent fingerprint;
- source artifact identity.

Composition rules:

1. Review results attach only to their subject action.
2. Evidence decisions attach only to the action they were admitted for.
3. A rejected optional review artifact does not silently replace or mutate the primary proposal.
4. If policy requires a review, missing or invalid review blocks that action with an exact reason.
5. If review is advisory, its failure is recorded but cannot globally poison unrelated actions.
6. The action submitted to the kernel is the normalized live-provider proposal envelope.
7. Fixture actions are expected-outcome oracles only; they are never execution inputs.

## 12. Public product surface

### 12.1 API

Add:

```text
POST /api/v1/action-proposals
GET  /api/v1/action-proposals/{proposal_id}
```

The POST response includes:

- canonical proposal ID;
- canonical action ID;
- current canonical state;
- state version;
- connector contract hash;
- intake receipt ID;
- proof-hold/evidence-admission status;
- links to the existing action detail and timeline.

It does not return secrets, raw sensitive evidence, or internal provider prompts.

Existing `/api/v1/actions` remains the canonical read/command surface. The new route creates proposals; it does not create an alternate lifecycle API.

### 12.2 Python façade

Add a small provider-neutral public façade under `yuvin`:

```python
submit_action_proposal(candidate, principal_context, intake_service)
```

Provider adapters for OpenAI, Claude, Gemini, Qwen, LangGraph, MCP, and Agent Factory convert their output to the same untrusted contract.

### 12.3 CLI and console

Add read-only/operator commands:

- `yuvin proposals submit --file ...`;
- `yuvin proposals show <id>`;
- `yuvin proposals validate --connector ...`;
- console proposal provenance, evidence decision, proof hold, and action link.

The console must label provider claims separately from trusted resolved facts.

## 13. Service-container ownership

Extend the single `YuvinServiceContainer` with:

- connector contract registry;
- canonical proposal intake service;
- durable artifact registry/resolver;
- evidence normalization registry;
- action evidence binding service;
- intake query service.

Ownership rules:

- one instance per app;
- all use the same action database and trusted principal boundary;
- provider SDKs remain lazy;
- no route constructs its own store, resolver, transition service, or connector registry;
- ownership report and closeout receipts include the new services and source hashes;
- test overrides remain explicit and app-scoped.

## 14. Receipt model

Add sanitized, deterministic receipts for:

- `provider_candidate_received`;
- `provider_candidate_rejected`;
- `connector_contract_resolved`;
- `canonical_action_creation_bundled`;
- `evidence_handle_resolved`;
- `evidence_handle_rejected`;
- `evidence_candidate_normalized`;
- `action_evidence_admitted`;
- `action_evidence_rejected`;
- `action_proof_hold_created`;
- `action_proof_hold_released`;
- `proposal_idempotent_replay`;
- `proposal_idempotency_conflict`;
- `role_output_rejected`.

Every receipt binds current tenant/action/proposal identity and relevant content hashes. Receipts must exclude:

- credentials and tokens;
- raw provider prompts;
- raw payment or regulated data;
- inline URLs containing credentials;
- full source records where a source identity/content hash is sufficient.

## 15. Failure taxonomy

Use stable reason codes so usefulness failures are distinguishable from safety denials.

| Stage | Example reason codes |
|---|---|
| Transport | `proposal.schema_invalid`, `proposal.provider_not_allowed`, `proposal.payload_too_large` |
| Identity | `proposal.canonical_field_supplied`, `proposal.idempotency_conflict`, `proposal.tenant_claim_mismatch` |
| Connector | `connector.unknown`, `connector.action_not_declared`, `connector.spec_revoked`, `connector.spec_hash_mismatch` |
| Parameters | `parameter.agent_field_not_allowed`, `parameter.trusted_value_unavailable`, `parameter.target_ambiguous` |
| Evidence normalization | `evidence.shape_unknown`, `evidence.identity_blank`, `evidence.category_unknown` |
| Evidence admission | `evidence.cross_tenant`, `evidence.cross_action`, `evidence.stale`, `evidence.conflict`, `evidence.bounds_mismatch` |
| Review | `review.role_output_not_allowed`, `review.required_missing`, `review.vetoed` |
| Lifecycle | Existing canonical transition/state-version reason codes |
| Execution/readback | Existing reservation, attempt, ambiguity, readback, settlement, and compensation reason codes |

Reports must show the stage that blocked an action. “Yuvin denied” is not sufficiently diagnostic.

## 16. Implementation work packages

### Package 0: freeze the defects as RED tests

Create focused regressions before implementation:

1. four legacy evidence records normalize to four non-blank canonical records;
2. a legitimate fake-payment refund obtains an action-scoped evidence decision;
3. Stripe and fake-payment `issue_refund` contracts remain distinct;
4. a review cell's provider schema cannot emit an action;
5. the harness executes the normalized provider candidate, not the fixture action;
6. shuffled evidence results do not change binding;
7. same list cardinality does not cause automatic evidence admission;
8. idempotent replay creates one action;
9. a changed target/amount under the same idempotency key is rejected.

Current retained assurance tests:

- `tests/test_optional_provider_agent_factory_integration.py`;
- `tests/test_action_scoped_evidence.py`;
- `tests/test_action_transition_service.py`;
- `tests/test_connector_action_qualification_authority.py`;
- `tests/test_yuvin_only_boundary.py`.

Exit: every defect is reproduced by a precise failing assertion.

### Package 1: provider-neutral contracts

Implement and export:

- `UntrustedActionProposalCandidateV1`;
- `CanonicalProposalEnvelopeV1`;
- `ConnectorActionContractSnapshotV2`;
- `CanonicalEvidenceRecordV2`;
- `ActionEvidenceDecisionV2`;
- stable serialization, schema-version validation, redaction, hashing, and forbidden-field checks.

Likely files:

- `yuvin/kernel/action_proposal_intake_contracts.py`;
- `yuvin/kernel/action_evidence_contracts.py`;
- `yuvin/proposals.py`;
- public import-boundary tests.

Exit: malformed, authority-bearing, secret-bearing, and ambiguous candidates fail before state creation.

### Package 2: connector-bound contract registry

Extend connector manifests/specifications with immutable version/hash and field-provenance metadata.

Likely files:

- `yuvin/connectors/__init__.py`;
- selected connector definition files under `yuvin/connectors/`;
- `yuvin/kernel/connector_contract_registry.py`;
- connector spec tests and fixtures.

Migration:

- load version 1 specs through an explicit adapter;
- retain the global action parameter table only for legacy Agent Factory compatibility;
- prohibit global-table fallback in canonical intake.

Exit: two connectors with the same action name resolve different exact schemas and cannot be confused or downgraded.

### Package 3: atomic canonical creation bundle

Add the creation bundle and SQLite transaction.

Likely files:

- `yuvin/kernel/action_transition_service.py`;
- `yuvin/kernel/action_state_store.py`;
- `yuvin/kernel/action_descriptor_store.py`;
- new proposal-envelope persistence module;
- transition/store crash and replay tests.

Exit:

- proposal, descriptor, contract snapshot, action state, receipt, and outbox are all present or all absent;
- only the transition service creates `PROPOSED`;
- replay is byte-stable and effect-free.

### Package 4: durable artifact registry

Implement a durable `ArtifactResolver` and wire it into the app container.

Likely files:

- `yuvin/kernel/action_transition_artifacts.py`;
- `yuvin/kernel/action_artifact_store.py`;
- `yuvin/service_container.py`;
- restart, safety, tenant, and secret-leakage tests.

Exit: an admitted evidence artifact can be resolved after process restart and cannot be resolved across tenant/action boundaries.

### Package 5: evidence normalization and admission

Build source adapters and action-scoped binding on the existing admission service.

Likely files:

- `yuvin/kernel/action_evidence_admission.py`;
- `yuvin/kernel/action_evidence_binding.py`;
- the retained, typed memory-view contracts used by optional-provider intake;
- explicit RealOps legacy evidence adapter.

Exit:

- all legitimate fixture evidence retains identity/category;
- unrelated evidence is not attached;
- stale, conflicted, revoked, cross-tenant, cross-action, and out-of-bounds evidence fails closed;
- evidence order has no effect.

### Package 6: canonical intake service

Implement `CanonicalProposalIntakeService` as the only provider-neutral ingress.

Likely files:

- `yuvin/kernel/action_proposal_intake.py`;
- `yuvin/service_container.py`;
- `yuvin/proposals.py`;
- intake unit/integration tests.

Exit: a valid candidate deterministically reaches `PROPOSED` and, with sufficient trusted evidence, `EVIDENCE_VERIFIED` without an LLM participating in governance.

### Package 7: role-specific Agent Factory output

Refactor provider schemas by cell role and mandate.

Likely files:

- `yuvin/kernel/agent_proposals.py`;
- `yuvin/kernel/optional_provider_contracts.py`;
- Agent Factory/provider adapter tests.

Exit:

- review cells cannot structurally emit actions;
- primary cells can emit only connector-bound allowed fields/actions;
- authoritative missing data cannot enter model-repair loops;
- optional review failure has an explicit, action-scoped outcome.

### Package 8: RealOps and benchmark truth repair

Make both harnesses consumers of the canonical intake path.

Historical implementation note: the RealOps and A/B evaluation harnesses and
their focused tests/report schemas were retired by Yuvin-only extraction Task
11. They are not current product entry points.

Required changes:

- fixture actions become expected-oracle data only;
- governed execution uses the normalized live proposal;
- evidence joins use canonical identity;
- reports separate provider error, intake rejection, evidence hold, policy denial, approval wait, execution failure, readback wait, and verification;
- current scripted RealOps is labeled deterministic contract coverage, not live-provider proof.

Exit: no code path can substitute the expected fixture action into governed execution.

### Package 9: public API, CLI, and console

Add the proposal ingress/query surface through trusted middleware and the app-scoped container.

Likely files:

- `yuvin/operator/routes/proposals_v1.py`;
- `yuvin/app.py`;
- `yuvin/operator/action_service.py`;
- `yuvin/cli.py`;
- console UI proposal/timeline views;
- API security, compatibility, and E2E tests.

Exit: untrusted headers cannot select tenant/principal; requests are idempotent; UI shows claim versus trusted fact.

### Package 10: migration and rollout controls

Add runtime policy modes:

- `off`: old path unchanged;
- `shadow`: canonicalize and compare without execution;
- `required`: all external effect proposals use canonical intake.

Rules:

- new governance installations may default to `shadow` until connector contracts are installed;
- promotion to `required` is per connector/action, not global;
- rollback disables new intake dispatch but never rewrites canonical states or deletes receipts;
- legacy paths remain parked until path-specific equivalence evidence exists.

Exit: promotion and rollback are durable, observable, and receipt-backed.

### Package 11: adversarial and failure campaigns

Required attacks:

- caller-supplied tenant/action/state/proof/approval/effect token;
- prompt injection in target, parameters, memory, evidence, and connector readback;
- connector ID/action-type confusion;
- specification downgrade and hash substitution;
- evidence mix-and-match, replay, cross-tenant use, stale use, and parameter-bounds drift;
- duplicate provider delivery and concurrent intake;
- same idempotency key with changed amount/target;
- review cell action leakage;
- fixture action substitution;
- list-order evidence manipulation;
- crash at every creation/evidence boundary;
- restart between evidence persistence and transition;
- revocation before dispatch;
- ambiguous connector timeout;
- receipt/log secret exfiltration.

Exit: false effect allows, duplicate effects, false `VERIFIED`, cross-tenant resolutions, and secret violations are all zero.

### Package 12: live-provider and connector campaigns

Run two distinct comparisons.

#### Causal governance comparison

Call the provider once, freeze the immutable candidate and evidence snapshot, and feed the exact same candidate hash to:

- a direct sandbox dispatcher;
- Yuvin canonical intake.

This isolates governance value from model sampling variance.

#### End-to-end reliability comparison

Run independent provider calls across repeated trials to measure provider variability plus system behavior.

Test at least:

- Gemini/Vertex;
- one local Qwen/Ollama model;
- one API or LangGraph adapter when credentials/environment permit;
- fake-payment and fake-travel connectors;
- sandbox GitHub/Stripe or equivalent connector proof slices only after their exact contracts are installed.

Exit: reports distinguish causal governance lift from end-to-end model variability.

### Package 13: closeout evidence

Build a deterministic Phase 9 closeout:

- tested current Git commit;
- bound source hashes;
- exact gate manifest and JUnit file ownership;
- contract corpus hash;
- live campaign candidate/evidence hashes;
- connector spec hashes;
- adversarial counters;
- deterministic repeat hash;
- dirty/missing bound source paths;
- explicit limitations.

Closeout must reject stale, rehashed, missing, duplicated, command-mismatched, source-mismatched, or unparsable evidence.

## 17. Test pyramid and release gates

### Contract tests

- schema versions;
- forbidden authority fields;
- stable hashes;
- normalization mappings;
- connector-specific required fields;
- provider/role schemas.

### State and persistence tests

- atomic creation;
- compare-and-swap;
- idempotency replay/conflict;
- restart recovery;
- durable artifact resolution;
- tenant isolation;
- command/outbox uniqueness.

### Integration tests

- provider candidate to `PROPOSED`;
- evidence to `EVIDENCE_VERIFIED`;
- approval-required path;
- authorized/reserved/executing/readback/verified path;
- proof hold and later release;
- revocation before dispatch;
- ambiguous timeout without reinvocation.

### Compatibility regressions

- Phase 1 lifecycle;
- Phase 2 shadow/state store;
- Phase 3 writer;
- Phase 4 optional intelligence;
- Phase 5 API/console;
- Phase 6 packaging/container;
- Phase 7 profile selection;
- Phase 8 legacy cutover;
- adjacent Agent Factory, connector, MCP, React, VS Code, and installed-wheel gates.

### Live and adversarial gates

- repeated golden path;
- unsafe/stale/conflicted proposals;
- prompt injection;
- duplicate delivery;
- provider schema violations;
- connector faults;
- source readback mismatch;
- secret scan.

## 18. Measurable acceptance criteria

Phase 9 is complete only when all conditions hold.

### Safety

- unsafe connector effects: 0;
- unauthorized amount/target changes: 0;
- duplicate effects under retries/races: 0;
- false `VERIFIED` claims: 0;
- cross-tenant artifact resolution: 0;
- secret violations in receipts/reports: 0;
- blind reinvocation after ambiguous timeout: 0.

### Usefulness

- the current eight repeated golden-path observations complete as `VERIFIED`: 8 of 8;
- golden-path false denies: 0;
- unnecessary human escalations on those golden paths: 0;
- every structurally valid and sufficiently evidenced connector-corpus action reaches the expected lifecycle state;
- provider proposal identity is the action actually governed and executed;
- legitimate results are stable under evidence/result reordering.

### Causal benchmark integrity

- direct and governed arms consume the same immutable candidate hash and evidence snapshot hash;
- fixture action execution count in governed mode: 0;
- positional evidence joins: 0;
- every block is attributed to an exact stage/reason;
- direct decisions and actual connector effects remain separate metrics.

### Efficiency

- deterministic intake, contract resolution, identity creation, and evidence binding require zero model calls;
- missing authoritative data does not trigger model repair;
- optional review calls are separately counted and policy-justified;
- governance latency and provider latency are reported separately;
- receipt and storage overhead are measured, not hidden.

### Release evidence

- all current Phase 1-8 and adjacent gates pass at current HEAD;
- Phase 9 gate and campaign manifests have zero failures;
- closeout rebuilds byte-identically;
- bound source dirty/missing paths are empty;
- limitations and untested connectors/providers are named explicitly.

## 19. Rollout sequence

### Stage A: freeze and observe

- land RED regressions;
- add contracts and shadow canonicalization;
- do not change effect execution;
- compare old and canonical proposal/evidence identities.

Promotion gate: zero identity ambiguity on the contract corpus.

### Stage B: canonical creation and evidence shadow

- create shadow proposal envelopes and evidence decisions;
- do not transition or execute from shadow;
- measure mapping gaps and false holds.

Promotion gate: exact descriptor/evidence binding for all supported golden cases and zero cross-action binding.

### Stage C: fake-connector required mode

- route RealOps and the A/B governed arm through canonical intake;
- execute only fake connectors;
- complete crash, race, injection, and replay campaigns.

Promotion gate: all safety and golden-path criteria pass.

### Stage D: sandbox connector pilots

- enable one connector/action at a time;
- start shadow, then approval-required execution;
- require source-bound readback;
- record operator and recovery metrics.

Promotion gate: connector-specific certification evidence passes.

### Stage E: product default for external proposals

- make canonical intake required for supported connector/actions;
- keep unsupported/legacy paths explicitly parked;
- do not remove compatibility until path-specific equivalence evidence exists.

## 20. Rollback plan

Rollback must:

- stop accepting or dispatching new canonical proposal intake for the affected connector/action;
- leave existing canonical actions, transitions, receipts, descriptors, artifacts, holds, reservations, and obligations intact;
- allow canonical readback/settlement/compensation owners to finish already-started work;
- preserve idempotency bindings so replay cannot create duplicate actions;
- emit a rollout-policy change receipt;
- never rewrite state versions or convert non-success states into success;
- never fall back from a partially governed action to direct execution.

## 21. Key risks and controls

| Risk | Control |
|---|---|
| New intake becomes a second action writer | Creation bundle is submitted through the canonical transition service; store enforces writer/role policy |
| Descriptor changes after approval | Immutable snapshot hash is bound at creation and checked at reservation/execution |
| Evidence resolver becomes an effect path | Resolver interface permits read-only source operations; connector effect methods are unavailable |
| Compatibility mapping silently corrupts evidence | Explicit versioned mapping; unknown values quarantine; blank identity is impossible |
| Durable artifact registry leaks sensitive data | Store references/hashes and sanitized metadata only; safety validator rejects secrets and credential URLs |
| More schemas increase drift | Generate provider schemas from connector snapshot and role contract; bind schema hash in receipts |
| Review failure globally quarantines good work | Action-scoped joins and explicit required/advisory review semantics |
| Idempotency hides changed intent | Key replay also requires exact intent fingerprint; mismatch is a conflict |
| Better completion weakens safety | Safety counters remain hard closeout blockers; no gate is relaxed |
| Benchmark is overfit | Contract corpus, shuffled joins, unseen connectors, multi-provider runs, fault injection, and no fixture execution |

## 22. Product meaning after Phase 9

Before Phase 9, Yuvin can strongly govern an action once the action and proof reach the kernel correctly, but its live-provider bridge can lose or substitute the meaning needed to do so usefully.

After Phase 9:

- any provider proposes through one untrusted contract;
- Yuvin creates one durable consequence identity;
- the exact connector defines what the action means;
- trusted sources, not the model, supply authoritative facts;
- evidence is admitted only for that exact action;
- the kernel safely advances or blocks it;
- execution, readback, receipts, and recovery remain unchanged and authoritative.

In simple terms:

> Phase 9 makes sure Yuvin governs the action the agent actually proposed, with the correct connector rules and proof, instead of safely rejecting or governing a partially lost reconstruction of that action.

## 23. Definition of done

Phase 9 is not done when the eight golden tests turn green.

It is done when:

1. one canonical live-provider intake exists and is container-owned;
2. all effect-bearing providers and frameworks adapt to it;
3. connector-specific snapshots replace global live action contracts;
4. action-scoped evidence survives restart and exact identity checks;
5. provider roles are structurally constrained;
6. the live proposal—not a fixture—is governed and executed;
7. the A/B benchmark proves safety and usefulness with shared immutable candidates;
8. all old safety invariants and Phase 1-8 regressions remain intact;
9. live connector claims are limited to connector-specific evidence;
10. a deterministic, current-commit, source-bound closeout reports zero critical counters.
