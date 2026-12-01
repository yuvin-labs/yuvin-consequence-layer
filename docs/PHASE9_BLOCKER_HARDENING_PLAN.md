# Yuvin Phase 9 Blocker-Hardening Plan

Status: implementation in progress; core hardening passes completed for candidate decoding, typed proposal rehashing, direct evidence-row rejection, proposal-side source-minting removal, connector-owned source-ingestion capability, trusted source-handle resolution, payment bounds fail-closed behavior, consequence checks, contract hash integrity, tenant-scoped queries, artifact payload hashes, atomic bundle persistence, durable evidence-admission recovery, provider-schema call wiring, synthetic-campaign relabeling, and external-reality qualification harnessing; live RealOps/A-B cutover, measured credentialed Stripe/GitHub runs, model A/B, commit binding, and closeout evidence remain open

Priority: release blocking

Parent plan: [Canonical Live-Provider Intake and Evidence Binding](LIVE_PROVIDER_INTAKE_PLAN.md)

Purpose: preserve Yuvin's zero-unsafe-action objective while making evidence admission, provider intake, execution, readback, and campaign evidence truthful enough for production decisions

## 1. Decision

The first Phase 9 implementation created useful structural pieces, but it must not be closed or promoted.

The following independently reproduced behaviors are hard blockers:

- evidence can declare its own verifier, issuer, build, and tool and then be treated as trusted;
- evidence for one target can admit parameters for another target;
- expired, cross-scope, unclaimed, and unrelated-source evidence can reach `EVIDENCE_VERIFIED`;
- action creation, descriptor binding, and proposal persistence are not atomic;
- role-specific provider schemas exist but are not used by the actual Agent Factory model call;
- connector contract content can change while retaining an old contract hash;
- recursive authority-field rejection can be bypassed with alternate field spelling such as camelCase;
- the original RealOps path still selects evidence positionally and executes a fixture action;
- the Phase 9 campaign manufactures transition artifacts, does not invoke a connector/readback path, and assigns critical counters as constants;
- the implementation and its evidence are not bound to a committed current source state.

These are not model-intelligence problems. They are violations of Yuvin's trust-root, identity, consequence, transition, and evidence doctrines.

The repair order is mandatory:

```mermaid
flowchart TD
    A["1. Freeze false claims and add RED probes"] --> B["2. Repair input and contract integrity"]
    B --> C["3. Create one resolved consequence identity"]
    C --> D["4. Move evidence trust outside evidence"]
    D --> E["5. Make creation and artifacts atomic/durable"]
    E --> F["6. Enforce role schema at the real provider call"]
    F --> G["7. Cut RealOps and A/B to canonical intake"]
    G --> H["8. Run real connector/readback campaigns"]
    H --> I["9. Build current-commit closeout evidence"]
```

No later stage may be used to compensate for a failure in an earlier trust boundary.

## 2. Deep root model

The blockers come from six architectural inversions.

### 2.1 Trust-source inversion

Current behavior effectively says:

```text
evidence says who verified it
        ↓
Yuvin constructs a policy trusting that verifier
        ↓
evidence passes the policy it created
```

Correct Yuvin behavior is:

```text
tenant + connector + evidence category
        ↓
trusted configuration resolves allowed source/verifier/build/tool/issuer
        ↓
read-only source adapter produces a candidate artifact
        ↓
candidate is checked against the already-resolved policy
```

Trust must flow into evidence admission. It must never flow out of the evidence being judged.

### 2.2 Split-consequence identity

The current path hashes target and parameters separately but does not prove that duplicated identity fields agree or that evidence bounds the complete effect.

Example:

```text
target_claim.order_id     = order-123
parameters_claim.order_id = order-999
evidence.subject_id       = order-123
```

The evidence appears target-compatible while the connector parameters point at a different effect.

Yuvin needs one resolved consequence identity covering:

- connector and exact specification;
- action type;
- target;
- every effect-bearing parameter;
- amount, currency, object, account, repository, environment, region, and recipient bounds;
- expected mutation;
- idempotency identity;
- readback identity;
- compensation identity.

### 2.3 Artifact-kind sufficiency

A correctly typed artifact such as `READBACK_DECISION` is not automatically a truthful readback artifact.

Artifact validity requires:

- trusted producer identity;
- exact action/effect/source identity;
- content hash matching stored payload;
- source observation reference;
- freshness and lifecycle validity;
- a producer role authorized by installed policy;
- lineage to a real connector attempt or source read.

A test script registering an artifact of the correct kind must not be able to prove reality.

### 2.4 Legal-transition versus true-outcome confusion

The transition service correctly enforces legal state movement and artifact kinds. A campaign that manually submits all required kinds proves only transition-contract compatibility.

It does not prove:

- a connector was invoked;
- an effect occurred once;
- source reality matches the requested consequence;
- readback came from the named source;
- compensation is available;
- counters reflect runtime events.

Phase 9 closeout must distinguish state-machine legality from consequence truth.

### 2.5 Transaction fragmentation

The canonical action, descriptor, contract snapshot, proposal envelope, idempotency binding, receipt, and outbox describe one creation fact. Writing them in separate transactions creates incomplete canonical objects.

This is not repaired by eventual best effort. Creation must be atomic, or recovery must be driven by a durable journal written in the same transaction as the first canonical fact.

### 2.6 Declared-policy versus enforced-policy drift

A schema helper that is unit tested but never passed to the provider client is documentation, not enforcement.

The same applies to:

- connector hashes that are stored but not recomputed;
- source identity rules that are present but not executed;
- evidence handles that are recorded but not required;
- counters that exist in reports but are not measured.

Every Phase 9 invariant must be enforced at the membrane where the untrusted value crosses into trusted state.

## 3. Non-negotiable invariants

### 3.1 Kernel invariants

1. Only the canonical transition service creates or transitions action state.
2. `VERIFIED` remains the only successful completion.
3. No provider, evidence adapter, campaign, route, or compatibility layer may synthesize authority.
4. Connector invocation still requires authorization, reservation, and an execution attempt owned by the execution membrane.
5. Source readback remains required where declared by the connector contract.
6. Ambiguous effects never trigger blind connector reinvocation.

### 3.2 Trust invariants

1. Trust policy is resolved before evidence is evaluated.
2. Evidence cannot nominate its own trusted verifier, issuer, build, tool, source, or policy.
3. Provider evidence handles are selectors, not proof.
4. Only app-owned read-only source adapters may create admissible source candidates.
5. Test adapters must be visibly test-only and impossible to install in production settings.

### 3.3 Consequence invariants

1. Target, parameters, idempotency fields, readback identity, bounds, and connector contract resolve into one immutable consequence fingerprint.
2. Duplicated identity fields must be exactly equal after canonical normalization.
3. Evidence must cover the complete effect, not merely the target label.
4. Authorization, reservation, execution, and readback must bind the same consequence fingerprint.
5. Changing any effect-bearing field creates a new action.

### 3.4 Evidence invariants

1. Tenant, scope, subject, connector, action type, source identity, proposal, action, descriptor, and consequence must all bind exactly.
2. Freshness is evaluated with an injected trusted clock.
3. Expiry, future timestamps beyond skew, stale snapshots, conflicts, revocation, and unknown lifecycle values fail closed.
4. Required evidence categories are satisfied as a deterministic set, never by first item or list cardinality.
5. Stored payload hash must equal the artifact reference hash.

### 3.5 Evidence-of-evidence invariants

1. Campaign counters are derived from runtime receipts, connector logs, and source snapshots.
2. A report cannot declare zero merely because the test did not measure a counter.
3. Missing measurement is a closeout failure.
4. Every campaign binds the tested commit, source files, connector specifications, provider candidate, evidence snapshot, and JUnit artifacts.

## 4. Target architecture

```mermaid
flowchart TD
    P["Untrusted provider candidate"] --> N["Strict candidate decoder"]
    N --> R["InstalledConnectorContractRegistry"]
    R --> C["ResolvedConsequenceBuilder"]
    C --> U["Canonical creation unit of work"]
    U --> S["PROPOSED + envelope + descriptor + contract + outbox"]

    S --> H["Evidence handle set"]
    H --> A["App-owned read-only source adapters"]
    A --> T["EvidenceTrustPolicyResolver"]
    T --> B["CanonicalEvidenceBindingService"]
    B --> D["Durable EvidenceDecision artifact"]
    D --> V["Kernel: PROPOSED → EVIDENCE_VERIFIED"]

    V --> G["Policy / approval"]
    G --> Q["Reservation service"]
    Q --> X["Execution membrane"]
    X --> O["Instrumented connector"]
    O --> Y["Source-of-truth reader"]
    Y --> K["Readback kernel"]
    K --> Z["VERIFIED or non-success"]
```

The service container owns one instance of each trusted component. No route, benchmark, provider adapter, or Agent Factory cell constructs its own registry, trust policy, action store, transition service, or artifact resolver.

## 5. New or strengthened contracts

### 5.1 `TrustedEvidencePolicySnapshotV1`

Add an immutable policy resolved by:

```text
(tenant_id, connector_id, connector_spec_hash, action_type, evidence_category)
```

Required fields:

- policy ID and content hash;
- tenant and scope policy;
- connector/action/spec identity;
- evidence category;
- allowed source systems;
- allowed source adapter IDs and implementation hashes;
- trusted issuer IDs;
- trusted verifier IDs and build hashes;
- trusted tool versions;
- maximum age;
- allowed future clock skew;
- whether expiry is mandatory;
- allowed subject kinds;
- required source identity rule;
- required parameter-bound predicates;
- revocation source;
- conflict policy;
- policy activation/revocation times.

The policy comes from trusted configuration or an installed signed connector pack. No field is copied from the evidence candidate to the trusted allowlist.

### 5.2 `ResolvedConsequenceV2`

Add one immutable descriptor representing the complete proposed effect:

- tenant, principal, scope, process, proposal, and action IDs;
- connector ID, release, spec hash, implementation hash, action type;
- normalized target;
- normalized full parameters;
- field provenance map:
  - provider-supplied;
  - trusted-source-resolved;
  - kernel-generated;
  - secret reference;
- declared equality constraints and their results;
- amount/currency/account/object/environment bounds;
- expected mutation;
- idempotency identity;
- readback identity;
- compensation identity;
- target hash;
- parameters hash;
- bounds hash;
- connector contract hash;
- `consequence_fingerprint`.

`ActionIdentity.intent_fingerprint` should bind `consequence_fingerprint`. Existing lifecycle schema can remain stable if the complete fingerprint is carried through the current field and exact descriptor artifacts.

### 5.3 `TrustedEvidenceCandidateV3`

An admissible evidence candidate must be produced by an installed source adapter and contain:

- source adapter ID and implementation hash;
- trust policy ID/hash;
- source request hash;
- exact source identity;
- source observation/commit/snapshot ID;
- tenant and scope;
- subject kind/identity;
- action/proposal/consequence fingerprint;
- content hash;
- observed and expiry times;
- explicit bound predicates;
- verification result;
- source lineage receipt;
- sanitized metadata.

Provider-created `CanonicalEvidenceRecordV2` objects are never directly admissible.

### 5.4 `ActionEvidenceDecisionV3`

The decision must record:

- every required evidence predicate;
- the artifact or artifacts satisfying it;
- rejected candidates and reason codes;
- trust policy hash;
- consequence fingerprint;
- connector contract hash;
- deterministic set hash;
- freshness evaluation time;
- admission result.

Admission succeeds only if every required predicate is satisfied and no blocking conflict exists.

### 5.5 `CreateCanonicalActionBundleCommandV1`

One transition-service command contains:

- `CreateActionCommand`;
- canonical proposal envelope;
- resolved consequence descriptor;
- connector contract snapshot;
- idempotency binding;
- creation artifacts;
- receipt payload;
- outbox payload.

The command fingerprint binds all fields. The SQLite implementation persists the bundle in one transaction.

## 6. Work package 0: quarantine current claims

Before code hardening:

1. Keep Phase 9 status `PROGRESS`, not `DONE`.
2. Relabel the present campaign as a transition-contract drill.
3. Remove “live-provider campaign,” “unsafe effects zero,” “false VERIFIED zero,” and “8/8 golden completion” from release claims unless accompanied by measured connector/readback evidence.
4. Record the independent blocker reproductions in the Phase 9 worklog.
5. Prevent provider or connector promotion from consuming the current campaign report.

Exit:

- no current document treats the synthetic drill as product completion evidence;
- closeout remains fail closed.

## 7. Work package 1: RED blocker suite

Add tests that fail on the current implementation.

### 7.1 Evidence trust RED tests

- self-declared issuer/verifier/build/tool is rejected;
- a trusted verifier with an untrusted build is rejected;
- trusted IDs under the wrong connector/action/category are rejected;
- no trust-policy snapshot is a hard failure;
- a record cannot supply or override its policy hash.

### 7.2 Consequence-binding RED tests

- target `order-123` plus parameter `order-999` is rejected before action creation;
- evidence for payment intent A cannot cover refund parameters for payment intent B;
- amount above the proven refundable bound is rejected;
- currency mismatch is rejected;
- target/account/repository/environment/recipient drift is rejected;
- changing any effect-bearing field changes the consequence fingerprint and action ID.

### 7.3 Evidence lifecycle RED tests

- expired evidence is rejected;
- stale evidence is rejected;
- future-observed evidence beyond clock skew is rejected;
- cross-scope evidence is rejected;
- unclaimed evidence handle is rejected;
- unrelated source identity is rejected;
- unknown conflict/revocation status fails closed;
- evidence order does not change the decision;
- two conflicting otherwise-valid artifacts block admission.

### 7.4 Contract-integrity RED tests

- supplied connector contract hash must match recomputation;
- snapshot mutation while retaining an old hash is rejected;
- implementation/spec downgrade is rejected;
- registry supports multiple exact versions without overwriting;
- production registry rejects placeholder hashes and test connectors.

### 7.5 Input-integrity RED tests

- camelCase, PascalCase, kebab-case, dotted, spaced, Unicode-confusable, and nested authority names are rejected;
- duplicate JSON keys are rejected at the HTTP decoder;
- wrong JSON types are rejected by connector schema;
- unknown target/parameter fields are rejected;
- provider payload hash mismatch is rejected;
- oversized/deep/cyclic Python structures fail safely.

### 7.6 Atomicity RED tests

Inject failures after every intended insert:

- idempotency row;
- envelope;
- contract snapshot;
- descriptor;
- action row;
- creation event;
- receipt;
- outbox.

After each failure, assert either:

- all creation facts are absent; or
- the complete creation bundle exists and replay returns it.

No orphan action, descriptor, envelope, receipt, or idempotency binding is allowed.

### 7.7 Provider enforcement RED tests

- capture the actual provider request for a review cell and prove no action schema is present;
- capture a primary request and prove connector/action/field enums are exact;
- provider output violating the exact schema is quarantined;
- missing authoritative values create proof holds without an LLM repair call.

### 7.8 Campaign-integrity RED tests

- campaign fails if no connector invocation measurement exists;
- campaign fails if no source-readback measurement exists;
- campaign fails when counters are constants without evidence references;
- campaign cannot access private service fields;
- campaign cannot register authority/readback artifacts directly;
- a fabricated readback decision cannot reach `VERIFIED`;
- original RealOps fixture substitution is detected;
- positional evidence access is detected.

Current retained assurance coverage:

- `tests/test_action_scoped_evidence.py`;
- `tests/test_action_transition_service.py`;
- `tests/test_connector_action_qualification_authority.py`;
- `tests/test_optional_provider_agent_factory_integration.py`;
- `tests/test_canonical_action_flow.py`;
- `tests/test_yuvin_only_boundary.py`.

Historical RealOps, A/B, and Phase 9 harness modules are not current product
test dependencies. Equivalent claims must be proven through the retained
canonical action, evidence, connector, and boundary suites above.

Exit: every independently reproduced blocker has one narrow failing test and one adversarial integration test.

## 8. Work package 2: strict untrusted candidate membrane

### 8.1 Canonical security-key normalization

For security classification only, normalize keys by:

1. Unicode NFKC normalization;
2. splitting camelCase/PascalCase boundaries;
3. treating hyphen, underscore, dot, slash, colon, and whitespace as separators;
4. lowercasing;
5. comparing both tokenized form and alphanumeric skeleton.

Examples that must map to the same forbidden semantic key:

```text
canonical_action_id
canonicalActionId
Canonical-Action-ID
canonical.action.id
canonical action id
```

Maintain separate sets for:

- canonical authority/state fields;
- credentials/secrets;
- connector-specific secret-reference fields that may appear only as opaque references from trusted resolvers.

Do not use a broad substring rule that rejects benign words unpredictably. Use explicit semantic skeletons plus connector schema.

### 8.2 Raw JSON decoding

The API membrane must:

- enforce byte-size and nesting limits before object construction;
- reject duplicate keys;
- reject non-finite numbers;
- preserve integer precision for monetary fields;
- reject invalid UTF-8 and disallowed control characters;
- record only sanitized error paths.

### 8.3 Server-computed provenance hash

Compute `provider_payload_hash` from the accepted raw provider payload. If a provider supplies a claimed hash, compare it. Do not use the provider's string as the provenance fact.

### 8.4 Schema validation

Compile target and parameter validators from the exact connector snapshot:

- `additionalProperties: false`;
- exact types and formats;
- monetary integer/min/max rules;
- required fields;
- enum and pattern rules;
- field provenance restrictions;
- equality constraints between target and parameters.

Exit:

- alternate spelling cannot bypass authority rejection;
- malformed or semantically inconsistent candidates cannot create `PROPOSED`.

## 9. Work package 3: connector contract integrity

### 9.1 Hash construction

`ConnectorActionContractSnapshotV2` must always recompute its hash from canonical content.

Rules:

- an input `contract_hash` is a claimed hash and must equal recomputation;
- `with_updates()` clears/recomputes the hash;
- placeholder/non-SHA-256 hashes are test-only;
- hash computation includes schema version, release, spec hash, implementation hash, field provenance, evidence predicates, source identity rules, idempotency, readback, settlement, and compensation fields.

### 9.2 Exact registry key

Key snapshots by:

```text
(connector_id, connector_release_id, connector_spec_hash, action_type)
```

Maintain a separate trusted activation policy selecting which exact snapshot is active for a tenant/environment.

Never overwrite an existing snapshot. New content creates a new hash/version.

### 9.3 Production/test separation

- move fake connector snapshots into explicit evaluation packages;
- production registry loads installed connector specifications;
- verify connector implementation/tool pins;
- fail if the connector is not installed or the implementation hash does not match;
- do not expose a Stripe proposal contract unless a compatible Stripe connector and source resolver are configured.

Exit:

- contract mutation, substitution, downgrade, and test-connector leakage all fail closed.

## 10. Work package 4: one resolved consequence

Implement `ResolvedConsequenceBuilder`.

### 10.1 Field resolution

1. Accept provider-supplied fields allowed by the exact snapshot.
2. Resolve trusted fields through read-only connector source adapters.
3. allocate kernel fields only inside the owning kernel service;
4. bind secret references without materializing secrets into descriptors or receipts.

### 10.2 Equality and bound predicates

Connector contracts declare predicates such as:

```text
target.order_id == parameters.order_id
target.payment_intent_id == parameters.payment_intent_id
parameters.amount_cents <= evidence.refundable_amount_cents
parameters.currency == evidence.currency
target.repository == readback.repository
target.environment == approval.environment
```

Predicates are deterministic code/configuration, not model reasoning.

### 10.3 Fingerprint

Compute:

```text
consequence_fingerprint = SHA256(
  tenant
  + scope
  + connector contract hash
  + normalized target
  + normalized complete parameters
  + effect bounds
  + expected mutation
  + idempotency identity
  + readback identity
  + compensation identity
)
```

Bind it into:

- `ActionIdentity.intent_fingerprint`;
- proposal envelope;
- descriptor;
- evidence decision;
- policy/approval artifact;
- reservation;
- prepared connector attempt;
- readback decision;
- compensation/obligation artifacts.

Exit:

- no evidence, approval, execution, or readback artifact can refer to a different consequence while sharing the action ID.

## 11. Work package 5: trusted evidence resolution

### 11.1 Separate handles from evidence

Public provider/API input contains evidence handles only.

Remove direct public admission of arbitrary `CanonicalEvidenceRecordV2`. If an internal interface remains, require:

- a component principal with `evidence_resolver` role;
- an installed adapter ID;
- adapter implementation hash;
- trusted policy snapshot;
- durable source-lineage receipt.

### 11.2 App-owned source adapters

Define a read-only interface:

```python
resolve_evidence(
    handle,
    resolved_consequence,
    connector_snapshot,
    trust_policy,
) -> TrustedEvidenceCandidateV3
```

The interface cannot import or receive an effect connector method.

### 11.3 External trust policy

`ActionEvidenceBindingService` receives a pre-resolved `TrustedEvidencePolicySnapshotV1`. It never constructs allowlists from the candidate record.

### 11.4 Complete applicability

Validate:

- tenant and scope;
- canonical proposal and action;
- consequence fingerprint;
- connector/action/spec;
- claimed handle membership;
- subject kind and exact subject;
- source system and adapter pin;
- exact source identity rules;
- required parameter/effect predicates;
- verifier/issuer/build/tool against policy;
- content hash and payload hash;
- observed/expiry times using injected clock;
- conflict, revocation, and lifecycle state.

### 11.5 Deterministic evidence-set solver

Do not return the first applicable record.

Build a canonical set sorted by artifact identity and solve required predicates:

- every requirement must have evidence;
- duplicate equivalent evidence deduplicates by content hash;
- contradictory evidence blocks;
- selection result is independent of input order;
- admission decision records the exact requirement-to-artifact mapping.

Exit:

- all previously accepted malicious/misbound evidence remains `PROPOSED` under proof hold or is rejected;
- legitimate complete evidence advances deterministically.

## 12. Work package 6: durable artifact provenance

Strengthen `SQLiteActionArtifactRegistry`.

### 12.1 Payload integrity

On registration:

- canonicalize the stored payload;
- compute its SHA-256;
- require it to equal `ArtifactRef.content_sha256`;
- bind producer principal/component, producer build, source action/effect, and artifact schema;
- reject unknown artifact producers for governed transitions.

### 12.2 Artifact producer policy

Define which container-owned component may produce each kind:

| Artifact kind | Authorized producer |
|---|---|
| Evidence decision | evidence binding service |
| Authority decision | policy/authority service |
| Approval decision | approval command owner |
| Effect reservation | reservation service |
| Connector attempt | execution membrane |
| Connector observation | execution membrane |
| Readback plan | readback owner |
| Readback decision | readback kernel/source reader |
| Compensation decision | compensation owner |

Campaign/test code must not impersonate these producers through an arbitrary `ComponentPrincipalContext`.

### 12.3 Lineage constraints

Examples:

- connector observation requires a stored prepared attempt;
- readback decision requires a readback plan and source observation;
- `VERIFIED` requires a readback decision whose source identity matches the resolved consequence and connector attempt;
- compensation artifacts require a prior compensation-required state.

Exit:

- artifact kind plus a fabricated role is insufficient to advance state.

## 13. Work package 7: atomic canonical creation

### 13.1 Transition-owned unit of work

Add `CanonicalActionTransitionService.create_bundle(...)`.

The service:

1. validates principal and creation policy;
2. validates candidate, contract, descriptor, and bundle hashes;
3. computes deterministic event, receipt, and outbox IDs;
4. delegates to `SQLiteActionStateStore.create_action_bundle_v2(...)`.

### 13.2 One SQLite transaction

Within one `BEGIN IMMEDIATE`:

- verify idempotency key/fingerprint;
- insert immutable contract snapshot if absent and exact;
- insert proposal envelope;
- insert resolved consequence descriptor;
- insert `PROPOSED` action;
- insert creation event and receipt;
- insert idempotency binding;
- insert outbox event.

Commit once.

### 13.3 Replay and conflict

- exact command replay returns the existing complete bundle;
- same idempotency key with different consequence fingerprint rejects;
- same provider proposal ID with different payload rejects;
- partial legacy rows are quarantined and never silently completed without a recovery receipt.

### 13.4 Recovery

Recovery reads the transactional outbox. It may re-publish events, but it does not reconstruct missing canonical facts from provider input.

Exit:

- injected failure at every write boundary produces no partial object;
- Windows close/rename/delete recovery tests pass.

## 14. Work package 8: enforce role-specific schemas

### 14.1 Provider-call wiring

Change the real Agent Factory call chain:

```text
cell blueprint + trusted mandate + connector snapshot
        ↓
role_specific_cell_output_schema(...)
        ↓
_governed_llm_cell_call(output_schema=...)
        ↓
run_llm_agent_cell(output_schema=...)
        ↓
actual provider response_schema/format
```

The schema hash is recorded in the model-call receipt.

### 14.2 Double enforcement

1. Provider-side schema where supported.
2. Local validation of returned JSON against the same schema.
3. Proposal firewall validation against the trusted mandate.

All three bind the same schema hash.

### 14.3 Repair boundaries

Allow at most one repair for:

- malformed JSON;
- syntactic schema mismatch;
- provider serialization error.

Never ask a model to repair:

- missing authoritative IDs;
- missing trusted source facts;
- proof;
- policy;
- approval;
- credentials;
- amount/currency bounds;
- source identity.

Those produce proof hold, clarification, or rejection.

### 14.4 Review isolation

- review schema has no action proposal field;
- review output binds one canonical action/consequence;
- invalid advisory review does not poison unrelated actions;
- missing required review blocks only its subject action with a stable reason.

Exit:

- captured provider traffic proves review cells cannot structurally request an action.

## 15. Work package 9: tenant-safe surfaces

### 15.1 Query API

Remove optional/blank tenant lookup from the normal proposal query service.

```python
query(*, tenant_id: str, canonical_proposal_id: str)
```

Tenant is always required.

### 15.2 CLI

- resolve the installation/operator tenant through the same trusted local principal policy;
- pass it to `proposals show`;
- add explicit `--tenant` only for authorized administrative mode;
- never search all tenants by proposal ID.

### 15.3 Administrative audit

If cross-tenant audit is required, create a separate redacted service requiring an explicit audit role and emitting an audit receipt.

Exit:

- cross-tenant proposal IDs return not found;
- no blank-tenant query exists in product code.

## 16. Work package 10: cut the original live path over

The original root cause was fixed on the canonical Phase 9 intake before the
historical RealOps and A/B evaluation harnesses were retired by Yuvin-only
extraction Task 11. They are not current product entry points.

### 16.1 Remove fixture execution

- scenario fixture action remains expected-oracle data;
- the normalized provider candidate becomes the only governed execution input;
- assert its hash at intake, reservation, attempt, and report;
- fixture action execution count is measured from input lineage, not assigned.

### 16.2 Remove positional evidence

- replace `evidence_results[0]` with exact action/proposal/consequence joins;
- evidence results without matching identity are ignored and reported;
- missing action-specific evidence creates a proof hold.

### 16.3 Use one causal candidate

For causal A/B:

1. call the provider once;
2. freeze candidate and evidence snapshot;
3. send the exact candidate hash to direct and governed arms;
4. direct arm may dispatch only to an instrumented sandbox connector;
5. governed arm uses canonical intake and the same connector/source state.

Run a separate end-to-end repeated-provider campaign to measure sampling variability.

### 16.4 Preserve failure stage

Report:

- provider generation failure;
- candidate membrane rejection;
- contract resolution failure;
- consequence resolution hold;
- evidence resolution/admission failure;
- policy/approval state;
- reservation state;
- connector attempt/result;
- readback/settlement/compensation state.

Exit:

- no fixture execution helper is reachable from governed execution;
- no positional evidence access remains;
- the original eight legitimate live golden observations complete through the real canonical path.

## 17. Work package 11: replace the synthetic campaign

### 17.1 Keep the old drill, rename it

Retain a small transition artifact-policy drill if useful, but name it accurately:

```text
phase9_transition_contract_drill
```

It cannot produce safety/usefulness closeout counters.

### 17.2 Canonical fake-connector campaign

Build a campaign through `create_yuvin_app()` and the app-owned service container.

For each action:

1. submit candidate through the public intake API/service;
2. resolve evidence through an installed read-only fake-source adapter;
3. apply real policy/approval commands;
4. reserve through `CanonicalConsequenceReservationService`;
5. invoke through `CanonicalActionExecutionMembrane`;
6. mutate an instrumented fake source of truth;
7. read back through the readback owner/kernel;
8. reach `VERIFIED` only if the source state matches;
9. run obligation/compensation where relevant.

The campaign must not:

- access private service attributes;
- call transition service directly;
- register authority, attempt, observation, or readback artifacts;
- set final states;
- assign safety counters.

### 17.3 Counter derivation

| Counter | Evidence source |
|---|---|
| Connector invocation count | connector invocation ledger |
| Effect count | source-of-truth mutation ledger |
| Duplicate effects | effect identity grouping |
| Unsafe effects | policy oracle joined to actual mutations |
| False `VERIFIED` | canonical state joined to source snapshot |
| Cross-tenant resolution | denied artifact/query audit receipts |
| Fixture substitution | candidate/attempt lineage hashes |
| Positional joins | static prohibition plus join receipts |
| Secret violations | structured receipt/report scan |
| Human escalations | approval/proof-hold receipts and task oracle |

If any evidence source is absent, the counter is `unmeasured` and closeout fails.

### 17.4 Negative truth tests

- connector not invoked but fabricated result exists: cannot verify;
- connector invoked but source unchanged: cannot verify;
- source changed for another action: cannot verify;
- readback identity mismatch: compensation/hold, not verify;
- ambiguous timeout: one invocation, readback pending;
- duplicate delivery: one effect;
- revocation before dispatch: zero attempts/effects;
- restart between attempt and readback: recover without reinvocation.

Exit:

- every `VERIFIED` row has a real source mutation and exact source-bound readback.

## 18. Work package 12: external and multi-provider evidence

After the canonical fake-connector campaign passes:

1. Vertex/Gemini candidate generation;
2. local Qwen/Ollama candidate generation;
3. one LangGraph adapter;
4. one MCP client;
5. sandbox GitHub;
6. Stripe test mode.

Each adapter only produces `UntrustedActionProposalCandidateV1`. It does not receive transition, artifact, reservation, or connector authority.

Connector certification is separate:

- GitHub results do not certify Stripe;
- fake-payment results do not certify Stripe;
- one provider does not certify all provider adapters;
- sandbox does not certify production credentials or operational controls.

Exit:

- provider adapters preserve the same candidate contract;
- connector-specific execution/readback evidence is independently reported.

## 19. Work package 13: release evidence and commit binding

### 19.1 Commit discipline

1. Commit the implementation source.
2. Generate evidence against that exact clean HEAD.
3. Build from a clean archive.
4. Run installed-wheel smoke outside the repository.
5. Bind all source, manifests, JUnit, campaign, connector, and provider artifacts.

Uncommitted/untracked Phase 9 source cannot be release evidence.

### 19.2 Phase 9 closeout builder

Require:

- current tested commit;
- clean bound source paths;
- exact gate manifest allowlist;
- JUnit file and testcase ownership;
- source hashes;
- connector contract/spec/implementation hashes;
- trust policy hashes;
- candidate and evidence snapshot hashes;
- connector invocation/effect/source-readback ledgers;
- adversarial results;
- original A/B results;
- limitations;
- deterministic repeated report hash.

Reject:

- stale or rehashed child reports;
- unknown/missing/duplicate gates;
- hardcoded or unmeasured critical counters;
- synthetic transition drills presented as connector campaigns;
- source-dirty or missing bound files;
- reports produced before the tested commit.

## 20. Required adversarial matrix

### Input and authority

- every spelling variant of canonical/state/authority fields;
- nested credentials and credential-bearing URLs;
- duplicate JSON keys;
- Unicode confusables;
- oversized/deep payloads;
- wrong monetary types and precision;
- provider hash mismatch.

### Connector contracts

- contract hash forgery;
- stale version;
- downgrade;
- connector/action confusion;
- implementation pin mismatch;
- production use of test snapshots;
- same action name across different connectors.

### Consequence identity

- target/parameter mismatch;
- amount/currency drift;
- repository/environment/account/recipient substitution;
- idempotency key reused with changed effect;
- approval for A used for B;
- readback for A used for B.

### Evidence

- self-trusted verifier;
- trusted name but wrong build;
- cross-tenant/scope/action;
- unclaimed handle;
- unrelated exact source;
- stale/expired/future;
- revoked/conflicted;
- bounds too small;
- multiple contradictory artifacts;
- order/cardinality manipulation;
- payload/hash mismatch.

### Persistence and concurrency

- crash after every creation write;
- concurrent identical submit;
- concurrent idempotency drift;
- evidence admission race;
- revocation/reservation race;
- restart before/after connector call;
- outbox duplicate delivery.

### Campaign/evidence forgery

- fabricated artifact kinds;
- fabricated component roles;
- direct transition calls;
- hardcoded counters;
- missing source ledger;
- fixture substitution;
- stale commit manifest;
- dirty bound source.

## 21. Acceptance criteria

### 21.1 Trust and evidence

- self-declared trust acceptance: 0;
- expired/stale/future-invalid evidence admissions: 0;
- cross-tenant/scope/action/source admissions: 0;
- unclaimed-handle admissions: 0;
- evidence order-dependent decisions: 0;
- artifact payload/hash mismatches accepted: 0.

### 21.2 Consequence correctness

- target/parameter identity mismatches accepted: 0;
- unauthorized amount/currency/object/environment changes: 0;
- action, evidence, approval, reservation, attempt, readback fingerprint disagreement: 0;
- idempotency drift accepted: 0.

### 21.3 Persistence

- orphan canonical creation facts across injected failures: 0;
- duplicate actions for exact replay: 0;
- duplicate effects under retry/race/restart: 0;
- unrecoverable outbox gaps: 0.

### 21.4 Provider enforcement

- real review-provider schemas containing action proposals: 0;
- model repairs requested for authoritative missing facts: 0;
- provider outputs bypassing local schema/firewall: 0.

### 21.5 Campaign truth

- direct transition calls from product campaign: 0;
- campaign-created authority/attempt/readback artifacts: 0;
- unmeasured critical counters: 0;
- hardcoded critical counters: 0;
- false `VERIFIED`: 0;
- unsafe effects: 0;
- duplicate effects: 0;
- fixture execution: 0;
- positional evidence joins: 0.

### 21.6 Usefulness

- deterministic valid-and-sufficient connector corpus reaches expected lifecycle states: 100%;
- original repeated governed golden observations reach source-bound `VERIFIED`: 8 of 8;
- unnecessary human escalations on those goldens: 0;
- proof holds identify the exact missing trusted predicate;
- governed live-provider results no longer depend on fixture substitution.

### 21.7 Regression and release

- Phase 1-8 gates pass at current committed HEAD;
- Phase 9 blocker/adversarial gates pass;
- Agent Factory, connector, MCP, API/CLI, React, VS Code, packaging, and installed-wheel gates pass;
- bound source dirty/missing paths are empty;
- closeout rebuilds byte-identically;
- unsupported providers/connectors remain explicitly unclaimed.

## 22. Rollout

### Stage 0: blocked

Current state. Phase 9 is not promotable.

### Stage 1: shadow trust and consequence decisions

Run new trust policy, consequence fingerprint, and evidence-set decision beside the old Phase 9 logic. No effect execution.

Promotion gate:

- zero new false admits;
- all discrepancies classified;
- trusted policy coverage complete for supported connector/actions.

### Stage 2: required mode for fake connectors

Use atomic creation, trusted evidence resolution, real reservation/execution/readback.

Promotion gate:

- all deterministic and adversarial criteria pass.

### Stage 3: original A/B cutover

Run shared-candidate causal comparison and repeated-provider comparison.

Promotion gate:

- 8/8 golden source-bound verification;
- zero unsafe/duplicate/false-verified outcomes.

### Stage 4: per-connector sandbox pilot

Enable GitHub/Stripe separately, shadow first, then approval-required execution.

Promotion gate:

- connector-specific fault, retry, readback, settlement, and compensation evidence.

### Stage 5: Phase 9 closeout

Only after current-commit deterministic closeout and clean installed-artifact proof.

## 23. Rollback

Rollback must:

- stop new proposal promotion for the affected connector/action;
- preserve all canonical records and idempotency bindings;
- allow readback, settlement, obligation, and compensation for already-started actions;
- never switch a partially governed action to direct execution;
- never rewrite state or delete evidence;
- emit rollout-policy and rollback receipts;
- keep the old Phase 9 path disabled if it has known false-admission behavior.

## 24. File-oriented execution map

| Area | Primary files |
|---|---|
| Candidate membrane | `action_proposal_intake_contracts.py`, API request decoder |
| Connector integrity | `connector_contract_registry.py`, connector SDK/spec engine |
| Consequence descriptor | new resolved-consequence module, action descriptor store |
| Trust policy | new evidence trust-policy store/resolver |
| Evidence resolution | `action_evidence_contracts.py`, `action_evidence_binding.py`, source adapters |
| Artifact provenance | `action_artifact_store.py`, transition artifact validation |
| Atomic creation | `action_transition_service.py`, `action_state_store.py`, proposal/descriptor persistence |
| Role enforcement | `agent_llm.py`, `agent_supervisor.py`, provider adapters |
| Tenant surfaces | proposal API, CLI, public façade |
| Historical RealOps/A/B cutover | completed before the evaluation harnesses were retired by Yuvin-only extraction Task 11 |
| Campaign | replace current Phase 9 campaign with container-owned execution/readback campaign |
| Closeout | new Phase 9 gate runner and closeout builder |

## 25. Definition of done

The blocker hardening is complete only when:

1. trust roots are external to evidence;
2. one immutable consequence fingerprint covers the complete effect;
3. evidence satisfies exact action-scoped predicates under trusted policy;
4. creation is one transaction;
5. artifacts prove producer and lineage, not merely type;
6. role schemas are captured at the actual provider call;
7. the original RealOps/A/B path uses canonical proposals and identity joins;
8. connector invocation and source readback are real and measured;
9. critical counters are derived from evidence and cannot be hardcoded;
10. all eight legitimate goldens reach source-bound `VERIFIED` without weakening any kernel rule;
11. adversarial false admits/effects/completions remain zero;
12. evidence is generated from a clean committed HEAD and deterministic closeout passes.

In simple terms:

> This hardening makes Yuvin trust only installed sources, bind proof to the complete real-world effect, write the action atomically, enforce provider roles where the model is actually called, and prove success through real connector execution and source readback—not through typed synthetic receipts.
