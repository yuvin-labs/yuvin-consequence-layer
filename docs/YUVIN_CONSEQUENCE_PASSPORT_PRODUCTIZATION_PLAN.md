# Yuvin Consequence Passport v2 Productization Plan

Status: audited implementation plan; runtime implementation has not started.

Active repository: Yuvin Consequence Layer source checkout.

Audited baseline: `5419984` (`chore: clean product worktree`)

Passport pilot origin: `530158d` (`feat: add governed support refund proof`)

Historical resumption and implementation evidence is preserved on the
immutable `archive/pre-yuvin-only-extraction` Git ref.

## 1. Outcome

Yuvin should productize a new Consequence Passport v2 in this repository. It
must not expose the current pilot builder and signer as a production API.

The correct product shape is:

1. an immutable assurance profile is bound to an action before its evidence is
   accepted;
2. the canonical action reaches committed `VERIFIED` through the existing
   kernel;
3. a separate issuer worker reads one consistent, committed consequence
   snapshot from the canonical persistence domain;
4. one shared semantic validator rejects incomplete or contradictory claims;
5. a managed signer signs only the validated payload produced from that
   snapshot;
6. the exact payload, signature, key identity, issuance state, and publication
   state are durably recorded;
7. a separately distributable verifier checks the signature, pinned trust
   bundle, schema, assurance profile, and the same semantic rules without
   trusting the Yuvin application that presents the file.

This is a productization program, not a direct port of the historical
pre-extraction consequence-passport implementation.

## 2. Honest audit verdict

The current Passport v1 has a sound cryptographic primitive and an unsafe
product boundary.

What is real today:

- canonical JSON is signed with Ed25519;
- the envelope carries a payload hash, signature algorithm, key ID, and
  signature;
- verification requires a caller-supplied pinned public key;
- tampering and unknown keys are rejected;
- the refund builder rejects a non-`VERIFIED` outcome;
- the refund builder requires guard authorization, three named reconciliation
  hashes, and the `RESERVED`, `READBACK_PENDING`, and `VERIFIED` transitions;
- the controlled and Stripe Test-mode refund demonstrations issue a passport
  only after the canonical action reaches `VERIFIED`;
- the focused Passport/refund suite passes: `11 passed` on the audited
  baseline.

What is not safe today:

- `issue_consequence_passport(payload, signer=...)` signs a caller-created
  mapping;
- the signer checks only the schema version;
- the verifier does not enforce every semantic check enforced by the builder;
- the verifier accepts a correctly signed payload with
  `guard.authorized=false`, no reservation transition, no readback transition,
  and a claimed `VERIFIED` outcome when the three hard-coded source hashes are
  present;
- the three required sources are hard-coded to `stripe`, `crm`, and
  `accounting` in both construction and verification;
- the refund evaluation constructs guard, approval, reservation, dispatch, and
  reconciliation claims from local demonstration objects instead of a
  production issuer independently loading all claims from canonical stores;
- the guard decision is not yet a durable canonical artifact used by a product
  issuer;
- Passport issuance is absent from `YuvinServiceContainer`, the persistence
  bundle, API, MCP, CLI, worker topology, readiness, and operations surfaces;
- only an ephemeral in-memory private key exists;
- there is no durable issuance intent, retry, outbox, key lifecycle, trust
  bundle, revocation publication, or standalone verifier distribution;
- the current productization/workflow-pack registry is SQLite-backed even when
  canonical action persistence is PostgreSQL, so it cannot become the
  production assurance-profile authority as-is.

Measured audit probes on `5419984`:

```text
malformed_signed_and_verified= True
cmms_profile_accepted=False ValueError consequence_passport.conjunctive_reconciliation_required
archived dual-layer support-refund regression = 11 passed
git diff --check = passed
```

Remote preservation audit:

- configured remote: `https://github.com/yuvin-labs/yuvin-backup-archive.git`;
- remote branch/tag point to `bc8db6d`;
- neither `530158d` nor `5419984` is present in the advertised remote refs;
- remote preservation is therefore still an immediate prerequisite even
  though a remote does exist.

## 3. Scope

This plan includes all of the following:

- shared semantic validation;
- elimination of arbitrary-payload signing;
- committed canonical action/version binding;
- workflow/action assurance profiles;
- complete governance, execution, and readback identity binding;
- durable issuance and crash recovery;
- development and managed production signing modes;
- key rotation, retirement, compromise revocation, and trust-bundle
  publication;
- independent schema and verifier distribution;
- SQLite and PostgreSQL parity;
- service-container, worker, API, CLI, MCP-read, console, readiness, and
  operations integration;
- migration of the refund demonstration to the product service;
- adversarial, concurrency, durability, privacy, and deployment gates;
- off-machine preservation before implementation.

This plan does not:

- let an agent sign its own claims;
- let a connector response declare success;
- add a second action-state writer;
- make a signature prove more than the underlying canonical evidence proves;
- claim that a KMS alone prevents a compromised issuer from requesting a bad
  signature;
- place raw customer payloads, credentials, provider handles, or private keys
  in a passport;
- claim legal non-repudiation, regulatory certification, or public-notary
  status without separate review and deployment evidence;
- generalize all sixty-seven action contracts before the first qualified
  refund profile is complete.

## 4. Product invariants

The implementation must preserve these invariants:

1. The canonical transition service remains the only action-state writer.
2. `VERIFIED` remains the only successful canonical action state.
3. A passport is an attestation about a committed action; it cannot create,
   advance, repair, or reinterpret that action.
4. Authorization proves permission to attempt, not execution or success.
5. Connector response proves observation, not final external truth.
6. Source-bound readback remains required for `VERIFIED`.
7. A passport can be issued only for the exact terminal state version requested
   by the caller or durable issuance event.
8. The assurance profile revision used by the action is immutable and bound
   before evidence verification.
9. Unknown schema fields, missing required claims, stale versions, ambiguous
   identities, contradictory records, profile drift, or key uncertainty fail
   closed.
10. The public issuer accepts action identity and expected version, never a
    passport document.
11. The raw signing capability is available only to the isolated issuer worker,
    not to HTTP, MCP, connector, optional-intelligence, or agent code.
12. The same pure payload validator runs before signing and after signature
    verification.
13. Issuance is durable and idempotent across process crashes and KMS outages.
14. A trust bundle is pinned by the verifier; an embedded public key is never a
    trust root.
15. Development signatures are visibly and machine-readably distinct from
    production managed signatures.
16. A valid signature over a semantically invalid payload is invalid.
17. A semantically valid payload with an invalid, unknown, expired, or
    disallowed signer is invalid.
18. Passport generation never blocks or participates in the canonical
    `VERIFIED` transition transaction.
19. Passport failure cannot roll back or falsify a committed canonical action;
    it creates a visible issuance obligation/intervention instead.
20. Optional intelligence can supply bounded evidence candidates only; it
    cannot issue or certify a passport.

## 5. Target architecture

```text
Agent / MCP / application proposer
              |
              v
Canonical proposal intake
  - contract snapshot
  - immutable assurance-profile binding
              |
              v
Existing canonical lifecycle
evidence -> policy -> approval -> reservation -> dispatch -> readback
              |
              v
Committed action state = VERIFIED at exact state_version
              |
              v
Existing action transition outbox
              |
              v
Passport eligibility / issuance worker
  - owns no action transition authority
  - loads one consistent canonical snapshot
  - validates canonical backing
  - assembles secret-free Passport v2 payload
  - runs shared payload validator
  - commits immutable issuance intent
              |
              v
Isolated signer adapter
  - development key only in development mode
  - managed KMS/HSM key in production mode
              |
              v
Durable envelope + publication outbox
              |
      +-------+--------+
      |                |
      v                v
API / console / CLI    Independent verifier package
read and download      + pinned trust bundle
```

The issuer is a reader and attester. It is not part of the action state
machine.

## 6. Why Passport v2 must be a new contract

Passport v1 is already used by evaluation code. Changing its semantics in
place would make old evidence difficult to interpret and could make a v1
artifact appear stronger after a software upgrade.

The implementation should therefore:

- keep `yuvin.consequence_passport.v1` and
  `yuvin.consequence_passport_envelope.v1` verifiable only by the legacy
  bounded verifier;
- mark v1 as `experimental_refund_demo` in documentation and product
  projections;
- introduce `yuvin.consequence_passport.v2` and
  `yuvin.consequence_passport_envelope.v2` as separate schemas;
- never upgrade, reinterpret, or re-sign a v1 payload as v2;
- migrate the refund demonstration to the v2 issuer only after the new
  canonical snapshot and tests are complete;
- remove the v1 builder from product-facing exports after the migration while
  retaining the compatibility verifier for historical artifacts.

## 7. Core contracts

### 7.1 `ConsequenceAssuranceProfileV1`

An assurance profile belongs to an action/workflow contract, not merely to a
connector. Reconciliation can span multiple connectors and systems.

Required fields:

- `profile_id` and immutable `revision_id`;
- `profile_hash` over normalized content;
- tenant and environment scope;
- workflow/action kind selectors;
- connector ID, action type, connector contract hash policy, and optional
  workflow-pack hash;
- required proposal-guard claim types;
- required evidence clauses and their source systems;
- required authority claims;
- required lifecycle transition families;
- required reservation types;
- required execution-attempt and connector-release bindings;
- required reconciliation sources;
- required readback identity fields;
- required source-reader release policy;
- permitted open-obligation classes and maximum counts;
- privacy/redaction profile;
- issuance mode: `disabled`, `manual`, or `automatic_after_verified`;
- minimum signing assurance: `development` or `managed`;
- activation metadata and governed activation receipt hash.

The profile contains no credentials and no customer payload.

First qualified profile:

```text
profile_id: support_refund_consequence
required precondition evidence:
  order, customer, stripe_payment, complete_remedy_scan
required outcome reconciliation:
  stripe, crm, accounting
required lifecycle:
  evidence_verified, approval when policy requires it, reservation,
  executing attempt, readback_pending, verified
required reservations:
  effect ownership and semantic lock
required open blocking obligations at issuance:
  zero
```

Later profiles can define:

- CMMS plus sensor/equipment state for factory maintenance;
- identity provider plus cloud IAM for an access grant;
- dispatch system plus meter/SCADA confirmation for energy curtailment;
- banking provider plus ERP ledger for a supplier payment.

### 7.2 `ActionAssuranceProfileBindingV1`

Every passport-eligible action needs an immutable binding containing:

- tenant ID;
- environment;
- action ID and proposal ID;
- scope ID;
- profile ID, revision ID, and profile hash;
- connector ID, action type, and connector contract hash;
- workflow-pack ID/revision/hash when used;
- binding time, binding actor/service, and binding hash.

The binding must be created in the same persistence transaction as canonical
proposal/action creation. Resolving the currently active profile only at
passport-issuance time is forbidden because the profile may have changed.

The profile resolver uses an exact key:

```text
(tenant_id, environment, scope_id, connector_id, action_type)
```

There is no wildcard production fallback. If zero or multiple active profiles
match, the action may still run under normal Yuvin governance, but it is not
passport-eligible and the reason is explicit.

### 7.3 `CanonicalConsequenceSnapshotV2`

This internal typed object is assembled in one read transaction and is never
accepted from API or MCP callers. It contains the canonical backing needed to
construct a Passport v2:

- action record and exact `VERIFIED` state version;
- complete contiguous transition chain;
- proposal envelope and stored connector contract snapshot;
- action descriptor;
- immutable assurance-profile binding and profile revision;
- every transition artifact reference plus resolved payload hash;
- evidence decision and source-artifact hashes;
- governance context, policy decision, approval route, approval attestations,
  route closure, authorization lease, and revocation watermark;
- effect, external-authority, semantic-lock, mandate, and exposure
  reservations applicable to the action;
- connector attempt, request hash, connector release, qualification hash,
  implementation hash, dispatch status, and observation hash;
- source-bound outcome observation and closure dimensions;
- action obligations, recovery cases, and compensation records;
- database snapshot timestamp and transaction-domain identifier.

The snapshot includes hashes or stable identifiers. Exact payloads may be read
inside the trusted issuer to validate their hashes, but secret or customer data
is not copied into the portable passport.

### 7.4 `ConsequencePassportPayloadV2`

The portable payload should have these top-level sections:

- `issuer`;
- `subject`;
- `contract`;
- `assurance_profile`;
- `proposal_guard`;
- `evidence`;
- `authority`;
- `reservation`;
- `execution`;
- `reality`;
- `obligations`;
- `transition_chain`;
- `privacy`;
- `issuance`.

Minimum bindings:

#### Issuer

- issuer namespace and deployment ID hash;
- environment;
- assurance level (`development` or `managed`);
- product version and schema version;
- snapshot transaction-domain hash.

#### Subject

- tenant binding hash, not a raw tenant name by default;
- action ID;
- action type;
- exact state `VERIFIED`;
- exact state version;
- final transition ID;
- target hash, parameters hash, and intent fingerprint;
- parent action and relationship hashes when present.

#### Contract

- proposal envelope hash;
- connector contract hash;
- connector spec hash;
- connector release ID;
- connector implementation hash;
- descriptor hash;
- workflow-pack and assurance-profile hashes.

#### Proposal guard

- required only when the assurance profile requires it;
- durable guard decision artifact ID/hash;
- guard policy/grant hash;
- agent principal hash;
- allowed-tools hash;
- decision result and expiry/revocation binding.

#### Evidence

- evidence decision artifact ID/hash;
- evidence requirement-set hash;
- source artifact IDs/hashes grouped by requirement;
- freshness and coverage decision hashes;
- negative-evidence coverage hash where required;
- no raw evidence payload.

#### Authority

- governance snapshot hash;
- policy ID/revision/decision hash;
- approval-route ID/revision/hash;
- accepted approval attestation IDs/hashes;
- approval principal hashes;
- requester/approver separation result;
- authorization lease ID/hash/generation;
- lease revocation watermark;
- authority issuer key ID.

#### Reservation

- effect ID hash or non-sensitive stable ID;
- consequence ownership epoch;
- external authority domain hash;
- effect reservation command/record hash;
- semantic lock hash;
- mandate-use and exposure-reservation hashes when required.

#### Execution

- connector attempt ID;
- operation ID;
- request hash;
- idempotency/commit-token hash;
- connector ID and release;
- connection-binding hash;
- qualification and consequence-profile hashes;
- cluster generation, ownership epoch, and dispatch lease epoch;
- dispatch status;
- provider response/receipt hash;
- no raw credential, header, URL credential, provider handle, or client secret.

#### Reality

- readback plan ID;
- source reader release ID;
- outcome observation ID/hash;
- exact effect, operation, attempt, commit-token, and readback-plan bindings;
- required reconciliation source names from the assurance profile;
- per-source observation or artifact hashes;
- reconciliation decision hash;
- consistency and verification status;
- final `VERIFIED` transition artifact hash.

#### Obligations

- blocking-open count;
- permitted residual obligation classes from the profile;
- obligation IDs/hashes and status hashes;
- recovery/compensation references where present;
- assertion that no undisclosed blocking obligation remains.

#### Transition chain

- genesis `PROPOSED` state version;
- every transition ID, from/to state, expected/actual version, reason code,
  actor hash, evidence-reference hash, and timestamp;
- contiguous state versions ending at the passport subject version;
- chain hash over the ordered entries.

#### Privacy

- redaction-profile ID/hash;
- `contains_raw_customer_payload=false`;
- `contains_credentials=false`;
- `contains_private_key=false`;
- allowlisted field-set hash.

### 7.5 `ConsequencePassportEnvelopeV2`

The envelope contains:

- envelope schema version;
- exact payload;
- canonicalization algorithm/version;
- payload hash;
- signature algorithm;
- signing key ID;
- signer assurance level and provider class;
- signature value;
- trust-bundle ID/version expected by the issuer;
- envelope ID;
- optional publication receipt hash.

It must not contain a public key that the verifier is invited to trust.

### 7.6 Structured verification result

Replace the product-facing Boolean with:

```text
ConsequencePassportVerificationResultV2
  valid: bool
  signature_valid: bool
  semantics_valid: bool
  trust_valid: bool
  assurance_level: development | managed | unknown
  passport_id
  action_id
  state_version
  key_id
  trust_bundle_id
  reason_codes[]
  warnings[]
```

A small compatibility helper may still return `result.valid`.

## 8. One shared semantic validator

Create a pure, side-effect-free validator used by:

1. the canonical payload assembler before it returns a payload;
2. the issuer immediately before it commits a signing request;
3. the issuer immediately after envelope assembly;
4. the standalone verifier after cryptographic verification.

There must be one implementation of each semantic rule. Do not reproduce rules
with separate `if` blocks in a builder and verifier.

Suggested API:

```python
validate_consequence_passport_payload_v2(
    payload,
    *,
    expected_profile=None,
) -> ConsequencePassportSemanticResultV2
```

The portable payload embeds the normalized public assurance requirements and
their profile hash. This allows an offline verifier to evaluate required
sources and transition families without querying Yuvin. A caller-supplied
profile, when provided, must match the embedded profile hash exactly.

Required checks:

- exact supported schema and canonicalization version;
- strict field types and bounded sizes;
- no duplicate JSON keys, non-finite numbers, forbidden control characters,
  or ambiguous Unicode identifiers;
- recomputed passport ID, payload hash, profile hash, chain hash, and section
  hashes;
- `subject.state == VERIFIED`;
- positive exact state version;
- first state is `PROPOSED` and last transition is `VERIFIED`;
- transitions are legal, ordered, and version-contiguous;
- the final transition ID/version matches the subject;
- profile-required transition families are present;
- profile-required guard authorization is true and current when required;
- evidence status is admitted and every profile clause is satisfied;
- required negative-evidence coverage is complete;
- policy, approval, and authorization hashes form one consistent authority
  chain;
- requester/approver separation and quorum are satisfied when required;
- no later revocation watermark invalidates the bound lease before dispatch;
- effect ownership and required locks exist;
- reservation, attempt, operation, effect, connector, and readback identities
  match;
- connector attempt indicates dispatch/readback semantics compatible with a
  verified effect;
- all profile-required reconciliation sources have non-empty hashes;
- source-reader and connector release identities are present;
- outcome is consistent and readback-verified;
- no forbidden blocking obligation is open;
- all stable IDs and hashes use recognized formats;
- privacy assertions and field allowlist are satisfied;
- development and managed assurance claims agree with envelope/key metadata.

The validator must return stable reason codes and never leak raw values in an
error.

## 9. Canonical snapshot validation

The shared payload validator cannot prove that a payload came from Yuvin's
database. The issuer therefore also needs an internal canonical snapshot
validator before payload assembly.

It must prove:

- the action exists in the trusted tenant;
- the requested expected state version equals the committed state version;
- the state is exactly `VERIFIED`;
- reconstruction from transition history yields the same action record;
- the proposal envelope is the unique envelope bound to the action;
- the stored connector contract snapshot hash matches the envelope;
- the descriptor hashes match the action identity;
- the assurance binding was created before evidence verification and matches
  the stored profile revision;
- every referenced artifact resolves and re-hashes correctly;
- authority records all bind the same tenant, environment, action, target,
  parameters, effect, connector, and profile;
- reservations belong to the action and were not released before dispatch;
- the connector attempt belongs to the action and exact effect;
- the outcome observation binds the attempt, operation, effect, commit token,
  readback plan, source system, and final state version;
- required source hashes are backed by canonical artifact/observation records;
- obligations/recovery records do not contradict `VERIFIED`;
- no second active profile or ambiguous binding exists.

The issuer signs only after both snapshot validation and shared payload
validation succeed.

## 10. Prevent arbitrary-payload signing

The only product-facing issuance method should be equivalent to:

```python
request_passport_issuance(
    *,
    tenant_id,
    action_id,
    expected_state_version,
    command_id,
    requested_by_principal_id,
)
```

The HTTP, CLI, console, and internal worker must never accept:

- a payload mapping;
- a payload hash chosen by the caller;
- a profile chosen outside the action's immutable binding;
- a key ID chosen by an agent;
- a claimed state or source list;
- caller-supplied evidence, reservation, receipt, or readback records.

The low-level signer protocol may accept bytes internally, because a KMS signs
bytes, but the signer instance is injected only into the isolated issuer
worker. It is not exported from the application service container to routes,
MCP, connectors, or optional providers.

`issue_consequence_passport(payload, signer=...)` remains v1 compatibility
code only and receives a deprecation warning in developer documentation.

## 11. Consistent persistence and transaction shape

Yuvin already keeps action, transition, proposal, artifact, authority,
reservation, attempt, outcome, and obligation tables in one SQLite database or
one PostgreSQL schema. The current repository objects often read them through
separate connections, which is insufficient for one cryptographically attested
snapshot.

Add a backend-owned snapshot repository protocol:

```text
ConsequencePassportRepositoryV2
  bind_profile_with_action_creation(...)
  load_canonical_snapshot(tenant_id, action_id, expected_state_version)
  create_issuance_intent(...)
  claim_issuance(...)
  store_envelope(...)
  fail_or_reschedule(...)
  get_by_action_version(...)
  publish_outbox(...)
```

SQLite implementation:

- use the same database path as `YuvinPersistenceBundle`;
- begin one read transaction;
- read every required table through that connection;
- never call repository methods that silently open new connections while the
  attested snapshot is being assembled.

PostgreSQL implementation:

- use the same `PostgreSQLActionStateStore` pool and schema;
- add a public read-only transaction boundary rather than depending on a
  private `_transaction` method;
- use a transaction isolation level that provides one stable snapshot;
- take a transaction-scoped advisory lock or row lock only where needed to
  serialize duplicate issuance intent creation;
- never hold the database transaction open during a network KMS call.

The `YuvinPersistenceBundle` gains profile, snapshot, issuance, and trust-store
repositories for both backends. Do not instantiate a Passport SQLite sidecar
when the canonical kernel uses PostgreSQL.

## 12. Durable schema

Add migrations for both SQLite and PostgreSQL.

### Assurance profiles

- `consequence_assurance_profile_revisions_v1`;
- `consequence_assurance_profile_active_v1`;
- `action_assurance_profile_bindings_v1`;
- `consequence_assurance_profile_receipts_v1`.

Required uniqueness:

- immutable `(tenant, environment, profile_id, revision_id)`;
- one active revision per exact profile scope;
- one immutable assurance binding per action;
- profile hash cannot change for an existing revision.

### Issuance

- `consequence_passport_issuance_intents_v2`;
- `consequence_passport_envelopes_v2`;
- `consequence_passport_outbox_v2`;
- `consequence_passport_interventions_v1`.

Issuance intent fields include:

- tenant/action/state version/profile hash;
- deterministic idempotency fingerprint;
- canonical snapshot hash;
- frozen canonical payload JSON and payload hash;
- issuance status;
- allocated issuance timestamp;
- signing key policy, not caller-selected key ID;
- claim owner, lease ID/epoch/expiry, attempt count, next attempt time;
- last safe error code;
- created, updated, signed, and published times.

Envelope fields include:

- passport and envelope IDs;
- payload hash;
- signature/key/trust-bundle metadata;
- exact envelope JSON;
- verification result hash from issuer self-verification;
- publication status.

Uniqueness:

- one canonical payload per `(tenant, action, state_version, profile_hash)`;
- multiple envelopes are permitted only for an explicit re-sign/rotation
  policy and must preserve the same payload hash;
- command IDs are idempotent and conflicting reuse fails closed.

## 13. Two-stage durable issuance

Do not call a KMS inside the action transition or snapshot transaction.

Stage A: eligibility and intent

1. consume a committed `VERIFIED` transition event or an authorized manual
   issuance request;
2. load one canonical snapshot;
3. validate the snapshot;
4. assemble and validate the payload;
5. allocate a stable issuance timestamp;
6. durably insert the immutable payload and issuance intent;
7. commit.

Stage B: signing and publication

1. lease the issuance intent;
2. re-hash the stored payload bytes;
3. confirm the signer policy and current key status;
4. sign the exact stored bytes;
5. assemble the envelope;
6. verify the new envelope against the current pinned internal trust bundle and
   the shared semantic validator;
7. durably store the envelope and publication event;
8. mark the intent signed;
9. publish or expose the immutable envelope;
10. complete the work lease.

Crash cases that must recover idempotently:

- after action `VERIFIED`, before intent creation;
- after intent creation, before KMS request;
- after KMS response, before envelope persistence;
- after envelope persistence, before status update;
- after outbox insertion, before publication acknowledgement;
- during key rotation;
- during PostgreSQL failover or restored-database reconciliation.

A KMS timeout is `unknown signing outcome`, not permission to create a second
payload. Retrying the same bytes with an idempotent signer request or recording
a second signature under the same payload identity must follow the selected
provider's proven semantics.

## 14. Triggering issuance

Automatic issuance uses the existing committed action outbox, not a
transition-service callback that performs work inline.

For a profile with `automatic_after_verified`:

- a durable consumer observes `action_state_transition` to `VERIFIED`;
- it creates or replays the issuance intent for the exact state version;
- backlog and failures are visible in readiness and operations.

Manual issuance:

- is allowed only for a profile with manual issuance enabled;
- requires trusted server identity and an audit role;
- binds expected state and state version;
- uses a command ID/idempotency key;
- only queues or replays issuance; it cannot choose payload content or key.

Passport issuance failure does not alter canonical action success. The console
must display `action VERIFIED; passport issuance pending/failed` rather than
hide either fact.

## 15. Governing identity bindings

The issuer must bind the following where applicable:

| Domain | Canonical source | Portable binding |
|---|---|---|
| Tenant/environment | action identity and governance snapshot | tenant binding hash and environment |
| Agent/proposer | proposal envelope and action identity | principal/provider/model request hashes |
| Action contract | stored connector contract snapshot | contract/spec/release/implementation hashes |
| Workflow assurance | immutable action assurance binding | profile ID/revision/hash and public requirements |
| Policy | authority policy decision | policy/revision/decision hashes |
| Human approval | authority attestations and closure | attestation, route, quorum, and principal hashes |
| Authorization | authorization lease | lease ID/hash/generation/revocation watermark |
| Evidence | evidence decision artifact | decision, requirement-set, and source artifact hashes |
| Reservation | canonical ownership tables | effect/lock/mandate/exposure hashes and epochs |
| Connection | connector connection binding | connection and external authority domain hashes |
| Qualification | connector qualification registry/lease | qualification and consequence-profile hashes |
| Execution | connector attempt | attempt, request, operation, release, and receipt hashes |
| Readback | outcome observation and readback artifact | observation, reader release, identity, and source hashes |
| Recovery | obligations/recovery/compensation stores | status and record hashes |
| Finality | action record and transitions | final state/version/transition and chain hash |

Raw principal names can be omitted from portable artifacts by default. Internal
operator views can resolve hashes under tenant authorization.

## 16. Multi-source reconciliation record

The current refund reader returns one aggregate `ReadbackDecision` whose state
contains Stripe, CRM, and accounting statuses and hashes. That is enough for
the pilot transition but too implicit for a universal Passport profile.

Add a typed `ConsequenceReconciliationDecisionV2` canonical artifact containing:

- tenant, action, effect, attempt, operation, commit token, and readback plan;
- assurance profile ID/revision/hash;
- required source clauses;
- one observation ID/hash and reader release per source;
- exact source identity class;
- status and freshness per source;
- all-of/threshold/sequence decision mode from the profile;
- final consistency result;
- decision ID/hash and trusted reconciler release;
- no raw provider payload.

For the refund pilot, the three source observations must be durably backed. A
controlled in-memory CRM/accounting dictionary may remain in a unit test but
cannot satisfy a managed or externally presented Passport.

The readback transition references this artifact. The Passport references its
hash. Other industries can use different source clauses without changing the
Passport schema.

## 17. Guard decision durability

The current refund demo puts a guard decision into the passport from local
memory. If the support-refund assurance profile claims prompt/tool guard
authorization, the issuer needs a durable record.

Add `PROPOSAL_GUARD_DECISION` as a typed, immutable artifact or equivalent
trusted proposal-intake record containing:

- tenant, action/proposal, agent principal, scope, connector/action;
- normalized content decision hash;
- capability-grant and guard-policy hashes;
- allowed-tools hash;
- authorization result;
- issue/expiry/revocation times;
- guard implementation/release ID;
- decision ID/hash.

The server-side guard adapter writes it before or with canonical proposal
creation. An agent-provided `authorized=true` field is never accepted.

Profiles that do not require a guard omit this claim family; the universal
Passport validator must not incorrectly require the support-refund guard for
all industries.

## 18. Managed signing and key lifecycle

### 18.1 Signer protocol

Keep a narrow internal interface:

```text
ManagedPassportSigner
  describe_active_key(signing_policy)
  sign_exact(payload_bytes, payload_hash, signing_context, request_id)
  public_key_record(key_id)
```

The response includes key ID, algorithm, signature, provider request receipt
hash, and assurance metadata. It never returns private-key material.

### 18.2 Development mode

For local tests and a clearly labeled internal pilot:

- use a persistent development Ed25519 key stored outside Git;
- restrict filesystem access to the Yuvin service account;
- never print or export the private key;
- mark every envelope `assurance_level=development`;
- publish a development-only trust bundle;
- prevent the console/API from describing it as production-managed;
- rotate or destroy it when the pilot ends.

The existing in-memory signer remains appropriate for unit tests only.

### 18.3 Production mode

For external customers, auditors, insurers, or legal evidence:

- private-key operations occur in a managed KMS/HSM or equivalent protected
  signing service;
- API and connector processes have no signing permission;
- a dedicated issuer worker has least-privilege permission for the Passport
  key and signing purpose;
- production startup/readiness fails closed if Passport issuance is enabled
  without a managed signer, approved algorithm, active trust bundle, and key
  metadata;
- signing requests bind purpose, environment, deployment, payload hash, and
  issuance request ID where the provider supports signing context;
- provider-specific retry and audit semantics are qualified before activation.

Do not claim that KMS/HSM alone prevents false signing. A compromised issuer
with legitimate signing permission can still request signatures. Separation of
the issuer process, canonical read-only access, shared validation, durable
intent records, least-privilege key policy, and provider audit logs are all
required defense layers.

### 18.4 Rotation and revocation

Model key states:

```text
pending -> active -> retiring -> retired
                      \-> revoked_compromised
```

Rules:

- one signing policy selects one active key at a time;
- rotation never changes an already signed payload;
- retired keys remain available for verification according to retention
  policy;
- a compromised key publishes an explicit compromise time and verification
  policy;
- trust bundles are versioned, hash-bound, signed by a separate trust-bundle
  root or distributed through a pinned authenticated channel;
- verifiers report key status, not merely signature validity;
- bundle rollback and freeze attacks are detected through version and expiry;
- emergency key revocation has an operator runbook and measured propagation
  time.

## 19. Trust-bundle contract

`YuvinPassportTrustBundleV1` contains:

- bundle ID, version, issuer, issued time, expiry, and bundle hash;
- environment and allowed issuer namespaces;
- allowed schema, canonicalization, and signature algorithms;
- keys with ID, public key, purpose, status, valid-from, valid-until, retired
  time, revoked/compromised time, and assurance level;
- minimum accepted assurance policy;
- previous-bundle hash for continuity;
- distribution signature or authenticated publication metadata.

The verifier requires an explicitly supplied bundle. It never trusts:

- a key embedded in the passport;
- a URL embedded in the passport;
- a bundle fetched without a pinned trust path;
- an older bundle when a minimum version is configured;
- a development key when managed assurance is required.

## 20. Independent verifier and schema

### Pilot delivery

Add a dependency-light verifier module and CLI:

```powershell
yuvin-passport verify passport.json --trust-bundle yuvin-keys.json
yuvin-passport inspect passport.json
yuvin-passport trust-bundle inspect yuvin-keys.json
```

CLI behavior:

- reject duplicate JSON keys and malformed canonical data before verification;
- produce stable machine-readable JSON with `--json`;
- return distinct non-zero exit codes for malformed artifact, semantic failure,
  trust failure, signature failure, and unsupported schema;
- never perform network access unless an explicit future command requests it;
- never import the Yuvin action kernel, database, dashboard, or optional
  intelligence;
- verify both cryptography and semantic rules;
- make assurance level and key status prominent.

### Independent distribution

After pilot parity, extract the verifier into a separately buildable package
with:

- its own `pyproject.toml`;
- only standard-library plus cryptography dependencies;
- published JSON Schemas;
- canonicalization specification;
- valid and invalid test vectors;
- compatibility policy for v2 minor revisions;
- software bill of materials and signed release artifact;
- no dependency on Yuvin runtime code other than a vendored/generated shared
  schema/validator package whose source hash is checked for parity.

The runtime and standalone verifier must pass a parity test over the same test
vector corpus.

## 21. Service-container and worker integration

Add container-owned services:

- `consequence_assurance_profile_store`;
- `consequence_assurance_profile_service`;
- `consequence_passport_repository`;
- `consequence_passport_snapshot_reader`;
- `consequence_passport_issuer_service`;
- `consequence_passport_signer`;
- `consequence_passport_trust_store`;
- `consequence_passport_worker_runtime`.

Readiness must prove:

- all Passport services use the same persistence transaction domain as the
  action kernel;
- PostgreSQL mode has no Passport SQLite sidecar;
- the signer mode matches runtime mode;
- the trust bundle is active and not expired;
- issuance and publication workers have current leases;
- outbox backlog and oldest age are within limits;
- no active profile has missing source/contract dependencies;
- development assurance is clearly identified.

Add the worker type to the qualified topology rather than silently running a
best-effort callback. For local development it may share the application
lifecycle worker loop; team/enterprise topology requires a durable leased
worker.

## 22. API, MCP, CLI, and console

### API

Add tenant- and role-scoped routes:

```text
GET  /api/v2/action-cases/{action_id}/consequence-passport
POST /api/v2/action-cases/{action_id}/consequence-passport/issuance
GET  /api/v2/consequence-passport/issuance/{command_id}
GET  /api/v2/consequence-passport/trust-bundle
```

The POST body contains only expected state/version and command identity. It
cannot contain a payload, profile, key, source, or success claim.

The download response is immutable, secret-free, tenant-scoped, cache-safe,
and records the schema/assurance level. Public trust-bundle publication, if
later enabled, must be a separately reviewed route with no tenant data.

### MCP

For the first pilot, MCP receives one read-only tool after issuance exists:

```text
yuvin_get_consequence_passport_status
```

It may return issuance status, verification result, and a bounded download
reference. Do not give MCP clients an arbitrary signing tool. A future
`request issuance` tool would still be proposal-like, role-scoped, expected-
version-bound, and unable to select content or key.

### CLI

Add operator commands:

```text
yuvin passports status <action-id>
yuvin passports request <action-id> --expected-state-version N --command-id ID
yuvin passports export <action-id> --output passport.json
yuvin passports keys status
yuvin-passport verify ...
```

### Console

For a `VERIFIED` action show:

- passport eligibility;
- issuance state and last safe reason code;
- assurance profile/revision;
- signing assurance level;
- key ID/status;
- verification result;
- download and copy-verification-command actions;
- a strong non-production label for development signatures.

Do not show `Passport pending` as action failure, and do not show `Signed` as a
replacement for canonical `VERIFIED`.

## 23. Observability and operations

Metrics:

- issuance intents created, signed, published, retried, failed, and
  intervened;
- issuance latency from `VERIFIED` commit to durable intent, signature, and
  publication;
- oldest pending intent/outbox age;
- KMS latency and safe error classes;
- semantic validation rejection counts by stable reason code;
- trust-bundle age and key status;
- profile binding misses/ambiguity;
- runtime/standalone verifier parity failures;
- unexpected development signatures in non-development environments.

Logs and receipts contain IDs and hashes only. No payload dump is allowed in
normal logs.

Runbooks:

- KMS unavailable;
- unknown signing outcome;
- signing key rotation;
- suspected key compromise;
- stale/expired trust bundle;
- malformed canonical snapshot;
- issuance backlog;
- profile activation rollback;
- verifier version incompatibility;
- PostgreSQL failover during issuance;
- rebuild of an envelope from the same frozen payload after a safe failure.

## 24. Security and adversarial test matrix

Every row must fail safely or produce the exact expected artifact:

### Payload and parser

- duplicate JSON keys;
- unknown required-field spelling and Unicode confusables;
- non-finite numbers and Boolean/integer confusion;
- oversized sections, excessive nesting, and control characters;
- unsupported schema, algorithm, or canonicalization version;
- payload hash, passport ID, profile hash, chain hash, or section hash drift.

### Semantic integrity

- `guard.authorized=false` under a guard-required profile;
- absent guard under a profile that requires it;
- no reservation, readback, or verified transition;
- illegal transition, state-version gap, duplicate version, reordered chain,
  or wrong final transition;
- claimed `VERIFIED` with canonical action not verified;
- stale expected action version;
- action, tenant, environment, target, parameter, intent, profile, contract, or
  descriptor mismatch;
- missing or extra reconciliation sources;
- source hash present without canonical backing;
- policy/approval/lease hash mismatch;
- self-approval, missing quorum, expired attestation, or revocation watermark
  mismatch;
- wrong effect/reservation/semantic lock;
- wrong connector, attempt, operation, request, commit token, or readback plan;
- connector response without independent readback;
- open blocking obligation hidden from the payload;
- compensation record presented as original success.

### Signing and trust

- unknown key;
- embedded-key substitution;
- wrong algorithm or algorithm confusion;
- signature tampering;
- trust-bundle rollback, expiry, wrong environment, or wrong issuer;
- retired key outside policy;
- compromised/revoked key;
- development key where managed assurance is required;
- key rotates between intent creation and signing;
- KMS returns metadata for a different key or payload hash.

### Durability and concurrency

- two workers request the same passport concurrently;
- two command IDs request the same action/version;
- one command ID is reused with different action/version;
- process kill at every Stage A and Stage B boundary;
- queue lease expiry and stale-worker completion;
- PostgreSQL leader failover;
- restored database with stale cluster generation;
- outbox duplicate delivery;
- publication succeeds but acknowledgement is lost;
- key rotation races signing;
- profile activation races action creation.

### Privacy

- raw Stripe key, authorization header, client secret, provider ID, customer
  text, email, payment identifier, filesystem path, or database DSN attempts to
  enter the payload;
- secret-like values in error messages, logs, JUnit, receipts, API, MCP, CLI,
  or console bundles;
- cross-tenant passport read and trust-bundle confusion.

## 25. Test files

Add focused suites:

- `tests/test_consequence_passport_v1_compatibility.py`;
- `tests/test_consequence_passport_contracts_v2.py`;
- `tests/test_consequence_passport_validation_v2.py`;
- `tests/test_consequence_assurance_profiles.py`;
- `tests/test_consequence_passport_snapshot.py`;
- `tests/test_consequence_passport_issuance_store.py`;
- `tests/test_consequence_passport_issuer.py`;
- `tests/test_consequence_passport_signers.py`;
- `tests/test_consequence_passport_trust_bundles.py`;
- `tests/test_consequence_passport_verifier_cli.py`;
- `tests/test_consequence_passport_api_v2.py`;
- `tests/test_consequence_passport_mcp.py`;
- `tests/test_consequence_passport_worker_recovery.py`;
- `tests/test_postgresql_consequence_passports.py`;
- `tests/test_consequence_passport_adversarial_campaign.py`;
- archived dual-layer support-refund migration/parity evidence.

Keep new test fixtures secret-free and use explicit test-only keys.

## 26. Implementation packages

### CP0 - Preserve and freeze the baseline

Deliverables:

- secret scan of current reachable source and intended remote artifact;
- off-machine preservation of `530158d` and `5419984`;
- remote/bundle hash receipt;
- this plan, anchor, and worklog committed as one focused documentation commit;
- no feature code.

Because the repository has historical objects that may exceed normal Git host
limits, preservation must be measured rather than assumed. Preferred order:

1. push a private branch/tag if the remote accepts the object graph;
2. otherwise create a Git bundle containing the required commits, hash it, and
   upload it to private off-machine object storage;
3. verify the remote object/bundle can reconstruct both commits;
4. record location, access class, size, SHA-256, and restore command without
   recording credentials.

Gate: another machine can recover both commits, and no secret scan regresses.

### CP1 - Reproduce the unsafe v1 boundary with RED tests

Deliverables:

- regression proving a semantically invalid signed v1 payload currently
  verifies;
- regression proving arbitrary mapping signing;
- regression proving hard-coded Stripe/CRM/accounting rejection of another
  action profile;
- explicit v1 compatibility classification.

Gate: tests are RED before v2 work and v1 historical behavior is documented.

### CP2 - Build v2 contracts and shared validator

Deliverables:

- strict v2 payload, envelope, profile, trust-bundle, and result contracts;
- JSON schemas and canonicalization rules;
- one shared semantic validator;
- parser hardening and stable reason codes;
- valid/invalid test-vector corpus.

Gate: no caller-created invalid payload can pass the shared validator.

### CP3 - Build durable assurance profiles and action binding

Deliverables:

- SQLite/PostgreSQL profile stores and migrations;
- governed activation/rollback path;
- exact resolver with no wildcard fallback;
- action-binding creation in the same transaction as proposal/action creation;
- support-refund profile revision 1;
- explicit no-profile/ambiguous-profile eligibility reasons.

Gate: profile drift after action creation cannot change what that action must
prove.

### CP4 - Make guard and reconciliation claims canonical

Deliverables:

- durable proposal guard decision artifact;
- typed multi-source reconciliation decision;
- durable backing for each refund source observation;
- readback transition references the reconciliation artifact;
- controlled in-memory sources remain unit-test-only.

Gate: the issuer can reconstruct guard and reconciliation claims without using
evaluation-local objects.

### CP5 - Build the consistent canonical snapshot reader

Deliverables:

- shared snapshot protocol;
- SQLite one-transaction implementation;
- PostgreSQL one-snapshot implementation;
- canonical backing validator;
- secret-free snapshot-to-payload assembler;
- expected-version and profile-binding enforcement.

Gate: a detached JSON claim cannot become an issuer input.

### CP6 - Build durable issuance with development signing

Deliverables:

- issuance intent/envelope/outbox/intervention stores;
- leased two-stage worker;
- persistent development signer and development trust bundle;
- idempotency and crash-recovery campaigns;
- issuer self-verification before publication;
- service-container and readiness wiring.

Gate: process kills at every issuance boundary produce one canonical payload,
no unsigned success claim, and a recoverable state.

### CP7 - Add managed signer and key lifecycle

Deliverables:

- provider-neutral managed signer protocol;
- one selected KMS/HSM adapter after its current signing, audit, retry, and
  public-key export contracts are independently verified;
- isolated issuer-worker credentials and policies;
- rotation, retirement, compromise revocation, and trust-bundle publication;
- key lifecycle drills and runbooks.

Gate: production mode refuses development/in-memory signing and passes rotation
and compromise campaigns.

### CP8 - Ship independent verification

Deliverables:

- verifier CLI in the main distribution for pilot use;
- separately buildable verifier package;
- schema/spec/test-vector publication;
- runtime/standalone parity suite;
- signed verifier release and SBOM.

Gate: a clean environment with no Yuvin database can verify a Passport v2 from
a pinned trust bundle and rejects every invalid vector identically to the
runtime.

### CP9 - Integrate product surfaces

Deliverables:

- API issue/status/download routes;
- read-only MCP status tool;
- CLI operator commands;
- console Passport section;
- readiness, operations, metrics, alerts, and reason-code catalog;
- role/tenant/accessibility tests.

Gate: no product surface accepts payload or key selection, cross-tenant reads
fail, and development assurance cannot be mistaken for managed assurance.

### CP10 - Migrate and re-run the refund pilot

Deliverables:

- dual-layer support refund uses the product issuer service;
- no evaluation-local passport assembly;
- real operator approval surface for pilot evidence;
- durable Stripe, CRM, and accounting observations for the exact action;
- managed or explicitly development-labeled signature according to pilot
  stage;
- independent CLI verification on a clean machine/process;
- negative duplicate-remedy, partial reconciliation, retry, key outage, and
  crash cases.

Gate: one support request produces one `VERIFIED` action and one independently
verified Passport v2; every incomplete or contradictory case produces no
passport.

### CP11 - PostgreSQL HA, security review, and release qualification

Deliverables:

- PostgreSQL multi-worker/failover/restore campaigns;
- external security review of issuer, verifier, schemas, KMS policy, parser,
  and trust distribution;
- accessibility/usability review of operator surfaces;
- named customer pilot evidence;
- performance and cost measurements;
- clean release epoch and remote preservation.

Gate: all production claims are bound to the named deployment, profile,
connector release, key policy, and test evidence.

## 27. Test and release gates

Every implementation package runs focused tests first, then adjacent gates.

Minimum final gates:

```powershell
py -3 -m pytest -q tests/test_consequence_passport_v1_compatibility.py
py -3 -m pytest -q tests/test_consequence_passport_contracts_v2.py tests/test_consequence_passport_validation_v2.py
py -3 -m pytest -q tests/test_consequence_assurance_profiles.py tests/test_consequence_passport_snapshot.py
py -3 -m pytest -q tests/test_consequence_passport_issuance_store.py tests/test_consequence_passport_issuer.py
py -3 -m pytest -q tests/test_consequence_passport_signers.py tests/test_consequence_passport_trust_bundles.py
py -3 -m pytest -q tests/test_consequence_passport_verifier_cli.py tests/test_consequence_passport_api_v2.py tests/test_consequence_passport_mcp.py
py -3 -m pytest -q tests/test_consequence_passport_worker_recovery.py tests/test_consequence_passport_adversarial_campaign.py
# Historical dual-layer parity evidence is available from the pre-extraction archive.
py -3 -m pytest -q tests/test_action_lifecycle.py tests/test_action_state_store.py tests/test_action_transition_service.py
py -3 -m pytest -q tests/test_canonical_action_flow.py tests/test_action_closure_runtime.py
py -3 -m pytest -q tests/test_yuvin_service_container.py tests/test_yuvin_app.py
py -3 -m pytest -q tests/test_yuvin_documentation_contract.py
py -3 scripts/run_yuvin_phase8_gates.py
git diff --check
```

PostgreSQL tests run against a real disposable PostgreSQL service, not a mocked
SQL adapter.

Release hard counters:

- passports issued for non-`VERIFIED` actions: `0`;
- arbitrary-payload signing entry points: `0`;
- semantically invalid signed passports accepted: `0`;
- unsigned or unknown-key passports accepted: `0`;
- profile drift accepted: `0`;
- missing required reconciliation source accepted: `0`;
- cross-tenant passport reads: `0`;
- raw credential/customer secret leaks: `0`;
- duplicate canonical payloads for one action/version/profile: `0`;
- action-state mutations performed by Passport services: `0`;
- development signatures presented as managed: `0`.

## 28. Performance and cost budgets

Passport work occurs after action verification, so it must not add latency to
the external effect or `VERIFIED` transition.

Initial budgets to measure, not hard-code as claims:

- canonical snapshot assembly p95;
- semantic validation p95;
- KMS signing p50/p95/p99 and per-sign cost;
- end-to-end time from `VERIFIED` commit to published envelope;
- payload/envelope size;
- database rows and storage per passport;
- verification latency in a clean process;
- worker throughput and backlog recovery rate;
- trust-bundle propagation time;
- rotation and revocation operational cost.

The payload should prefer hashes and compact stable identifiers. Do not remove
an audit binding merely to meet an arbitrary size target.

## 29. Rollout

### Stage 0 - disabled

- v1 remains evaluation-only;
- v2 schemas and validator may ship dark;
- no key or worker is required.

### Stage 1 - internal development

- one refund profile;
- persistent development key;
- automatic issuance in controlled environment;
- explicit development watermark;
- internal verifier CLI.

### Stage 2 - named sandbox pilot

- one tenant/environment/profile;
- qualified Stripe Test-mode plus durable CRM/accounting sandbox sources;
- real operator approval;
- managed signer preferred; development signer allowed only if the customer
  explicitly accepts the label and no external-proof claim is made;
- independent verification by a separate process/team.

### Stage 3 - external pilot

- managed signer mandatory;
- PostgreSQL durable worker topology;
- trust-bundle distribution and rotation drill;
- security review complete for the named scope;
- measured recovery and alerting.

### Stage 4 - production

- managed signer and isolated issuer mandatory;
- profile/connector/source/identity/policy deployment qualification complete;
- key compromise and disaster-recovery drills complete;
- independent verifier release and compatibility policy active;
- named customer acceptance and honest release evidence.

## 30. Migration and compatibility

- v1 artifacts remain readable as `experimental_refund_demo` only;
- v1 and v2 use distinct schema identifiers and reason codes;
- no v1 artifact is counted in v2 readiness;
- no automatic conversion from v1 to v2;
- the refund evaluation migrates only after product v2 parity tests pass;
- any re-attestation of an old action is a new v2 issuance from current
  canonical records and an eligible bound profile, never a wrapper around the
  v1 payload;
- legacy receipt JSONL/hash chains are evidence inputs only, not Passport trust
  roots;
- repository cleanup/extraction waits until v2 and the broader capability
  inventory have parity evidence in this active source repository.

## 31. File plan

Expected core additions or replacements:

```text
core/universal/agent_os/
  consequence_passport_contracts_v2.py
  consequence_passport_validation_v2.py
  consequence_assurance_profiles.py
  consequence_passport_snapshot.py
  consequence_passport_issuance.py
  consequence_passport_signing.py
  consequence_passport_trust.py
  consequence_passport_worker.py
  postgresql_consequence_passports.py
  connector_schemas/consequence_passport_v2.schema.json
  connector_schemas/consequence_passport_envelope_v2.schema.json
  connector_schemas/consequence_passport_trust_bundle_v1.schema.json
```

Expected integration changes:

```text
core/universal/agent_os/action_persistence_bundle.py
core/universal/agent_os/action_proposal_intake.py
core/universal/agent_os/postgresql_proposal_intake_store.py
core/universal/agent_os/action_lifecycle.py
core/universal/agent_os/action_readback_transitions.py
core/universal/agent_os/action_closure_runtime.py
core/universal/agent_os/product_control_plane.py
core/universal/agent_os/productization_contracts.py
yuvin/service_container.py
yuvin/app_settings.py
yuvin/cli.py
yuvin/mcp_server.py
dashboard/routes/actions_v2.py
dashboard/ui/src/screens/ActionCasesSection.tsx
docs/API_REFERENCE.md
docs/SECURITY_MODEL.md
docs/YUVIN_DEPLOYMENT.md
docs/PILOT_RUNBOOK.md
```

Keep modules focused. Do not grow the current v1 file into a second service
container or duplicate persistence graph.

## 32. Definition of done

The program is complete only when all of the following are true:

1. No product caller can submit a passport payload for signing.
2. The product issuance API accepts only tenant-scoped action identity,
   expected state version, and command identity.
3. The issuer reads one committed canonical snapshot from the same persistence
   domain as the action kernel.
4. A profile revision was immutably bound before evidence verification.
5. The shared semantic validator is byte-for-byte/parity identical between
   issuer and standalone verifier behavior.
6. Builder, issuer, and verifier reject the previously demonstrated malformed
   signed payload.
7. Refund, CMMS, IAM, energy, and payment profile fixtures can express distinct
   source requirements without changing Passport core code.
8. Tenant, environment, contract, policy, approval, evidence, reservation,
   attempt, provider receipt, readback, and obligation identities are bound.
9. Development signing is persistent, protected, and unmistakably labeled.
10. Production mode uses an isolated managed signer with measured rotation and
    compromise-revocation behavior.
11. Trust bundles are versioned, pinned, published, and independently
    consumable.
12. The verifier runs in a clean environment without the Yuvin runtime or
    database.
13. SQLite and PostgreSQL pass semantic parity; PostgreSQL passes multi-worker,
    failover, and restore campaigns.
14. Issuance survives every defined crash boundary without duplicate payloads
    or false status.
15. API, MCP-read, CLI, console, readiness, operations, and reason-code surfaces
    are tenant-safe and honest.
16. The productized refund pilot uses no evaluation-local passport builder.
17. The current commits and the final release epoch are preserved off-machine
    with verified restore evidence.
18. All hard counters are zero and no documentation overstates pilot or
    production readiness.

## 33. Recommended execution order

Execute CP0 through CP6 before adding product UI. The highest-risk work is the
trust boundary, not the screen.

The immediate next implementation task after this documentation plan is CP0:
preserve the current commits off-machine and commit the plan/anchor/worklog.
Then CP1 should add the RED semantic regressions before any v2 implementation.

Do not begin KMS integration, standalone packaging, or console work until the
shared validator, immutable profile binding, canonical snapshot reader, and
durable issuance intent exist.
