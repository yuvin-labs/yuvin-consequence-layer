# Task 3 report — CP10 controlled support-refund migration

Status: **controlled development slice complete; not pilot-ready.**

## RED evidence

The real controlled SQLite support-refund composition reached the canonical
`VERIFIED` action state, then Passport snapshot loading failed closed with
`snapshot.transition_artifact_hash_mismatch`.  Inspection showed that the
descriptor-bound approval transition carried typed `AUTHORITY_DECISION` and
`POLICY_SNAPSHOT` references, while the canonical artifact registry held an
empty object for each.  Re-hashing those stored objects did not equal the
hashes committed in transition evidence.

This was not an evaluator, Passport reader, or verifier defect.  The approval
command registered bare references before it could atomically persist the
authority-defined payload preimages.  A snapshot must reject that mismatch.

## GREEN evidence — isolated authority repair

The authority layer now exposes only the exact hash preimages for its typed
lease and policy-decision artifacts.  During a descriptor-bound SQLite final
approval, the command path validates those preimages against the transition
references, overlays them only for evidence validation, and writes them in the
same SQLite transaction as the authority bundle and `AUTHORIZED` transition.
The registry rejects an existing reference whose stored payload no longer
rehashes to its committed content hash.

Focused verification:

- `py -3 -m pytest -q tests/test_action_authority_v2.py` — 6 passed.
- `py -3 -m pytest -q tests/test_action_command_service.py` — 8 passed.
- `py -3 -m pytest -q tests/test_consequence_passport_snapshot.py` — 15 passed.
- `py -3 -m pytest -q tests/test_action_transition_service.py tests/test_action_transition_artifact_policy.py` — 10 passed.
- `py -3 -m pytest -q tests/test_action_state_store_schema.py tests/test_action_state_store_recovery.py` — 8 passed.
- `py -3 -m py_compile` on the changed authority, artifact, command, state-store,
  and transition modules — passed.
- `git diff --check` — passed (line-ending notices only).

The regression uses a real descriptor-bound, two-voter canonical approval and
asserts that both `AUTHORITY_DECISION` and `POLICY_SNAPSHOT` rows are nonempty
and rehash exactly to their transition references.  Its existing injected
post-authority-write fault continues to prove that the authority bundle and
the associated transition roll back together.

## Earlier CP10 blocker and limits

At this earlier checkpoint, after the authority references became snapshot-safe,
the controlled full path advanced to a distinct fail-closed
`snapshot.transition_artifact_missing` for the effect-reservation artifact.
Reservation, execution, and readback artifact persistence were deliberately not
changed in that repair. Task4 subsequently supplied their durable lifecycle
materialization before the resumed CP10 work below.

No cloud deployment, Lovable deployment, customer pilot, managed assurance,
production signer, external provider execution, or PostgreSQL claim has been
made at that checkpoint. Passport v2 issuance and independent verifier success
were still blocked there until every canonical transition artifact had a
durable, hash-exact payload.

## CP10 Task 3 resumed RED evidence

At baseline `bcbf770`, the focused evaluator reproduced `6 failed, 5 passed`.
The happy path stopped at `AUTHORIZED`: Task4 had correctly made lifecycle
artifact materialization durable, while the evaluator still supplied direct
self-resolving artifact fallbacks. Moving the controlled composition onto the
same-domain durable composite resolver exposed, in sequence, honest
`evidence_required_source_missing`, closure-dimension binding, Passport
identifier, secret-free projection, governed-configuration reconciliation, and
connection-binding failures. Each failure was repaired at its owning boundary;
no lifecycle, snapshot, profile, reconciliation, tenant, role, state-version,
idempotency, or trust validator was weakened.

## GREEN evidence — controlled development migration

The evaluator now uses one mounted `create_yuvin_app` and
`YuvinServiceContainer` graph. A generated authenticated agent session submits
the proposal; a distinct authenticated operator requests a server-issued
descriptor and approves with its bound idempotency key. A wrong principal is
rejected. The exact assurance profile and trusted guard decision bind during
canonical creation, while Stripe, CRM, and accounting observations plus their
conjunctive decision persist in the same SQLite domain and gate closure.

After the exact `RESERVED -> READBACK_PENDING -> VERIFIED` requirements are
satisfied, the evaluator posts action/version/command selectors only to the
mounted Passport API. An opt-in container-owned leased worker signs the frozen
v2 payload using a persistent local development key stored outside Git in the
protected-secret backend, self-verifies against a separately generated public
development trust bundle, and records one envelope. The evaluator does not
import or call a Passport builder, signer, runtime verifier, or v1 Passport
module. A separate `py -3 -m yuvin_passport verify` process receives only the
exported envelope and pinned bundle and returns the bounded development result.

Measured focused campaigns:

- one request: one action/profile binding/effect reservation/intent/envelope,
  one external mutation, exact final `VERIFIED`, independent verification;
- duplicate request and issuance selector: the same action and intent replay,
  one mutation and envelope, post-completion worker `IDLE`;
- incomplete accounting: final `READBACK_PENDING`, one already-issued effect,
  zero issuance intents and envelopes;
- transient signer outage: `RETRY_SCHEDULED -> ENVELOPE_RECORDED`, one frozen
  payload and envelope;
- crash after signing: leased claim survives, then
  `CRASHED_AFTER_SIGNING -> ENVELOPE_RECORDED` after lease expiry, one envelope;
- payload and public-trust tampering: independent verifier exits nonzero;
- report/envelope output: bounded, development-labeled, with no raw controlled
  provider/customer identifiers, credential material, private key, or absolute
  operator path.

Verification completed so far:

- `py -3 -m pytest -q tests/test_dual_layer_support_refund.py` — `14 passed`;
- adjacent Passport/lifecycle/container selector — `137 passed`;
- mounted app/canonical-flow/authority/state selector — `67 passed`;
- documentation contract — `15 passed, 6 skipped`;
- Python compilation of the changed source and `git diff --check` — passed.

## Limits and release posture

This result is controlled internal SQLite development assurance. The local
worker is opt-in for the evaluator; it is not an operated deployment scheduler.
The development trust bundle is unpublished, and worker self-verification is
not an external trust-distribution claim. There is no cloud or Lovable
deployment, customer evidence, managed signer, KMS/HSM custody, PostgreSQL
Passport parity, external-provider qualification, independent security review,
pilot readiness, deployment readiness, or production readiness claim.

Implementation commit: `f27449f`.

## Review remediation round 1 — signer and source-binding hardening

The scoped review identified four real gaps. RED reproduced them without
weakening any lifecycle or Passport validator:

- the Passport development signer accepted the repository-wide plaintext
  compatibility backend and a pre-existing plaintext key (`3 failed` in the
  initial focused container selector);
- the mounted proposal guard used an evaluator closure value instead of the
  canonical envelope amount;
- durable reconciliation claims used synthetic status hashes rather than the
  exact hashes of the observed Stripe, CRM, and accounting payloads; and
- signer retry and crash recovery reused the same in-memory container
  (`4 failed` in the initial focused evaluator selector).

The Passport-specific signer path now requires the Windows DPAPI backend before
creating its signing directory. It accepts only the exact local-secret schema,
`windows_dpapi` backend, Passport purpose, and ciphertext fields. The protected
plaintext also carries the same purpose beside the private-key encoding, so an
outer envelope relabel cannot satisfy the inner purpose check. Plaintext,
compatibility, malformed, wrong-purpose, and unavailable-backend inputs fail
closed without creating trust material. A second container over the same state
root preserves byte-identical protected signer material and public trust.
Global legacy plaintext-secret compatibility was not changed.

The authenticated mounted proposal route now reads and strictly validates the
canonical `parameters_claim.amount_cents` as a positive non-boolean integer,
then passes that exact value to the trusted guard. A deliberately mismatched
over-limit canonical amount reaches this factory, is denied, and creates no
canonical action, reservation, connector attempt, or Passport envelope.

Each durable reconciliation source claim now stores the exact corresponding
`reconcile_refund_outcome.source_hashes` value in both bounded hash fields.
The regression reads the durable claim rows and proves exact equality for all
three sources. Changing only an accounting observation field while retaining
the same verified status changes its durable claim hash; no raw observation is
included in the report.

For transient signer failure and crash-after-signing recovery, the first worker
is discarded. A fresh normal `YuvinServiceContainer` and leased worker reopen
the same state root and action database, reuse the protected key and pinned
trust bundle, finish the frozen intent, and leave exactly one effect and one
envelope. The mounted download and the independent child-process verifier use
that reopened graph and the exported envelope/public bundle only.

Fresh verification:

- amended evaluator and container files: `36 passed`;
- comprehensive Task 3, Passport, verifier, lifecycle, transition, state,
  reservation, readback, canonical-flow, container, app, and settings selector:
  `197 passed`;
- Python compilation, evaluator-local Passport/v1 authority import scan,
  production-source secret-literal scan, and `git diff --check`: passed;
- documentation contract: `15 passed, 6 skipped`.

Implementation commit: `ab7fc6e`.

The posture remains controlled internal SQLite development assurance only.
This remediation adds no cloud/provider deployment, customer evidence,
managed signer or trust publication, PostgreSQL parity, operated scheduling,
independent security approval, pilot readiness, deployment readiness, or
production readiness claim.
