# Yuvin Canonical-Only Remediation Design

## Context and decision

The final extraction review verified that the current branch is functionally
green but does not meet the already-approved product boundary: Yuvin must be
the canonical consequence-governance runtime, not a relocation of IGM,
Agent-OS, Company-OS, or broad provider-platform architecture into `yuvin/`.

This remediation removes four verified residues while preserving the governed
action pipeline:

```text
proposal -> evidence -> policy/approval -> reservation -> connector dispatch
         -> source readback -> VERIFIED | settlement | compensation | failure
```

The original extraction branch and immutable pre-extraction archive remain the
historical evidence source. This work does not rewrite history, restore old
namespaces, add compatibility shims, or adopt existing migration state.

## Target boundary

The active product contains only:

- canonical action, evidence, policy, approval, reservation, dispatch,
  readback, receipt, Passport, operator, CLI, and persistence components;
- the GitHub `create_issue` and `close_issue` action pack;
- the Stripe `issue_refund` action pack and its authenticated webhook ingress;
- a local-secret implementation needed by current connector and Passport
  custody, using Yuvin-named configuration only.

The following are outside the product and must be physically absent from the
active source, package data, manifest closure, and current tests:

- Agent-OS/IGM organ, proposal-normalization, optional-provider,
  capability-memory, capability-reaper, operating-run, Company authority, and
  IGM environment/configuration paths;
- non-selected GitHub and Stripe action definitions, Stripe platform contracts,
  provider catalogs, and incubation/default provider registries;
- resource-specific product-control compatibility/deprecation routes; and
- root repository instructions that describe IGM as an active optional layer or
  `legacy_full` as a supported state profile.

Historical plans and archived source remain available only through
`archive/pre-yuvin-only-extraction` and explicitly marked historical evidence.

## Verified remediation decisions

### 1. Canonical evidence and secret custody

`action_evidence_admission.py` and `action_evidence_binding.py` currently use
`EvidenceCandidate` and `TypedArtifactRef` from the broad
`optional_provider_contracts.py`. Those are generic canonical evidence values,
not optional-provider behavior. They move into
`yuvin.kernel.action_evidence_contracts` (or an equivalently canonical module
already imported by both consumers); their normalized validation behavior and
serialized schema remain unchanged.

`receipt_ledger.py` uses only `safe_string` from `proposal_normalizer.py`.
That small normalizer becomes a receipt-local or neutral canonical helper; no
organ registration or proposal-runtime code survives.

`local_secret_storage.py` remains because the current connector credential and
development Passport paths call it. Its public semantics stay fail-closed, but
the only development plaintext opt-in is renamed to
`YUVIN_ALLOW_PLAINTEXT_LOCAL_SECRETS`; all `IGM_*` fallbacks are removed. The
unreferenced `security.authority_kernel` and its re-exports are deleted rather
than relabelled.

### 2. Selected connector action packs

The only declared real action keys are:

```python
frozenset({
    ("github", "create_issue"),
    ("github", "close_issue"),
    ("stripe", "issue_refund"),
})
```

The GitHub and Stripe YAML definitions, package metadata, catalog documents,
registry, inventory, action-pack tests, release checks, and package-data
assertions are reduced to those keys. The Stripe platform v3 definition and
contract module, broad default/incubation registries, and unselected actions
are deleted. Test-only fake contracts stay injectable only when a test
constructs them directly; they are not a packaged provider catalog.

The existing governed dispatch, source-readback, Stripe refund, and Stripe
webhook ingress behavior must continue to operate. A non-selected action must
be rejected as unknown/not declared, not silently remapped or retained as an
unpublished action.

### 3. Sole product-control API surface

The only retained product-control mutation surface is the candidate-bound
route pair:

```text
POST /api/v2/product-control/{record_type}/commands/{command}/descriptor
POST /api/v2/product-control/{record_type}/commands/{command}
```

The old resource-specific descriptor and mutation routes
`/api/v2/product-control/{resource_type}/{resource_id}/commands...` are
deleted, including their `410 legacy_product_control_mutation_retired`
response and tests. `surface_registry.py` replaces its broad `/api/v2/*`
canonical wildcard with explicit live product-control, action-case,
readiness, Passport, and webhook patterns so a future compatibility route
cannot self-certify merely by being under `/api/v2`.

### 4. Boundary, documentation, and evidence

`AGENTS.md` and active product documentation state that governance is the sole
profile and the sealed migration is recipient-key v2, fresh-target-only, with
no raw-v1 or retry/resume support. They do not describe IGM, Company OS, or
`legacy_full` as active behavior.

The closure manifest and boundary scanner are regenerated/extended from the
final source, not hand-waived. They must reject the deleted historical module
names, broad connector actions, platform package data, compatibility route,
and IGM configuration names. Task 11's frozen 8,088-entry deletion manifest
remains byte-for-byte unchanged; this remediation receives its own exact
deletion evidence and does not weaken the parked conservative scanner ruling.

## Non-negotiable invariants

- `VERIFIED` remains the only successful terminal action state.
- Existing failure, reservation, policy, approval, source-readback, Passport,
  Bootstrap, trusted-principal, and connector-webhook fail-closed behavior is
  not weakened.
- Sealed state migration remains v2-only, recipient-private-key authenticated,
  bounded in memory, and refuses any existing target state root. It provides
  no resume/retry behavior and no plaintext/raw-v1 fallback.
- The release record remains honest: `enterprise_release_qualified=false`.
- Only the two protected progress ledgers may be dirty after task commits.

## Acceptance evidence

Each remediation task uses TDD and a fresh review. The final branch must pass:

```powershell
py -3 scripts/check_yuvin_product_boundary.py
py -3 scripts/build_yuvin_dependency_closure.py --verify yuvin/retained_module_closure.v1.json
py -3 -m pytest -q
py -3 scripts/build_yuvin_release_source_selection.py --base-commit <parent> --candidate-commit <candidate> --out <receipt>
py -3 scripts/build_yuvin_release.py --source-mode git_archive --source-selection-manifest <receipt>
git diff --check
```

The final clean archive must contain only the selected definitions and package
data, build both wheel and sdist, fetch actual console assets, and pass the
installed-wheel smoke test. A fresh whole-branch reviewer must also verify the
Task 11 nested-loop scanner limitation remains conservative and cannot hide a
real dependency finding.
