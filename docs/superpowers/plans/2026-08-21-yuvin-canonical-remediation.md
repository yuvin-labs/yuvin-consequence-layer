# Yuvin Canonical-Only Remediation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Remove verified non-Yuvin architecture residues while preserving the
canonical governed action pipeline and release proof.

**Architecture:** Replace the few generic values currently trapped inside
optional-provider modules with neutral canonical evidence/receipt helpers,
then delete the unreachable Agent-OS/IGM/Company modules. Reduce connector
definitions and their registry to the three product action keys, delete the
compatibility route instead of returning a retirement response, and let a
stricter boundary/closure/release proof describe the resulting tree.

**Tech Stack:** Python 3.11+, FastAPI, Pydantic, SQLite/PostgreSQL adapters,
PyYAML, pytest, React/Vite/Playwright, setuptools.

**Spec:** `docs/superpowers/specs/2026-08-21-yuvin-canonical-remediation-design.md`

## Global Constraints

- Preserve canonical action state, policy, reservation, prepared-dispatch,
  source-readback, Passport, Bootstrap, and trusted-principal contracts.
- Do not restore any `core`, `igm`, `dashboard`, Company OS, or Agent Factory
  compatibility namespace, route, package data, or test fixture.
- Migrate generic evidence types before deleting optional-provider modules; do
  not replace them with an optional-provider shim.
- The real connector action set is exactly GitHub create/close issue and
  Stripe issue refund. Test fakes are constructed by tests only.
- State migration is sealed v2 only, requires a recipient private key and an
  absent target root, and has no raw-v1, plaintext, retry, or resume fallback.
- Keep Task 11 manifest SHA-256
  `0b604188b19772be46994c055db727dd3840a6033c68b56ffbecc39dd2e90092`
  unchanged. Do not suppress a nonzero dependency report.
- Use `py -3` on Windows; do not record a nonexistent `python` launcher as
  executed evidence.
- Never stage either `.superpowers/sdd/*/progress.md` ledger.

---

### Task 1: Remove optional/IGM kernel and Company authority residue

**Files:**
- Create or modify: `yuvin/kernel/action_evidence_contracts.py`,
  `yuvin/kernel/receipt_ledger.py`, `yuvin/kernel/security/__init__.py`,
  `yuvin/kernel/security/local_secret_storage.py`,
  `yuvin/kernel/connector_connections.py`, `yuvin/service_container.py`,
  `yuvin/kernel/product_readiness.py`.
- Delete: `yuvin/kernel/organ_registry.py`,
  `yuvin/kernel/proposal_normalizer.py`,
  `yuvin/kernel/optional_provider_contracts.py`,
  `yuvin/kernel/operating_contracts.py`, `yuvin/kernel/fluid/`,
  `yuvin/kernel/idle/`, `yuvin/kernel/security/authority_kernel.py`, and only
  tests coupled solely to those deleted modules.
- Modify tests: `tests/test_action_scoped_evidence.py`, evidence admission and
  binding tests, `tests/test_yuvin_service_container.py`,
  `tests/test_yuvin_only_boundary.py`, and new focused absence tests.

**Interfaces:**
- `EvidenceCandidate` and `TypedArtifactRef` retain their validated fields and
  `.to_dict()` behavior from a canonical evidence module.
- `protect_secret`, `unprotect_secret`, and `local_secret_backend` retain
  current custody semantics; plaintext development opt-in is
  `YUVIN_ALLOW_PLAINTEXT_LOCAL_SECRETS` only.
- No active module imports the deleted paths or reads an `IGM_*` environment
  variable.

- [ ] **Step 1: Write failing retained-boundary tests.**

  Add tests that import the canonical evidence types through
  `action_evidence_contracts`, assert current admission/binding decisions are
  unchanged, and fail if `importlib.import_module` can import any deleted
  module. Add a source/config scan assertion that production `yuvin/` has no
  `IGM_`, `Agent OS`, `Company OS`, `optional_provider`, `organ_registry`,
  `proposal_normalizer`, `operating_contracts`, `fluid.capability`, or
  `cap_reaper` product dependency. Add a local-secret test that accepts the
  Yuvin-named development opt-in and rejects reliance on the old IGM name.

- [ ] **Step 2: Run RED checks.**

  Run the new focused tests and the existing service-container/evidence tests.
  Expected: failures identify current optional-provider imports, legacy
  modules, and old configuration spelling without changing runtime behavior.

- [ ] **Step 3: Extract only generic helpers and delete residue.**

  Move the exact evidence value types used by admission/binding into the
  canonical evidence contract module; move or inline only the receipt-safe
  string helper needed by `receipt_ledger`. Rewrite their callers, rename the
  local-secret opt-in, remove IGM fallbacks, remove obsolete security exports,
  then delete the listed files/directories with `git rm`. Update closure
  builder inventories rather than maintaining aliases.

- [ ] **Step 4: Run GREEN and adjacent safety checks.**

  Run action-evidence, action-lifecycle, service-container, Bootstrap,
  Passport, boundary, and closure tests. Verify `yuvin.app` imports without
  loading deleted authority/optional-provider modules and verify sealed
  migration tests still reject raw-v1 and existing targets.

- [ ] **Step 5: Commit the self-contained kernel reduction.**

  Stage only Task 1 source/tests/closure evidence and commit as
  `refactor: remove noncanonical kernel residue`.

### Task 2: Restrict packaged connectors to three governed actions

**Files:**
- Modify: `yuvin/kernel/connector_contract_registry.py`,
  `yuvin/kernel/connector/` catalog consumers, selected GitHub/Stripe package
  metadata, definitions, catalog/operations/qualification docs, package-data
  declarations, connector inventory, release/source-selection scripts, and
  connector tests.
- Delete: `yuvin/connectors/stripe/definitions/stripe_platform.connector.v3.yaml`,
  `yuvin/connectors/stripe/platform_contracts_v3.py`,
  `yuvin/connectors/stripe/external_matrix_capture.py`, and any definition or
  documentation artifact that only describes unselected actions.
- Test: `tests/test_yuvin_selected_connectors.py`,
  `tests/test_yuvin_github_action_pack_runtime.py`,
  `tests/test_yuvin_stripe_refund_action_pack_runtime.py`,
  `tests/test_stripe_webhook_ingress_v2.py`, package/release tests.

**Interfaces:**
- `production_connector_contract_registry().snapshots()` yields exactly three
  real action snapshots: GitHub create/close issue and Stripe issue refund.
- A request for every former unselected key raises `connector.unknown` or
  `connector.action_not_declared`; no incubation/default broad registry exists.
- Current GitHub dispatch/readback, Stripe refund/readback, and webhook ingress
  contracts remain callable.

- [ ] **Step 1: Write failing action-set and package-data tests.**

  Assert the declared real set equals the exact three-key frozenset, assert
  former GitHub merge and Stripe platform actions are absent/rejected, assert
  the v3 platform definition/module cannot import or ship, and assert both
  wheel and sdist include only selected connector definitions and docs.

- [ ] **Step 2: Run RED checks.**

  Run selected connector, definition, action-pack, release-manifest, and
  package-data tests. Expected: broad 63-action catalogs and v3 package data
  cause failures.

- [ ] **Step 3: Reduce definitions and registry.**

  Trim GitHub YAML to issue creation/closure and Stripe YAML to refund; remove
  platform v3 source/data; make the registry compile those two definitions and
  expose only three action snapshots. Remove broad default/incubation entry
  points and update tests to inject fakes explicitly. Keep the existing
  webhook ingress source because it is a selected Stripe product capability.

- [ ] **Step 4: Run GREEN and archive package proof.**

  Run all connector/webhook/action-pack tests and build a temporary wheel and
  sdist. Inspect their embedded definitions, action counts, console assets,
  package data, and installed-wheel smoke. Confirm a non-selected action is
  not available from source or artifact.

- [ ] **Step 5: Commit the selected action-pack reduction.**

  Stage only Task 2 files and commit as
  `refactor: retain selected connector action packs`.

### Task 3: Delete compatibility product-control routes and tighten surface inventory

**Files:**
- Modify: `yuvin/operator/routes/productization_v2.py`,
  `yuvin/surface_registry.py`, active API/operator/console docs and route
  tests.
- Delete: tests that require the old resource-specific `410` compatibility
  behavior; do not add a redirect, alias, or deprecation response.
- Test: `tests/test_yuvin_product_control_api_v2.py`,
  `tests/test_yuvin_product_control_command_envelopes.py`,
  `tests/test_yuvin_surface_registry.py`, `tests/test_yuvin_route_inventory.py`.

**Interfaces:**
- Only the candidate-bound descriptor and command paths remain for
  product-control mutation.
- Route inventory matches explicit patterns; `/api/v2/*` is not a canonical
  wildcard.

- [ ] **Step 1: Write failing route absence tests.**

  Assert GET/POST against the old
  `/api/v2/product-control/{resource_type}/{resource_id}/commands...` paths
  are not mounted (404), the `legacy_product_control_mutation_retired` string
  is absent from source and OpenAPI, and the current candidate-bound descriptor
  and command paths still return their authenticated contract responses.

- [ ] **Step 2: Run RED checks.**

  Run the new route/surface tests; expected failures prove the old route and
  wildcard descriptor currently remain.

- [ ] **Step 3: Delete compatibility handlers and enumerate surface paths.**

  Delete the resource-specific GET/POST handlers and their helpers used solely
  by them. Replace the broad surface wildcard with explicit patterns matching
  the live product-control descriptor, command/status, action-case, readiness,
  Passport, and webhook routes. Remove compatibility-only documentation/tests.

- [ ] **Step 4: Run GREEN and authorization regression tests.**

  Run route inventory, product-control, trusted-principal/Passport,
  operator-boundary, API, and console tests. Verify anonymous protected calls
  still return the intentional authorization result and no route changes
  create another writer.

- [ ] **Step 5: Commit the surface reduction.**

  Stage only Task 3 files and commit as
  `refactor: remove product control compatibility route`.

### Task 4: Rebuild final boundary, documentation, and release proof

**Files:**
- Modify: `AGENTS.md`, active product docs, `WORKLOG.md`,
  `docs/YUVIN_EXTRACTION_RELEASE_RECORD.md`,
  `scripts/check_yuvin_product_boundary.py`,
  `scripts/build_yuvin_dependency_closure.py`,
  `scripts/build_yuvin_release_source_selection.py`,
  `scripts/build_yuvin_release.py`,
  `yuvin/retained_module_closure.v1.json`, package/release/boundary tests.
- Create: an exact remediation deletion/report artifact under the existing
  `.superpowers/sdd/2026-08-20-yuvin-only-extraction/` evidence directory only
  if it is explicitly accepted by the exact proof allowlist.
- Test: documentation, boundary, closure, release, archive, and full-suite
  contracts.

**Interfaces:**
- `AGENTS.md` directs agents to the sole governance profile and sealed v2,
  fresh-target migration; it never advertises active IGM/legacy behavior.
- Boundary checker returns zero only when no forbidden historical module,
  action, route, package-data path, or environment spelling survives.
- Frozen Task 11 manifest hash is unchanged; new removals are proven by this
  remediation’s exact evidence, not an allowlist expansion.

- [ ] **Step 1: Write failing final-boundary/documentation tests.**

  Add exact tests for the deleted module paths, `IGM_` configuration spelling,
  unselected connector actions/v3 package data, old route, `legacy_full`, and
  IGM optional-intelligence guidance. Test the Task 11 manifest byte hash and
  the known nested-loop scanner probe separately so the conservative limitation
  cannot be hidden by a broad waiver.

- [ ] **Step 2: Run RED checks.**

  Run documentation/boundary/closure/package release tests. Expected failures
  identify every still-unremoved residue before any assertion is relaxed.

- [ ] **Step 3: Update source-derived proof and active guidance.**

  Regenerate the closure manifest from the final tree; add exact boundary
  forbidden-root/action/data checks; update AGENTS and active release record
  to state the selected action set and sealed migration limitations. Preserve
  historical evidence wording only when it clearly identifies the archive and
  never describes it as active product behavior.

- [ ] **Step 4: Run full release verification.**

  Run:

  ```powershell
  py -3 scripts/check_yuvin_product_boundary.py
  py -3 scripts/build_yuvin_dependency_closure.py --verify yuvin/retained_module_closure.v1.json
  py -3 -m pytest -q
  py -3 scripts/build_yuvin_release_source_selection.py --base-commit <parent> --candidate-commit <candidate> --out .pytest_tmp\canonical-remediation\source-selection.json
  py -3 scripts/build_yuvin_release.py --source-mode git_archive --source-selection-manifest .pytest_tmp\canonical-remediation\source-selection.json
  git diff --check
  ```

  Verify source-selection parent binding, wheel and sdist content, selected
  definitions only, actual console assets, and installed-wheel smoke.

- [ ] **Step 5: Commit final proof and closeout.**

  Stage Task 4 source-derived evidence/docs/tests only and commit as
  `docs: record canonical-only remediation verification`.

## Plan self-review

- Spec coverage: Task 1 covers IGM/Company/authority residue; Task 2 covers
  the broad connector platform; Task 3 covers compatibility routing; Task 4
  covers guidance, closure, package proof, and the frozen-manifest rule.
- No placeholder scan: each task identifies exact files, observable interfaces,
  RED/GREEN commands, deletion constraints, and a commit boundary.
- Dependency order: Task 1 removes imports before closure regeneration; Task 2
  removes catalog/package data before archive proof; Task 3 removes routes
  before explicit registry proof; Task 4 derives the final manifest/release
  only after all three product reductions.
