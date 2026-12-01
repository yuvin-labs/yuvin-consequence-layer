# Task 11 report — historical source-tree removal

Status: complete after strict-review fix round 1; pending re-review acceptance.

## Scope and recovery authority

- Plan task: `docs/superpowers/plans/2026-08-20-yuvin-only-extraction.md`, Task 11.
- Source commit reviewed: `d0de473`.
- Recovery branch: `archive/pre-yuvin-only-extraction` at `d4028ef5bfcd2e7b5219e6e589995a6a56cbc4d7`.
- Recovery tag: `yuvin-pre-only-extraction-v1`.
- Deletion authority: the user-approved Task 11 brief plus this reviewed explicit manifest; Git history is the archive. No compatibility, legacy, or archive directory is created.

## Controller ruling (verbatim)

> Make the physical-tree allowlist test evaluate TRACKED repository top-level paths, not raw `ROOT.iterdir()`. Reason: ignored `.superpowers`, `.yuvin`, artifacts, pytest caches, and user runtime state are neither product source nor authorized deletion targets; their presence must not require deletion. For tracked paths, temporarily allow `WORKLOG.md` as current operational audit record; Task11 must remove/update legacy Worklog entries, but retain current project ledger. `.superpowers` remains excluded from the tracked set because reports are ignored; do not delete active SDD artifacts. The core product allowlist remains exactly the brief's list plus `WORKLOG.md` while release/closeout is in progress. Cost if wrong: a nonproduct tracked root could be temporarily allowed only if named; mitigation: Task13 final tracked-root scan must use the same explicit set and Task12 docs inventory/release checks cover packaged paths.

## TDD RED and prerequisites

- Added `test_repository_has_only_yuvin_product_top_level_paths` first in `tests/test_yuvin_only_boundary.py`.
- RED: `py -3 -m pytest tests/test_yuvin_only_boundary.py::test_repository_has_only_yuvin_product_top_level_paths -q` -> `1 failed` because historical tracked top-level paths still existed.
- Focused absence RED: `py -3 -m pytest tests/test_yuvin_only_boundary.py::test_product_boundary_scan_rejects_every_removed_historical_root tests/test_yuvin_only_boundary.py::test_historical_agent_os_directory_is_absent tests/test_yuvin_only_composition.py::test_historical_yuvin_facades_are_not_importable -q` -> `3 failed`; the scanner omitted four historical roots, the Agent OS directory still existed, and obsolete direct adapter/unclosed kernel modules remained importable.
- Pre-deletion closure: `py -3 scripts/build_yuvin_dependency_closure.py --verify yuvin/retained_module_closure.v1.json` -> exit 0, no output.
- Pre-deletion focused baseline: `py -3 -m pytest tests/test_yuvin_only_boundary.py tests/test_yuvin_route_inventory.py tests/test_yuvin_service_container.py -q` -> `27 passed, 1 xfailed` before the new allowlist RED was introduced.

## Reviewed explicit deletion manifest

The machine-readable manifest is `task-11-deletion-manifest.json`. It is the exact-path companion to this report and is part of Task 11 proof. It classifies every tracked path, records archive-diff dispositions, protects the closure and package data, and assigns every deletion to one batch. No deletion command may add a target not present in this frozen artifact.

- SHA-256 before the first deletion: `b2a2cd702db2f39c294810fbb7aa1689c0c5dcc70f45781006cb7b9189f83061`.
- Tracked paths / manifest entries: `8,088 / 8,088`.
- Missing tracked entries / extra untracked entries / duplicate entries: `0 / 0 / 0`.
- Delete / retain: `7,688 / 400`.
- Delete intersect retained closure: `0`; protected closure paths: `152`.
- Delete intersect package data: `0`; protected package-data paths: `27`.

| Disposition and batch | Count |
|---|---:|
| delete — historical roots | 6,520 |
| delete — historical tests and scripts | 955 |
| delete — historical docs | 153 |
| delete — legacy source below retained root | 60 |
| retain — product | 232 |
| retain — canonical tests | 116 |
| retain — selected verification scripts | 7 |
| retain — current documentation | 35 |
| retain — active Task proof | 10 |

| Historical root | Reviewed disposition | Tracked paths |
|---|---|---:|
| `core/` | delete | 5,484 |
| `igm/` | delete | 17 |
| `dashboard/` | already absent | 0 |
| `benchmarks/` | delete | 80 |
| `evals/` | delete | 741 |
| `tools/` | delete | 155 |
| `validation/` | delete | 4 |
| `extensions/` | delete | 9 |
| `bench/` | delete | 2 |
| `artifacts/` | delete | 2 |
| `datasets/` | delete | 1 |
| `abduction/`, `embodiment/`, `igm_data/` | already absent | 0 |

The 60-path legacy-source batch contains 58 unclosed `yuvin/kernel` modules and the obsolete direct GitHub/Stripe adapter modules. The exact ordered paths are the `entries` whose `disposition` is `delete` and whose `batch` is `legacy_source`; the manifest, rather than a directory prefix or wildcard, is the execution authority.

### Corrected relocation-target protection

The first Batch A closure gate exposed a real manifest defect before commit: three canonical targets were outside the current AST reachability set but remained mandatory exact targets in `yuvin/retained_module_relocation_ledger.v1.json`. The first manifest had therefore classified them as legacy source. Deletion stopped immediately.

Controller ruling:

> Ruling: approve the safe manifest correction. This is a real Task11 manifest defect, not a reason to continue deletion. Preserve all current uncommitted Batch A changes and do NOT commit or delete anything else yet.
>
> 1) Restore exactly these three canonical targets from `HEAD` byte-for-byte using `git show HEAD:<path>` as read-only source plus `apply_patch` for the write (never checkout/restore): `yuvin/kernel/fluid/capability.py`, `yuvin/kernel/idle/cap_reaper.py`, `yuvin/kernel/operating_contracts.py`.
> 2) Expand protected manifest classification to include exact relocation-ledger canonical targets, not just AST closure/package data. Rebuild manifest, report old/new hash/count and prove the three are retain.
> 3) TDD-update relocation-ledger/Task11 validation: its exact four old core initializer source records are allowed to be absent only as Task11 intentional retirements; their mapped canonical targets (including the three restored files) stay mandatory. No prefix-wide waiver.
> 4) Repair physical-tree test to inspect tracked paths consistently, so ignored `__pycache__` does not invalidate deletion proof.
> 5) Run closure verify and focused route/container/relocation/boundary gates before resuming Batch A. Record the root cause and this ruling in report/progress. Cost if wrong: missing canonical module breaks retained imports; mitigation: exact three restoration, exact ledger allowlist, and closure verification.

Correction evidence:

- All three files were recreated only from `git show HEAD:<exact-path>` through `apply_patch`, then staged with `git add -- <the same three paths>`. Their working-tree Git blob IDs equal `HEAD` exactly: `c57eb1e` (`fluid/capability.py`), `e542906` (`idle/cap_reaper.py`), and `ed626f9` (`operating_contracts.py`).
- Relocation retirement RED: the new exact ledger test failed `1 failed` with missing `task11_intentional_source_retirements`.
- Relocation retirement GREEN: the exact four initializer allowlist plus mandatory three canonical targets passed `2 passed`; direct closure verification exited 0.
- Full restoration checkpoint: direct closure verification exited 0; route inventory, service container, relocation closure, all non-final tracked-boundary tests, and composition passed `57 passed, 1 deselected`. The single deselection is the intentionally RED final tracked top-level allowlist, which cannot turn green until the remaining reviewed batches are removed.
- Retained-script import checking now enumerates exactly seven tools: `build_yuvin_console_route_inventory.py`, `build_yuvin_dependency_closure.py`, `build_yuvin_document_inventory.py`, `build_yuvin_release.py`, `build_yuvin_release_source_selection.py`, `check_yuvin_product_boundary.py`, and `inventory_yuvin_product_surfaces.py`. Removed direct adapters are checked for absence rather than imported by a stale symbol-hiding test.
- Original manifest SHA-256 / delete / retain: `b2a2cd702db2f39c294810fbb7aa1689c0c5dcc70f45781006cb7b9189f83061 / 7,688 / 400`.
- Corrected manifest SHA-256 / delete / retain: `0b604188b19772be46994c055db727dd3840a6033c68b56ffbecc39dd2e90092 / 7,685 / 403`.
- Corrected legacy-source count: `57`; added protected exact relocation targets: `3`.
- Corrected manifest still covers `8,088 / 8,088` source-commit tracked paths with zero missing, extra, duplicate, or protected-target deletion intersection.

## Documentation backlink review

Before documentation deletion, a retained-document scan found 17 Markdown links whose exact targets are in the deletion manifest and one already-broken `dashboard/README.md` link. The repair set was limited to retained documents; current extraction/bootstrap/sealed-remediation plans and specifications remain intact. The post-repair pre-deletion resolver checked 62 retained Markdown files and reported `LINKS_TO_TASK11_DELETE=0` and `CURRENT_BROKEN_LINKS=0`. Inventory rows are removed only when their `path` is deleted by Task 11; Task 12 owns release-record packaging and any broader current-document rewrite.

## Explicit deletion batches and gates

Each command uses only exact `path` values selected from the frozen JSON manifest, passed after the `--` separator. PowerShell arrays are chunked only to stay below command-line limits; no wildcard, `-r`, recursive shell removal, checkout, or reset is used. Batch commit hashes and fresh gate outputs will be appended here immediately after each commit.

### Batch A — legacy source and historical product services

First invocation selected 5,561 paths from the original manifest (target-list SHA-256 `db9edba37536d8db84f4f731f2f7ac18ad74a021e0531414b2b550f9d6ecfc9`). The gate exposed the defect above; no commit occurred. After exact restoration, the corrected Batch A staged deletion count is 5,558. Resumption is pending the corrected-manifest checkpoint gates.

Corrected Batch A final gate: direct closure verification exited 0; route inventory, service container, relocation closure, non-final boundary, and composition passed `57 passed, 1 deselected in 34.55s`. The exact staged deletion count is 5,558. The only deselected test is the final tracked top-level allowlist, intentionally RED until later reviewed batches complete.

Commit: `2956ce2faff7fbce02fe63f9fc9c3292e4f492f7` (`chore: remove historical Yuvin product systems`). It contains exactly 5,558 deletions and 10 Task11 proof/ledger/test changes (5,568 changed paths total). Post-commit tracked `core/` and `igm/` counts are both zero.

### Batch B — remaining frozen-manifest paths

The accepted corrected source manifest remains frozen at SHA-256 `0b604188b19772be46994c055db727dd3840a6033c68b56ffbecc39dd2e90092`. Task 11 proof files created after that source classification are accounted for additively rather than appended to the frozen 8,088-path inventory: current tracked paths equal frozen retained paths plus remaining frozen delete paths plus the explicit Task 11 proof additions.

The 2,127 remaining frozen deletions have combined ordered-path SHA-256 `1e30c8e6d334ef25fe2396478126a1be759ea912716a5aaf61d6d1554ed378dc` and are split into three independently checked logical batches:

| Logical batch | Count | Ordered-path SHA-256 |
|---|---:|---|
| B1 — historical tests and scripts | 955 | `4a429ccbed13373437e40a253f3f788d159b77873fb7018da1e26a75123ff638` |
| B2 — research, evaluation, benchmark, and tool trees | 994 | `dc7aeaa4fd833df8e1275cc9f5a99ec7aae5dc22b91451523c60d142c9b7ffba` |
| B3 — historical docs and root metadata | 178 | `294c99a9db1d55afef4f56ee5cdc2985a1431e6e3c21358cda568211ea7eda4d` |

The pre-deletion audit found zero intersection between each logical batch and the retained closure, package data, exact relocation targets, retained tests, retained verification scripts, retained docs, or retained Markdown link targets.

#### Batch B1 — historical tests and scripts

The exact manifest-driven `git rm --` removed 155 historical scripts and 800 historical tests/fixtures, for 955 staged deletions. The ordered script subset SHA-256 is `6ef3b17591e08b09c88a0a085d367513bade14527a66114a02b2f75d91db9ad6`; the ordered test subset SHA-256 is `422c9991d7728251fbe2e98ed6df0b35428ffa8acf5b1efc5369181ddd193faa`.

TDD and retained-consumer correction evidence:

- The seven-script physical allowlist and removal of historical dashboard/IGM/core pytest hooks were RED as `2 failed`, then GREEN in the focused canonical gate.
- Full retained-test collection exposed one exact stale dependency: `tests/test_postgresql_consequence_assurance_profiles.py` imported `postgres_store` from deleted `tests/test_postgresql_action_state_store.py`. Collection was RED with `766 collected, 1 error`.
- Per controller ruling, only the canonical fixture was copied into its sole retained PostgreSQL assurance-profile consumer; the 1,685-line historical test stayed deleted and the frozen B1 count/hash did not change.
- Retained collection then passed with `770 tests collected in 0.53s`. After the bounded-DSN regression was added, the final pre-commit collection passed with `771 tests collected in 0.54s`. The cross-test import audit reported 12 retained cross-test references, zero missing targets, all 116 retained tests present, and all seven verification scripts present.
- The local default PostgreSQL endpoint was unavailable and the historical fixture default could block indefinitely. A bounded-default regression was RED as `1 failed`; adding only `?connect_timeout=2` to the test fixture default made the focused PostgreSQL assurance/profile gate pass `9 passed, 2 skipped in 4.32s`.
- Direct closure verification exited 0. The route/container/relocation/non-final-boundary/composition gate passed `59 passed, 1 deselected in 33.99s`; the sole deselection remains the final tracked top-level allowlist until B2/B3 finish.
- Final staged accounting matched all 955 expected B1 deletions with zero missing or extra paths and the same ordered SHA-256. The only staged non-deletions are three narrow retained test/config changes and these two Task 11 receipts. `git diff --cached --check` passed; 64 retained Markdown files resolved with zero links to Task 11 deletion targets and zero broken current links.

Commit: `0645bbbeefec845d711c05cbacd68f70bb8cca46` (`chore: remove historical Yuvin tests and scripts`). It contains exactly the 955 frozen B1 deletions and the five permitted non-deletion changes documented above (960 changed paths total; 106 insertions, 236,425 deletions).

#### Batch B2 — research, evaluation, benchmark, and tool trees

The exact selector is frozen-manifest entries with `disposition=delete`,
`batch=historical_roots`, and top-level component in `artifacts`, `bench`,
`benchmarks`, `datasets`, `evals`, `extensions`, `tools`, or `validation`.
All 994 targets were present before deletion; their combined ordered-path
SHA-256 is `dc7aeaa4fd833df8e1275cc9f5a99ec7aae5dc22b91451523c60d142c9b7ffba`.

| Root | Count | Ordered-path SHA-256 |
|---|---:|---|
| `artifacts/` | 2 | `d7a7fdfe942b70e81f3bc08888b2ea5a32cd17269db92bea967b6b1644f2a8ca` |
| `bench/` | 2 | `762aafcfae6a0a92bfff68de86172b6e2e4d07894b2cc135aae3df70fbcec0af` |
| `benchmarks/` | 80 | `5d8e55a63d0c6ec45e4593403f72437c74bb20cec5c5c2f7c7213190890be91e` |
| `datasets/` | 1 | `c0e5e11c3aa8ba35caeebb60e42de6feb0b5955e87c58472bf73a63596c150d9` |
| `evals/` | 741 | `ff2057e757b51d42fec079cbfcb711029cf87d8a9943b39deaacb3019fb2b09c` |
| `extensions/` | 9 | `f80e25a0564a47a06ed2787cd9e675de6b42243a5ef7bc35acd18da453fe8466` |
| `tools/` | 155 | `05815b3ab97331a8fe1e7df3624352d092d5983c003250b585a334c22ec70e21` |
| `validation/` | 4 | `5d8e82c9568cb90e6b11fc2ab270fc23e9069bea434c639f5e20b77cd16c9c37` |

The set contains 296 source files, 17 documentation/text files, and 681
generated or non-source resources. Intersections with the retained closure,
package data, exact relocation targets, all retained paths, canonical tests,
selected scripts, and retained documentation are each zero. An AST plus
literal-dynamic-import audit over retained Python found zero imports into the
eight removed roots.

Documentation ruling and reconciliation:

> Ruling: before B2 deletion, repair the two current product-doc references to
> `evals/yuvin_realops/run_scenario.py` and remove/rewrite the 22 legacy Worklog
> references as Task11's obsolete Worklog reconciliation. Do not retain or
> replace the deleted evaluation harness. The two historical report path
> mentions inside the preserved active extraction plan are intentional audit
> prose: record as `historical_plan_evidence`, exclude from
> live-link/current-operation scans, and leave them unchanged until Task12
> documentation reduction.

The two current product documents now describe the evaluation harnesses only
as retired history, without live paths or replacement instructions. All 22
exact historical Worklog target paths were rewritten as retired Task 11
artifacts. The post-repair scan checked 63 current retained docs/Worklog files:
exact B2 references `0`, Markdown links to B2 `0`, and live RealOps/A/B harness
prefix references `0`. Exactly two unique B2 targets remain only in the
preserved active extraction plan and are classified `historical_plan_evidence`:
`evals/yuvin_pilot/reports/github_devops_pilot_proof.json` and
`evals/yuvin_pilot/reports/github_devops_pilot_proof.md`.

The manifest-driven `git rm --` ran in bounded 100-path chunks and staged
exactly 994 deletions, with zero missing/extra paths, the same ordered SHA-256,
and no non-deletion file initially staged. The first boundary CLI gate stopped
with only ignored physical cache/runtime directories (`core`, `evals`, `igm`)
reported by its remaining raw `root.iterdir()` check. TDD reproduced the defect
as `1 failed`; the scanner now uses `git ls-files -z` only when its input is the
repository root and retains physical-tree checking for isolated fixture/source
trees. The regression and both adjacent synthetic rejection tests pass
`3 passed`; the real boundary CLI reports `failure_count: 0`.

Post-correction direct closure verification exited 0; the canonical
route/container/relocation/non-final-boundary/composition gate passed `60
passed, 1 deselected in 34.18s`; and the retained suite collected `772 tests in
0.55s`. The sole deselection remains the final tracked top-level allowlist until
B3 removes the reviewed documentation/root-metadata set.

Commit: `a853158200177a7a1c14839b1eeb18fb967a2362` (`chore: remove historical Yuvin research systems`). It contains exactly 994 frozen B2 deletions and the seven permitted scanner/test/document/audit changes documented above (1,001 changed paths total; 190 insertions, 463,007 deletions).

#### Batch B3 — historical documentation and root metadata

The accepted read-only checkpoint enumerated exactly 178 still-tracked frozen
manifest targets, combined ordered-path SHA-256
`294c99a9db1d55afef4f56ee5cdc2985a1431e6e3c21358cda568211ea7eda4d`.
The 153 `historical_docs` paths have ordered SHA-256
`5e87b5b984e613566545b6c6577e70307d1ff61fbf50375c9961ed9edf436ab2`;
the 25 `historical_roots` paths have ordered SHA-256
`768203c37e4cf9623da0e0721796c5a55fa2adfb6ac7ff80472e37931b7b0991`.
The historical-doc split is 20 root docs, 20 Agent2 archive assets, one
operations doc, one release doc, 75 `docs/superpowers` anchors/worklogs, 25
plans, and 11 specs. The set intersects retained closure and package data in
zero paths.

The retained Markdown review scanned 64 tracked documents and found zero
resolved links to a B3 target. It found 52 unique B3 target strings in the
legacy root Worklog and one historical audit mention in the preserved CP9 task
report. The controller ruled that the CP9 mention remains unchanged audit
prose until Task 12. Current product docs have zero B3 links or raw target
references.

Pre-deletion reconciliation was TDD-first:

- Worklog audit RED reported 52 unique target strings, 328 occurrences across
  253 legacy entries. The obsolete product-era ledger was removed while 37
  current extraction/security-remediation entries and an immutable-archive
  recovery notice were retained. GREEN reports zero B3 strings.
- The original documentation contract was RED `4 failed, 12 passed, 6
  skipped`; after narrowing the contract but before inventory regeneration it
  was RED `5 failed, 11 passed`. The inventory generator now emits the exact
  50 maintained documents: current root/product docs, canonical GitHub/Stripe
  connector docs, and six active SDD plan/spec audit documents. The regenerated
  inventory is reproducible at blob `dd66355808ad54997c9946e0b2e82d1855e895bd`.
  The final documentation contract is GREEN `16 passed`, including current
  relative links, retired historical expectations, no untracked rows, and
  active SDD evidence classified as archived.
- The release-source-selection regression was RED `1 failed` while
  `.gitattributes`, `FUTURE.md`, the old Company OS workflow, and the
  historical qualification anchor remained positive product/required paths.
  Their positive entries were removed; `.env.example` remains only an exact
  negative credential/environment sentinel. GREEN is `1 passed`; full retained
  composition/release-tool coverage is `12 passed`.

Pre-deletion gates are green: direct closure verification exited 0; the real
boundary scanner reports `failure_count: 0`; the non-final boundary suite is
`8 passed, 1 deselected`; the focused inventory/link/retirement/active-SDD
selector is `6 passed, 10 deselected`; changed Python compilation and
`git diff --check` pass. The only deselected boundary is the final tracked
top-level allowlist, which remains intentionally RED until the exact B3 targets
are deleted.

During the read-only checkpoint, invoking the inventory builder with
`--help` exposed that the historical script had no argument parser and wrote
the inventory. The unintended output was immediately restored byte-for-byte
from `HEAD` using the approved read-only `git show` source plus
`apply_patch`; both blobs were
`a162da01714d0385f1671c6d2a87563e213e0c19` and no checkpoint diff or staging
remained. The later inventory rewrite above is the separately authorized,
tested reconciliation.

After controller acceptance, the 178 paths were reselected from the frozen
manifest, revalidated at the accepted ordered hash, and passed to five bounded
explicit `git rm --` invocations containing 40, 40, 40, 40, and 18 literal
path arguments. No wildcard, recursive shell removal, checkout, restore, or
reset was used.

Final staged accounting is exact: 178/178 B3 deletions, zero missing, zero
extra, and the accepted ordered-path SHA-256; 20/20 reviewed Task 11
non-deletion document/inventory/script/test/report changes, zero missing, zero
extra; and zero frozen-manifest delete paths remain in the index. The only
unstaged path is the preserved unrelated sealed-remediation progress ledger.

Final B3 gate:

- tracked top-level allowlist: `1 passed, 8 deselected`;
- full maintained-document inventory/contract/link suite: `16 passed`;
- direct retained closure verification: exit 0;
- real product boundary scanner: `failure_count: 0`;
- canonical route/console-route/container/relocation/boundary/composition:
  `64 passed`;
- full retained collection: `767 tests collected`;
- all seven retained verification scripts and `yuvin` / `yuvin_passport`
  compilation: exit 0;
- cached and complete diff checks: exit 0.

The final tracked product top levels, excluding active ignored
`.superpowers` audit state by controller ruling, are exactly:
`.gitignore`, `AGENTS.md`, `ARCHITECTURE.md`, `CHANGELOG.md`,
`DIRECTORY_MAP.md`, `PRODUCT.md`, `README.md`, `WORKLOG.md`, `docs`,
`pyproject.toml`, `scripts`, `tests`, `yuvin`, and
`yuvin_passport`.

Commit: this commit (`chore: remove historical Yuvin documentation`).

## Final verification

Task 11 final verification is the B3 gate above. All 7,685 frozen deletions are
committed across independently checked batches A, B1, B2, and B3. The archive
branch/tag remain the recovery mechanism. Task 12 release-record and final
documentation packaging work has not started.

## Strict-review fix round 1

The first strict Task 11 review rejected the B3 result because retained tests
still imported or read deleted history, the release selector still required
the pre-extraction layout, production-claim documents named deleted paths, and
the physical-tree proof exempted all tracked `.superpowers` content. The
review also found that the required extraction release record had been ordered
after historical-document deletion. Task 11 is not accepted until this fix is
re-reviewed.

The controller authorized a narrow corrective prerequisite from Task 12 Step
4: create `docs/YUVIN_EXTRACTION_RELEASE_RECORD.md` now, then leave all broader
Task 12 packaging and documentation reduction for Task 12. No historical
source, test, evaluation harness, or compatibility shim was restored.

TDD RED evidence:

- optional-provider integration: `6 failed` on the deleted
  `tests.test_optional_provider_contracts` import;
- transition artifact policy: `1 failed, 2 passed` on a deleted `core/` read;
- connector qualification authority: `21 failed, 8 passed` on the deleted
  dynamic `core` import;
- the five new review contracts: `5 failed`, covering exact audit-proof paths,
  retained-test dependency auditing, current-layout release selection,
  production-doc deleted-path references, and the missing release record;
- after adding the audit implementation, it enumerated 20 exact missing
  dependencies: 18 review-target findings plus the two expected reads of the
  not-yet-created release record.

Corrections:

- the optional-provider test owns a minimal canonical request/policy fixture;
  transition storage-port assertions read `yuvin/kernel`, and qualification
  uses the retained canonical dimension constant;
- `scan_retained_test_dependencies` inspects every tracked retained test for
  direct test-module imports, literal dynamic imports, direct literal reads,
  and literal path lists dereferenced in loops; its adversarial fixture proves
  static, dynamic, direct-read, and missing-test-module detection;
- release selection has 18 current required paths with zero missing, exact
  current product classification, an explicit absent `.env.example` sentinel,
  and no positive `core`, dashboard, evaluation, or benchmark branch;
- the two named live plans use retained canonical or file-agnostic guidance;
  all retained phase plans are classified as audit evidence rather than
  production claims, and production-claim docs scan clean against paths
  deleted since the immutable archive commit;
- the tracked-root proof names all 13 allowed `.superpowers` audit paths
  exactly, so any future tracked proof content fails until reviewed;
- the release record names the immutable archive branch/tag/commit, retained
  namespaces, removed families, verification contract, and sealed migration
  limitations with `enterprise_release_qualified=false`.

Focused GREEN: the original three runtime files plus the retained-test audit
passed `38 passed`; the exact five review contracts passed `5 passed`.

The first complete runtime sweep then exposed 22 more removal-caused retained
test failures: three legacy query constructor expectations, two Passport
legacy-projection expectations, two deleted dashboard UI reads, nine
qualification tests whose fixture populated its state root before settings,
and six retired direct-adapter imports. The controller ruled that these are
Task 11 correctness work. They were rewritten to canonical absence/current
behavior without changing production policy; qualification now keeps its state
root absent before initial settings and uses `dataclasses.replace` for the
intentional restart release-identity mutation. Focused GREEN is `34 passed`.

The same sweep found six exact Task 12 package/artifact baseline REDs, which the
controller explicitly excluded from Task 11:

- `tests/test_yuvin_package_secret_safety.py::test_console_package_assets_do_not_contain_known_secret_patterns` — release manifest has 13 Task 12 failures;
- `tests/test_yuvin_package_secret_safety.py::test_release_inputs_exclude_user_state_and_test_artifacts` — stale VSCode receipt shape;
- `tests/test_yuvin_release_packaging.py::test_release_manifest_requires_yuvin_and_console_assets` — installed-wheel console smoke is not current;
- `tests/test_yuvin_release_packaging.py::test_release_manifest_rejects_stale_vscode_package_artifacts` — six stale VSCode failures;
- `tests/test_yuvin_release_packaging.py::test_python_distribution_is_yuvin_and_keeps_igm_import_compatibility` — stale positive IGM/core/dashboard package expectation;
- `tests/test_yuvin_release_packaging.py::test_built_artifacts_are_named_yuvin_and_include_connector_schemas` — stale deleted `core/` schema paths.

These exact nodes and reasons are carried in `task-12-brief.md`; Task 11 did not
modify `build_yuvin_release.py`, package metadata, secret-safety packaging,
VSCode, or release artifacts. Full retained runtime with only those six nodes
deselected passed `756 passed, 9 skipped, 6 deselected` in 131.85 seconds.

## Known issues and preserved out-of-scope state

- `.superpowers/sdd/2026-08-21-yuvin-sealed-state-export-remediation/progress.md` was already modified outside Task 11. It remains unstaged and untouched.
- Broad Task 12 packaging and documentation reduction is not started here;
  only its Step 4 release record was created as the controller-required Task 11
  ordering correction.

## Strict-review fix round 2: retained-test audit proof

The second strict review rejected the retained-test dependency proof because
its AST scanner had material false negatives. It recognized only a partial
historical module-root set, checked only the base of `from ... import ...`, and
resolved only direct literal dynamic imports, direct `/` path expressions, and
named literal sequences. No product behavior, historical tree, deleted test,
or compatibility path was changed or restored in this correction.

TDD RED reproduced both findings before the scanner changed:

- the literal-form adversary expected 14 findings but returned 3: the scanner
  found only `core.missing`, the incomplete base `tests` result, and
  `core/deleted.py`; it missed `validation` / `extensions`, the
  `tests.deleted_fixture` candidate, three constant dynamic imports, and all
  joinpath/assigned/inline-loop path forms;
- the frozen-manifest retired-root adversary expected 14 findings but returned
  6, proving eight physical source roots were outside module resolution.

The scanner now uses the exact frozen-manifest historical source-root set:
`abduction`, `artifacts`, `bench`, `benchmarks`, `core`, `dashboard`,
`datasets`, `embodiment`, `evals`, `extensions`, `igm`, `igm_data`, `tools`,
and `validation`. It recognizes tracked namespace/package modules, resolves a
`from package import name` submodule candidate unless the package statically
exports the name, and handles literal dynamic-import constants through builtin,
module-alias, and direct-function forms. Literal path analysis is finite and
deterministic: only unique non-shadowed assignments are eligible, path
assignment resolution has a bounded fixed point, `Path.joinpath` is supported,
and named or inline list/tuple/set loops are expanded. Function arguments and
other opaque/nonliteral bindings are deliberately not treated as failures.

GREEN and final verification:

- all adversarial contracts plus the real retained-tree zero-finding contract:
  `3 passed`; the complete boundary regression file: `12 passed`;
- direct boundary CLI: `failure_count: 0` and
  `retained_test_dependency_findings: []`;
- full retained runtime with only the six exact controller-owned Task 12
  package/artifact nodes deselected: `757 passed, 9 skipped, 6 deselected` in
  131.68 seconds;
- maintained-document contract: `19 passed`; direct retained-closure verify:
  exit 0; current-layout release-source selection: `1 passed`;
- Ruff, `yuvin` / `yuvin_passport` / scripts / tests compilation, and final
  cached/working-tree diff checks pass.

## Strict-review fix round 3: mixed literals and lexical scopes

The third strict review found two remaining P1 false negatives in the
retained-test dependency proof. The scanner discarded an entire literal
sequence when any member was opaque, and its assignment analysis flattened
all nested scopes, so a same-named parameter in an unrelated function hid a
valid module-level literal. This correction changes only the scanner,
regressions, and Task 11 evidence.

TDD RED was captured before implementation:

- tuple/list loops containing one retired literal path and one opaque call
  returned zero findings instead of the two independently resolvable literal
  violations;
- a module-level dynamic-import constant and assigned literal path returned
  zero findings instead of two when an unrelated function declared parameters
  with the same names. The local parameter uses also had to remain opaque.

Sequence evaluation now retains every independently resolvable element and
ignores only opaque members. Literal assignment/path environments are grouped
by their nearest module, function, class, or lambda scope; child scopes inherit
only names not locally bound, functions skip class-local namespaces when
resolving enclosing names, and ambiguous/local/parameter bindings block
fallback at their actual use sites. Resolution remains finite: assignments are
still unique-only and path dependencies use the existing bounded fixed point.

GREEN and final verification:

- the two exact regressions: `2 passed`; complete scanner/boundary regression:
  `14 passed`;
- direct actual audit: `failure_count: 0` and
  `retained_test_dependency_findings: []`;
- full retained runtime with only the six exact Task 12 package/artifact nodes
  deselected: `759 passed, 9 skipped, 6 deselected` in 133.04 seconds;
- maintained-document contract: `19 passed`; direct retained-closure verify:
  exit 0; current-layout release-source selection: `1 passed`;
- Ruff, retained Python compilation, and cached/working-tree diff checks pass.

No product source, historical deletion, release selector, package metadata, or
Task 12 packaging behavior changed.

## Strict-review fix round 4: bounded Python lexical resolution

The fourth strict review found four connected defects in the retained-test
dependency proof. Module literal sequences were unavailable inside functions,
comprehension targets leaked into their containing scope, function decorators
and defaults were incorrectly evaluated in the function-body scope, and
dynamic-import aliases plus repository-root names ignored local opaque
bindings. This correction remains limited to the scanner, regressions, and
Task 11 evidence.

TDD RED reproduced all four findings before implementation (`4 failed`):

- a function loop over module-level `PATHS = (literal, opaque())` returned no
  finding instead of retaining the independently provable retired literal;
- a comprehension target named `MODULE` hid an unrelated module-level literal
  used by a later `importlib.import_module(MODULE)` call;
- a function's decorator and defaults returned no findings because the
  same-named body parameters incorrectly shadowed their enclosing expressions;
- a local parameter named `importlib` and an opaque local `ROOT = object()`
  produced two false findings instead of remaining opaque.

The scanner now builds an explicit module/function/class/lambda/comprehension
scope graph and assigns each expression to its Python evaluation environment.
Function decorators, annotations, and defaults resolve in the enclosing scope,
while parameters and the body resolve in the child scope; comprehension targets
remain local and the first iterable remains enclosing-scope evaluated.
Recursive environments stop at the first local binding, recognize importlib
aliases only through an unambiguous lexical import, and resolve only unique
literal strings, paths, and named list/tuple/set sequences. Repository-root
paths are derived from the bounded `Path(__file__).resolve()` parent forms
rather than inferred from a variable's spelling. Mixed sequences keep each
provable literal and discard only opaque members; cycles and ambiguous bindings
remain unresolved.

GREEN and final verification:

- the four exact round-4 regressions: `4 passed`; complete scanner/boundary
  regression: `18 passed`;
- direct actual audit: `failure_count: 0` and
  `retained_test_dependency_findings: []`;
- full retained runtime with only the six exact Task 12 package/artifact nodes
  deselected: `763 passed, 9 skipped, 6 deselected`;
- frozen deletion manifest unchanged at SHA-256
  `0b604188b19772be46994c055db727dd3840a6033c68b56ffbecc39dd2e90092`,
  with all 14 retired roots unchanged;
- maintained-document contract: `19 passed`; direct retained-closure verify:
  exit 0; current-layout release-source selection: `1 passed`;
- Ruff, retained Python compilation, and cached/working-tree diff checks pass.

No product source, historical deletion, release selector, package metadata, or
Task 12 packaging behavior changed. The unrelated sealed-remediation progress
edit remains unstaged and untouched.

## Strict-review fix round 5: complete retained-test lexical and import proof

The fifth strict review found four final defects in the retained-test
dependency proof. `global` and `nonlocal` declarations were reduced to opaque
locals, loop substitution was applied only to filesystem reads, `del` did not
create a local lexical binding, and relative `ImportFrom` dependencies were
never resolved against their importing test package. This correction remains
limited to the scanner, four focused regressions, and Task 11 evidence.

TDD RED used this exact command before scanner code changed:

`py -3 -m pytest tests/test_yuvin_only_boundary.py::test_retained_test_dependency_audit_resolves_global_and_nonlocal_bindings tests/test_yuvin_only_boundary.py::test_retained_test_dependency_audit_replays_all_mixed_literal_loops tests/test_yuvin_only_boundary.py::test_retained_test_dependency_audit_treats_del_as_a_local_binding tests/test_yuvin_only_boundary.py::test_retained_test_dependency_audit_resolves_relative_imports -q`

It failed `4 failed in 0.50s` for the expected dependency reasons: zero of four
global/nonlocal findings were reported, only the six read-path findings were
reported instead of all twelve loop findings, two deleted local names fell
back to enclosing bindings, and zero of three missing relative dependencies
were reported.

The scanner now retains declaration direction in each bounded environment.
`global` resolves directly in the module environment; `nonlocal` searches the
nearest enclosing function/lambda binding while skipping class namespaces and
stops conservatively at an ambiguous binding. `del` records an opaque local
binding unless an explicit external declaration governs the name. Literal
loop substitution is passed to both dynamic-import and filesystem-read
resolution, while the existing scope-owner check prevents substitutions from
entering unrelated nested scopes. Package-backed relative imports derive their
absolute module from the importing retained test path and import level, then
use the same tracked-module/export checks as absolute imports; valid tracked
submodules and opaque external exports remain unreported.

The exact RED command above then passed `4 passed in 0.36s`. Final verification:

- `py -3 -m pytest tests/test_yuvin_only_boundary.py -q` -> `22 passed`;
- `py -3 scripts/check_yuvin_product_boundary.py` -> exit 0,
  `failure_count: 0`, and `retained_test_dependency_findings: []`;
- `py -3 scripts/build_yuvin_dependency_closure.py --verify yuvin/retained_module_closure.v1.json`
  -> exit 0 with no output;
- `py -3 -m pytest -q tests/test_yuvin_documentation_contract.py` ->
  `19 passed`;
- `py -3 -m pytest -q tests/test_yuvin_only_composition.py::test_release_source_selection_has_no_positive_historical_dependencies`
  -> `1 passed`;
- `py -3 -m ruff check scripts/check_yuvin_product_boundary.py tests/test_yuvin_only_boundary.py`
  -> `All checks passed!`;
- `py -3 -m py_compile scripts/check_yuvin_product_boundary.py tests/test_yuvin_only_boundary.py`
  -> exit 0 with no output;
- `git diff --check` -> exit 0 with no output;
- `py -3 -m pytest -q --deselect=tests/test_yuvin_package_secret_safety.py::test_console_package_assets_do_not_contain_known_secret_patterns --deselect=tests/test_yuvin_package_secret_safety.py::test_release_inputs_exclude_user_state_and_test_artifacts --deselect=tests/test_yuvin_release_packaging.py::test_release_manifest_requires_yuvin_and_console_assets --deselect=tests/test_yuvin_release_packaging.py::test_release_manifest_rejects_stale_vscode_package_artifacts --deselect=tests/test_yuvin_release_packaging.py::test_python_distribution_is_yuvin_and_keeps_igm_import_compatibility --deselect=tests/test_yuvin_release_packaging.py::test_built_artifacts_are_named_yuvin_and_include_connector_schemas`
  -> `767 passed, 9 skipped, 6 deselected in 174.79s`.

The frozen deletion manifest remains unchanged at SHA-256
`0b604188b19772be46994c055db727dd3840a6033c68b56ffbecc39dd2e90092`.
No product source, historical deletion, release selector, packaging metadata,
Task 12 behavior, sealed migration code, or progress ledger changed.
