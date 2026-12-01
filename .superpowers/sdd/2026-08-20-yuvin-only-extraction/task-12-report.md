# Task 12 Report: Yuvin-only package, release, and documentation

Status: complete. Current corrective product commit
`7b3b7a72e72474091d1f425860335966f1e591fc` passed the clean committed
Git-archive release gate; the original delivery and all four strict-review
rounds are recorded below.

## Scope and preserved boundaries

Task 12 reduces Python metadata, release inspection, package tests, current
operator documentation, and the maintained-document inventory to the extracted
Yuvin product. The retained Python namespaces are `yuvin/` and
`yuvin_passport/`. No `core`, IGM, dashboard, Company OS, Company Memory,
research, benchmark, evaluation, or compatibility namespace was restored.

The state migration contract is recipient-key sealed-v2 export/import. The
user-approved pilot import is fresh-target-only: every existing final target,
including interrupted residue, returns `target_state_root_exists` unchanged;
the operator must preserve required evidence, delete and recreate the target
as an absent path, then start a new import. No fallback, resume, reuse, or
retry-against-existing-target behavior is claimed.

Both pre-existing modified progress ledgers remain untouched and unstaged.
Task 11's parked nested same-scope loop-rebinding analyzer finding remains out
of scope.

## TDD RED

Before implementation, the six frozen Task 12 baseline nodes were run exactly:

```text
FFFFFF                                                                   [100%]
6 failed in 13.66s
```

The failures were the expected Task 12 reasons: 13 stale release-manifest
failures, missing VSIX forbidden-content shape, installed-wheel console smoke
at zero, stale VS Code release expectations, positive historical package
expectations, and deleted `core/` connector-schema expectations.

The reduced package/release tests were then written and observed RED against
the unchanged implementation:

```text
8 failed, 3 passed in 15.02s
```

They failed for the intended missing behavior: exact author/dependencies/
entry points/package discovery, absence of the VS Code release manifest,
historical namespace classification, the six final artifact anchors, packaged
connector/Passport content paths, and installed-wheel `/api/chat` retirement.

The new current-operation, sole-profile, sealed migration, release-record, and
documentation-hub contracts were observed RED:

```text
5 failed, 16 passed in 1.45s
```

The document-inventory sole-profile contract was separately observed RED:

```text
1 failed in 0.21s
expected {'governance'}, received {'all product profiles'}
```

## Focused GREEN

- package/release and secret-safety contracts: `11 passed in 18.56s`;
- regenerated documentation inventory and full documentation contract:
  `22 passed in 1.27s`;
- inventory: 51 maintained documents, zero unclassified; canonical documents
  are `governance`, and retained audit documents are historical evidence.

## Built artifact contents and installed-wheel smoke

The first evidence-output worktree release run completed the package and smoke
sections but remained non-green because of the frontend E2E issue recorded
below. Its artifact evidence was:

- wheel `yuvin-0.1.0-py3-none-any.whl`: 190 files, SHA-256
  `8c2492231e9370677e47f5c022e63c33551194a5ab27e146488c6f379ca7c41d`,
  zero forbidden content, zero historical namespaces, and zero missing
  required paths;
- sdist `yuvin-0.1.0.tar.gz`: 195 files, SHA-256
  `dc09cbe35dc52304cf87955c0734ddc08da75ab3856824590742136f9af607a8`,
  zero forbidden content, zero historical namespaces, and zero missing
  required paths;
- exact required anchors: `yuvin/app.py`, `yuvin/service_container.py`,
  `yuvin/kernel/action_lifecycle.py`, GitHub and Stripe
  `connector.package.v1.json`, and the packaged console `index.html`;
- inspected wheel content includes both connector definitions and docs, all
  connector/Passport JSON schemas, and `yuvin_passport/__init__.py` plus
  `yuvin_passport/__main__.py`;
- isolated pip install exit 0; app smoke exit 0; `/console` status 200;
  new-install profile `governance`; `/api/chat` status 404; zero non-product
  imports; zero smoke failures.

## Frontend E2E investigation

The full worktree release command initially reported only
`react_e2e_failed`; `npm ci`, 44 React tests, and the production build passed.
Systematic investigation produced this sequence:

1. RED: Playwright could not start because its web-server command hard-coded
   `python`, while this Windows environment exposes `py`. The config now uses
   `py -3` on Windows and `python` elsewhere.
2. RED: the server then used the repository's existing `.yuvin` root and
   correctly raised `state_migration_required`. The config now supplies a
   per-process absent state root under the OS temp directory.
3. RED: the first route sweep then hit a Playwright strict-mode ambiguity
   because heading `Operations` also matched `Consequence Passport operations`.
   The assertion now uses an exact accessible name.
4. Current RED: the app starts and two of three E2E tests pass, but
   `all console routes render honestly without browser errors` records one
   browser resource error during the 13-route sweep. Trace inspection binds it
   exactly to `GET /api/v2/consequence-passports/operations`, HTTP 401, body:

   ```json
   {
     "detail": {
       "error": "trusted_principal_required",
       "plain_reason": "Canonical action commands require a trusted principal resolved by server middleware. Caller-supplied identity headers are display metadata only.",
       "executed": false
     }
   }
   ```

   The sweep expects all 13 headings to render and `errors == []`. The
   Passport operations endpoint is intentionally authenticated: its route
   calls `trusted_principal_from_request` and requires `passport_viewer` or
   `passport_operator`; retained product-surface tests prove 200 for a trusted
   `passport_viewer`, 403 for a trusted plain viewer, and 401 is the repository
   contract when no trusted principal is resolved.

The controller ruled that Task 12 must not relax or exempt the protected
endpoint. The approved harness correction establishes a per-process local
operator token through server middleware with only the `passport_viewer` role,
passes that token through Playwright context headers for the protected route
sweep, and adds a separate anonymous request that must still return 401 with
`trusted_principal_required` and `executed=false`. Production authentication
and route behavior are unchanged.

The first harness run proved the anonymous 401 but the protected sweep still
received 401. Its trace showed that the expected header was present, but a
PID-derived token was evaluated separately by Playwright's controller and test
worker processes. The browser sent `playwright-operator-7376`, which could not
match the server process's value. The corrected harness uses one fixed,
E2E-only local token (overrideable through `YUVIN_E2E_OPERATOR_TOKEN`) for the
isolated server and browser context; it is not included in built console
assets.

With the stable E2E token, the protected route sweep passed. The new anonymous
API context initially inherited the project-level header and returned 200; the
anonymous context now explicitly clears `x-yuvin-operator-token` so its 401
assertion exercises the unauthenticated boundary rather than the trusted test
principal.

The generated Playwright output directory was verified as test output, removed
after every E2E run, excluded from release inputs, and never staged.

## Worktree gate

- `python scripts/build_yuvin_release.py --source-mode worktree` with evidence
  output: exit 0 and `failure_count: 0`;
- frontend receipt: `npm ci` exit 0; 44 React tests; production build exit 0;
  4 Playwright E2E tests, including authenticated Passport operator access and
  anonymous 401 preservation;
- package/secret/document focus: `33 passed in 16.88s`;
- product boundary: `failure_count: 0`, including zero retained-test dependency
  findings;
- retained dependency closure verification: exit 0;
- scoped Ruff: `All checks passed!`; changed Python compilation: exit 0;
- complete retained suite with no deselections:
  `776 passed, 9 skipped in 164.12s`;
- diff check: exit 0 before final evidence-record updates.

## Commit-bound clean archive gate

The scoped source-selection receipt was generated while the exact product
candidate was staged and before its commit. It reported:

- manifest hash
  `sha256:0e75e38cf230beeae0a657a3d796748df20fe247d4e6af90bdfab4b471ffedb9`;
- `release_candidate_selection_ready=true` and
  `release_candidate_index_bound=true`;
- 26 included paths and exactly 2 excluded paths (the ignored progress
  ledgers); zero unclassified paths and zero missing transitive dependencies;
- validation `valid=true` with zero failures.

Product commit `6aed5f904e82d63009b52937e986ec939c816b87` was then built with:

```text
py -3 scripts/build_yuvin_release.py --source-mode git_archive --source-selection-manifest .pytest_tmp\task12\source-selection-product.json --out .pytest_tmp\task12\archive-release.json
```

The command exited 0. The receipt records `built_from_git_archive=true`,
`failure_count=0`, source-selection `valid=true`, and the exact tested commit.
Its full gate evidence is:

- frontend: `npm ci` exit 0, 44 React tests, production build exit 0, and 4
  Playwright E2E tests;
- wheel: 190 files, SHA-256
  `6cabba8df64b24eef70fb78de995e063acee4ad46c5c6de184cb082ae6620788`,
  zero forbidden content, zero historical namespaces, zero missing anchors;
- sdist: 195 files, SHA-256
  `3463930a6c4bbe702f3bdba4673b69cbb22982c34fb0c731b960979e3b3e1b8b`,
  zero forbidden content, zero historical namespaces, zero missing anchors;
- installed-wheel smoke: pip and app exit 0, `/console` 200, sole profile
  `governance`, retired `/api/chat` 404, zero non-product imports, and zero
  failures.

The archive gate binds the runtime/package product commit. The following audit
commit changes only this report, the release record, Worklog closeout, and the
regenerated documentation inventory; the final documentation contract and
clean-diff evidence are recorded after those audit-only updates.

## Concerns and bounded claims

- The supported pilot import is fresh-target-only. Existing or interrupted
  targets require operator preservation of needed evidence followed by
  explicit deletion/recreation as an absent path.
- There is no raw-v1 fallback, retry, resume, or target-reuse claim.
- The protected Passport operations endpoint remains authenticated. Task 12
  changed only its E2E harness and proves anonymous access still returns 401.
- The Task 11 same-scope loop-rebinding analyzer finding remains parked and was
  not changed.

After the audit-only release-record and Worklog closeout edits, the inventory
was regenerated at 51 maintained documents with zero unclassified documents;
the full documentation contract passed `22 passed in 1.17s`, `git diff
--check` exited 0, and the generated Playwright `test-results` directory was
absent. Both ignored progress ledgers remained modified only in the worktree
and unstaged.

## Strict-review rejection: fix round 1

Reviewed source: `a77be940848b0804392dc287436c570121f129b8`.

The reviewer rejected Task 12 with three open findings:

1. P1 package data: the distribution omitted the closure-listed live
   `yuvin/kernel/action_packs/templates/github-issue.yaml`, which
   `ActionPackStarterV1` reads through `importlib.resources`, and
   `yuvin/connectors/connector_path_inventory.v1.json`. Built-artifact and
   clean installed behavior must prove both are present and usable rather than
   relying only on metadata.
2. P1 documentation: canonical/current `docs/action-packs/README.md`,
   `docs/runbooks/YUVIN_GITHUB_CREATE_ISSUE_SANDBOX_SETUP.md`, and
   `docs/RELEASE_EVIDENCE.md` still supplied removed source, evaluation, or
   phase operational directions. The documentation contract must inspect
   every canonical/production/current inventory row and detect removed
   directory prefixes, glob forms, and backslash paths without a three-file
   allowlist.
3. P2 console artifacts: `_archive_report()` accepted the six anchors plus an
   index while omitting the JS/CSS referenced by that index, and installed
   smoke accepted index HTML without proving functional packaged asset
   responses.

The round preserves recipient-key sealed fresh-target migration, the
authenticated Passport endpoint/E2E contract, the Task 11 scanner and
manifest, and both ignored progress ledgers.

### Round-1 TDD RED

The four selected package/artifact/installed-use nodes failed independently:

```text
4 failed in 12.62s
```

The failures proved the missing installed starter behavior, absent package
data declarations, absent built paths, and missing console-reference report.
After changing the negative fixture from a missing-key lookup to a behavioral
default, the isolated archive fixture failed as intended:

```text
1 failed in 0.18s
expected two missing JS/CSS paths, received []
```

The inventory-derived canonical-document scan failed with six findings across
the three reviewer-named documents:

```text
1 failed in 0.20s
```

Those findings included the removed forward-slash `core/` source prefix, the
removed backslash `evals\\` path, and four stale unmatched repository glob
patterns in the release-evidence guide.

### Round-1 focused GREEN

- selected package, installed-use, and negative console fixture:
  `4 passed in 16.53s`;
- inventory-derived canonical-document path/glob contract: `1 passed in
  0.12s`;
- combined package, secret-safety, and full documentation contracts after
  inventory regeneration: `35 passed in 18.34s`;
- inventory: 51 maintained documents, zero unclassified.

The package now includes the GitHub Issue starter template and connector-path
inventory. Installed-wheel smoke renders the starter, loads the inventory,
extracts every console reference from the served index, fetches each asset,
and rejects absent, empty, or SPA-fallback responses. Artifact inspection
reports and fails on every referenced console asset missing from wheel or
sdist. Canonical document validation is derived from inventory classification
and scans generalized removed roots plus unmatched repository glob patterns.

Pending for round 1: worktree release build, full retained suite, boundary,
closure, Ruff/compilation/diff checks, scoped source selection, commit-bound
clean archive rebuild, and final evidence closeout.

### Cross-task physical-tree interface ruling

The first complete retained-suite run after tracking this Task 12 report
finished `1 failed, 777 passed, 9 skipped in 166.86s`. The sole failure was
`test_repository_has_only_yuvin_product_top_level_paths`: the exact tracked
Task 12 audit report was not yet admitted by
`ALLOWED_TRACKED_SUPERPOWERS_PATHS`.

The controller approved one exact cross-task-interface update: add only
`.superpowers/sdd/2026-08-20-yuvin-only-extraction/task-12-report.md` to that
physical-tree proof allowlist. No Task 11 scanner behavior, deletion or closure
manifest, or parked same-scope loop-rebinding analyzer case may change. The
previously failing node then passed `1 passed in 0.09s`.

### Round-1 worktree and retained-suite GREEN

The full worktree release command exited 0 with `failure_count=0`:

```text
py -3 scripts/build_yuvin_release.py --source-mode worktree --out .pytest_tmp\task12-review1\worktree-release.json
```

- frontend: npm install, 44 React tests, production build, and 4 authenticated
  Passport-preserving Playwright E2E tests passed;
- wheel: 192 files, both live data files and both console references present,
  zero missing anchors/references, forbidden content, or historical
  namespaces;
- sdist: 197 files with the same zero findings;
- installed wheel: pip/app exit 0, starter `github-issue` rendered, 2 connector
  inventory records loaded, both index-referenced JS/CSS responses returned
  200 with nonempty non-fallback bodies, profile `governance`, retired chat
  404, and zero non-product imports or smoke failures.

After the exact physical-tree proof-path correction, the complete retained
suite with no deselections passed:

```text
778 passed, 9 skipped in 141.21s
```

The product-boundary scan reported `failure_count=0`; retained dependency
closure verification exited 0; scoped Ruff reported `All checks passed!`;
changed Python compilation and `git diff --check` exited 0. The generated
Playwright test-result file was inspected as test output, removed, and remained
unstaged. The two ignored progress ledgers were unchanged by this round and
remain unstaged.

### Round-1 commit-bound clean archive gate

The staged product candidate produced source-selection manifest
`sha256:501c5cdd2d8109c724acf1b7f43dd7087d7adace2a33aefe239182b0a0f873c7`:
selection-ready and index-bound, 11 included paths, exactly 3 excluded
audit/progress paths, zero unclassified paths, zero missing transitive
dependencies, and validation `valid=true` with zero failures.

Product commit `e5390089b4a78acea5d31b567485a35884e42c7f` was rebuilt with:

```text
py -3 scripts/build_yuvin_release.py --source-mode git_archive --source-selection-manifest .pytest_tmp\task12-review1\source-selection-product.json --out .pytest_tmp\task12-review1\archive-release.json
```

The command exited 0 with `built_from_git_archive=true`, source-selection
`valid=true`, and `failure_count=0`. Evidence bound to that commit:

- frontend: npm install, 44 React tests, production build, and 4 Playwright E2E
  tests passed;
- wheel: 192 files, SHA-256
  `e7b12f72ee6cd786716f8e7ff6872f4d0023998719428446b526e7789a17c96a`,
  both live data files, both console assets, and zero missing, forbidden, or
  historical findings;
- sdist: 197 files, SHA-256
  `f52c4caff7ca0edc6850b949998e50efc679c1ac1020e2cdbb52621da3911eb5`,
  with the same zero findings;
- installed wheel: pip/app exit 0, `github-issue` rendered, 2 inventory records
  loaded, both console assets returned functional 200 responses, `governance`
  selected, retired chat 404, zero non-product imports, and zero failures.

The following audit-only commit updates this report, the Worklog closeout, the
release record, and regenerated document inventory. It changes no runtime,
package, release-tool, frontend, migration, authentication, or Task 11 scanner
behavior.

After those audit-only edits, the maintained-document inventory regenerated at
51 documents with zero unclassified entries, the complete documentation
contract passed `23 passed in 1.16s`, `git diff --check` exited 0, and the
generated Playwright test-results directory was absent.

## Strict-review fix round 2

The second strict re-review identified three residual proof gaps at reviewed
source `4d512ffa9fe3a46bfd84f3c77389e100de1ee3c0`:

1. the release report proved selected live package data only in the wheel and
   did not bind either distribution to the complete final closure `package_data`
   list;
2. the canonical/current documentation scan duplicated an incomplete removed
   root set, omitting Task 11 roots `artifacts` and `bench`, and did not detect
   a root-level glob such as `core*`;
3. wheel/sdist console validation parsed the checkout's index rather than the
   `index.html` bytes embedded in the artifact being inspected.

### Round-2 TDD RED

Six artifact- and contract-level probes were added before the implementation
changed. The combined RED run produced exactly:

```text
FFFFFF                                                                   [100%]
6 failed in 13.82s
```

The built-artifact assertion found no closure-derived required-package-data
field. A crafted wheel containing the six release anchors and an embedded
index that referenced absent `app.js`/`app.css` incorrectly reported the
checkout's hashed assets instead. A second wheel whose embedded index was
altered to reference `missing.js` incorrectly passed because that reference
did not occur in the checkout. A crafted sdist missing the GitHub starter YAML
and connector inventory reported neither missing path. The documentation
probes showed the local root tuple differed from Task 11's 14-root authority
and failed to detect five precise `artifacts`, `bench`, and root-glob forms.

### Round-2 focused GREEN

The minimum correction loads the final closure's complete `package_data` list
for each wheel and sdist report, records every missing path, and emits the
artifact-specific `*_required_package_data_missing` failure. Wheel and sdist
read their own embedded console index bytes and resolve its referenced assets
only against that same artifact's content paths. The documentation contract
imports Task 11's unchanged `_TASK11_RETIRED_MODULE_ROOTS` authority and its
path expression recognizes forward slashes, backslashes, and root-level
globs. No Task 11 scanner or manifest changed.

The identical six-node run then passed:

```text
6 passed in 13.99s
```

The adjacent complete package and documentation contracts passed:

```text
37 passed in 17.86s
```

Pending for round 2: complete worktree release, retained suite and static
gates, scoped commit, and clean commit-bound Git-archive release receipt.

### Round-2 complete worktree gate

The complete worktree release command exited 0 with `failure_count=0`:

```text
py -3 scripts/build_yuvin_release.py --source-mode worktree --out .pytest_tmp\task12-review2\worktree-release.json
```

- wheel: 192 files, all 27 closure-listed package-data paths required and
  present, zero missing embedded-index references, forbidden content, or
  historical namespaces;
- sdist: 197 files with the same 27/27 package-data and zero-finding proof;
- installed wheel: starter `github-issue` rendered, both connector-inventory
  records loaded, the two embedded-index JS/CSS assets returned functional
  200 responses, profile `governance`, retired chat 404, and zero smoke
  failures or non-product imports;
- frontend: 44 React tests and 4 authenticated Passport-preserving Playwright
  E2E tests passed.

The complete retained suite ran without deselection and passed:

```text
782 passed, 9 skipped in 168.78s
```

Documentation inventory regeneration retained 51 classified documents and
the full documentation contract passed `25 passed in 1.18s`. Product-boundary
inspection reported `failure_count=0`; retained closure verification exited
0; scoped Ruff reported `All checks passed!`; changed Python compilation and
`git diff --check` exited 0.

### Round-2 scoped commit and clean archive receipt

The staged product candidate produced source-selection manifest
`sha256:4a7a3d2186b487c8e411abe8b27f3a53813c0ee4c9fff2c956aedfd3db713bad`:
selection-ready and index-bound, five included product paths, exactly three
excluded paths (this audit report and the two protected progress ledgers),
zero unclassified paths, zero missing transitive dependencies, and validation
`valid=true` with zero failures.

Product commit `ddfca8d4db63266ca4f7b435fee6f18f75d0d2dd` was rebuilt with:

```text
py -3 scripts/build_yuvin_release.py --source-mode git_archive --source-selection-manifest .pytest_tmp\task12-review2\source-selection-product.json --out .pytest_tmp\task12-review2\archive-release.json
```

The command exited 0 with `built_from_git_archive=true`, source-selection
`valid=true`, and `failure_count=0`. Commit-bound evidence:

- frontend: npm install, 44 React tests, production build, and 4 Playwright
  E2E tests passed;
- wheel: 192 files, SHA-256
  `a68071c5389066b48138865ed1c4f2be2c459c08e77b1f1c3eea11c9e56b051f`,
  all 27 closure-listed data paths present, both embedded-index assets
  present, and zero missing/forbidden/historical findings;
- sdist: 197 files, SHA-256
  `ba47fe78577f3eee30727e9c19a814e4c6be319450547d63863bef9a629695ee`,
  with the same 27/27 and zero-finding proof;
- installed wheel: pip/app exit 0, starter rendered, 2 connector records
  loaded, both console assets functional, `governance` selected, retired chat
  404, zero non-product imports, and zero failures.

The generated Playwright `test-results` artifact was verified as test output,
removed, and is absent from status and release inputs. The only remaining
uncommitted non-audit changes are the two protected progress ledgers, which
remain unstaged. Fresh-target sealed migration guidance, raw-v1 rejection,
production Passport authentication, the Task 11 scanner/manifest, the exact
single Task 12 physical-tree allowlist entry, and the parked analyzer case are
unchanged.

## Strict-review fix round 3

The third strict re-review identified three release-proof bypasses at reviewed
source `3dcfb7b2595a810901e69ee28a642b3f82bc09af`:

1. sdist member names were converted from backslashes and stripped at their
   first separator without first proving a unique safe root and unambiguous
   member layout;
2. artifact and installed-smoke console reference discovery used a
   case-sensitive attribute regex, so valid HTML whitespace/case forms could
   conceal an asset;
3. the documentation glob tokenizer permitted wildcards only below a literal
   first segment, so `cor?/**` could evade comparison with Task 11's `core`
   root.

### Round-3 TDD RED

Five focused behavior probes were added before release implementation changed:

- a wheel index with a normal CSS reference and uppercase whitespace-form
  `SRC = "/console/assets/missing.js"`;
- the corresponding installed-wheel smoke using a real built wheel whose
  embedded index alone was altered;
- a structurally valid crafted sdist that remains subject to package-data
  validation;
- seven malformed sdist cases covering absolute, traversal, backslash,
  ambiguous empty segment, duplicate-normalized member, multiple roots, and
  renamed root;
- first-segment documentation globs matched against exact Task 11 roots.

The combined RED result was:

```text
FFFFF                                                                    [100%]
5 failed in 16.22s
```

The failures showed the missing JS was absent from both artifact and installed
smoke findings, no sdist layout verdict existed and all seven malformed cases
lacked `sdist_archive_layout_invalid`, and four wildcard-first probes returned
no retired-root match.

### Round-3 focused GREEN

Sdist validation now examines every raw tar member before root stripping or
content reads. It requires the filename-derived exact `yuvin-{version}` root,
forward-slash relative names without empty/dot/traversal components, unique
normalized member names, and only regular files/directories. Invalid layout
produces coded findings, clears normalized content inputs, and adds
`sdist_archive_layout_invalid`, so malformed members cannot satisfy required
package data or embedded-index closure.

Artifact inspection and installed smoke now use the standard-library HTML
parser with the same `src`/`href` interpretation. The documentation glob
tokenizer accepts wildcard syntax in its first segment and compares that
segment through `fnmatch` with every member of Task 11's unchanged 14-root
authority.

The identical focused run then passed:

```text
5 passed in 15.81s
```

Pending for round 3: adjacent contracts, worktree release, full retained and
static gates, scoped commit, and clean commit-bound Git-archive receipt.

### Round-3 complete worktree gate

The adjacent package/documentation contracts passed `40 passed in 33.08s`.
The full worktree release command exited 0 with `failure_count=0`:

```text
py -3 scripts/build_yuvin_release.py --source-mode worktree --out .pytest_tmp\task12-review3\worktree-release.json
```

- sdist: exact root `yuvin-0.1.0`, `archive_layout_valid=true`, zero layout
  findings, 197 files, 27/27 closure package-data paths, and zero missing
  embedded-index references;
- wheel: 192 files, 27/27 package data and zero missing embedded-index
  references;
- installed wheel: starter rendered, 2 connector records loaded, both parsed
  console assets functional, governance profile selected, retired chat 404,
  and zero smoke/non-product findings;
- frontend: 44 React tests and 4 authenticated Passport-preserving Playwright
  E2E tests passed.

The complete retained suite ran with no deselections and passed:

```text
785 passed, 9 skipped in 174.62s
```

The regenerated 51-document inventory and full documentation contract passed
`26 passed in 1.10s`. Product boundary reported `failure_count=0`; retained
closure verification exited 0; scoped Ruff reported `All checks passed!`;
changed Python compilation and `git diff --check` exited 0.

### Round-3 scoped commit and clean archive receipt

The staged product candidate produced source-selection manifest
`sha256:c45d6612b06c28b7124158ffcee44e245ff8a8579447b85036c8cb8e6473d686`:
selection-ready and index-bound, five included product paths, exactly three
excluded paths (this audit report and the two protected progress ledgers),
zero unclassified paths, zero missing transitive dependencies, and validation
`valid=true` with zero failures.

Product commit `d271a773b24e7bf7aa10b5b860897e46f6bef074` was rebuilt with:

```text
py -3 scripts/build_yuvin_release.py --source-mode git_archive --source-selection-manifest .pytest_tmp\task12-review3\source-selection-product.json --out .pytest_tmp\task12-review3\archive-release.json
```

The command exited 0 with `built_from_git_archive=true`, source-selection
`valid=true`, and `failure_count=0`. Commit-bound evidence:

- sdist: 197 files, SHA-256
  `620c7b6945028a7a715edf0a64297404003c747d393ba26ca16b47dfe8c3f92d`,
  exact safe root `yuvin-0.1.0`, zero layout findings, all 27 package-data
  paths and both parsed console assets present;
- wheel: 192 files, SHA-256
  `588bbef96f7984c36bf1c5d8c3d5d89efee4a497f47ed92944bd7a2437429932`,
  with the same 27/27 data and zero console/forbidden/historical findings;
- installed wheel: pip/app exit 0, starter and inventory usable, both console
  assets functional, `governance` selected, retired chat 404, and zero
  failures/non-product imports;
- frontend: npm install, 44 React tests, production build, and 4 Playwright
  E2E tests passed.

The generated Playwright test-results artifact is absent from status and
release inputs. Only the two protected progress ledgers remain modified and
unstaged. No runtime/package surface, migration, authentication, Task 11
scanner/manifest/allowlist, or parked analyzer behavior changed.

## Strict-review fix round 4

The fourth strict re-review identified two residual parser gaps at reviewed
source `ca6dc627f72ff819b1c667da1e3dbac2fdb537fb`:

1. raw sdist member validation did not reject a regular file whose normalized
   path was the ancestor of another member, so a file/directory hierarchy
   conflict could reach certification despite every individual name being
   safe;
2. the documentation glob tokenizer omitted `!`, so valid Python `fnmatch`
   negated character classes such as `[!x]ore/**` never reached comparison
   with the Task 11 retired-root authority, and the prior regression sampled
   only part of that authority.

### Round-4 TDD RED and focused GREEN

Two behavior probes were added before implementation changed. The sdist probe
created the same regular-file-ancestor conflict in both tar member orders. The
documentation probe used explicit negated-class patterns for every one of the
unchanged 14 Task 11 roots, including `[!x]ore/**`. The combined RED run was:

```text
2 failed in 0.22s
```

Sdist validation now records every normalized regular-file member and rejects
it if any other valid normalized member is its descendant, independent of tar
order, with `sdist_regular_file_has_descendants`. The documentation tokenizer
admits `!` inside repository glob expressions and retains standard-library
`fnmatch` as the only matching semantics. The identical probes then passed:

```text
2 passed in 0.11s
```

The complete adjacent package and documentation contracts passed:

```text
41 passed in 32.12s
```

### Round-4 retained and worktree gates

The complete retained suite ran without deselection and passed:

```text
786 passed, 9 skipped in 151.99s
```

The worktree release command exited 0 with `failure_count=0`. Its conforming
sdist had the exact `yuvin-0.1.0` root, `archive_layout_valid=true`, zero
layout findings, 197 files, all 27 closure package-data paths, and both parsed
console assets. The wheel had 192 files with the same 27/27 and zero console,
forbidden, or historical findings. Installed smoke and the frontend gate
passed with 44 React tests and 4 Passport-preserving E2E tests.

The product boundary reported zero findings; retained closure verification,
scoped Ruff, changed Python compilation, and `git diff --check` exited 0.

### Round-4 scoped commit and clean archive receipt

The staged candidate produced source-selection manifest
`sha256:e952ce7429d3cf58655223b04572cd74008c6f54e56b14952fbe9d9de04eaf51`:
selection-ready and index-bound, three included paths, exactly two excluded
protected progress ledgers, zero unclassified paths, zero missing transitive
dependencies, and validation `valid=true` with zero failures.

Product commit `7b3b7a72e72474091d1f425860335966f1e591fc` was rebuilt with:

```text
py -3 scripts/build_yuvin_release.py --source-mode git_archive --source-selection-manifest .pytest_tmp\task12-review4\source-selection-product.json --out .pytest_tmp\task12-review4\archive-release.json
```

The command exited 0 with `built_from_git_archive=true`, source-selection
`valid=true`, and `failure_count=0`. Commit-bound evidence:

- sdist: 197 files, SHA-256
  `676c436d6feebca05c76cfacbee3c33baebe758196ca36887caff96d5fe79818`,
  exact safe root `yuvin-0.1.0`, zero layout findings, all 27 package-data
  paths and both parsed console assets present;
- wheel: 192 files, SHA-256
  `368b6ad256df896adfebc0ce6ad2f5e84c0f1cc20ddd307db5b76153cab23cd2`,
  with the same 27/27 data and zero console/forbidden/historical findings;
- installed wheel: pip/app exit 0, starter and inventory usable, both console
  assets functional, `governance` selected, retired chat 404, and zero
  failures/non-product imports;
- frontend: npm install, 44 React tests, production build, and 4 Playwright
  E2E tests passed.

The generated Playwright test-results artifact was removed after the release
runs and is absent from release inputs. Only the two protected progress
ledgers remain modified and unstaged. Shared archive/installed HTML parsing,
sealed fresh-target migration, raw-v1 rejection, production Passport
authentication, the Task 11 scanner/manifest/allowlist, and the parked
same-scope analyzer behavior are unchanged.
