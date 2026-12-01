# Yuvin-only Extraction Release Record

Status: canonical-only remediation closed the final source, guidance, route,
connector, package-data, and release-proof boundary for the Yuvin Consequence
Governance Runtime.

This is a repository and pilot-release qualification record. It does not
promote the product to an independently certified enterprise release.

## Release identity and recovery authority

- Package-bearing product baseline commit:
  `7b3b7a72e72474091d1f425860335966f1e591fc`.
- Retained Stripe webhook verification commit and closeout source head before
  this documentation commit:
  `5254b633207f98a9b5d076bdbf1290ec5859c89e`.
- Archive branch: `archive/pre-yuvin-only-extraction`.
- Annotated archive tag: `yuvin-pre-only-extraction-v1`.
- Immutable pre-extraction source commit:
  `d4028ef5bfcd2e7b5219e6e589995a6a56cbc4d7`.

Fresh inspection proved that the archive branch and dereferenced annotated tag
both resolve to the immutable pre-extraction source commit. The active tracked
tree has none of the retired historical source roots, while the archive still
exposes their original source. Git references and history are the recovery
mechanism; removed source is not embedded in the active product.

The frozen Task 11 deletion manifest has SHA-256
`0b604188b19772be46994c055db727dd3840a6033c68b56ffbecc39dd2e90092`.
It classifies 8,088 tracked paths: 7,685 exact deletions and 403 retained
paths, including 152 retained-closure modules, 27 package-data files, and the
three protected relocation targets.

Canonical remediation did not change or extend that frozen manifest. Its exact
11-path deletion proof and two removed product-control route templates are in
`.superpowers/sdd/2026-08-20-yuvin-only-extraction/canonical-remediation-deletion-manifest.json`.
Release source selection accepts that manifest and the Task 3 route-removal
report as the only canonical-remediation audit proofs; other `.superpowers/`
content remains excluded from the product candidate.

## Retained governed product

- `yuvin/` owns the sole governance application/profile, canonical action
  kernel, selected GitHub and Stripe connector runtimes, operator API/routes,
  CLI, MCP proposal/read surfaces, and console.
- `yuvin_passport/` owns the public Consequence Passport package.
- Python package discovery is exactly `yuvin*` and `yuvin_passport*`.

The supported action path remains one governed service graph: proposal,
evidence and policy, approval and authority closure, reservation, prepared
connector dispatch, independent source readback, then settlement or
compensation. Only `VERIFIED` is successful completion. The console, API, CLI,
MCP surface, and Passport are clients or projections of this graph; none owns
an alternative action writer.

The former mixed agent, Company, dashboard, research, benchmark, evaluation,
dataset, extension, tool, validation, and compatibility system families are
absent from the active tracked product. They were not renamed into a hidden
runtime profile or compatibility namespace.

The packaged connector action set is exactly GitHub `create_issue` and
`close_issue`, plus Stripe `issue_refund`. The Stripe platform-v3 definition,
unselected actions, broad provider registries, and compatibility product-control
routes are outside the source tree, closure, wheel, and sdist. Stripe webhook
ingress remains a separate authenticated zero-business-effect capability.

## Final verification results

The following closeout commands were run from the final active source head:

```powershell
py -3 scripts/check_yuvin_product_boundary.py
py -3 scripts/build_yuvin_dependency_closure.py --verify yuvin/retained_module_closure.v1.json
py -3 -m pytest -q
py -3 -m pytest tests/test_canonical_action_flow.py tests/test_action_closure_runtime.py tests/test_action_closure_worker_runtime.py tests/test_yuvin_service_container.py tests/test_yuvin_route_inventory.py tests/test_yuvin_only_boundary.py tests/test_yuvin_state_migration.py tests/test_yuvin_github_action_pack_runtime.py tests/test_yuvin_selected_connectors.py tests/test_yuvin_stripe_refund_action_pack_runtime.py tests/test_stripe_webhook_ingress_v2.py -q
py -3 scripts/build_yuvin_release_source_selection.py --base-commit <parent> --candidate-commit <candidate> --out .pytest_tmp\canonical-remediation\source-selection.json
py -3 scripts/build_yuvin_release.py --source-mode git_archive --source-selection-manifest .pytest_tmp\canonical-remediation\source-selection.json
git diff --check
```

Results:

- product boundary: `failure_count=0`, with zero forbidden imports, paths,
  routes, artifact paths, retained-closure findings, or retained-test
  dependency findings;
- retained dependency closure: verified with exit code 0;
- complete retained Python suite: 790 passed, 9 skipped, zero failures or
  deselections in 188.45 seconds;
- corrected explicit canonical lifecycle, service, route, boundary, sealed
  migration, GitHub, selected-connector, Stripe refund/readback, and retained
  Stripe webhook matrix: 165 passed, 4 platform skips, zero failures in 34.38
  seconds;
- active-tree historical-root inspection: zero matches;
- archive branch/tag inspection: recovery source present and both references
  resolve to `d4028ef5bfcd2e7b5219e6e589995a6a56cbc4d7`;
- final diff check: exit code 0 before this record update.

Two filenames in the original Task 13 matrix were stale relative to the
approved extracted architecture. The first named a deliberately retired
direct-provider test; the second was never itself a tracked filename. Both
exact attempts failed at test discovery before running any test. Review of the
archived broader Stripe platform test then identified four intended webhook
behaviors that the refund/readback replacement did not cover. The retained
canonical webhook test now proves current Yuvin ingress persistence, replay,
and event ordering; stale, invalid, live, and event-ID/payload drift rejection; durable
HTTP 503/200 acknowledgement; and current operator route mounting. It restores
no historical platform source, test, compatibility layer, or direct-effect
path. The exact failures, deleted archived filename, and correction authority
are preserved in the Worklog.

## Clean committed Git-archive release

At the then-final committed head `ffbabdf253783a608dc8f072135be7497852b0e8`,
the initial actual invocation
`py -3 scripts/build_yuvin_release.py --source-mode git_archive --out
.pytest_tmp\task13\git-archive-release.json` correctly refused an unbound build
with `release_source_selection_missing`. The next diagnostic generated
`.pytest_tmp\task13\source-selection.json` from that already committed head;
using it at the same commit correctly refused with
`release_source_selection_base_not_parent`. These were intentional
provenance-gate diagnostics, not successful artifact-build commands and not
artifact failures.

The fresh corrected build used the validated parent-bound Task 12 source
selection receipt in a disposable detached clean worktree at package-bearing
commit `7b3b7a72e72474091d1f425860335966f1e591fc`:

- source-selection manifest:
  `sha256:e952ce7429d3cf58655223b04572cd74008c6f54e56b14952fbe9d9de04eaf51`,
  base commit `ca6dc627f72ff819b1c667da1e3dbac2fdb537fb`, valid and index-bound,
  three included verification paths, two excluded protected progress ledgers,
  zero unclassified paths, and zero missing transitive dependencies;
- release result: `built_from_git_archive=true`, `failure_count=0`, normalized
  manifest hash
  `sha256:1666aac5efa2f5bf9ccd85381dd74cf4ba643cf296fda28fc46e4513650f75d8`;
- wheel: 192 files, SHA-256
  `996d71c0b079f13757860acac31138d854f47a5d21e3dd53aa6e09a41e9c9a17`,
  all 27 closure-listed package-data paths present, both console assets
  present, and zero missing anchors, forbidden content, or historical
  namespaces;
- sdist: 197 files, SHA-256
  `5599834291defcbe30ec16b1c2047f9aa1e0a231e4dbb4d1e68155da268428a7`,
  exact safe archive root, zero layout findings, all 27 package-data paths,
  both console assets, and zero missing, forbidden, or historical findings;
- frontend: npm clean install, 44 React tests, production build, and 4
  Playwright E2E tests passed, including protected Passport access through a
  server-resolved test principal and a separate anonymous 401 assertion;
- installed wheel: pip and app smoke exited 0; the GitHub Issue starter
  rendered; two connector inventory records loaded; both console assets were
  nonempty, non-fallback 200 responses; `/console` returned 200; the sole
  profile was `governance`; retired chat returned 404; and no non-product
  import or smoke failure was found.

After adding the retained webhook proof, the exact commands printed above
created `.pytest_tmp\task13-fix1\source-selection-test.json` and then
`.pytest_tmp\task13-fix1\git-archive-release.json`. This second successful
parent-bound build validates the current committed candidate
`5254b633207f98a9b5d076bdbf1290ec5859c89e`:

- source-selection manifest:
  `sha256:ee388770f2c9434a05ea335cf9d7e4b5a82067e847d9fbe05ce06387e4777608`,
  receipt file hash
  `sha256:f3b93867d5b23b096486999edadf977723004d5659c5f9cda5846921c6359a0d`,
  base commit `e935199a49d98aaf2175bf32b05009fd39fe2b10`, resulting tree
  `10bc71fe098e12d972a1dce63c11ffdf049eb35e`, valid and index-bound,
  one included canonical test, two excluded protected progress ledgers, zero
  unclassified paths, and zero missing transitive dependencies;
- release result: `built_from_git_archive=true`, `failure_count=0`, normalized
  manifest hash
  `sha256:60ce89c060cc4a1505a05ebb9086ab382f83247cdfdf6f943e6bd2cd401a90f1`;
- wheel: 192 files, SHA-256
  `c1c1bae012d0610463dbe863b13b79233191e31cae57486631400e8da5af1d92`;
- sdist: 197 files, SHA-256
  `14be8261d57beb2bfab8c81ddfc28709cf43a7a26659656dc5b1ae6a7de4dea0`;
- both artifacts contain all 27 closure-listed package-data paths, complete
  parsed console assets, and zero missing, forbidden, historical, or archive
  layout findings; frontend 44/44 React and 4/4 E2E tests passed; installed
  wheel smoke and every release subgate reported zero failures.

## State-migration contract and limitations

- Product migration is recipient-key sealed-v2 export/import using recipient
  X25519 keys and AES-GCM sealed payloads. Export requires the recipient public
  key; import requires the matching private key.
- The rejected raw-v1 implementation is superseded and unsupported. There is
  no plaintext or raw fallback.
- Import authenticates the sealed index and payloads under strict resource
  ceilings and processes verified content in memory.
- The pilot importer is fresh-target-only. Any existing final target,
  including interrupted residue or self-consistent foreign content, returns
  `target_state_root_exists` unchanged.
- After preserving required evidence, the operator must delete and recreate
  the target as an absent path and start a new import. This record makes no
  retry, resume, reuse, or recovery-against-existing-target claim.
- A post-marker destination-identity failure may leave a complete sealed
  bundle displaced from the requested destination. The command fails and
  attests no requested-destination success; it does not publish plaintext.
- Platform-specific filesystem evidence remains bounded to the environments
  actually tested. Unsupported publication primitives fail closed before
  plaintext source copy rather than enabling a fallback.

## Known bounded risks

- The Task 11 retained-test analyzer has one parked conservative false
  positive: nested same-scope loop-target reuse can replay an outer literal
  into a nested dynamic-import check. It cannot suppress a real retained
  dependency; it can only block a future valid test change. The current real
  tree report is zero. Any future nonzero boundary report must be investigated,
  not waived.
- Passport operator operations remain authenticated. The release harness does
  not make that surface anonymous; it separately proves the anonymous request
  remains 401.
- Selected connector runtime tests and repository packaging evidence are not
  live-provider, named-customer, accessibility, legal, security, disaster
  recovery, or production-operations certification.

`enterprise_release_qualified=false`. Independent production certification
does not exist in this repository and is not inferred from the extraction.
