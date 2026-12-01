# Task 3 report — sealed state export acceptance

## Scope and result

Task 3 adds a final public-product-boundary regression. It proves that a
completed sealed-v2 bundle contains neither source plaintext nor the source
relative path in any published file bytes or published relative name, direct raw-v1 import fails with the exact
`sealed_state_export_required` error and creates no target, and both state CLI
commands still require their exact recipient key-file arguments.

The planned literal source assertion was first run RED:

```text
py -3 -m pytest tests/test_yuvin_state_migration.py -q -k no_raw_state_export_or_post_publish_plaintext_materializer
1 failed, 92 deselected
```

It failed only because `_OwnedStage._materialize_sealed_file` remains a safe
canonical **target** staging operation. It is reached by target publication,
not sealed export publication. Removing it would not prove the export boundary
and would weaken the retained canonical target path. The final test therefore
uses the real export/import and CLI boundaries rather than asserting on that
internal helper name.

Final focused GREEN:

```text
py -3 -m pytest tests/test_yuvin_state_migration.py -q -k sealed_state_product_boundary_requires_keys_rejects_raw_v1_and_hides_plaintext
1 passed, 92 deselected
```

The test fails if raw-v1 compatibility becomes reachable, either recipient CLI
argument is made optional or renamed, a raw import creates a target, or export
writes the known source secret or source path anywhere in the completed bundle.

## Strict review fix — whole-bundle path leakage

The original proof aggregated every published file only for the source secret
and inspected `private-state.txt` only in `manifest.json`. That could miss a
path leak in `complete.json`, payload bytes, payload filenames, or another
published artifact. The final test now aggregates every published file's bytes
and every published relative name, then rejects both the source secret and
`private-state.txt` throughout those complete-bundle surfaces.

Test-first RED used a test-local post-marker mutation that wrote
`private-state.txt` into `complete.json` after the real exporter completed:

```text
py -3 -m pytest tests/test_yuvin_state_migration.py -q -k sealed_state_product_boundary_requires_keys_rejects_raw_v1_and_hides_plaintext
1 failed, 92 deselected
assert b"private-state.txt" not in published_bytes
```

Removing only that test-local simulated leak restores the real exporter
behavior; the focused proof is GREEN again. No production code, fallback, or
publication behavior changed.

## Closure reconciliation

The first frozen-closure verification on accepted base `cc33e885d3f3653ee5530f2086500674d279e155` failed with:

```text
canonical_manifest_external_dependencies_mismatch
```

The actual AST additions came from the already accepted sealed-v2 production
code, not from this test: `cryptography.hazmat.primitives.ciphers`,
`cryptography.hazmat.primitives.ciphers.aead`, `io`, `nacl.bindings`, and
`nacl.public`. The frozen closure was regenerated solely with
`scripts/build_yuvin_dependency_closure.py`; no product source imports were
changed in Task 3. The subsequent closure verification has no findings.

## Fresh verification

Native Windows / Python 3.12:

```text
py -3 -m pytest tests/test_yuvin_state_migration.py tests/test_yuvin_profile_selection.py tests/test_yuvin_profile_cli.py tests/test_yuvin_only_boundary.py -q
121 passed, 5 skipped, 1 xfailed

py -3 scripts/build_yuvin_dependency_closure.py --verify yuvin/retained_module_closure.v1.json
exit 0; no findings

py -3 -m py_compile yuvin/state_migration.py yuvin/cli.py yuvin/installation_store.py
exit 0

py -3 -m ruff check yuvin/state_migration.py yuvin/cli.py tests/test_yuvin_state_migration.py tests/test_yuvin_profile_selection.py tests/test_yuvin_profile_cli.py
All checks passed!
```

`py -3 scripts/check_yuvin_product_boundary.py` still exits nonzero with its
unrelated retained-extraction baseline: `failure_count: 6` for the forbidden
repository paths `benchmarks`, `core`, `evals`, `extensions`, `igm`, and
`tools`. Its `retained_closure_findings` is now empty. This task neither
changes those paths nor relaxes the product boundary.

`py -3 -m pytest tests/test_yuvin_documentation_contract.py -q` remains the
separate stale-document-inventory baseline: `3 failed, 13 passed, 6 skipped`.
The inventory omits four tracked 20/21 August remediation documents and still
references thirteen removed legacy documents. It is not repaired here.

Final `git diff --check` exits `0` (with only expected CRLF conversion warnings).

## Platform acceptance

- Windows: the fresh required sealed migration/profile/CLI/product boundary
  suite above passes; the five skips are existing platform-specific probes and
  the xfail is the unrelated planned Task 11 package-root deletion boundary.
- WSL: a fresh availability check reports Ubuntu-22.04 / Python 3.10.12;
  `/usr/bin/python3` and `/usr/bin/python3.12` both report `No module named
  pytest`. No WSL pytest gate was claimed or substituted.
- WSL ext4: the previously accepted Task 2 evidence remains `4/4` selected
  sealed export/import, directory-fsync, completion-marker and no-named-unlink
  probes. This task makes no new ext4 claim.
- WSL DrvFs: the previously observed native happy export remains bounded as
  `export_complete_marker_failed` because `renameat2(RENAME_NOREPLACE)`
  returns `EINVAL`; residue is ciphertext-only and lacks a complete marker.
  With WSL pytest unavailable, this task does not claim universal DrvFs export
  support or add a fallback/retry path.

## Preserved constraints

No raw-v1 fallback, retry, cleanup, plaintext publication, foreign mutation,
profile-migrate command, or existing-target import path was added. Import
remains sealed-v2-only and fresh-target-only.
