# Consequence Layer Release Evidence

Consequence Layer release claims are bound to a committed source tree and machine-readable
receipts. A passing console page or prose worklog is not sufficient evidence.

## Required release sequence

Run the source and documentation checks before building artifacts:

```powershell
py -3 scripts/check_yuvin_product_boundary.py
py -3 scripts/build_yuvin_dependency_closure.py --verify yuvin/retained_module_closure.v1.json
py -3 scripts/build_yuvin_document_inventory.py
py -3 -m pytest -q
git diff --check
```

Build the full worktree candidate, including the frontend gate:

```powershell
py -3 scripts/build_yuvin_release.py `
  --source-mode worktree `
  --out .pytest_tmp/yuvin-release/worktree-release.json
```

Before the product commit, create a source-selection receipt for the exact
staged candidate. After committing that candidate, build from the committed
archive and bind the receipt:

```powershell
py -3 scripts/build_yuvin_release_source_selection.py `
  --out .pytest_tmp/yuvin-release/source-selection.json

py -3 scripts/build_yuvin_release.py `
  --source-mode git_archive `
  --source-selection-manifest .pytest_tmp/yuvin-release/source-selection.json `
  --out .pytest_tmp/yuvin-release/archive-release.json
```

The source-selection receipt must be valid and index-bound, with zero
unclassified paths and zero missing transitive dependencies. The archive
release must report `built_from_git_archive=true` and `failure_count=0` for the
committed product tree.

## Artifact evidence

The release receipt records and validates:

- the tested Git commit and normalized manifest hash;
- frontend install, React tests, production build, and Playwright E2E results;
- console index and asset hashes, with every referenced asset present;
- wheel and source-distribution paths, hashes, required anchors, and forbidden
  or historical namespace findings;
- an isolated wheel installation that renders the packaged Action Pack
  starter, loads the connector-path inventory, serves the console index and
  every referenced JS/CSS asset, selects `governance`, and keeps retired API
  surfaces absent;
- zero non-product imports from the installed target.

Receipts under `.pytest_tmp/yuvin-release/` are local evidence for their bound
commit. Publish them only through the deployment's approved audit store after
checking for secrets and machine-local paths. A later source or documentation
change requires new evidence; it does not inherit an earlier receipt.

## Documentation changes

After changing canonical documentation:

1. run `py -3 -m pytest -q tests/test_yuvin_documentation_contract.py`;
2. regenerate `docs/yuvin_document_inventory.v1.json`;
3. confirm relative links, inventory hashes, and classifications;
4. run `git diff --check`;
5. record the measured result in `WORKLOG.md`.

## Release checklist

- [ ] Worktree scope and excluded user changes are explicit.
- [ ] Source selection is valid and bound to the staged candidate.
- [ ] The release is rebuilt from the committed archive.
- [ ] Wheel and source distribution contain all required runtime data.
- [ ] Every console-index asset exists and installed-wheel asset requests are
      functional rather than SPA fallback HTML.
- [ ] Installed Action Pack and connector-inventory behavior passes.
- [ ] Complete retained Python and frontend gates pass.
- [ ] Adversarial, forbidden-content, historical-namespace, and secret
      findings are zero.
- [ ] Connector claims remain limited to their exact qualified deployment
      scope.
- [ ] Final receipts are stored outside ephemeral build state when required.

## Audit rule

If a claimed result cannot be traced to its command, artifact hash, source
commit, and parser, treat it as unverified.
