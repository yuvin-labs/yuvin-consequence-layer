# Consequence Layer Development

## Environment

```powershell
py -3 -m pip install -e ".[dev]"
py -3 -m pytest -q
```

Use the optional PostgreSQL dependency only when working on a deployment that
needs it:

```powershell
py -3 -m pip install -e ".[postgres]"
```

Runtime package discovery is exactly `yuvin*` and `yuvin_passport*`.

For offline decision-tree training, install `.[decision]` (scikit-learn
`>=1.5,<2`). This dependency is optional; app startup and JSON model inference
must work without importing it. All decision backend behavior belongs in
`yuvin.decision`, outside the canonical kernel. Follow the
[decision workbench guide](DECISION_WORKBENCH.md) for a copyable synthetic demo,
data limits, model configuration, and evaluation limitations.

## Engineering invariants

- The governance kernel is the only canonical action-state authority.
- `VERIFIED` is the only successful state.
- Authorization is permission to attempt, not proof of effect.
- Effect-bearing execution requires current ownership, reservation, a prepared
  connector attempt, and the execution membrane.
- Source-bound readback is required for success.
- Unknown, stale, ambiguous, or contradictory state fails closed.
- Tests and receipts must not contain secrets or absolute operator paths.

## Verification

Run focused tests while developing, then the complete retained suite. Release
changes also require:

```powershell
py -3 -m pytest -q tests/test_decision_contracts.py tests/test_decision_runbook.py tests/test_decision_model.py tests/test_decision_training.py tests/test_decision_evaluation.py tests/test_decision_api.py tests/test_decision_cli.py tests/test_decision_packaging.py
Push-Location yuvin/operator/ui
npm test
npx tsc --noEmit
npm run build
npm run e2e
Pop-Location
python scripts/check_yuvin_product_boundary.py
python scripts/build_yuvin_dependency_closure.py --verify yuvin/retained_module_closure.v1.json
python scripts/build_yuvin_document_inventory.py
python scripts/build_yuvin_release.py --source-mode worktree --skip-frontend
git diff --check
```

The release builder creates a fresh package source root before building the
wheel and sdist, inspects their contents, installs the wheel without repository
imports, and smokes the console, sole profile, and retired chat absence.

After a frontend build, retain the immutable predecessor assets referenced by
the historical relocation ledger alongside the current hashed assets. Use a
verified pre-build copy; do not edit historical evidence to match new assets.
Regenerate the current dependency inventory with
`python scripts/build_yuvin_dependency_closure.py --write yuvin/retained_module_closure.v1.json`
before running packaging tests. Builds and packaging qualification must run
sequentially. Regenerate the document inventory after maintained-document
changes and run `py -3 -m pytest -q tests/test_yuvin_documentation_contract.py`.
The decision packaging regression exercises installed CLI, authenticated API,
and JSON inference outside the repository with scikit-learn imports blocked.
