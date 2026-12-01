# Task 3 report: remove product-control compatibility routes

## Status

DONE. The resource-specific product-control compatibility GET and POST routes
are no longer mounted. Candidate-bound descriptor, command, and durable status
routes remain authenticated and operational. The product surface registry no
longer contains `/api/v2/*` and classifies every mounted application route
through an explicit canonical pattern.

## What changed and deleted

- Deleted the resource-specific handlers for
  `/api/v2/product-control/{resource_type}/{resource_id}/commands` and
  `/api/v2/product-control/{resource_type}/{resource_id}/commands/{command}`.
- Deleted `_compiled_control_record`, `_activate_control_record`,
  `_validate_legacy_candidate_before_mutation`, and
  `_execute_product_control_resource_command`, plus imports used only by that
  compatibility block.
- Deleted compatibility-only command-envelope tests that required descriptor
  issuance, compilation, or the `410` tombstone through the old route shape.
- Retained and regression-tested the candidate-bound descriptor, command, and
  command-status routes, including exact anonymous `401
  trusted_principal_required` behavior and the no-second-writer response.
- Replaced `/api/v2/*` with explicit descriptors for all live mounted v2
  product routes. Template matching now matches exact path segments instead of
  treating the first placeholder as a wildcard for the rest of the path.
- Updated session/console metadata and current README, API reference, and
  operator guide to publish only the candidate-bound product-control contract.
- No files were deleted from the repository; the removals were route/helper/test
  blocks within retained files.

## TDD evidence

### RED

Command:

```text
py -3 -m pytest -q tests/test_yuvin_product_control_command_envelopes.py::test_resource_specific_product_control_compatibility_routes_are_not_mounted tests/test_yuvin_product_control_command_envelopes.py::test_retired_product_control_route_is_absent_from_source_and_openapi tests/test_yuvin_product_control_command_envelopes.py::test_candidate_bound_product_control_descriptor_command_and_status_remain tests/test_yuvin_surface_registry.py::test_surface_registry_contains_canonical_descriptors_only tests/test_yuvin_route_inventory.py::test_route_inventory_contains_only_canonical_product_routes
```

Result: `5 failed in 1.21s`.

The failures proved that the old GET returned `200`, the retired error literal
remained in active source, the old POST route shadowed the candidate-bound
descriptor route, `/api/v2/*` remained registered, and both old routes remained
in the application inventory.

### GREEN

Command:

```text
py -3 -m pytest -q tests/test_yuvin_product_control_api_v2.py tests/test_yuvin_product_control_command_envelopes.py tests/test_yuvin_surface_registry.py tests/test_yuvin_route_inventory.py tests/test_yuvin_product_api_v2.py
```

Result: `28 passed in 4.82s`.

The final expanded focused gate below reran these tests after the anonymous-auth
regression was added and also passed.

## Tests and verification

- Expanded route/product-control/auth/Passport/operator/API/console/docs gate:
  `py -3 -m pytest -q tests/test_yuvin_product_control_api_v2.py tests/test_yuvin_product_control_command_envelopes.py tests/test_yuvin_surface_registry.py tests/test_yuvin_route_inventory.py tests/test_yuvin_request_principals.py tests/test_consequence_passport_product_surfaces.py tests/test_yuvin_operator_boundary.py tests/test_yuvin_product_api_v2.py tests/test_console_ui_serving.py tests/test_yuvin_console_surface_inventory.py tests/test_yuvin_console_source_boundary.py tests/test_yuvin_console_route_inventory.py tests/test_yuvin_documentation_contract.py`
  -> `89 passed in 13.40s`.
- Targeted console test:
  `npm test -- --run src/screens/ConsoleNext.test.tsx`
  -> `1 passed` test file, `8 passed` tests.
- Full console unit suite: `npm test`
  -> `7 passed` test files, `37 passed` tests.
- Console production build: `npm run build`
  -> TypeScript check passed and Vite built `40 modules` successfully.
- Complete Python suite: `py -3 -m pytest -q`
  -> `807 passed, 9 skipped in 153.34s`.
- Ruff on all changed Python files: `All checks passed!`.
- Changed production Python compilation:
  `py -3 -m compileall -q yuvin/operator/routes/productization_v2.py yuvin/surface_registry.py`
  -> exit `0` with no output.
- `git diff --check` -> exit `0` with no whitespace errors.

## Files changed

- `README.md`
- `WORKLOG.md`
- `docs/API_REFERENCE.md`
- `docs/YUVIN_OPERATOR_GUIDE.md`
- `tests/test_yuvin_product_api_v2.py`
- `tests/test_yuvin_product_control_command_envelopes.py`
- `tests/test_yuvin_route_inventory.py`
- `tests/test_yuvin_surface_registry.py`
- `yuvin/operator/routes/productization_v2.py`
- `yuvin/operator/ui/src/screens/ConsoleNext.test.tsx`
- `yuvin/surface_registry.py`
- `.superpowers/sdd/2026-08-21-yuvin-canonical-remediation/task-3-report.md`

## Self-review findings and concerns

- Route inventory reports zero duplicate, unclassified, or noncanonical routes;
  the compatibility path templates are absent.
- Candidate-bound descriptor/command/status contracts pass with a trusted
  principal, anonymous calls return exact `401 trusted_principal_required`, and
  responses continue to state that API v2 created no second writer.
- Passport, selected connector qualification, Stripe webhook classification,
  operator-boundary, API, console, documentation, and full-suite regressions
  are green. Sealed-state migration and the frozen Task 11 manifest were not
  modified.
- The full console unit suite emits pre-existing React `act(...)` warnings but
  has zero test failures. No Task 3 correctness concern remains.
- The two protected progress ledgers were pre-existing modified files and were
  deliberately left unstaged.
