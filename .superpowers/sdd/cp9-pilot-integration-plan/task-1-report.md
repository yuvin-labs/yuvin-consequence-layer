# Task 1 Report — CP9 Backend Operator Surfaces

STATUS: DONE

Commits: `58c8bb7` (`feat(passport): add CP9 backend operator surfaces`), `d25fcfa` (`docs(passport): record CP9 backend verification`)

## Changed files

- `yuvin/consequence_passport_operator.py`: tenant-scoped, selector-only product façade over the existing SQLite issuance service, ledger, and command journal; it cannot transition actions.
- `yuvin/service_container.py`, `yuvin/app.py`: create and expose that service from the one canonical SQLite persistence domain; ownership/readiness reports assert no Passport transition authority.
- `dashboard/routes/consequence_passports_v2.py`, `dashboard/route_mounts.py`: API issue/status/download/trust endpoints. Requests require `passport_operator`; reads require `passport_operator` or `passport_viewer`; download is private/no-store and preserves immutable artifacts or fails closed.
- `yuvin/mcp_server.py`: adds only `yuvin_get_consequence_passport_status`, marked read-only and argument-free.
- `yuvin/cli.py`: adds `passports status`, `request`, `export`, and `key-status`; all project secret-free output.
- `tests/test_consequence_passport_product_surfaces.py`, `tests/test_yuvin_mcp_server.py`: API request/role/tenant/privacy coverage, command-id replay/conflict binding, container ownership, MCP allowlist/read-only behavior, and CLI no-secret behavior.
- `WORKLOG.md`, `docs/YUVIN_CONSEQUENCE_PASSPORT_PRODUCTIZATION_WORKLOG.md`: CP9 material-work record and closeout.

## TDD evidence

- RED: `py -3 -m pytest -q tests/test_consequence_passport_product_surfaces.py` → `5 failed in 3.00s`, because the product routes, service container entry, MCP status tool, and CLI commands were absent.
- GREEN focused: `py -3 -m pytest -q tests/test_consequence_passport_product_surfaces.py` → `6 passed in 4.16s`.
- Adjacent: `py -3 -m pytest -q tests/test_consequence_passport_product_surfaces.py tests/test_consequence_passport_issuance_service.py tests/test_consequence_passport_issuance_ledger.py tests/test_consequence_passport_issuance_worker.py tests/test_consequence_passport_signing_v2.py tests/test_consequence_passport_verifier_cli.py tests/test_yuvin_service_container.py tests/test_yuvin_app_factory.py tests/test_yuvin_mcp_server.py tests/test_yuvin_actions_cli.py` → `62 passed in 33.23s`.
- Compilation: `py -3 -m compileall -q yuvin dashboard/routes/consequence_passports_v2.py` → exit 0.
- Diff validation: `git diff --check` → exit 0 (only repository line-ending warnings).

## Self-review

- The API rejects any field beyond action ID, expected state version, and command ID; no payload, profile, source, signer, or key selection path exists.
- Passport request command identity is replay/conflict-bound through the existing canonical command journal. Passport work queues intents only and reports `action_transitioned: false`.
- Ledger reads are tenant-scoped; route principal roles are checked before each operation. Missing cross-tenant records return not-found.
- Export responses are `private, no-store`, attach a JSON artifact, and reject secret-shaped fields rather than mutating a signed document. Other surfaces defensively remove secret-shaped fields.
- The only MCP addition is an argument-free read-only status tool. It cannot issue, sign, or transition.
- Every product response marks the configured assurance as development and states that it is not managed proof.

## Known limits

- No automatic issuance worker scheduling, managed signer/KMS/HSM, published trust bundle, PostgreSQL parity, console UI, metrics/alerts, or production-readiness claim is included.
- Existing v2 issuance succeeds only for an already canonical, profile-bound `VERIFIED` SQLite action with its required backing records; CP9 does not relax that gate.

## Security fix report — Round 1

STATUS: DONE

Fix commit: `a87ecae` (`fix(passport): bind CP9 operator boundaries`).

Files changed: `core/universal/agent_os/action_command_journal.py`, `yuvin/consequence_passport_operator.py`, `yuvin/passport_api.py`, `yuvin/cli.py`, `yuvin/mcp_server.py`, `tests/test_consequence_passport_product_surfaces.py`, and `WORKLOG.md`.

RED command/output: `py -3 -m pytest -q tests/test_consequence_passport_product_surfaces.py` → `3 failed in 8.98s`:

- a conflicting command ID entered the issuance stub twice before the journal conflict;
- a proposal-only MCP principal read Passport status;
- Passport CLI ignored the configured tenant and used its caller-selected default.

Fix rationale:

- Added transactional `reserve` and `replace_result` operations to the existing SQLite command journal. Passport request reserves the command fingerprint before invoking the issuer. A conflicting selector now fails before issuance; the reservation record is then completed with the immutable result. This retains one canonical persistence domain and creates no Passport action-transition authority.
- Replaced direct state-root CLI access with a small HTTP API client. The client sends only the configured trusted operator token; it does not send tenant, principal, or role headers. Existing server middleware therefore resolves the trusted principal, tenant, and Passport role.
- Passport MCP status now requires `passport_viewer` or `passport_operator`. MCP roles are host configuration (`YUVIN_MCP_ROLES`), never tool input; proposal-only identities fail closed.

GREEN/covering command/output:

- `py -3 -m pytest -q tests/test_consequence_passport_product_surfaces.py` → `8 passed in 3.63s`.
- `py -3 -m pytest -q tests/test_consequence_passport_product_surfaces.py tests/test_action_command_journal.py tests/test_action_command_persistence.py tests/test_consequence_passport_issuance_service.py tests/test_consequence_passport_issuance_ledger.py tests/test_consequence_passport_issuance_worker.py tests/test_consequence_passport_signing_v2.py tests/test_consequence_passport_verifier_cli.py tests/test_yuvin_service_container.py tests/test_yuvin_app_factory.py tests/test_yuvin_mcp_server.py tests/test_yuvin_actions_cli.py` → `66 passed in 30.72s`.
- `py -3 -m compileall -q core/universal/agent_os/action_command_journal.py yuvin dashboard/routes/consequence_passports_v2.py` → exit 0.
- `git diff --check` → exit 0 (only repository line-ending warnings).

Known limit: a process crash after a command reservation but before issuance remains fail-closed as an in-progress command; durable recovery/lease handling is not introduced in this narrow fix.

## PostgreSQL Passport readiness capability

STATUS: DONE

Fix commit: `fb4fe44` (`fix(passport): expose PostgreSQL readiness`).

Files changed: `dashboard/routes/health.py`, `tests/test_consequence_passport_product_surfaces.py`, and `WORKLOG.md`.

RED: the expanded PostgreSQL no-sidecar test exercised all authorized Passport API operations (issuance, status, download, and trust), then failed with `KeyError: 'consequence_passport'` at `/api/ready`. The same test keeps the ledger-constructor sentinel, proves no Passport issuance table is created, and invokes MCP through JSON-RPC transport as well as directly.

Fix rationale: `/api/ready` now includes a bounded, secret-free `yuvin.consequence_passport` capability. It reports independently of the global governance ready decision: PostgreSQL/no-parity reports unavailable/not-ready, `postgresql_parity_unavailable`, development assurance, unmanaged status, and `issuance_permitted=false`. It never claims Passport-ready merely because the general Yuvin container is ready.

GREEN: targeted regression: `1 passed in 1.43s`; adjacent Passport/container/app/MCP/settings selector: `60 passed in 31.73s`; readiness/health selector: `18 passed in 0.64s`; compilation and `git diff --check`: exit 0.

## PostgreSQL no-sidecar fix

STATUS: DONE

Fix commit: `e4a7557` (`fix(passport): block PostgreSQL sidecar issuance`).

Files changed: `yuvin/service_container.py`, `dashboard/routes/consequence_passports_v2.py`, `yuvin/mcp_server.py`, `tests/test_consequence_passport_product_surfaces.py`, and `WORKLOG.md`.

RED: `py -3 -m pytest -q tests/test_consequence_passport_product_surfaces.py::test_postgresql_configuration_disables_passport_without_sqlite_sidecar` → `1 failed in 1.35s`, at unconditional `SQLiteConsequencePassportIssuanceLedger(settings.action_db_path)` construction.

Fix rationale: Passport v2 has SQLite issuance semantics only. The service container now composes it only when `settings.storage_backend == "sqlite"`; PostgreSQL receives `None` rather than a SQLite sidecar. Ownership/readiness reports `consequence_passport_available=false` and `postgresql_parity_unavailable`. Route requests return explicit `503 passport_service_unavailable`; MCP returns `mcp.passport_service_unavailable`; neither provides a false issuance/read success.

GREEN: `py -3 -m pytest -q tests/test_consequence_passport_product_surfaces.py` → `9 passed in 5.45s`. The regression uses PostgreSQL settings plus an injected SQLite test bundle so no PostgreSQL connection is required, replaces the Passport ledger constructor with a failing sentinel, proves no Passport issuance table exists at `action_db_path`, asserts API 503 and MCP fail-closed behavior.

Adjacent: `py -3 -m pytest -q tests/test_consequence_passport_product_surfaces.py tests/test_consequence_passport_issuance_service.py tests/test_consequence_passport_issuance_ledger.py tests/test_consequence_passport_issuance_worker.py tests/test_consequence_passport_signing_v2.py tests/test_consequence_passport_verifier_cli.py tests/test_yuvin_service_container.py tests/test_yuvin_app_factory.py tests/test_yuvin_mcp_server.py tests/test_yuvin_actions_cli.py` → `65 passed in 33.90s`; `py -3 -m compileall -q yuvin dashboard/routes/consequence_passports_v2.py` and `git diff --check` → exit 0.
