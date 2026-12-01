# Yuvin-Only Repository Extraction Design

## Goal

Turn this repository into a single-purpose Yuvin Consequence Governance
Runtime. The supported product will contain only the canonical governance
kernel, selected connector platform, operator API/console, CLI, Passport
verifier, and the tests and documentation needed to operate and validate that
product.

Historical IGM, Company OS, agent/tool execution, benchmark, topology,
learning, simulation, and research code will not remain in the active source
tree. They are retained by an immutable pre-extraction Git archive reference,
not by compatibility imports, runtime profiles, or inactive folders.

## Decision

Use an archive-first, delete-after-proof migration.

The migration creates an immutable archive branch and annotated tag before any
removal. The active branch then moves through independently testable deletion
increments. A file is deleted only after an automated source-boundary check,
route-inventory test, and focused product regression establish that no
supported Yuvin surface needs it.

This is deliberately not a Git history rewrite. Historical code remains
recoverable from the archive reference and existing history, while published
source distributions contain only the Yuvin product.

## Target Architecture

```text
External agent / SDK / MCP
            |
            v
       Yuvin proposal intake
            |
            v
 evidence + policy + approval + authority closure
            |
            v
 reservation + prepared connector attempt + dispatch capability
            |
            v
 selected connector worker
            |
            v
 source-bound readback -> VERIFIED / settlement / compensation

Operator console, API, CLI, and Passport are clients/projections of this
single service graph. They never own a second action writer.
```

The final active repository has these logical components:

| Component | Responsibility | Allowed dependencies |
|---|---|---|
| `yuvin` | application factory, settings, profile policy, CLI, app-owned composition | kernel, connectors, operator services |
| `yuvin.kernel` | lifecycle, transition service, persistence ports, authority, reservations, execution membrane, readback, recovery, obligations | Python stdlib, approved persistence/crypto libraries |
| `yuvin.connectors` | strict connector definitions, credential leases, transport, workers, selected GitHub/Stripe implementations | kernel and approved HTTP/crypto libraries |
| `yuvin.operator` | FastAPI routes, trusted identity, product projections, console assets | `yuvin` service graph only |
| `yuvin_passport` | selector-only development Passport issuance/verifier | canonical read/query interfaces only |

The initial extraction may preserve selected implementation files at their
current `core/universal/agent_os` paths to control risk. It must establish
`yuvin.kernel` as their sole public import namespace, migrate all canonical
callers, and remove the old path rather than leave a compatibility shim. File
moves happen only after import isolation is proven; behavior takes priority
over cosmetic relocation.

## Explicitly Retained Product Capabilities

- Canonical action contracts, lifecycle, transition service, read models,
  command journals, evidence/authority contracts, reservations, connector
  attempts, durable work, readback, settlement, recovery, compensation, and
  SQLite/PostgreSQL persistence owned by the action kernel.
- Connector Platform v2, Action Pack contracts, one-time dispatch grants,
  hardened transport, credential reference/lease handling, and only the
  selected supported connector packages: GitHub issue lifecycle and Stripe
  refund.
- `yuvin` application factory/settings/CLI/MCP proposal and status surfaces;
  `dashboard` canonical action/product-control/health/profile routes and the
  `/console` operator UI; `yuvin_passport` only where it remains an explicit
  development-assurance feature.
- Canonical tests, packaging tests, operator/route tests, connector
  qualification harnesses, and product documentation.

## Explicitly Removed from the Active Repository

- `igm/`, the IGM daemon, legacy chat/task/agent paths, tool executor, direct
  local effectors, Agent Factory, and all historical compatibility routing.
- Company OS, Company Truth Spine, company-memory/control-room surfaces,
  Company decision projections, and their separate execution concepts.
- Benchmarks, evaluation harnesses/reports, research labs, topology, world
  models, dreaming, learning, sovereign experiments, simulation, and
  self-modification code.
- Non-product scripts/tools, historical phase plans/worklogs, legacy console
  assets, compatibility tests, and any package-data declarations that support
  the removed systems.

An external model is still free to propose an action through Yuvin. What is
removed is the in-repository cognitive/agent runtime, not Yuvin's
model-independent proposal interface.

## Product Boundary Rules

1. The only runtime profile is `governance`; `legacy_full`,
   `governance_plus_igm`, `company_os`, and `research_lab` are deleted rather
   than hidden.
2. The app mounts only canonical shell/core routes. `/api/chat*`,
   `/api/task/*`, `/api/agent/*`, `/api/igm-control-room/*`, benchmark, and
   research endpoints do not exist in the final OpenAPI/route inventory.
3. No active source file, wheel metadata entry, or runtime import may reference
   `igm`, `company_os`, `core.runtime`, historical `core.universal.organs`, or
   removed research namespaces.
4. Optional intelligence is not retained as an in-process capability provider.
   Future intelligence integrations must use the public proposal/evidence API
   and have no canonical state or connector authority.
5. A legacy or ambiguous state root is never silently accepted as a new product
   installation. Cutover requires an operator-created backup/export and an
   explicit canonical data migration that preserves only validated canonical
   records.
6. The active product remains honest about Passport and connector qualification
   limitations; extraction cannot promote a development or pilot claim into a
   production claim.

## Migration Sequence

### 0. Freeze and measure

Create `archive/pre-yuvin-only-extraction` and an annotated tag at the exact
starting commit. Record its full commit ID and the retained/deleted path
inventory. Do not stage or alter the two user-owned pilot proof report changes.

### 1. Add guardrails before removal

Create tests that fail if canonical package source imports removed namespaces,
if unsupported profiles resolve, if a legacy route appears, or if a built wheel
contains removed package namespaces. These tests must use a static import scan
and a live app route inventory.

### 2. Establish a canonical-only app

Replace multi-profile selection with the `governance` profile. Remove
compatibility/deprecation routing, legacy-runtime construction, chat/task/agent
dashboard services, and capability-pack loading. Preserve the canonical action
service graph and selected connector/runtime bindings unchanged in behavior.

### 3. Extract retained kernel and connectors

Move only the transitive closure required by the app factory, CLI, Passport,
and selected connector tests into the `yuvin.kernel` and `yuvin.connectors`
namespaces. Each move updates imports, package data, and tests in the same
increment. A temporary import shim is prohibited; the old module path is
deleted once callers are migrated.

### 4. Delete historical systems in dependency order

Delete legacy routes/services first, then `igm`, Company OS, research organs,
runtime daemon, benchmarks/evals, and unused core families. After each batch,
run the import boundary and focused product tests. No bulk deletion may hide
unresolved imports behind broad exception handlers.

### 5. Reduce public artifacts

Update `pyproject.toml`, README/PRODUCT/architecture/security/deployment docs,
CLI help, console navigation, package data, test configuration, and document
inventory. The wheel must ship only the target namespaces and assets.

### 6. Cutover verification

Run canonical lifecycle, service-container, API/route, connector, packaging,
import-isolation, documentation, and clean-install checks. Run a controlled
SQLite migration fixture proving valid canonical actions survive while legacy
records are rejected or exported. The final release record states exactly what
was removed and what remains externally required for deployment.

## Failure Handling and Rollback

- A deletion batch that breaks a supported import, route, package build, or
  lifecycle test is reverted as one batch; the archive reference is never
  modified.
- Existing `.yuvin` data is not deleted. Migration operates on a verified copy,
  retains action identity/version/receipt integrity, and fails closed on unknown
  data.
- A connector is retained only if its canonical runtime binding, qualification,
  dispatch, and readback tests pass after extraction. Otherwise its package is
  removed rather than degraded to a hidden direct-effect path.
- User-owned dirty files remain unstaged and unchanged throughout.

## Acceptance Criteria

1. A clean wheel contains no `igm`, Company OS, benchmark, evaluation,
   research, legacy dashboard, or compatibility package namespace.
2. The app route inventory has only the canonical Yuvin browser/API/health/
   profile/Passport routes; no retained chat/agent/control-room route exists.
3. `YuvinServiceContainer` has no legacy runtime, capability-pack runtime, or
   Company OS service dependency.
4. Static imports from active product code to removed namespaces are zero.
5. Canonical proposal-to-`VERIFIED`, duplicate prevention, revocation before
   dispatch, crash recovery, exact readback, settlement, and compensation tests
   pass.
6. Selected GitHub and Stripe action-pack tests pass without historical IGM or
   Company OS imports.
7. Fresh installs use the sole governance profile. Legacy state migration is
   explicit, backed up, and fail-closed.
8. The complete active test suite, package build, clean-install smoke test,
   documentation contract, and `git diff --check` pass.

## Non-Goals

- Rewriting Git history or deleting the archive reference.
- Claiming enterprise qualification or production certification.
- Replacing removed cognition with a new agent framework.
- Preserving legacy HTTP behavior through hidden aliases or transitional
  imports.
