# Yuvin Kernel and Three-Action Production Plan

Status: active implementation

The historical recovery anchor and dedicated worklog are preserved on the
immutable `archive/pre-yuvin-only-extraction` Git ref.

## Objective

Produce a small, credible Yuvin product repository whose public effect surface
contains exactly three deeply qualified actions:

1. Stripe `issue_refund`;
2. GitHub `create_issue`;
3. GitHub `close_issue`.

The implementation must also repair the current MCP product-surface defects,
remove fake and incubating connectors from production discovery and admission,
preserve historical and research evidence in a recoverable archive, and bind
final connector qualification to the exact clean source commit and package.

## Product decisions

1. The canonical action transition service remains the only action-state
   writer.
2. `VERIFIED` remains the only successful action state.
3. The first public product release declares three actions, not 65.
4. The remaining connector contracts are incubation assets, not supported
   product claims.
5. Fake connectors are injectable test fixtures only.
6. Repository extraction uses an explicit allowlist, never a deletion
   denylist.
7. Historical evidence is archived and hash-addressable before it leaves the
   product repository.
8. Final qualification runs only after extraction because qualification binds
   source, tree, package, implementation, connection, account scope, executor,
   validator, signer, and evidence artifacts.
9. External-sandbox qualification, a named customer pilot, independent review,
   and production certification remain distinct claims.

## Selected actions

| Connector | Action | Initial value proof |
|---|---|---|
| Stripe | `issue_refund` | Monetary consequence, approval, idempotency, independent readback, irreversible-effect obligations |
| GitHub | `create_issue` | Operational consequence, least-privilege repository scope, duplicate suppression, compensating close action |
| GitHub | `close_issue` | State transition, lost-response recovery, independent state readback, possible governed reopen |

Cloud IAM remains the recommended next wave after the first pilot. It is not in
the first release because it lacks current external-campaign evidence and would
expand the initial trust and sandbox scope.

## Work packages

### K0. Preserve the source and establish recovery

- Inventory all modified, deleted, and untracked files.
- Preserve unrelated user changes.
- Create this plan, the compaction anchor, and the dedicated worklog.
- Record an explicit extraction manifest before copying or removing paths.
- Create the clean repository as a sibling or isolated staging repository; do
  not destructively rewrite the current working copy.
- Before any historical source is retired, create a restorable Git archive or
  mirror and a path-hash manifest.

Exit:

- the current mixed source remains recoverable;
- the task can resume from the anchor after context compaction;
- no historical evidence has been destroyed.

### K1. Repair the MCP product surface

Use red-green-refactor discipline for:

1. optional top-level `reason` omitted;
2. optional top-level `reason` empty;
3. safe multi-field diagnostics;
4. negative and zero Stripe refund amounts;
5. fake connector discovery and direct submission;
6. state labels, `successful`, and `next_safe_step` in state-bearing results;
7. actionable evidence rejection reason codes;
8. idempotent replay across the supported optional-field shapes.

Implementation rules:

- provider payload hashes use the shared canonical hash-material function;
- error responses expose stable safe codes and sanitized structured fields,
  never raw exception strings;
- monetary constraints are enforced centrally and remain rechecked by the
  adapter;
- the existing reason-code catalog is reused rather than copied;
- only `VERIFIED` is successful.

Exit:

- a spec-compliant MCP client can omit `reason`;
- invalid amounts fail before canonical action creation;
- fake contracts are neither discoverable nor admissible outside tests;
- every state-bearing result explains the current state and next safe step.

### K2. Split production, incubation, and test action registries

Introduce three explicit registry construction paths:

- production: Stripe `issue_refund`, GitHub `create_issue`, GitHub
  `close_issue`;
- incubation: all other real provider contracts;
- test: deterministic fake contracts.

The product service graph, MCP, HTTP product surfaces, console, readiness, and
documentation derive their action inventory from the production registry.
Tests and qualification laboratories must inject incubation or fake registries
explicitly.

Direct submission of a known but unpublished action fails with a stable
not-published reason. A published but inactive action fails with an actionable
qualification or runtime-binding reason.

Exit:

- public declared action count equals three;
- public fake action count equals zero;
- no identifier-only bypass can reach an incubation or fake action;
- one source of truth owns product action counts.

### K3. Extract the product kernel

Create separate logical repositories:

1. Yuvin product kernel;
2. ConsequenceBench evaluation project;
3. Yuvin research and compatibility archive.

The product allowlist contains only:

- `yuvin/` application, settings, service graph, CLI, and MCP server;
- required canonical modules from `core/universal/agent_os/`;
- required operating contracts and security primitives;
- the minimal production-doctor and profile runtime;
- product-facing dashboard routes and packaged console assets;
- the Stripe refund and GitHub issue adapters and definitions;
- active product documentation;
- focused product, kernel, connector, MCP, API, packaging, migration, and
  release tests;
- required build and release scripts.

Archive candidates include:

- vendored Lean4 and formal research tooling;
- IGM compatibility package and intelligence runtime;
- Company OS;
- dreaming, plasticity, topology, sovereign, world-model, learning, and
  self-modification systems;
- benchmark datasets and generated reports;
- historical chat, autonomous, benchmark, control-room, and research routes;
- incubating connector definitions and campaigns;
- historical plans and worklogs after hash-addressable archive references
  exist.

Import and package firewalls must prove:

- product code imports no archived namespace;
- the wheel and sdist include no IGM, Company OS, Lean4, benchmark, evaluation,
  research, or generated-state path;
- clean installation requires no ML, dense-memory, benchmark, or formal-tool
  dependency;
- two clean builds produce the same package inventory and hash;
- the product boots and serves canonical health, console, action, proposal,
  readiness, and MCP surfaces from the installed package.

The extraction target is approximately 700-1,200 tracked product files with at
least an 80 percent reduction from the current 8,005 tracked files. The safety
gate is the allowlist and import graph, not the numeric target alone.

### K4. Qualify the three actions

Each selected action must execute the complete thirteen-dimension matrix:

1. golden path;
2. duplicate command;
3. lost response;
4. timeout before provider;
5. timeout after provider;
6. partial effect;
7. webhook replay or reorder;
8. credential expiry;
9. revocation race;
10. worker crash;
11. source outage;
12. compensation;
13. irreversible effect.

Every result binds the exact clean source commit and tree, package hash,
connector release, action contract, implementation build, provider authority
domain, connection and credential scope, source reader, executor, independent
validator, qualification signer, and dereferenceable evidence artifacts.

A `not_applicable` disposition requires action-specific semantic authority and
a signed rationale. It cannot be used to make the matrix easier.

Exit:

- 39 of 39 required matrix cells are admitted;
- all three golden paths reach canonical `VERIFIED` through independent source
  readback;
- duplicate effects, effects before reservation, false verification, and
  secret leakage equal zero;
- restart, lost-response, and source-outage recovery are measured;
- external-sandbox qualification remains honestly distinct from production
  certification.

### K5. Clean release and pilot evidence

- Build a reproducible clean wheel and sdist.
- Generate an SBOM and dependency/license inventory.
- Run the product documentation, package, install, lifecycle, MCP, HTTP,
  PostgreSQL, worker, backup/restore, and recovery gates.
- Bind identity, key rotation, secrets, monitoring, paging, and recovery
  evidence for the pilot deployment.
- Obtain independent security and accessibility review.
- Run one named customer-like refund pilot.

The release must not claim production certification until deployment-specific
and independent evidence exists.

## Required implementation order

```text
recovery spine
  -> MCP correctness
  -> registry contraction
  -> kernel extraction
  -> clean package verification
  -> 3 x 13 external qualification
  -> named pilot and independent review
```

Qualification preparation may occur earlier, but authoritative qualification
receipts are issued only for the final clean package.

## Definition of done

- Public action inventory contains exactly three actions.
- Fake and incubation actions cannot be discovered or submitted through a
  product service graph.
- Optional MCP fields are interoperable.
- Negative and zero refund values fail at intake.
- Safe structured errors preserve actionable field information.
- Every state-bearing response includes label, success truth, and next safe
  step.
- Product package contains no archived systems.
- Archive restoration and path-hash verification pass.
- Product tracked-file count is reduced by at least 80 percent.
- All clean-install and package firewalls pass.
- All 39 action-dimension qualification cells are admitted for the named
  external-sandbox scopes.
- Named pilot and independent review remain explicit gates before production
  certification.

## Non-goals

- deleting historical evidence without a verified archive;
- claiming that every prior connector action is supported;
- weakening source readback, reservation, authority, recovery, or compensation
  validation to make qualification pass;
- treating a connector response or simulated matrix as production proof;
- rewriting the current dirty repository in place.
