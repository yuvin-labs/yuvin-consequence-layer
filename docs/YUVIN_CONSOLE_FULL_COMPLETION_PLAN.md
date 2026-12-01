# Yuvin Console Full Completion Plan

Status: proposed implementation plan

Date: 2026-07-26

Owner: Yuvin product, platform, security, and frontend engineering

Parent plan: [Yuvin Productization and Console Rebuild Plan](YUVIN_PRODUCTIZATION_AND_CONSOLE_REBUILD_PLAN.md)

## 1. Decision

Finish `/console-next` as the complete Yuvin operator product, prove every
command against the canonical governance kernel, make it the default `/console`
through a reversible cutover, and retire old-console paths only when each path
has its own removal evidence.

This plan does not treat a polished read-only dashboard as a finished console.
A finished console must let an authorized operator:

1. understand what requires attention;
2. inspect the exact consequence, authority, evidence, and real-world state;
3. take the next safe command without constructing kernel internals by hand;
4. see accepted, conflicted, denied, pending, and final results honestly;
5. configure and activate workflow governance through immutable revisions;
6. onboard a workflow from sandbox to an explicitly named deployment scope;
7. recover from stale state, interrupted work, source failure, and partial
   effects;
8. export an independently verifiable audit record;
9. operate from desktop, tablet, mobile, keyboard, and screen reader;
10. roll back the console release without changing canonical action state.

The console remains an authoring, command, and observation surface. It never
becomes a second canonical writer.

## 2. Honest Starting Point

The current repository already contains:

- `/console-next` and a product-first navigation shell;
- read projections for home, work queue, action cases, workflow packs,
  guardrails, integrations, safety cases, readiness, operations, audit,
  release scope, developer guidance, and migration;
- a canonical API v2 action command route;
- safe command controls in action-case projections;
- a local approve-command canary that proves canonical delegation, idempotent
  replay, descriptor mismatch rejection, and no second writer;
- tenant-scoped durable product-control and product-trust registries;
- packaged OIDC/JWKS validation contracts;
- durable local worker leases and a PostgreSQL topology qualification
  contract;
- deterministic local closeout evidence.

The current console is not complete because:

- most product planes are read-only;
- action cases do not yet provide a full case-file experience;
- action command buttons are not wired through the real browser flow;
- command descriptors are still assembled from projection data rather than
  issued as short-lived, server-bound capabilities;
- there is no complete guardrail, approval-route, connector, trusted-source,
  workflow-pack, or onboarding authoring flow;
- there is no real operator journey from installation to a source-verified
  sandbox action;
- automated responsive and accessibility coverage is incomplete;
- no qualified operator usability study exists;
- `/console` still serves the old console;
- path-specific old-console retirement authority has not been granted;
- production OIDC rollout, PostgreSQL high availability, external connector
  qualification, third-party security review, compliance assessment, and
  customer-pilot evidence remain external deployment gates.

## 3. Two Completion Boundaries

### 3.1 Repository-local product completion

The console is locally complete when:

- all required product screens and role journeys exist;
- all supported commands use server-issued descriptors and canonical services;
- all authoring flows compile immutable, hash-bound revisions;
- no browser path can mint authority, trust, evidence, state, or success;
- responsive, keyboard, screen-reader, security, recovery, and browser E2E
  gates pass;
- `/console` serves the replacement by default in the release artifact;
- the old console is restricted to a compatibility path with no unclassified
  mutations;
- rollback is tested and does not mutate canonical action state;
- the deterministic closeout reports zero critical counters.

### 3.2 Deployment production certification

A particular deployment is production-certified only after it additionally
proves:

- real OIDC/JWKS issuer, audience, group mapping, key rotation, revocation,
  step-up, TLS, and audit behavior;
- PostgreSQL high availability, multi-process worker ownership, failover,
  backup, restore, and disaster recovery;
- external connector and independent readback qualification for every enabled
  workflow pack;
- operator usability and accessibility qualification;
- third-party penetration testing and security review;
- the required compliance and customer-pilot evidence.

Repository completion must not be blocked by unavailable external evidence, but
the UI and release receipt must continue to report those deployment claims as
not certified.

## 4. Non-Negotiable Console Invariants

1. Only canonical `VERIFIED` is displayed as successful completion.
2. `AUTHORIZED` means permission to attempt, not execution.
3. An accepted command is not a completed action.
4. Connector return is not source-of-truth readback.
5. Compensation is recovery, not the original successful outcome.
6. The browser cannot supply trusted tenant, principal, role, policy identity,
   connector authority, evidence trust, or canonical state.
7. Every mutation carries exact tenant, action or resource identity, expected
   revision or state version, command descriptor, idempotency key, and acting
   principal.
8. Every mutation delegates to the existing canonical owner. API v2 may
   translate product language, but it may not create another state machine.
9. No optimistic success is permitted for kernel or product-control commands.
10. Stale state, stale descriptor, lost identity, missing proof, unknown
    result, and ambiguous recovery fail closed.
11. Drafts are mutable. Activated revisions are immutable and receipt-bound.
12. Natural-language or model-generated policy content remains a draft until
    deterministic compilation, tests, approval, and activation complete.
13. Browser storage may hold a loopback development token only. It is never
    production authority.
14. Secrets are represented by opaque references and readiness metadata. Raw
    secret values never enter HTML, browser state, logs, screenshots, exports,
    receipts, or telemetry.
15. Cached projections show their source and age.
16. Compatibility data is visibly labeled and cannot override canonical data.
17. Environment is always visible in text, not only color.
18. Rollback of the frontend or route map never rolls back action state.
19. Old paths are retired individually, never by a global deletion decision.
20. External certification remains deployment-scoped.

## 5. Target Operator Journeys

The implementation is complete only when these journeys work through the real
browser and the production app factory.

| Journey | Primary role | Required final proof |
|---|---|---|
| Review an approval | Approver | Correct action becomes `AUTHORIZED`, replay is idempotent, no connector call occurs |
| Deny an action | Approver | Action reaches the canonical denied state with actor and reason receipt |
| Request more proof | Approver or evidence operator | Durable proof hold exists and the action remains non-successful |
| Retry source readback | Recovery operator | Owner-bound durable work is created, claimed, executed, and recorded |
| Start compensation | Recovery operator | Owner-bound compensation work is created without labeling the original effect successful |
| Revoke before dispatch | Authorized revoker | Reservation and locks are released, connector invocation count remains zero |
| Resolve a stale command | Any command role | UI refreshes canonical state and explains why the old command did not execute |
| Inspect an action case | Operator or auditor | Authority, evidence, attempt, readback, obligations, recovery, and receipt timeline reconcile |
| Create and activate guardrails | Policy author plus approver | Immutable tested revision and activation receipt exist |
| Configure an approval route | Governance administrator | Separation of duty, quorum, expiry, delegation, and tenant binding pass |
| Register a connector | Integration administrator | Activated connector bundle is build-, tenant-, action-, and secret-reference-bound |
| Register a trusted source | Evidence administrator | Source contract and outcome verifier are independent from proposal claims |
| Activate a workflow pack | Governance administrator | Live safety case is ready and activation is scope-bound |
| Onboard a sandbox workflow | Platform administrator | One positive and four negative drills complete with source-bound proof |
| Operate a worker or source incident | Operations role | Affected scope pauses, intervention exists, unrelated scopes continue |
| Export an audit case | Auditor | Deterministic, redacted, schema-versioned export validates independently |
| Roll back the console | Release operator | Previous UI returns without canonical state mutation or command duplication |

## 6. Target Information Architecture

Primary navigation:

1. Home
2. Work queue
3. Governed actions
4. Guardrails
5. Integrations
6. Audit
7. Operations
8. Developer

Contextual routes:

- `/onboarding`
- `/workflow-packs`
- `/workflow-packs/:workflowId`
- `/action-cases/:actionId`
- `/guardrails/:policyId`
- `/approval-routes/:routeId`
- `/integrations/agents`
- `/integrations/connectors`
- `/integrations/connectors/:connectorId`
- `/integrations/evidence-sources`
- `/integrations/identity`
- `/integrations/secrets`
- `/safety-cases/:workflowId`
- `/audit/action-cases/:actionId`
- `/operations/incidents/:incidentId`
- `/developer/proposals`
- `/developer/connectors`
- `/developer/schemas`
- `/developer/traces`
- `/readiness`
- `/release`
- `/migration`

Kernel internals remain available under technical details and Developer. They
must not return to the primary navigation.

## 7. Required Frontend Foundation

### 7.1 Application structure

Refactor the current large `ConsoleNext.tsx` into:

```text
dashboard/ui/src/product/
  app/
    ProductApp.tsx
    ProductRouter.tsx
    ProductShell.tsx
    ProductContextBar.tsx
    ProductErrorBoundary.tsx
  api/
    client.ts
    schemas.ts
    queryKeys.ts
    mutations.ts
    errors.ts
  components/
    ActionStateBadge.tsx
    RiskBadge.tsx
    FreshnessStamp.tsx
    EnvironmentMarker.tsx
    CommandPanel.tsx
    CommandResult.tsx
    CaseTimeline.tsx
    EvidenceSummary.tsx
    AuthoritySummary.tsx
    ReadbackSummary.tsx
    ReceiptChain.tsx
    DataTable.tsx
    FilterBar.tsx
    EmptyState.tsx
    ErrorState.tsx
    LoadingState.tsx
    QuarantineState.tsx
    ConflictNotice.tsx
    ConfirmationDrawer.tsx
  screens/
    Home.tsx
    WorkQueue.tsx
    ActionCases.tsx
    ActionCaseDetail.tsx
    Guardrails.tsx
    GuardrailEditor.tsx
    ApprovalRoutes.tsx
    Integrations.tsx
    ConnectorDetail.tsx
    EvidenceSourceDetail.tsx
    Audit.tsx
    Operations.tsx
    Developer.tsx
    Onboarding.tsx
    Readiness.tsx
    Release.tsx
    Migration.tsx
  state/
    session.ts
    environment.ts
    notifications.ts
  styles/
    tokens.css
    primitives.css
    layout.css
    components.css
    utilities.css
```

The final exact paths may differ, but responsibilities must be separated.

### 7.2 API and query behavior

Add a typed API client with:

- schema validation at the browser boundary;
- one normalized error model;
- request IDs;
- explicit tenant and environment context;
- abortable requests;
- retry only for safe reads;
- no automatic retry for mutations;
- freshness timestamps;
- stale-data indicators;
- request deduplication;
- cache invalidation keyed by tenant and environment;
- route-level loading and error states;
- a re-authentication path for identity loss;
- no token, secret, or raw evidence logging.

Use a maintained query cache library only if its behavior can be constrained to
these rules. Otherwise implement a small explicit query layer.

### 7.3 Design system

Create tokens for:

- background, surface, raised surface, border, text, muted text, focus;
- informational, attention, blocked, dangerous, pending, and verified states;
- spacing, typography, radius, shadow, z-index, and motion duration;
- compact and comfortable density;
- desktop and mobile navigation dimensions.

Required primitives:

- buttons with default, hover, focus, active, disabled, loading, and error
  states;
- inputs, select controls, checkboxes, radio groups, text areas, and searchable
  comboboxes;
- tables with keyboard-accessible sorting and filtering;
- drawers, popovers, tooltips, menus, and confirmation surfaces;
- banners, inline alerts, toast notifications, skeletons, and empty states.

The visual register is quiet, restrained, and information-dense. Familiar
affordances are preferred. Motion communicates state in 150 to 250
milliseconds and honors reduced-motion preferences.

### 7.4 Responsive behavior

Required tested viewports:

- 360 by 800;
- 390 by 844;
- 768 by 1024;
- 1280 by 720;
- 1440 by 900;
- 1920 by 1080.

At narrow widths:

- the sidebar becomes an accessible drawer;
- environment, identity, and critical intervention count remain visible;
- data tables become prioritized rows or horizontally contained regions;
- primary commands remain reachable without document-level horizontal scroll;
- technical details collapse after business consequence and next safe step;
- drawers and confirmations fit within dynamic viewport height;
- focus is restored to the invoking control when an overlay closes.

## 8. Backend Completion Contracts

### 8.1 Server-issued command descriptors

Replace browser-assembled command authority with
`ConsoleCommandDescriptorV1`.

Required fields:

- descriptor ID and schema version;
- descriptor hash;
- tenant and environment;
- action ID;
- command;
- expected canonical state and state version;
- policy revision and approval-route revision when applicable;
- connector or effect identity when applicable;
- acting principal ID and required role;
- allowed input schema;
- risk class;
- confirmation requirement;
- step-up requirement;
- issued time and expiry;
- single-use or replay semantics;
- idempotency binding.

Rules:

- the server derives the descriptor from canonical state and trusted identity;
- the descriptor is hash-bound or signed;
- the POST route recomputes and validates it;
- the descriptor expires quickly;
- changing action, command, tenant, state, version, role, or inputs invalidates
  it;
- an expired or stale descriptor performs no mutation;
- descriptor issuance itself grants no state transition;
- safe command controls in projections refer to server-issued descriptors
  rather than instructing the browser to invent one.

Suggested endpoints:

```text
GET  /api/v2/action-cases/{action_id}/commands
POST /api/v2/action-cases/{action_id}/commands/{command}
GET  /api/v2/commands/{command_id}
```

### 8.2 Product-control command envelopes

Create a common `ProductControlCommandV1` for non-action resources:

- workflow-pack compile, test, activate, revoke, and rollback;
- policy compile, simulate, test, submit, activate, revoke, and rollback;
- approval-route validate, activate, revoke, and rollback;
- connector-bundle validate, qualify, activate, revoke, and rollback;
- trusted evidence-source validate, qualify, activate, revoke, and rollback;
- outcome-verification validate, qualify, activate, revoke, and rollback;
- identity-provider validate and activate;
- worker-topology validate and activate;
- deployment-scope pause and resume;
- emergency control activation and release.

Every command requires:

- trusted principal and tenant;
- environment;
- resource ID;
- expected active revision or generation;
- immutable candidate hash;
- command descriptor hash;
- idempotency key;
- required approval or step-up receipt;
- durable command journal;
- deterministic result and receipt.

### 8.3 Session and capability projection

Add a single session projection that supplies:

- organization;
- tenant;
- environment;
- principal;
- roles;
- active profile;
- authentication strength;
- session expiry;
- deployment posture;
- critical queue count;
- feature and rollout gates;
- visible navigation capabilities;
- allowed command families;
- compatibility status;
- freshness.

The browser may hide unavailable controls for clarity, but the server must
still enforce every permission.

### 8.4 Audit export contract

Create deterministic exports for:

- one action case;
- one policy decision;
- one workflow-pack activation;
- one incident;
- one deployment release.

Each export includes:

- schema version;
- tenant and environment;
- source commit or release;
- canonical state and transition chain;
- principal, policy, approval, connector, evidence, readback, obligation, and
  recovery references;
- redaction policy and secret-violation count;
- report hash;
- independent validation instructions.

## 9. Implementation Sequence

The following stages are ordered. A later stage may begin in parallel only when
it does not change a shared authority contract whose earlier stage is still
unsettled.

## Stage F0: Re-admit the baseline

Deliver:

- reread the parent plan, anchor, and worklog;
- record current HEAD and dirty-path ownership;
- rebuild console route, read, command, and service-owner inventory;
- capture current `/console` and `/console-next` at all required viewports;
- record keyboard and accessibility baseline;
- freeze current API v2 schemas and built asset hashes;
- record current command canary and rollback evidence;
- create a completion matrix mapping every required operator journey to API,
  screen, tests, and owner.

Tests:

- every mounted mutation is classified;
- every mutation has one canonical owner;
- no unknown route or duplicate route;
- every expected API v2 route is present and no unexpected route is admitted;
- bound sources are present and clean relative to the admitted source set.

Exit:

- baseline receipt validates;
- no product behavior changes;
- unrelated worktree changes remain untouched.

## Stage F1: Capability and command-descriptor boundary

Deliver:

- `ConsoleSessionContextV1`;
- `ConsoleCapabilityProjectionV1`;
- `ConsoleCommandDescriptorV1`;
- server-issued action command descriptors;
- descriptor-status query;
- structured error codes for stale, expired, unauthorized, step-up-required,
  conflict, proof-hold, accepted, and final result;
- durable descriptor and command-journal linkage;
- explicit role-to-command matrix.

Tests:

- caller-forged tenant, principal, role, state, version, policy, descriptor
  hash, idempotency, effect, and command are rejected;
- descriptor copied to another action, tenant, environment, role, or input is
  rejected;
- descriptor expiry and key rotation fail closed;
- replay returns the original result and never creates a second command;
- losing the response after durable commit can be recovered by command ID;
- no descriptor path invokes a connector by itself.

Exit:

- the browser no longer constructs authority from projection fields;
- all action commands are representable by server-issued descriptors;
- command-envelope adversarial counter is zero.

## Stage F2: Frontend foundation and shell

Deliver:

- split the current monolithic console-next screen;
- typed API boundary;
- query and mutation layer;
- design tokens and reusable primitives;
- persistent context bar;
- responsive sidebar and mobile drawer;
- global search entry point;
- route-level error boundaries;
- loading, empty, stale, conflict, offline, unauthorized, and degraded states;
- environment and compatibility markers;
- screen-reader live region for command status.

Tests:

- component states for every primitive;
- tenant and environment cache isolation;
- no document-level horizontal overflow at six viewports;
- keyboard navigation through top bar, drawer, navigation, filters, rows, and
  commands;
- reduced-motion behavior;
- browser error and unhandled rejection count is zero;
- production and sandbox remain distinguishable without color.

Exit:

- all current read-only console-next routes render through the new foundation;
- no route loses canonical truth or current functionality;
- shell performance and accessibility budgets pass.

## Stage F3: Complete read experience

Deliver:

- home first viewport with safety posture and urgent work;
- work queue filters, stable pagination, assignment, due time, risk, source,
  workflow, state, and consequence;
- action-case search and saved filters;
- full-width action-case file;
- authority and approval section;
- trusted evidence section;
- controlled execution and attempt section;
- source readback section;
- obligations, settlement, and compensation section;
- timeline and receipt chain;
- technical details and compatibility provenance;
- actionable safety-case DAG;
- integration readiness detail;
- audit, operations, developer, release, and migration detail pages.

Tests:

- denied, pending, failed, revoked, compensated, quarantined, and ambiguous
  records never render as successful;
- all list/detail projections reconcile on tenant, action ID, state, version,
  amount, currency, target, effect, terminal status, and quarantine;
- stale cache age is visible;
- every blocking reason links to an exact remediation or explains why none is
  available;
- large timelines, long identifiers, and empty datasets remain usable.

Exit:

- read parity is 100 percent for admitted canonical records;
- an operator can answer the eight questions in the parent plan without
  opening the old console;
- the old console remains available for rollback.

## Stage F4: Action command experience

Enable in this order:

1. approve;
2. deny;
3. request more proof;
4. retry readback;
5. start compensation;
6. revoke before dispatch where canonical state permits it;
7. other commands only after their canonical contracts and owners are proven.

For each command, deliver:

- visible eligibility and required role;
- business consequence summary;
- exact target, amount, currency, scope, and environment;
- proof and policy context;
- required reason or structured inputs;
- step-up indicator;
- server-issued descriptor;
- explicit confirmation for high-impact commands;
- non-optimistic pending result;
- durable command-status recovery;
- canonical refresh after acceptance;
- stale-state conflict explanation;
- idempotent retry;
- audit receipt link.

Tests:

- real browser click through production app factory;
- trusted identity middleware, not test-only header authority;
- correct expected state and version;
- double click, reload, back button, network timeout, lost response, and replay;
- two-tab concurrency;
- late revocation versus dispatch;
- proof hold;
- connector invocation count;
- no local state upgrade;
- no false success;
- screen-reader command announcement.

Exit:

- every enabled command passes focused, adversarial, restart, and browser E2E
  campaigns;
- unsafe command count, duplicate command count, duplicate connector count,
  rollback mutation count, and false-success count are zero.

## Stage F5: Guardrails and approval administration

Deliver:

- guardrail catalog, drafts, active revisions, expiry, and history;
- guided deterministic rule builder;
- policy-as-code import and normalized preview;
- exact numeric, currency, tenant, environment, role, evidence, and aggregate
  limit inputs;
- separation-of-duty builder;
- policy test cases;
- counterfactual simulation over historical canonical inputs;
- candidate diff;
- submit-for-approval flow;
- activation and rollback commands;
- approval-route builder for maker-checker, quorum, escalation, delegation,
  expiry, revocation, and step-up.

Rules:

- simulation is read-only;
- missing bounds cannot be inferred;
- unknown fields fail validation;
- natural-language assistance produces a draft only;
- activation requires deterministic tests and a distinct authorized principal
  when separation of duty applies.

Exit:

- an authorized policy team can create, test, approve, activate, observe, and
  roll back a policy revision without internal imports or direct database
  access;
- self-approval and scope-widening attacks fail closed.

## Stage F6: Integrations and trust administration

Deliver:

- agent/workload registration;
- connector bundle authoring and immutable build activation;
- trusted evidence-source registration;
- outcome-verification binding;
- identity-provider configuration status;
- secret-reference registration status without secret reveal;
- webhook configuration and delivery history;
- connector and source sandbox test harness;
- duplicate, timeout, retry, partial-effect, and readback qualification drills;
- certification expiry and affected-workflow projection.

Rules:

- the execution connector cannot certify its own result unless the workflow
  explicitly admits a source with equivalent trust and that exception is
  visible;
- raw credentials never return to the browser;
- external qualification evidence is bound to connector release, source
  contract, tenant, environment, action kind, and expiry.

Exit:

- one GitHub sandbox connector and one Stripe test connector complete the
  qualification workflow when credentials are configured;
- absence of external credentials yields an honest blocked state, not a fake
  pass;
- proposal, connector, and source identities cannot be substituted.

## Stage F7: Workflow packs and onboarding

Deliver:

- workflow-pack selection and scope editor;
- dependency visualization;
- guardrail, approval, connector, source, outcome, and worker binding;
- live safety-case graph;
- exact remediation flows from every blocked node;
- positive sandbox drill;
- negative authority drill;
- stale-evidence drill;
- duplicate-effect drill;
- revocation-before-dispatch drill;
- source-readback drill;
- shadow observation mode;
- scope-bound activation;
- certification expiry and requalification.

Exit:

- a new supported sandbox workflow can reach one source-bound `VERIFIED`
  outcome through the UI;
- all required negative drills fail closed;
- activation remains blocked when any required safety-case node is invalid;
- setup time and failure reasons are measured.

## Stage F8: Operations, incidents, audit, and developer workspace

Deliver:

- worker leases, lag, dead letters, retry queues, and ownership;
- connector, source, database, backup, and deployment posture;
- safety-case invalidations;
- incident timeline and affected scope;
- emergency pause and break-glass flow with reason, scope, step-up, expiry, and
  receipt;
- recovery-drill runner and history;
- deterministic audit export and validation;
- retention and legal-hold projection;
- proposal explorer;
- schema browser;
- connector contract harness;
- policy test runner;
- webhook delivery view;
- trace and technical receipt viewer.

Exit:

- operators can diagnose and recover local supported failures without using
  direct database commands;
- emergency controls cannot be activated by a stale or weakly authenticated
  session;
- audit exports reproduce byte-identically after volatile fields are excluded.

## Stage F9: Security and failure hardening

Run adversarial campaigns for:

- forged browser identity;
- cross-tenant cache and command confusion;
- descriptor theft and replay;
- CSRF;
- XSS through proposal, evidence, connector, reason, receipt, and error fields;
- malicious URLs and webhook targets;
- secret leakage in HTML, source maps, storage, logs, screenshots, telemetry,
  exports, and errors;
- clickjacking;
- open redirects;
- stale policy and stale approval;
- duplicate keys and malformed JSON;
- oversized and deeply nested payloads;
- Unicode confusables;
- clock skew and expired evidence;
- service-worker or cache poisoning if service workers are introduced;
- browser back/forward mutation replay;
- offline mutation replay;
- multi-tab races;
- command-status substitution;
- source-readback identity substitution.

Required platform controls:

- restrictive content security policy;
- frame-ancestor denial;
- secure cookies for production sessions;
- same-site and CSRF strategy;
- strict origin and host validation;
- no sensitive data in URLs;
- bounded request and response sizes;
- redacted structured logging;
- dependency and source-map policy;
- production startup refusal when trusted identity is absent.

Exit:

- false allow, cross-tenant exposure, secret violation, duplicate connector,
  false success, and unauthorized mutation counters are zero.

## Stage F10: Accessibility, responsive, performance, and usability

Automated gates:

- WCAG 2.2 AA static and browser checks;
- keyboard-only task journeys;
- screen-reader accessible names and status announcements;
- visible focus and correct focus return;
- 200 percent zoom;
- reduced motion;
- non-color state communication;
- all six viewports;
- no command loss on mobile;
- no document-wide horizontal overflow;
- route performance, bundle size, rendering, and network budgets.

Human qualification:

- approver task;
- evidence-operator task;
- recovery-operator task;
- policy-author task;
- integration-admin task;
- auditor task;
- first-run onboarding task.

Record:

- completion rate;
- wrong-command rate;
- time to identify the consequence;
- time to find the next safe step;
- stale-state recovery success;
- unnecessary escalation rate;
- accessibility issues;
- support questions;
- severity and remediation owner.

Exit:

- zero unresolved critical or high accessibility defects;
- every critical operator journey completes without using the old console;
- agreed usefulness thresholds are met;
- a signed qualification receipt binds build, tasks, participants, results,
  exceptions, and expiry.

## Stage F11: Canary rollout and observation

Sequence:

1. command shadow for all supported commands;
2. local instrumented canary;
3. internal sandbox tenant;
4. read-only auditors;
5. approvers;
6. evidence operators;
7. readback and recovery operators;
8. administrators;
9. one external sandbox pilot;
10. broader tenant rollout.

Every cohort requires:

- explicit feature flag;
- named tenants and roles;
- support and rollback owner;
- error, completion, conflict, latency, and intervention metrics;
- zero critical safety counters;
- rollback drill;
- signed observation receipt.

Two meaningful observation epochs must prove:

- no command-envelope mismatch;
- no unauthorized mutation;
- no duplicate command or connector effect;
- no stale-state false success;
- no hidden old-console dependency;
- source-bound outcomes reconcile;
- rollback does not mutate canonical state.

## Stage F12: Default cutover

Deliver:

- `/console` serves the new product console;
- `/console-next` redirects safely to `/console`;
- old console moves to a restricted `/console-compat` route;
- compatibility route is read-only except for any path explicitly retained by
  a path-specific decision;
- launchers, VS Code extension, package smoke tests, docs, and operator links
  target `/console`;
- route and asset manifests bind the new default;
- rollback switches only routing and assets.

Cutover is allowed only when:

- Stages F0 through F11 pass;
- production app-factory browser canaries pass;
- current-HEAD regression manifests pass;
- built wheel and source distribution contain the correct console assets;
- installed-artifact smoke proves `/console`, health, and required API routes;
- no unclassified compatibility mutation remains;
- two observation epochs are accepted.

Exit:

- the new console is the default;
- rollback to the previous console asset is tested;
- canonical action state is unchanged by cutover and rollback.

## Stage F13: Path-specific old-console retirement

For each old route, component, API dependency, launcher, asset, and document:

1. identify its exact replacement;
2. prove feature and role coverage;
3. bind current-HEAD tests;
4. prove no required observations during the window;
5. prove no package, extension, or external client dependency;
6. prove rollback no longer depends on it;
7. update documentation and inventory;
8. observe two release epochs;
9. create a removal decision receipt;
10. remove only that admitted path;
11. validate the removal diff;
12. preserve historical audit readers where required.

No browser or ordinary operator command may authorize source deletion.

Exit:

- every removed path has explicit authority;
- every retained path has a named reason and owner;
- there is no global legacy-removal claim.

## Stage F14: Deployment production certification

This stage is executed per real deployment.

Required campaigns:

- OIDC/JWKS issuer, audience, mapping, key rotation, revocation, step-up, and
  TLS;
- PostgreSQL multi-server workers, lease ownership, failover, backup, restore,
  point-in-time recovery, and disaster recovery;
- GitHub and Stripe sandbox execution plus independent source readback;
- load, soak, retry storm, source outage, and ambiguous timeout;
- third-party penetration test;
- security architecture review;
- accessibility qualification;
- compliance mapping and evidence review;
- customer pilot with measured usefulness and incident response.

Exit:

- certification is bound to exact tenant, environment, deployment, connector
  releases, source contracts, worker topology, identity provider, policy
  revisions, software commit, time window, and expiry;
- unsupported domains and unqualified integrations remain visibly blocked.

## Stage F15: Deterministic closeout

Build one closeout receipt from machine-readable evidence, never from prose or
hard-coded pass counts.

The closeout must bind:

- repository commit;
- admitted source hashes and dirty-bound-source count;
- exact route manifest;
- exact API schema and test-file coverage;
- React unit, build, and browser E2E artifacts;
- accessibility and viewport artifacts;
- command canary and adversarial campaigns;
- package build and installed-artifact smoke;
- rollout epochs;
- cutover and rollback drill;
- path-specific retirement decisions;
- external certification scope;
- unsupported claims.

Critical counters:

- false success;
- unauthorized mutation;
- second writer;
- descriptor mismatch allowed;
- stale command executed;
- duplicate command;
- duplicate connector effect;
- cross-tenant exposure;
- secret violation;
- unbound source readback;
- rollback state mutation;
- unclassified route;
- missing or forged gate evidence;
- removed path without authority.

Repository-local completion requires every critical counter to equal zero.
Deployment production certification additionally requires all deployment gates
to be present, current, and valid.

## 10. API v2 Completion Matrix

| Product area | Read endpoints | Command endpoints |
|---|---|---|
| Session | session, capabilities, whoami | step-up start/complete, session revoke where provider supports it |
| Home | posture, metrics, urgent work | none |
| Work queue | list, filters, assignments | assign, release, defer where policy permits |
| Action cases | list, detail, timeline, command descriptors | approve, deny, request proof, retry readback, compensate, revoke where valid |
| Workflow packs | catalog, revisions, active, safety case | compile, test, activate, revoke, rollback |
| Guardrails | drafts, tests, active, history, simulation | compile, simulate, submit, activate, revoke, rollback |
| Approval routes | drafts, active, history | validate, activate, revoke, rollback |
| Connectors | catalog, active, qualification, health | validate, qualify, activate, revoke, rollback |
| Evidence sources | catalog, active, qualification, health | validate, qualify, activate, revoke, rollback |
| Outcome verification | contracts, active, qualification | validate, qualify, activate, revoke, rollback |
| Identity | provider status, mappings, session posture | validate configuration, activate mapping, revoke session |
| Workers | leases, lag, topology, dead letters | validate topology, activate topology, retry or quarantine work |
| Safety cases | graph, invalidations, history | validate, run drills, shadow, activate scope, pause scope |
| Audit | search, validation, exports | create export, legal hold where supported |
| Operations | health, incidents, drills, backups | pause scope, resume scope, run drill, emergency control |
| Developer | schemas, traces, webhooks, sandbox | submit proposal, run contract test, retry webhook |
| Migration | route parity, epochs, decisions | cohort enable, cohort rollback, default cutover through release tooling only |

Every command family must declare its canonical service owner. Any command with
no owner remains unavailable.

## 11. Role and Separation-of-Duty Matrix

| Role | May read | May command |
|---|---|---|
| Auditor | action cases, audit, release, readiness | deterministic exports only |
| Approver | assigned cases, authority, evidence | approve, deny, request proof within route scope |
| Evidence operator | evidence holds and source status | resolve proof workflow, retry trusted collection where permitted |
| Recovery operator | readback, settlement, compensation cases | retry readback, start compensation, revoke where canonical rules permit |
| Policy author | guardrail drafts and simulations | create drafts, tests, simulations, submit for approval |
| Policy approver | pending policy revisions | activate, reject, revoke, rollback within separation-of-duty rules |
| Integration administrator | connectors, sources, agents, identity readiness | validate and submit configuration revisions |
| Operations role | workers, incidents, health, deployment | scoped pause, resume, drills, recovery commands |
| Security administrator | identity, break-glass, security evidence | scoped emergency controls with step-up and receipt |
| Release operator | migration and release evidence | cohort rollout, rollback, and cutover through signed release workflow |

The same principal may hold multiple roles only when the active approval route
permits it. UI visibility never replaces server enforcement.

## 12. Testing Strategy

### 12.1 Unit and component

- projection-to-language mapping;
- all component states;
- command form validation;
- error mapping;
- cache isolation;
- state badge semantics;
- redaction;
- focus management.

### 12.2 Contract and API

- schema validation;
- exact routes and methods;
- tenant and identity binding;
- expected revision and state version;
- descriptor and idempotency binding;
- structured failures;
- durable journal recovery;
- deterministic pagination and filtering.

### 12.3 Integration

- production app factory;
- trusted principal middleware;
- service container ownership;
- SQLite local runtime;
- PostgreSQL implementation when configured;
- worker claim and execution;
- connector attempt ownership;
- source-bound readback;
- audit export.

### 12.4 Browser E2E

- every target operator journey;
- every supported role;
- two-tab races;
- refresh and lost-response recovery;
- network timeout;
- mobile and desktop;
- keyboard-only;
- installed wheel, not only repository dev server.

### 12.5 Adversarial

- authority, tenant, descriptor, state, version, evidence, connector, source,
  secret, replay, injection, timeout, duplicate, and recovery attacks;
- all failures must be fail-closed and leave measurable receipts.

### 12.6 Observation and usefulness

- compare old and new console outcomes during shadow;
- measure completion, safety, latency, conflicts, escalations, and recovery;
- observation data may justify rollout, never bypass a failed kernel gate.

## 13. Required Evidence Artifacts

Store generated evidence under a dedicated temporary or validation directory.
Do not treat untracked local receipts as permanent product truth.

Required schemas:

- console baseline manifest;
- operator-journey coverage manifest;
- command-descriptor adversarial report;
- browser command canary report;
- accessibility report;
- responsive viewport report;
- package smoke report;
- usability qualification report;
- rollout epoch report;
- cutover report;
- rollback report;
- path-removal decision;
- production certification report;
- final closeout receipt.

Every artifact includes:

- schema version;
- tested commit;
- command or runner;
- input and child-artifact hashes;
- test-file ownership;
- failure and critical counters;
- generated time outside the deterministic report hash when necessary;
- explicit supported and unsupported scope.

## 14. Rollback Strategy

Rollback levels:

1. disable one command family;
2. disable one role cohort;
3. disable one tenant;
4. return the tenant to read-only;
5. route `/console` back to the previous asset;
6. restore a previous product-control revision;
7. pause the affected workflow scope.

Rollback must never:

- rewrite action history;
- decrement canonical state version;
- reinvoke a connector;
- delete a receipt;
- silently reactivate an expired revision;
- make compatibility state authoritative.

Every rollout stage must prove its corresponding rollback before expansion.

## 15. Delivery Discipline

- Start every authority or failure behavior with a failing regression.
- Keep commits small enough to associate with one contract or screen family.
- Reread the parent plan, anchor, and worklog after context compaction.
- Preserve unrelated dirty and untracked work.
- Do not delete the old console during build stages.
- Do not enable a browser command before its descriptor, owner, recovery, and
  adversarial tests pass.
- Update anchor and worklog after every admitted stage.
- Rebuild documentation inventory when files or classifications change.
- Run focused tests first, then current-HEAD phase regressions, then browser,
  package, and closeout gates.
- Treat external credentials as secrets even when they are test credentials.
- Never place credentials in commands, receipts, screenshots, logs, or plan
  files.

## 16. Recommended Commit Sequence

1. `test(yuvin): freeze full-console completion baseline`
2. `feat(yuvin): issue server-bound console command descriptors`
3. `feat(console): add typed product API and session capability boundary`
4. `refactor(console): split console-next product shell and screens`
5. `feat(console): complete action case and work queue experience`
6. `feat(console): add canonical action command controls`
7. `feat(yuvin): add product-control command envelopes`
8. `feat(console): add guardrail and approval administration`
9. `feat(console): add integration and trust administration`
10. `feat(console): add workflow onboarding and safety-case activation`
11. `feat(console): add operations audit and developer workspaces`
12. `fix(console): harden accessibility responsive and failure states`
13. `test(yuvin): add console adversarial and recovery campaigns`
14. `feat(yuvin): add console cohort rollout evidence`
15. `feat(yuvin): cut over default console with rollback`
16. `docs(yuvin): record path-specific compatibility decisions`
17. `feat(yuvin): add deterministic full-console closeout`

Actual commits may be split further. Authority contracts and evidence builders
must not be hidden inside large visual commits.

## 17. Final Definition of Done

The repository-local console rebuild is complete only when all statements below
are true:

1. `/console` opens the replacement product console.
2. `/console-next` safely resolves to the same replacement.
3. The old console is restricted to a named compatibility route or removed
   path by path with evidence.
4. Every primary navigation area is implemented.
5. Every target operator journey is browser-tested.
6. Action cases provide complete consequence, authority, evidence, execution,
   readback, obligation, recovery, and audit context.
7. Every enabled command uses a short-lived server-issued descriptor.
8. Every command delegates to one canonical owner.
9. No command displays optimistic success.
10. Stale, expired, ambiguous, unauthorized, and lost-response cases recover
    safely.
11. Guardrails, approval routes, connectors, evidence sources, outcome
    verifiers, and workflow packs use immutable activated revisions.
12. One supported sandbox workflow reaches source-bound `VERIFIED` from the
    onboarding UI when its external dependencies are configured.
13. Required negative drills fail closed.
14. WCAG 2.2 AA automated gates and human qualification have no unresolved
    critical or high defects.
15. All required viewports have no document-wide horizontal overflow or lost
    commands.
16. Package artifacts contain and serve the replacement console.
17. Cutover and rollback are tested.
18. Current-HEAD regressions pass.
19. All critical safety counters equal zero.
20. The deterministic closeout validates twice byte-identically.

A production deployment is complete only when its external certification gates
also pass. Until then, the console must say “repository/local product complete,
deployment certification incomplete” and list the exact blockers.

## 18. Immediate Execution Order

Start with Stage F0 and Stage F1.

The first implementation milestone is not a prettier page. It is a browser-safe
command boundary in which the server issues the exact capability for the exact
action, state, version, tenant, role, and time window. Once that boundary is
proven, the frontend can safely expose action buttons and the remaining product
administration flows can reuse the same command discipline.
