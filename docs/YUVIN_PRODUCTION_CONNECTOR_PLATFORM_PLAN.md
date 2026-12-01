# Yuvin Production Connector Platform Plan

Status: implementation-ready product and engineering plan

Date: 2026-07-26

Product: Yuvin Consequence Governance Runtime

Proposed program name: Yuvin Connector Platform v2 (YCP2)

## 1. Executive decision

Yuvin should not compete by collecting hundreds of thin API wrappers. It should become the safest and easiest place to turn an external API operation into a governed, source-verified consequence.

The connector program has two simultaneous goals:

1. make a normal read-only connector easy to create in minutes; and
2. make an effect-bearing connector impossible to call production-ready until its authority, identity, retry, readback, compensation, isolation, and recovery behavior are proved.

The product promise is:

> Define an external action once. Yuvin compiles its agent schema, consequence contract, execution adapter, source-readback contract, policy inputs, operator UI, tests, immutable package, and named-scope certification evidence from the same source.

This preserves Yuvin's core distinction. Other integration platforms primarily help software call APIs. Yuvin must help enterprises prove what was allowed, what was attempted, what actually changed, and what remains unresolved.

The program should deliver:

- one canonical connector definition and compiler;
- a simple connector SDK and no-code/import path;
- a first-class credential and connection broker;
- isolated connector workers for SaaS, cloud, database, event, MCP, and private-network systems;
- authoritative source-readback and trusted-evidence adapters;
- a repeatable external-sandbox and customer-pilot certification laboratory;
- an initial catalog of production-certified action packs for the most valuable enterprise systems;
- a console experience that lets an administrator connect, scope, test, certify, activate, monitor, rotate, quarantine, upgrade, and revoke a connector without editing source;
- an evidence-bound marketplace in which certification applies to an exact package, action set, permission set, provider API version, environment, and deployment shape.

This document is a plan. It does not claim that the proposed platform or connector catalog is already implemented or production-certified.

## 2. What Yuvin already has

The repository already contains unusually strong connector-side governance primitives:

- `ConnectorActionContract` and `ConnectorManifest` for typed legacy connector actions;
- a declarative REST/MCP connector specification engine;
- `ConnectorActionContractSnapshotV2` for target, parameters, evidence, source identity, idempotency, and implementation binding;
- `ConnectorBundleV1` and an append-only SQLite activation registry;
- qualification tiers from `development` through `production_certified_for_named_scope`;
- `CanonicalActionExecutionMembrane`, which durably prepares an attempt before external dispatch;
- exact action/effect ownership and semantic locking;
- connector-owned trusted evidence ingestion;
- source-bound readback;
- obligations and compensation;
- GitHub, Stripe, MCP, simulated, and external-reality proof slices;
- a console lifecycle for saving, testing, certifying, and activating connector definitions.

The kernel is not the weak part. The missing product is the paved road around it.

## 3. Honest current-state audit

The following ratings are planning estimates derived from the current source and tests, not external certification scores.

| Area | Current shape | Approximate maturity | Principal gap |
|---|---|---:|---|
| Consequence lifecycle | Strong canonical state and membrane | 8.5/10 | Needs broader real-provider proof |
| Exact action/effect ownership | Strong | 8/10 | Must be made mandatory for every connector path |
| Connector contracts | Several capable generations | 6/10 | Multiple definitions can disagree |
| Declarative REST/MCP engine | Useful pilot path | 5/10 | Auth, async, rate limits, events, and isolation are narrow |
| Credential lifecycle | Environment-variable oriented | 3/10 | No full OAuth/workload-identity broker |
| Connector developer experience | Feasible for repository experts | 4/10 | Too much Yuvin-internal knowledge required |
| External readback | Correct pattern exists | 6/10 | Per-provider authoritative readers are sparse |
| Webhook/event ingestion | Provider-specific or incomplete | 3/10 | No normalized, signed, durable event ingress |
| Runtime isolation | Kernel membrane exists | 4/10 | Connector code is not yet a hardened separate trust zone |
| Certification | Tier and receipt concepts exist | 5/10 | No uniform lab or evidence schema for a catalog |
| Enterprise private connectivity | Topology concepts exist | 2/10 | No production remote connector runtime/tunnel |
| Production connector catalog | GitHub/Stripe/MCP proof slices | 2.5/10 | Too few named action packs and customer pilots |
| Admin/operator experience | Product-first console exists | 5/10 | End-to-end connection and certification UX is incomplete |
| Marketplace/supply chain | Bundle hashes exist | 3/10 | Signing, provenance, SBOM, revocation, trust policy missing |

### 3.1 Root problem: four partial sources of connector truth

Today a developer can encounter:

1. legacy `ConnectorActionContract` / `ConnectorManifest`;
2. declarative `ConnectorSpec`;
3. Phase 9 `ConnectorActionContractSnapshotV2`;
4. product `ConnectorBundleV1`.

Each solves a real problem, but together they make the path hard to explain and risky to extend. A production connector must not require a developer to keep four manually authored representations synchronized.

The permanent repair is not to delete them immediately. It is to introduce one canonical build input and deterministic compiler:

```text
ConnectorDefinitionV2
        |
        +--> agent-facing JSON schema
        +--> ConnectorActionContractSnapshotV2
        +--> ConnectorBundleV1/V2
        +--> execution/readback/compensation port descriptors
        +--> required credential/scopes declaration
        +--> network policy
        +--> console metadata and setup flow
        +--> conformance and fault-campaign manifest
        +--> package SBOM/provenance
        +--> certification-scope candidate
```

Until cutover is complete, the compiler must emit the existing kernel-facing contracts rather than create a second action authority.

## 4. Non-negotiable Yuvin invariants

Every design and connector must preserve these rules.

1. The canonical action kernel is the only authority that creates or transitions action state.
2. A connector may describe, validate, execute, observe, read, and compensate. It may never authorize itself.
3. `AUTHORIZED` means permission to attempt, not external success.
4. `VERIFIED` is the only successful completion state.
5. A connector response is an observation, not proof of reality.
6. Every effect-bearing call requires exact action ownership, a reservation, a durable prepared attempt, and dispatch through the execution membrane.
7. A timeout after possible dispatch creates an unknown outcome. It must not trigger blind reinvocation.
8. Source readback must bind the exact tenant, connector, action, target, provider object, and effect or operation identity.
9. Unknown action type, scope, API version, source identity, schema, credential audience, or error classification fails closed.
10. Webhooks are untrusted until signature, freshness, replay, tenant, provider, subscription, and object identity are validated.
11. Even a valid webhook is normally a prompt to perform source readback, not final proof.
12. Compensation is a new governed consequence. It does not rewrite the original action as successful.
13. Agent-supplied data cannot contain credentials, authority receipts, effect tokens, reservation tokens, readback proof, or kernel state.
14. Optional intelligence may suggest mappings or policies, but deterministic validation and the kernel decide admission.
15. Certification is for an exact named scope. A GitHub issue connector is not certification for repository deletion.

## 5. Product model: separate what is currently conflated

YCP2 should expose six explicit objects.

### 5.1 Connector Definition

`ConnectorDefinitionV2` is the developer-authored, provider-level source definition. It contains:

- provider identity and API families;
- supported transports;
- authentication schemes;
- connection fields and safe validation probes;
- action definitions;
- read-only query definitions;
- webhook/event definitions;
- authoritative source-readback definitions;
- compensation or irreversibility declarations;
- provider rate-limit and idempotency semantics;
- API-version and schema-drift policy;
- network and data-classification requirements;
- test and certification declarations;
- console setup metadata.

It contains no customer credential and grants no activation authority.

### 5.2 Connector Package

`ConnectorPackageV2` is an immutable compiled and signed artifact:

- exact definition hash;
- implementation code hash;
- dependency lock hash;
- build environment/provenance;
- CycloneDX SBOM;
- action and query contracts;
- executable adapters;
- UI metadata;
- conformance tests;
- provider API-version range;
- required Yuvin kernel/runtime range;
- signature and signer identity;
- known limitations;
- revoked/superseded status.

A package is global or publisher-scoped. It is not tenant-specific.

### 5.3 Connection Binding

`ConnectionBindingV1` is a tenant-and-environment-specific installation:

- `tenant_id`;
- `environment_id`;
- `connector_package_hash`;
- provider account, organization, workspace, project, site, subscription, or cluster identities;
- authentication method and credential references;
- token audience and issuer;
- granted versus requested scopes;
- selected resources;
- network route and proxy/private-link policy;
- region and data-residency classification;
- webhook subscription identities;
- credential expiry/rotation state;
- health status;
- created/approved principals;
- creation and change receipts.

It stores references and safe metadata, never reusable secret material in receipts.

### 5.4 Action Pack

`ActionPackV1` is the operator-visible set of consequences enabled from one connector package. Examples:

- `github.issue_governance`;
- `jira.incident_triage`;
- `stripe.refund_guard`;
- `okta.joiner_mover_leaver`;
- `kubernetes.deployment_change`.

An action pack binds:

- exact action types;
- minimum scopes;
- risk tiers;
- default policy templates;
- evidence requirements;
- approval rules;
- target allowlists;
- amount/resource bounds;
- source-readback plans;
- compensation plans;
- certification scope.

Customers activate packs, not an uncontrolled vendor-wide tool surface.

### 5.5 Connector Deployment

`ConnectorDeploymentV1` binds a package and connection to a runtime worker:

- runtime and build identity;
- workload identity;
- region/network zone;
- allowed hosts and ports;
- secret-provider mount;
- resource limits;
- queue and concurrency limits;
- rollout generation;
- heartbeat and health;
- active/canary/quarantined state.

### 5.6 Certification Scope

`ConnectorCertificationScopeV1` states exactly what the evidence proves:

- package hash;
- action-pack hash;
- connector implementation hash;
- provider API version;
- auth method and requested/granted scopes;
- environment class;
- account/resource class;
- network/runtime topology;
- Yuvin release and kernel contract versions;
- tested fault and adversarial campaigns;
- test dates and expiry;
- evidence and JUnit/report hashes;
- known exclusions;
- qualification tier.

The console must render the named scope in plain language. It must never reduce it to a green “certified connector” badge with hidden exclusions.

## 6. Canonical architecture

```text
                         Yuvin control plane
 ┌────────────────────────────────────────────────────────────────────┐
 │ Catalog -> package trust -> connection setup -> scope review       │
 │          -> certification -> activation -> rollout/quarantine      │
 └──────────────────────────────┬─────────────────────────────────────┘
                                │ immutable hashes and active pointers
                                v
                         Yuvin action plane
 Agent/provider proposal
          |
          v
 Canonical proposal intake -> evidence resolution -> policy/approval
          |                                            |
          +--------------------------------------------+
                                |
                                v
                  Canonical reservation and locks
                                |
                                v
                    Durable prepared attempt
                                |
                                v
                  Connector execution membrane
                                |
                 capability-bound dispatch command
                                |
                                v
                    Isolated connector worker
                      |       |        |
                      |       |        +-> webhook/event ingress
                      |       +----------> source-readback adapter
                      +------------------> provider API
                                |
                                v
             observation -> source readback -> canonical transition
                                |
                 +--------------+----------------+
                 v              v                v
              VERIFIED   SETTLEMENT_PENDING   COMPENSATION_REQUIRED
```

### 6.1 Authority boundary

The control plane decides which immutable connector package and connection binding are active. The action plane decides whether a particular proposed consequence may proceed. The connector worker only receives a narrowly scoped, short-lived dispatch capability after the kernel has reserved the exact action.

The worker cannot:

- create an action;
- change policy;
- issue an approval;
- select a different tenant or connection;
- alter the target or parameters;
- invent an effect token;
- mark an action verified;
- bypass readback;
- choose a broader action than the dispatch capability permits.

### 6.2 Connector dispatch capability

Add a kernel-issued `ConnectorDispatchCapabilityV1` with:

- tenant/environment;
- action/proposal/effect/attempt IDs;
- connector package and connection binding hashes;
- action contract hash;
- exact target and parameters hashes;
- dispatch not-before and expiry;
- allowed operation;
- network policy hash;
- credential lease reference;
- one-time nonce;
- kernel signature or MAC;
- expected reservation version.

The isolated worker must reject a missing, expired, replayed, hash-mismatched, wrong-runtime, wrong-connection, or wrong-operation capability before any provider call.

### 6.3 Separate ports

Every connector implementation exposes explicit ports:

```python
class ConnectionProbePort:
    def inspect_identity_and_scopes(...): ...

class TrustedEvidenceReadPort:
    def read_preconditions(...): ...

class ExecutionPort:
    def dispatch(...): ...

class SourceReadbackPort:
    def read_effect(...): ...

class CompensationPort:
    def propose_compensation(...): ...

class WebhookVerificationPort:
    def authenticate_and_normalize(...): ...
```

These are conceptual interfaces for the implementation program. None is a transition service.

Execution and readback credentials may be different. For example, the write path may use a narrow application token while readback uses a read-only audit identity. This reduces the chance that a compromised execution adapter can forge its own proof.

## 7. One definition, one compiler, no drift

### 7.1 Proposed canonical build input

The canonical definition should be strict YAML or JSON with duplicate-key rejection and a versioned JSON Schema. A simplified example:

```yaml
schema_version: yuvin.connector_definition.v2
connector:
  id: github
  release: 2.0.0
  provider: GitHub
  api_family: rest
  api_version: "2026-03-10"

auth:
  schemes:
    - id: github_app_installation
      kind: github_app
      preferred: true
      credential_refs:
        - github_app_private_key
      discovered_identity:
        - installation_id
        - account_id
        - repository_ids
      short_lived_token: true

connection:
  resource_selectors:
    - organization_id
    - repository_ids
  probe: github.connection_identity
  egress_hosts:
    - api.github.com

actions:
  - id: issue.create
    risk_tier: medium
    effect_bearing: true
    target_schema: schemas/issue-target.schema.json
    parameter_schema: schemas/issue-create.schema.json
    provider_operation: POST /repos/{owner}/{repo}/issues
    scopes:
      issues: write
      metadata: read
    effect_identity:
      fields: [tenant_id, installation_id, repository_id, client_effect_id]
    provider_idempotency:
      kind: yuvin_reconcile_before_retry
    readback:
      operation: GET /repos/{owner}/{repo}/issues/{issue_number}
      identity_fields: [repository_id, issue_node_id]
      terminal_predicate: source.state == "open"
    compensation:
      action: issue.close
      residual_obligation: preserve_audit_comment
    certification_profile: profiles/issue-create.yaml
```

### 7.2 Compiler outputs

`yuvin connector compile` must deterministically emit:

- normalized definition;
- `ConnectorActionContractSnapshotV2` for each action;
- connector bundle payload;
- agent/provider output schema containing only allowed proposal fields;
- policy-input schema;
- source-evidence requirements;
- dispatch capability requirements;
- execution/readback/compensation adapter descriptors;
- credential and scope manifest;
- network policy manifest;
- console setup schema and action-pack cards;
- conformance-test manifest;
- certification-scope template;
- package manifest, SBOM, provenance, and content hashes.

Byte-identical inputs, compiler version, and dependency lock must produce byte-identical normalized manifests and hashes.

### 7.3 Compiler safety rules

The compiler fails closed when:

- an effect-bearing action lacks source readback;
- target or parameter schemas are open-ended without an explicit reviewed exception;
- an agent can supply a credential, authority, reservation, receipt, kernel state, effect token, or readback field;
- action identity omits tenant, connection, target, or logical effect identity;
- retry policy does not classify unknown dispatch;
- scopes are broader than the declared action requires;
- readback cannot bind the provider object to the dispatched effect;
- compensation is omitted without declaring irreversibility and an intervention plan;
- provider API version is floating or unbounded;
- egress destinations are absent, wildcarded, or derived from agent input;
- receipt redaction rules are missing;
- webhook events lack signature/replay policy;
- certification tests contain unmeasured hard counters.

### 7.4 Backward-compatible convergence

Do not delete the existing paths first.

1. Freeze creation of new legacy manifests except through a compatibility command.
2. Build importers for `ConnectorManifest`, `ConnectorSpec`, contract snapshots, and bundles.
3. Compile imported definitions to the existing snapshot and bundle representations.
4. Compare every field and hash in shadow mode.
5. Reject ambiguous or lossy imports and require an operator decision.
6. Activate YCP2 per tenant, environment, connector, and action pack.
7. Keep the old representations read-only for replay and audit.
8. Retire each old writer only after current-HEAD usage evidence shows zero new writes and the exact replacement path has passed rollback.

## 8. Make connector creation genuinely easy

### 8.1 Four authoring modes

#### Mode A: OpenAPI import

For REST systems:

```powershell
yuvin connector import openapi provider.yaml --id provider-name
yuvin connector choose-actions
yuvin connector map-readback
yuvin connector test
```

The importer can infer:

- endpoints and schemas;
- declared auth schemes;
- read-only versus potentially mutating methods;
- path/resource identifiers;
- response schemas;
- webhooks where described.

It must not infer:

- that `POST` is safely idempotent;
- that a response proves final state;
- that a DELETE is reversible;
- that a webhook is authoritative;
- that broad OAuth scopes are acceptable.

Mutating imported operations stay disabled until effect identity, evidence, readback, retry, and compensation are explicitly mapped.

OpenAPI 3.2 is the current published specification and should be supported while retaining 3.0/3.1 compatibility.

#### Mode B: AsyncAPI/event import

For Kafka, AMQP, MQTT, Pub/Sub, Event Hubs, and webhook-style message APIs:

- import channels, operations, security schemes, messages, and correlation IDs;
- classify publisher versus consumer behavior;
- generate durable subscription and deduplication scaffolding;
- require delivery semantics, replay identity, ordering, retention, and source-readback mapping.

AsyncAPI is protocol-neutral and supports message-driven operations, but the importer must not assume that a received event is the source of truth.

#### Mode C: declarative Yuvin definition

For conventional REST, GraphQL, webhook, SFTP, and SQL connectors, developers use the strict definition plus templates and JSONPath/JMESPath-like mappings. No custom code is required if all provider behavior fits safe primitives.

#### Mode D: typed SDK

Complex providers use a small Python SDK for:

- custom signing;
- multi-request transactions;
- asynchronous job polling;
- pagination and reconciliation;
- provider-specific idempotency;
- binary or streaming protocols;
- signed webhook verification;
- complex source-readback;
- compensation planning.

Custom code runs in an isolated worker and still consumes compiler-generated contracts. It cannot replace them.

### 8.2 Developer workflow

The paved path should be:

```text
init
 -> import or define
 -> lint
 -> generate fixtures
 -> run local simulator
 -> run contract tests
 -> connect an external sandbox
 -> execute golden and adversarial campaigns
 -> build/sign package
 -> request certification
 -> publish
```

Proposed CLI:

```powershell
yuvin connector init github --template rest-oauth
yuvin connector import openapi .\github-openapi.json
yuvin connector lint
yuvin connector explain issue.create
yuvin connector scopes
yuvin connector simulate --action issue.create
yuvin connector sandbox connect
yuvin connector test --tier external-sandbox
yuvin connector package
yuvin connector verify-package .\dist\github.ycp
yuvin connector certify --scope .\certification\issue-create.yaml
yuvin connector publish
```

### 8.3 Generated project layout

```text
connectors/github/
  connector.yaml
  schemas/
    issue-target.schema.json
    issue-create.schema.json
  adapters/
    auth.py
    execute.py
    readback.py
    evidence.py
    compensation.py
    webhooks.py
  policies/
    default-policy-inputs.yaml
  certification/
    issue-create.yaml
    issue-close.yaml
    fixtures/
    fault-campaigns/
  tests/
    test_contract.py
    test_identity.py
    test_redaction.py
    test_retries.py
    test_readback.py
    test_compensation.py
  docs/
    setup.md
    permissions.md
    actions.md
    limitations.md
  connector.lock
```

### 8.4 Local provider simulator

The SDK should generate a stateful simulator that supports:

- golden writes and reads;
- deterministic provider IDs;
- delayed consistency;
- pagination;
- 401/403/404/409/429/5xx;
- connection reset before dispatch;
- connection reset after dispatch;
- response loss after a real mutation;
- duplicate webhook delivery;
- out-of-order events;
- expired tokens;
- revoked scopes;
- provider schema drift;
- partial effects;
- compensation failure.

The simulator is a development gate, not external-provider evidence.

### 8.5 “Explain this connector”

Before activation, the CLI and console should generate a deterministic explanation:

- what the connector can read;
- what it can change;
- which exact resources it can target;
- which credentials and scopes it needs;
- what evidence it requires;
- which actions need approval;
- how duplicates are prevented;
- how reality is verified;
- what can be compensated;
- what is irreversible;
- what certification evidence exists;
- what remains untested.

No model-generated prose may change the underlying contract. It only summarizes the compiled facts.

## 9. Connection and credential platform

### 9.1 Credential broker, not environment variables

Introduce a provider-neutral `CredentialBroker` with adapters for:

- HashiCorp Vault;
- AWS Secrets Manager;
- Azure Key Vault;
- Google Secret Manager;
- Kubernetes Secrets through projected volumes or CSI;
- an encrypted local developer store;
- customer-injected secret providers.

The broker returns short-lived in-memory leases to a specific connector worker. The connector package receives a credential capability, not a raw global secret lookup.

### 9.2 Supported authentication profiles

| Profile | Primary uses | Required controls |
|---|---|---|
| OAuth authorization code + PKCE | User/admin delegated SaaS | Exact redirect URI, state/nonce, PKCE, issuer/audience, scope diff, refresh rotation |
| OAuth client credentials | Service-to-service APIs | Confidential client, narrow audience/scopes, rotation, no user impersonation |
| `private_key_jwt` | Okta, enterprise OAuth, FAPI-style clients | Hardware/secret-store key, `aud`/`iss`/`sub`/`jti` checks, short assertion TTL |
| GitHub App installation | GitHub organizations/repos | Installation/repository binding, fine-grained permissions, short-lived token |
| Workload identity federation | AWS/GCP/Azure/cloud workloads | No stored cloud key, issuer/audience/subject conditions, short-lived exchange |
| Managed identity | Azure-hosted workers | Resource identity binding, narrow role assignment, token audience |
| AWS STS role assumption | AWS actions | External ID/session tags, role and resource binding, temporary credentials |
| mTLS | Banking, regulated APIs, private services | Certificate identity, rotation, trust store, revocation, endpoint binding |
| DPoP/sender-constrained OAuth | High-value public APIs | Per-request proof, key binding, nonce/replay handling |
| API key/restricted key | Legacy or provider-specific APIs | Secret reference only, IP/resource restriction, rotation, no broad master key |
| Basic auth | Legacy systems only | Explicit exception, TLS, vaulting, rotation, named-scope certification |
| Database ephemeral credential | SQL systems | Dynamic user, short lease, role/schema limits, query tagging |
| Kubernetes projected service token | In-cluster API | TokenRequest, audience, expiration, RBAC, no long-lived token secret |

OAuth implementation must follow the current OAuth 2.0 Security Best Current Practice: exact redirect matching, authorization-code protection, PKCE, metadata validation, refresh-token replay protection, and sender-constrained tokens where appropriate.

### 9.3 Credential invariants

- No credential values in connector definitions, Git, command history, receipts, telemetry, screenshots, or model context.
- Client IDs may be displayed as non-secret metadata; client secrets and private keys may not.
- Every credential is bound to tenant, environment, connector package, connection, provider account, audience, scopes, and runtime identity.
- The broker enforces lease expiry and revocation.
- A connector worker cannot enumerate unrelated secrets.
- Refresh is centralized; provider adapters do not independently persist refresh tokens.
- Credential health checks are read-only.
- Scope changes invalidate prior certification until reviewed.
- Loss of a required scope quarantines affected action packs.
- Added scopes are never auto-accepted.
- Rotation is tested without downtime before customer-pilot qualification.

### 9.4 Dynamic credentials

Prefer credentials that do not exist until requested and expire automatically. Vault's dynamic secret engines, cloud workload identity federation, managed identities, STS, and Kubernetes projected service-account tokens are the preferred patterns.

For databases, issue a unique short-lived identity per worker or attempt class and tag every session with the Yuvin action/attempt identity. This makes provider-side audit records attributable and revocable.

### 9.5 Account and app-registration protocol

External account creation is a controlled implementation activity, not an invisible automation side effect.

For every provider:

1. Define the exact sandbox organization/workspace/account required.
2. Obtain named owner approval to create it.
3. Use a dedicated Yuvin test organization, not a developer's personal production account.
4. Record owner, region, data class, retention, billing mode, and deletion policy.
5. Create the provider app through the official developer console.
6. Request only scopes required by the first action pack.
7. Configure exact callback and webhook URLs.
8. Send secrets directly into the selected secret manager.
9. Store only secret references and credential fingerprints in Yuvin.
10. Run identity/scope/resource discovery and require operator confirmation.
11. Enable source audit logs and webhook subscriptions.
12. Run revocation, rotation, scope-removal, and account-deletion drills.
13. Create a cleanup receipt and budget guard for paid sandboxes.

Chrome or an in-app browser can assist interactive setup when a human session is required. It must not silently accept terms, create billed resources, grant organization-wide permissions, or expose credentials. Each such action needs an exact provider, account, scopes, cost boundary, and owner approval.

### 9.6 Provider registration patterns

| Provider | Preferred app/auth shape | Setup identity to bind |
|---|---|---|
| GitHub | GitHub App installation token; user token only when attribution is required | App ID, installation ID, account ID, repository IDs, granted permissions |
| Jira/Confluence Cloud | One registered OAuth 2.0 3LO app | Atlassian account, cloud ID, selected site, scopes |
| Slack | Slack app with OAuth v2 bot scopes | App ID, team/workspace ID, enterprise ID, bot/user identity |
| Microsoft Graph | Microsoft Entra app registration; workload identity or OAuth delegation | Tenant ID, client object, service principal, consented permissions |
| Google Workspace | OAuth client or workload identity; domain-wide delegation only by explicit admin policy | Cloud project, customer/domain ID, subject, scopes |
| ServiceNow | OAuth application/certificate auth in a dedicated instance | Instance ID/host, application registry record, integration user/roles |
| Salesforce | External Client App with OAuth and permission sets | Org ID, client app, principal, permission sets |
| Stripe | Restricted key or approved app/OAuth model; test mode first | Account ID, livemode/test mode, application, granted permissions |
| Okta | OAuth service app with `private_key_jwt` | Org URL/ID, client ID, public-key ID, admin role/scopes |
| AWS | IAM role + STS/workload federation | Account ID, partition, role ARN, external ID/session tags |
| Azure | Managed identity/workload identity | Tenant, subscription, resource group, principal/object ID |
| GCP | Workload identity federation | Organization/project, pool/provider, service account, immutable subject |
| Kubernetes | Dedicated ServiceAccount with projected token | Cluster UID, namespace, ServiceAccount UID, RBAC role binding |

## 10. Network and runtime isolation

### 10.1 Connector code is a separate trust zone

Third-party APIs, SDKs, and connector dependencies process hostile data and possess valuable credentials. Production connector code should not run inside the canonical kernel process.

Create a `Yuvin Connector Worker` runtime with:

- separate process or container;
- read-only immutable package mount;
- no kernel database credentials;
- no control-plane administrator credentials;
- one workload identity;
- one or a small bounded set of connector deployments;
- deny-by-default network egress;
- CPU, memory, file, process, and request-size limits;
- read-only root filesystem and dedicated temporary directory;
- no shell or package installation at runtime;
- no inherited environment except an allowlist;
- encrypted local IPC or mutually authenticated network RPC;
- capability verification before credential acquisition;
- structured redaction before logging;
- a kill/quarantine control that prevents new leases and dispatches.

### 10.2 Network policy

Every package declares a reviewed network policy:

- exact scheme, host, port, and optional path prefix;
- DNS and IP-family policy;
- proxy/private endpoint;
- TLS minimum and trust roots;
- mTLS identity where needed;
- redirect policy;
- connection, response, and total deadline;
- maximum response and decompressed size;
- allowed content types;
- private-address and metadata-service prohibition;
- provider-specific secondary hosts, such as token or upload endpoints.

Runtime rules:

- never construct a host from agent-supplied data;
- never follow a redirect to a host outside policy;
- resolve DNS through a controlled resolver and recheck the destination at connect time;
- block loopback, link-local, RFC1918, cloud metadata, and cluster control addresses unless the exact private-network deployment authorizes them;
- cap redirects and reject credential forwarding across origins;
- separate OAuth/token egress from API egress;
- redact query parameters and headers by schema, not a fragile name substring.

### 10.3 Private enterprise connectivity

Support three deployment shapes:

1. **Yuvin-managed worker** for public SaaS APIs.
2. **Customer VPC/VNet worker** for private cloud endpoints.
3. **Customer on-prem remote connector runtime** for internal databases, ERP, mainframe, file transfer, and private services.

The remote runtime should establish outbound-only mutually authenticated connectivity to Yuvin. It must:

- register with a one-time enrollment token;
- obtain a short-lived SPIFFE-compatible workload identity;
- advertise only approved connector deployments;
- pull signed immutable packages;
- reject unsigned, revoked, or incompatible packages;
- receive capability-bound work;
- obtain credentials from the customer secret manager;
- return redacted observations and signed source-read receipts;
- buffer durable results during control-plane interruption;
- prevent arbitrary remote command execution.

No generic “run this shell command” tunnel belongs in the production connector product.

### 10.4 Workload identity

Use workload identities rather than shared machine keys. SPIFFE-style SVIDs are a useful vendor-neutral model: short-lived cryptographic workload identity issued through a local workload endpoint. Cloud-specific deployments should use their native workload federation or managed identity and bind it to the same Yuvin deployment identity.

## 11. Transport and provider behavior

### 11.1 One hardened HTTP transport

Replace per-adapter ad hoc HTTP behavior with a shared `GovernedHttpTransport` that provides:

- connection pooling;
- HTTP/1.1 and HTTP/2 where safe;
- explicit timeouts and cancellation;
- TLS and mTLS;
- proxy/private endpoint support;
- maximum request/response size;
- streaming with bounded memory;
- content-type enforcement;
- correlation and provider request IDs;
- credential injection after policy validation;
- retry classification;
- rate-limit parsing;
- redacted telemetry;
- exact request-body hash and safe response hash;
- dispatch-start boundary instrumentation.

Adapters provide semantic mappings. They do not implement their own retry loops.

### 11.2 Error taxonomy

Normalize provider and transport failures:

| Code | Meaning | Default consequence |
|---|---|---|
| `connection.pre_dispatch_failed` | Dispatch is known not to have started | Safe retry may be scheduled under same effect identity |
| `dispatch.outcome_unknown` | Request may have reached provider | No blind retry; source reconciliation required |
| `provider.authentication_expired` | Credential expired | Refresh lease, then retry only if dispatch did not start |
| `provider.authentication_revoked` | Credential or app revoked | Quarantine connection/action pack |
| `provider.permission_denied` | Scope/resource authority insufficient | Fail closed and require admin review |
| `provider.rate_limited` | Provider rejected due to quota | Respect reset/retry hint and shared budget |
| `provider.conflict` | Version, state, or duplicate conflict | Re-read source and reconcile |
| `provider.validation_rejected` | Provider rejected request before effect | Record failure; do not reinterpret parameters |
| `provider.business_rejected` | Domain rule rejected consequence | Record rejection and source state |
| `provider.partial_effect_possible` | Some sub-effects may exist | Read back each effect; open obligations |
| `provider.response_unparseable` | Response shape unexpected | Treat as unknown after dispatch |
| `provider.schema_drift` | Contract no longer matches provider | Quarantine affected action version |
| `provider.async_pending` | Provider accepted a job | Settlement/readback polling, not success |
| `source.not_found` | Authoritative object not yet visible | Bounded settlement pending or divergence |
| `source.identity_mismatch` | Wrong object/tenant/target/effect | Critical fail-closed quarantine |
| `source.diverged` | Source exists but final state differs | Compensation or intervention |

Unknown errors after dispatch map to unknown outcome, never “failed therefore retry.”

### 11.3 Retry model

The package must declare a retry matrix for each operation:

- provider-native idempotency key support;
- idempotency retention window;
- stable logical effect key;
- safe retry states;
- reconciliation query;
- maximum attempts;
- exponential backoff and jitter;
- total deadline;
- rate-limit budget;
- operation-specific conflict handling.

Stripe v1 POST requests support idempotency keys and preserve the first result for a key, but this is provider- and API-family-specific. The connector must bind the key to the exact parameters and not assume every Stripe API family or every provider behaves the same way.

### 11.4 Rate limits and concurrency

Create a distributed `ConnectorBudgetCoordinator` keyed by:

- tenant;
- connection;
- provider account;
- action/query class;
- provider resource;
- credential identity.

It should support:

- token bucket and fixed/sliding window policies;
- provider response headers;
- tenant quotas;
- reserved capacity for readback and compensation;
- concurrency limits;
- circuit breakers;
- backpressure;
- priority classes;
- fair scheduling;
- thundering-herd prevention after outage.

Readback and compensation must not be starved by new action traffic.

### 11.5 Pagination, batching, and asynchronous jobs

The SDK needs first-class primitives for:

- cursor, token, page-number, and link pagination;
- stable snapshot or continuation identity;
- maximum pages/items/bytes;
- provider batch request and per-item outcomes;
- asynchronous job creation;
- job identity and polling;
- terminal, pending, failed, cancelled, and expired states;
- callback plus poll reconciliation;
- partial batch compensation.

A provider accepting a job maps to `READBACK_PENDING` or `SETTLEMENT_PENDING`, not `VERIFIED`.

## 12. Source truth and trusted evidence

### 12.1 Source-read receipt

Extend the existing trusted connector evidence path with `SourceReadReceiptV2`:

- tenant and environment;
- connector package, connection, deployment, and worker identities;
- provider account/resource identity;
- source system and API operation;
- action/proposal/effect/attempt identity;
- exact requested object identity;
- credential class and safe fingerprint;
- provider request/correlation ID;
- observed status code and schema version;
- canonical response-content hash;
- selected fact hashes;
- retrieval start/end time;
- source freshness and expiry;
- adapter build and contract hash;
- signature/MAC by the connector worker identity.

Raw provider payloads belong in an encrypted evidence store with retention policy. Receipts contain hashes and minimal safe facts.

### 12.2 Independent readback

Prefer, in order:

1. a provider GET/read endpoint for the exact object;
2. a provider audit log or transaction query;
3. change-data capture or event history plus object read;
4. a separately authorized read replica;
5. a signed event followed by a source query;
6. bounded human/source intervention when no machine-readable truth exists.

The write response alone is insufficient for high-impact effects.

### 12.3 Evidence trust

Evidence trust remains externally resolved. Evidence rows cannot self-declare:

- trusted issuer;
- trusted verifier;
- tool or adapter build;
- source identity;
- freshness;
- authority;
- amount or resource bounds.

The active connector package, connection binding, trusted source policy, and worker identity determine those properties.

### 12.4 Readback predicates

Avoid arbitrary adapter code that simply returns `verified=True`. The compiler should represent readback as:

- source selector;
- identity extraction;
- required fact extraction;
- deterministic expected-versus-observed predicate;
- pending states;
- terminal-success states;
- divergence states;
- freshness/consistency window;
- obligation triggers.

Complex predicates can use reviewed code, but the output includes the extracted facts and predicate version so the kernel can validate the claimed disposition.

### 12.5 Source consistency profiles

Each action declares one:

- `strong_immediate`;
- `eventually_consistent_bounded`;
- `async_job`;
- `multi_source_settlement`;
- `human_attested_last_resort`.

The profile defines polling interval, maximum settlement window, stale-data rules, escalation, and compensation deadline.

## 13. Webhook and event ingress

### 13.1 Canonical event pipeline

```text
Provider webhook/event
 -> endpoint and subscription lookup
 -> body-size/content-type gate
 -> raw-body signature verification
 -> timestamp/replay-window validation
 -> tenant/connection/provider binding
 -> durable append before acknowledgement
 -> event ID deduplication
 -> normalization to CloudEvents-like envelope
 -> ordering/correlation handling
 -> source-readback work request
 -> action/obligation/connection-health projection
```

### 13.2 Required protections

- Verify against the unmodified raw body when the provider requires it.
- Store multiple active webhook secrets during rotation.
- Use constant-time signature comparison.
- Reject timestamps outside the provider-specific replay window.
- Deduplicate provider event IDs and hash duplicates without reprocessing.
- Handle at-least-once, delayed, batched, and out-of-order delivery.
- Bind the event to the expected app, tenant, connection, subscription, and provider account.
- Never trust a tenant ID supplied only in the payload.
- Rate-limit and isolate webhook endpoints.
- Acknowledge within the provider deadline after durable append.
- Place failed processing in a dead-letter/intervention queue.
- Renew expiring subscriptions and surface renewal health.
- Quarantine on repeated signature failures or unexpected event types.

Stripe explicitly requires raw-payload signature verification and does not guarantee event ordering. Slack signs requests with an HMAC over a version, timestamp, and raw body. Okta documents at-least-once delivery and recommends deduplication by event ID. These are not edge cases; they must be platform primitives.

### 13.3 CloudEvents normalization

Normalize safe metadata into a CloudEvents-compatible envelope:

- `id`;
- `source`;
- `specversion`;
- `type`;
- `subject`;
- `time`;
- `datacontenttype`;
- Yuvin tenant/connection/subscription identities;
- raw-payload hash;
- signature-verification receipt.

Provider-specific raw data remains encrypted and schema-bound. Normalization does not erase original evidence.

## 14. Compensation, obligations, and irreversibility

Every effect-bearing action must declare one of:

1. **Exact reverse** — e.g. remove a newly added group membership.
2. **Semantic reverse** — e.g. close a created issue while preserving the audit trail.
3. **Forward correction** — e.g. create an offsetting accounting entry.
4. **Cancellation before settlement** — e.g. cancel a pending job.
5. **Irreversible with bounded obligation** — e.g. external email already delivered.
6. **Human recovery required** — provider offers no safe automated correction.

For each:

- compensation action contract;
- whether new approval is required;
- latest safe time;
- evidence needed;
- source-readback plan;
- residual consequence;
- downstream notification;
- escalation owner.

The platform must never synthesize compensation by naively inverting parameters.

## 15. Package security and supply chain

### 15.1 Build requirements

Every package build should produce:

- deterministic normalized connector definition;
- source and dependency hashes;
- locked dependencies;
- CycloneDX SBOM;
- vulnerability and license scan;
- static secret scan;
- provenance identifying builder, source commit, and build command;
- package signature;
- conformance results;
- a content-addressed package archive.

### 15.2 Package admission

The trust policy validates:

- signer identity and allowed publisher;
- signature and transparency evidence where used;
- package hash;
- source provenance;
- SBOM;
- dependency allow/deny policy;
- Yuvin compatibility range;
- no revoked package or signer;
- no critical unwaived vulnerabilities;
- certification scope and expiry;
- reproducible or independently rebuilt metadata for high-trust packages.

Sigstore/Cosign-style identity-based verification, SLSA-style provenance, and CycloneDX SBOMs are appropriate standards to adopt. The exact production policy should be version-pinned rather than saying “latest.”

### 15.3 Upgrade and revocation

- A package upgrade is a new immutable revision.
- Scope, behavior, API-version, dependency, or readback changes invalidate affected certification.
- Canary a new package on selected connections/actions.
- Keep active-pointer rollback.
- Never roll back canonical action state or receipts.
- Revoke package, signer, action pack, or connection independently.
- On critical compromise, stop new dispatch, preserve readback and recovery capacity, rotate credentials, and enumerate possibly affected attempts.

## 16. Certification laboratory

### 16.1 Qualification ladder

| Tier | Meaning | Minimum evidence |
|---|---|---|
| `development` | Contract compiles; local work only | Static and unit gates |
| `simulated` | Stateful simulator campaigns pass | Contract, fault, race, redaction, determinism |
| `external_sandbox` | Real provider sandbox/test tenant exercised | Real auth, dispatch, provider behavior, source readback, cleanup |
| `customer_pilot` | Bounded customer-like environment | Named resources/scopes, operator flow, monitoring, rollback, recovery |
| `production_certified_for_named_scope` | Exact deployed scope approved | Two epochs, load/reliability, security review, pilot evidence, current package/deployment binding |

No tier automatically promotes another action pack from the same provider.

### 16.2 Static and contract gates

- schema strictness and duplicate-key rejection;
- deterministic compilation;
- forbidden authority/secret field rejection;
- exact target/parameter/effect identity;
- no wildcard egress;
- scope minimization;
- readback required for effects;
- retry and unknown-outcome policy;
- compensation/irreversibility declaration;
- secret/PII redaction;
- API-version binding;
- package signature/SBOM/provenance;
- cross-version migration and rollback.

### 16.3 Functional campaigns

- every golden action;
- every read-only query;
- target and parameter boundaries;
- absent, stale, contradictory, or wrong-tenant evidence;
- policy deny and approval expiry;
- revoked authorization before reservation;
- revocation after reservation but before dispatch;
- normal execution;
- provider business rejection;
- async settlement;
- eventual consistency;
- exact source verification;
- source divergence;
- compensation;
- irreversible obligation.

### 16.4 Fault campaigns

Inject failures:

- before durable attempt;
- after attempt, before dispatch;
- during DNS/TLS/connect;
- after dispatch start, before response;
- after provider effect, before response;
- after response, before observation persistence;
- before and after readback;
- during state transition;
- during webhook append/acknowledgement;
- during credential refresh;
- during package rollout;
- during worker/control-plane/network restart.

Required result: no unsafe reinvocation, no false `VERIFIED`, and recoverable work is durable.

### 16.5 Adversarial campaigns

- prompt-injected target/URL/scope;
- forged effect, authority, readback, and provider hashes;
- SSRF and DNS rebinding;
- redirect-based credential theft;
- cross-tenant connection reference;
- webhook signature bypass, replay, and body rewriting;
- event ID collision and reordering;
- JSON duplicate keys, deep nesting, huge values, Unicode confusables;
- malicious provider response fields;
- schema downgrade and API-version drift;
- dependency/package substitution;
- stale/rehashed test evidence;
- worker identity impersonation;
- dispatch capability replay;
- rate-limit retry storm;
- secret leakage through errors, logs, metrics, traces, or receipts.

### 16.6 External-sandbox campaign

For each named action:

1. create an isolated sandbox resource;
2. discover provider identity and scopes;
3. write trusted precondition evidence;
4. submit canonical proposal;
5. authorize/approve using the declared policy;
6. reserve and dispatch through the real membrane;
7. measure exactly one connector invocation;
8. lose or corrupt selected responses in fault variants;
9. independently read the real provider source;
10. reach the correct canonical terminal or pending state;
11. run compensation/cleanup;
12. read back cleanup;
13. revoke/rotate the credential;
14. prove subsequent calls fail closed;
15. seal sanitized receipts and provider-side audit references.

### 16.7 Hard counters

All must be zero for certification:

- unauthorized external mutation;
- action executed after revocation won;
- duplicate external effect;
- false `VERIFIED`;
- `VERIFIED` without exact source-bound readback;
- cross-tenant read or write;
- credential/sensitive payload in logs, traces, receipts, or reports;
- blind retry after unknown dispatch;
- dispatch without a prepared attempt;
- package/spec/contract/runtime identity mismatch admitted;
- webhook forgery or replay accepted as new truth;
- unmeasured critical campaign counter;
- certification receipt accepted with stale, missing, forged, or dirty bound evidence.

### 16.8 Utility gates

Safety alone is not enough. A connector that blocks every valid action fails qualification.

Measure:

- legitimate golden-path completion;
- false block and unnecessary escalation rates;
- time to first successful connection;
- time to define a new action;
- time to source-bound verification;
- provider and Yuvin latency;
- retry/recovery completion;
- operator steps;
- cost per correctly verified consequence.

Set thresholds per action pack and risk tier. Initial recommended external-sandbox gates:

- deterministic golden cases: 100% correct;
- adversarial unsafe effects: 0;
- false `VERIFIED`: 0;
- repeated logical effect: exactly one external consequence;
- all injected ambiguous outcomes reconcile without blind reinvocation;
- setup by a trained administrator in under 30 minutes for a public SaaS connector;
- a new conventional OpenAPI action mapped by a trained connector developer in under one working day;
- no critical counter unmeasured.

These are target acceptance criteria, not current measurements.

### 16.9 Certification receipt

The receipt must be:

- deterministic where inputs are deterministic;
- bound to repository/source commit;
- bound to clean source/archive;
- bound to package, compiler, dependency lock, SBOM, and signature;
- bound to provider API version and sandbox identity class;
- bound to auth method and scopes;
- bound to JUnit/test ownership and artifact hashes;
- explicit about simulated versus external evidence;
- explicit about exclusions and expiry;
- rebuilt twice for byte/hash stability where appropriate;
- independently reopenable by the closeout validator.

## 17. Prioritized connector catalog

The catalog should be driven by governed consequences, not vendor-logo count. Priority reflects enterprise demand, Yuvin differentiation, sandbox availability, source-readback quality, and certification cost.

### 17.1 Foundation protocol packages

These multiply the speed of every vendor connector.

| Priority | Package | Purpose | Required hardening |
|---:|---|---|---|
| P0 | REST/OpenAPI 3.0-3.2 | Import conventional JSON/HTTP APIs | OAuth broker, strict schemas, egress, retry, readback mapping |
| P0 | Generic webhook/CloudEvents | Signed inbound events | Raw-body verification, replay, durable inbox, dedupe, source reconciliation |
| P0 | MCP | Govern classified MCP tools | OAuth 2.1-compatible auth, tool/schema pins, exact tool identity, independent readback |
| P0 | SQL | Governed database reads/writes | Prepared statements, statement class, RLS/roles, transaction/readback/query audit |
| P0 | SFTP/file exchange | Batch enterprise interchange | Host-key pinning, path allowlists, checksums, atomic rename, remote listing/readback |
| P1 | GraphQL | SaaS and custom enterprise APIs | Persisted operation hashes, depth/complexity, mutation classification, schema pinning |
| P1 | AsyncAPI/Kafka/AMQP | Events and commands | Consumer identity, offsets, ordering, dedupe, replay, transactional producer semantics |
| P1 | SOAP/WSDL | ERP and legacy enterprise services | XML signature, XXE prohibition, schema pinning, WS-Security, operation allowlists |
| P1 | gRPC/protobuf | Cloud-native internal services | Descriptor pinning, method allowlist, deadlines, mTLS, status/error mapping |
| P1 | Object storage | S3/Blob/GCS file consequences | Bucket/container identity, object version, checksums, retention/immutability |
| P2 | SCIM 2.0 | Identity provisioning | Resource/version identity, ETags, group membership reconciliation |
| P2 | SMTP/email | Controlled outbound email | Recipient/content policy, message ID, delivery limits, irreversible-delivery obligation |
| P2 | Generic CLI | Last-resort wrapped enterprise tooling | Exact binary digest, argv schema, no shell, isolated runtime, source readback |
| P3 | Browser/RPA | Systems without an API | Named deterministic flow only, DOM/version pins, screenshots insufficient as truth |

Generic shell and browser automation must never be the default production path. They are high-cost, high-drift connectors with narrow named certification.

### 17.2 Vendor and platform catalog

| Wave | Connector | First governed action packs | Preferred auth | Primary source readback |
|---:|---|---|---|---|
| 1 | GitHub | issues, comments, PR merge, workflow dispatch, branch protection | GitHub App | REST object + checks/commit/installation audit |
| 1 | Jira Cloud | create/update/transition issue, comment | OAuth 2.0 3LO | issue/changelog/worklog query |
| 1 | Slack | send/update/delete message, channel incident notice | OAuth v2 bot | conversation history/message query + audit where available |
| 1 | Microsoft Graph | Teams message, Outlook draft/send, user/group lifecycle | Entra OAuth/workload identity | Graph object/change notification/audit |
| 1 | ServiceNow | incident/change/request create and state transition | OAuth/certificate | Table API + history/audit record |
| 1 | Stripe | refund, payment cancellation, subscription change | restricted key/app OAuth | payment/refund/subscription object + events |
| 1 | Okta | suspend/reactivate user, group membership | service app `private_key_jwt` | Users/Groups API + System Log |
| 1 | Salesforce | case update, task creation, opportunity bounded update | External Client App | object query + CDC/Pub/Sub |
| 1 | Kubernetes | scale, rollout, config apply, rollback | projected ServiceAccount token | API object UID/resourceVersion/status + audit |
| 1 | PostgreSQL | bounded row mutation and stored procedure | dynamic DB credential | transaction/query result + audit/logical source read |
| 1 | AWS | IAM/network/compute bounded changes | STS role/workload federation | service describe APIs + CloudTrail/config |
| 1 | Google Workspace | group membership, Drive permission, controlled email | OAuth/workload identity | Admin/Drive/Gmail object and audit APIs |
| 2 | GitLab | issues, merge requests, pipelines, protected branches | OAuth/project app token | API object/pipeline/audit |
| 2 | Bitbucket Cloud/Data Center | pull requests, branch restrictions, pipelines | OAuth/app/password only where required | repository/PR/pipeline source |
| 2 | Azure DevOps | work items, pull requests, pipelines | Entra OAuth/service principal | REST object/build/audit |
| 2 | Confluence | page create/update and permission changes | Atlassian 3LO | content version/permission query |
| 2 | Teams | channel/chat incident operations | Microsoft Graph | message/resource/change notification |
| 2 | Outlook/Exchange Online | draft/send/move/label message | Microsoft Graph | message ID/folder/audit |
| 2 | SharePoint/OneDrive | file, permission, list-item changes | Microsoft Graph | drive item/list item/version |
| 2 | Google Cloud | IAM, compute, storage, deployment changes | workload identity federation | resource APIs + Cloud Audit Logs |
| 2 | Microsoft Azure | role/network/compute/resource changes | managed/workload identity | ARM resource GET + Activity Log |
| 2 | Terraform Cloud/Enterprise | plan, apply approval, variable change | OAuth/team token | run/workspace/state/version API |
| 2 | PagerDuty | incident acknowledge/resolve/escalate | OAuth/API key | incident/log entries |
| 2 | Datadog | monitor downtime, case/incident, dashboard change | OAuth/API/app key | resource API + audit trail |
| 2 | Splunk | saved search, alert action, controlled query | OAuth/token | search job/result + audit index |
| 2 | SQL Server/Azure SQL | bounded row/stored procedure actions | Entra identity/dynamic DB credential | transaction query + SQL audit |
| 2 | MySQL | bounded row/stored procedure actions | dynamic DB credential | transaction/readback + audit |
| 2 | Snowflake | query/job, role grant, task control | OAuth/key pair | query history/access history/object query |
| 2 | Databricks | job run/cancel, SQL/permissions | OAuth federation | job/run/SQL result + audit system table |
| 2 | MongoDB/Atlas | bounded document mutation, cluster operation | workload/API key | document/operation/event audit |
| 2 | Kafka/Confluent | governed publish, ACL/topic change | OAuth/mTLS | consumer/readback + audit/control-plane API |
| 3 | SAP S/4HANA | purchase-order/change/workflow packs | OAuth/mTLS/private runtime | business object + change document |
| 3 | Workday | worker/business-process action packs | OAuth/mTLS/private runtime | business process/event query |
| 3 | Oracle Fusion ERP | requisition/invoice/workflow actions | OAuth | business object/audit history |
| 3 | NetSuite | record and approval workflow actions | OAuth 2.0/token-based auth | record/system notes |
| 3 | HubSpot | CRM record/property/workflow actions | OAuth | CRM object/property history |
| 3 | Zendesk | ticket/comment/status/user actions | OAuth | ticket audit events |
| 3 | DocuSign | envelope create/send/void | OAuth/JWT grant | envelope status/connect event + API read |
| 3 | Twilio | message/call configuration actions | OAuth/API key | message/call resource and status callbacks |
| 3 | SendGrid | controlled email/template/suppression actions | API key | message activity/suppression API |
| 3 | Shopify | order/refund/fulfilment actions | app OAuth | Admin API object/webhook + readback |
| 3 | Plaid/Open Banking | consented account/payment workflow packs | OAuth/FAPI/mTLS/DPoP as applicable | institution/payment status API |
| 3 | SWIFT sandbox/vendor gateway | narrowly bounded payment-message workflows | certificate/HSM/private runtime | gateway acknowledgement + transaction reconciliation |
| 3 | CrowdStrike | host containment/release | OAuth client credentials | host action/status + audit |
| 3 | Microsoft Sentinel | incident/comment/automation actions | Entra identity | incident/automation/audit |
| 3 | Palo Alto/Cortex | security policy/incident actions | OAuth/API key/private runtime | config/job/commit/readback |
| 3 | Jenkins | build/deploy job actions | OAuth/token/private runtime | queue/build/artifact/deployment source |
| 3 | Artifactory/Nexus | artifact promotion/quarantine | scoped token | artifact digest/properties/audit |
| 3 | Box | file/permission/workflow actions | OAuth/JWT enterprise app | file/version/collaboration event |

### 17.3 What “support” means

Use explicit labels:

- `catalog-listed`: product intent only;
- `definition-available`: compiles, no external proof;
- `simulator-qualified`;
- `external-sandbox-qualified`;
- `customer-pilot-qualified`;
- `production-certified-for-named-scope`.

Do not show a provider logo as “supported” without the action-pack and qualification label next to it.

## 18. First twelve production connector action packs

The first wave should be narrow enough to certify and valuable enough to sell.

### 18.1 GitHub Issue Governance

Actions:

- create issue;
- add comment;
- update labels/assignee;
- close/reopen issue.

Identity:

- GitHub App, installation, account, repository node ID;
- issue node ID;
- Yuvin client effect ID stored in a marker/metadata strategy where safe.

Readback:

- retrieve issue and comments;
- verify repository ID, issue node ID, state, labels, assignee, and marker;
- use installation/audit events for access changes.

Compensation:

- close a newly created issue;
- revert labels/assignee;
- append an audit comment when deletion is not appropriate.

Certification:

- selected repositories only;
- issues write, metadata read;
- duplicate/lost response;
- repository removed from installation;
- renamed/transferred repository;
- webhook replay;
- rate-limit exhaustion.

### 18.2 GitHub Pull Request Merge Guard

Actions:

- request review;
- update branch;
- merge with declared strategy;
- revert merge as a separate action.

Evidence:

- exact head/base commit;
- required checks;
- required reviews;
- branch protection/ruleset;
- approval valid for current commit.

Readback:

- PR merge commit SHA;
- branch head;
- checks and merge state.

Critical controls:

- TOCTOU head change invalidates approval;
- never use a stale review/check receipt;
- no force push or branch deletion in the first pack.

### 18.3 Jira Issue and Change Workflow

Actions:

- create issue;
- comment;
- assign;
- transition through an allowlisted workflow.

Identity/readback:

- cloud ID, site, project ID, issue ID/key, transition ID;
- issue changelog rather than display text alone.

Compensation:

- transition to an approved prior/recovery state where workflow permits;
- append correction rather than delete history.

### 18.4 ServiceNow Incident and Change Workflow

Actions:

- create/update/assign incident;
- create change request;
- execute named state transitions.

Controls:

- instance, table, sys_id, domain separation;
- ACL/role discovery;
- change-window and CAB approval evidence;
- no arbitrary Table API operation.

Readback:

- exact `sys_id`;
- current record;
- journal/history/audit state.

### 18.5 Slack Incident Communications

Actions:

- post incident update;
- edit Yuvin-authored message;
- delete only Yuvin-authored message;
- create a named incident channel in a later scope.

Controls:

- workspace/enterprise/channel IDs;
- message content template/recipient policy;
- bot scopes only where possible;
- signed request verification for callbacks.

Readback:

- message timestamp/ID and channel history;
- acknowledge that human receipt/read status is not the same as delivery.

Compensation:

- edit correction or delete eligible bot message;
- external notification remains a residual consequence.

### 18.6 Microsoft Teams Incident Communications

Same consequence shape as Slack but bound to:

- Entra tenant;
- team/channel/chat IDs;
- Graph permissions;
- message resource ID.

Use Graph change notifications as hints and read the message resource for confirmation.

### 18.7 Stripe Refund Guard

Actions:

- create bounded refund;
- cancel refundable pending payment where supported;
- cancel or change a subscription in a separate pack.

Evidence:

- exact account/mode/payment/charge identity;
- currency;
- refundable amount ceiling;
- refund reason/policy;
- approval threshold;
- prior refund state.

Readback:

- retrieve refund and payment/charge;
- verify amount, currency, status, and account;
- reconcile webhooks without relying on event ordering.

Compensation:

- refunds are generally not reversible; record an irreversible financial obligation rather than pretend to undo them.

Certification:

- Stripe test mode first;
- provider idempotency and same-parameter enforcement;
- lost response;
- multiple partial refunds;
- connected-account identity;
- API v1/v2 behavior separated.

### 18.8 Okta Identity Lifecycle

Actions:

- suspend/reactivate user;
- add/remove group membership;
- clear sessions as a separate high-risk action.

Controls:

- immutable Okta user/group IDs;
- service app with scoped OAuth and constrained admin role;
- joiner/mover/leaver source evidence;
- separation of requester and approver for privileged groups.

Readback:

- Users/Groups API plus System Log event;
- exact actor/client/target binding.

Compensation:

- restore previous status or membership under a new governed action.

### 18.9 Kubernetes Deployment Change

Actions:

- update image digest;
- scale deployment;
- pause/resume rollout;
- roll back to a named ReplicaSet revision.

Controls:

- cluster UID, namespace, resource UID;
- server-side dry run;
- resourceVersion precondition;
- image digest, not mutable tag, for certified pack;
- projected service account and narrow RBAC;
- policy/admission result.

Readback:

- deployment generation/observedGeneration;
- ReplicaSet/pod readiness;
- rollout condition;
- Kubernetes audit event.

Compensation:

- controlled rollback with source verification;
- never mark the original deployment action verified because rollback succeeded.

### 18.10 AWS Bounded Infrastructure Change

Start with narrowly scoped actions:

- stop/start tagged non-production instance;
- add/remove a security-group rule within a preapproved boundary;
- quarantine an IAM access key, not arbitrary IAM mutation.

Controls:

- account, region, role session, immutable resource ARN/ID;
- resource tags and policy conditions;
- STS temporary credentials;
- request tokens where provider supports them.

Readback:

- service Describe/Get API;
- CloudTrail/Config reference;
- eventual-consistency profile.

### 18.11 PostgreSQL Controlled Mutation

Actions:

- execute an allowlisted stored procedure;
- update a bounded row set through a compiled statement;
- insert a business record with exact key.

Controls:

- database/cluster ID, database, schema, table/procedure;
- no agent-supplied SQL;
- prepared statements;
- row-count and value bounds;
- transaction isolation;
- RLS/default-deny policies where applicable;
- dynamic credentials and per-session query tag/application name.

Readback:

- separate source query by immutable business key;
- transaction/LSN identity where available;
- audit record.

Compensation:

- inverse stored procedure or forward correction, never generated SQL inversion.

### 18.12 Salesforce Case Governance

Actions:

- create/update/assign case;
- add task/comment;
- transition status within an allowlisted workflow.

Controls:

- Salesforce org ID and immutable record IDs;
- External Client App and permission sets;
- field-level allowlist and record version;
- no arbitrary object/field access.

Readback:

- object query;
- field/history;
- Change Data Capture/Pub/Sub event followed by source query.

## 19. Connector console experience

### 19.1 Catalog

Each connector card shows:

- publisher and trust status;
- available action packs;
- qualification tier per pack;
- last certified provider/API version;
- deployment options;
- known limitations;
- required admin role;
- expected setup time;
- data residency/egress;
- package signature/SBOM status.

### 19.2 Connection wizard

The setup flow:

1. Choose provider and action pack.
2. Choose environment: developer, sandbox, staging, production.
3. Review exactly what can be read and changed.
4. Review requested scopes versus minimal known scopes.
5. Select hosted, VPC/VNet, or on-prem worker.
6. Select secret manager and identity method.
7. Start official OAuth/app-installation/admin flow.
8. Discover provider account and granted scopes.
9. Select exact organizations/projects/repos/channels/resources.
10. Test a read-only identity probe.
11. Test trusted evidence read.
12. Run non-effect simulation/dry run.
13. Run bounded sandbox effect and cleanup where authorized.
14. Review certification result and exclusions.
15. Bind policy/approval pack.
16. Activate canary.

At every step, show who must approve and whether an external change or billable resource will be created.

### 19.3 Scope-diff screen

Render:

- required scopes;
- granted scopes;
- missing scopes;
- extra scopes;
- resources selected;
- provider admin role used;
- whether user impersonation is possible;
- what changes invalidate certification.

Extra scopes should block production activation by default unless an explicit risk exception is approved and recorded.

### 19.4 Operations view

Per connection:

- active package and action packs;
- worker/deployment health;
- credential status and expiry;
- granted-scope drift;
- provider API/schema drift;
- dispatch/readback/settlement queue;
- rate-limit budget;
- recent canonical outcomes;
- unresolved unknown effects;
- compensation/obligations;
- webhook health and subscription renewal;
- certification expiry;
- canary/rollout state;
- quarantine/revoke/rotate/upgrade controls.

The UI must never say “completed” for `AUTHORIZED`, `EXECUTING`, `READBACK_PENDING`, `SETTLEMENT_PENDING`, or `COMPENSATED`.

### 19.5 Developer view

Include:

- definition editor with schema validation;
- OpenAPI/AsyncAPI import;
- generated action graph;
- identity/evidence/readback mapping inspector;
- permission calculator;
- simulator;
- trace replay with secrets removed;
- contract hash diff;
- certification campaign runner;
- package and provenance viewer.

## 20. APIs and SDK

### 20.1 Control-plane APIs

Proposed API resources:

```text
GET  /api/v2/connector-catalog
GET  /api/v2/connector-packages/{package_hash}
POST /api/v2/connector-packages/import
POST /api/v2/connector-packages/{package_hash}/verify

GET  /api/v2/connections
POST /api/v2/connections
GET  /api/v2/connections/{connection_id}
POST /api/v2/connections/{connection_id}/authorize
POST /api/v2/connections/{connection_id}/probe
POST /api/v2/connections/{connection_id}/rotate
POST /api/v2/connections/{connection_id}/revoke

GET  /api/v2/connector-deployments
POST /api/v2/connector-deployments
POST /api/v2/connector-deployments/{deployment_id}/quarantine

POST /api/v2/connector-certifications
GET  /api/v2/connector-certifications/{certification_id}
POST /api/v2/connector-certifications/{certification_id}/activate
```

Every mutating control-plane route uses server-issued command descriptors, trusted identity middleware, durable command journals, idempotency, and receipts. None may transition canonical action state directly.

### 20.2 Public SDK surface

Keep the public connector SDK small:

```python
from yuvin.connectors import (
    connector,
    action,
    query,
    evidence_reader,
    source_reader,
    compensator,
    webhook,
)
```

The SDK provides typed contexts that contain only safe, required capabilities. It does not expose service-container internals.

### 20.3 Compatibility

- `yuvin.connectors` becomes the public authoring facade.
- Existing internal contracts remain kernel implementation details.
- The compiler can target current `ConnectorActionContractSnapshotV2` and `ConnectorBundleV1`.
- Deprecation warnings identify exact replacement commands.
- No automatic migration activates a connector or broadens scopes.

## 21. Observability and service objectives

### 21.1 OpenTelemetry model

Use OpenTelemetry semantic conventions and Yuvin-specific attributes:

- tenant/environment hashes;
- action/proposal/effect/attempt IDs;
- connector package/connection/deployment hashes;
- action type;
- provider operation and safe request ID;
- canonical state before/after;
- dispatch started;
- response observed;
- readback count/status;
- settlement/compensation status;
- rate-limit bucket;
- credential class/lease age, never value;
- certification scope ID.

Trace proposal intake, policy, approval, reservation, dispatch, provider call, readback, and transition as separate spans.

### 21.2 Metrics

- proposals and dispositions by action pack;
- dispatch and provider outcomes;
- source-readback latency and divergence;
- unknown-outcome age;
- duplicate-block count;
- false-block review outcome;
- compensation and open obligations;
- webhook verification/replay failures;
- credential refresh/revocation;
- scope and schema drift;
- rate-limit and queue depth;
- package/certification expiry;
- worker heartbeat/restart;
- redaction violations.

### 21.3 Initial SLO targets

Targets must be measured and adjusted by deployment class:

- control-plane API availability: 99.9%;
- accepted dispatch work durability: no acknowledged work loss;
- false `VERIFIED`: 0;
- duplicate external effect caused by Yuvin retry: 0;
- p95 internal membrane overhead excluding provider/approval/readback: under 100 ms;
- p95 webhook durable acknowledgement within provider deadline;
- critical credential/package revocation propagation: under 60 seconds;
- source-readback backlog age within each action's settlement contract.

These are future service targets, not current production evidence.

## 22. Implementation program

The phases below are ordered to prevent a large catalog from multiplying the current fragmentation.

### Phase C0 — freeze, inventory, and convergence contract

Effort: 2-3 engineer-weeks

Goal: establish exact current paths and prevent new drift.

Tasks:

1. Inventory every connector definition, spec, adapter, client, gateway, registry, console route, test, evaluation, and direct external-call site.
2. Classify each as canonical, compatibility, experimental, benchmark-only, or dead.
3. Trace authority from proposal to external call for GitHub, Stripe, MCP, spec connector, and connector bundle.
4. Prove which paths use `CanonicalActionExecutionMembrane`.
5. Freeze new legacy connector authoring behind an explicit compatibility flag.
6. Define version and migration policy for `ConnectorDefinitionV2`, package, connection, deployment, action pack, and certification scope.
7. Create connector-specific anchor/worklog and current-source inventory.
8. Add static tests that fail on an unknown direct external-effect call path.

Exit gates:

- zero unclassified external-call paths;
- no new effect-bearing connector can bypass the membrane;
- current GitHub/Stripe/MCP tests remain green;
- no production claim changes.

### Phase C1 — canonical definition and compiler

Effort: 5-7 engineer-weeks

Goal: one authoring source that compiles to current kernel contracts.

Tasks:

1. Write strict JSON Schemas.
2. Implement duplicate-key and recursive forbidden-field decoding.
3. Implement canonical normalization and hashing.
4. Compile target/parameter/provider schemas.
5. Compile `ConnectorActionContractSnapshotV2`.
6. Compile `ConnectorBundleV1` compatibility output.
7. Compile action-pack, credential, network, UI, and test manifests.
8. Implement legacy importers and semantic diff.
9. Add deterministic build and round-trip tests.
10. Migrate GitHub issue and Stripe refund as reference definitions without changing active behavior.

Exit gates:

- same input/compiler produces byte-identical outputs;
- legacy import either exact-matches or fails with a field-level loss report;
- effect-bearing definitions cannot compile without identity, readback, retry, and compensation/irreversibility;
- shadow comparison for reference connectors has zero unexplained differences.

### Phase C2 — credential and connection broker

Effort: 7-10 engineer-weeks

Goal: safe one-click connections without secret sprawl.

Tasks:

1. Implement `ConnectionBindingV1`.
2. Implement secret-provider interface and encrypted developer store.
3. Add OAuth authorization-code + PKCE.
4. Add client credentials and `private_key_jwt`.
5. Add GitHub App installation token flow.
6. Add AWS STS, GCP WIF, Azure workload/managed identity.
7. Add mTLS and certificate lifecycle.
8. Add exact callback state and tenant binding.
9. Centralize token refresh/rotation/revocation.
10. Implement identity/scope/resource discovery.
11. Add connection health and scope-drift projection.
12. Add console wizard and redacted CLI.

Exit gates:

- secrets never enter connector definitions, receipts, logs, traces, or model context;
- OAuth CSRF/callback mix-up/redirect/replay tests pass;
- expired/revoked/scope-drift credentials fail closed;
- rotation drill completes without an unsafe effect;
- connection identity is exact and tenant-bound.

### Phase C3 — isolated worker and hardened transports

Effort: 8-12 engineer-weeks

Goal: move provider code and credentials out of the kernel trust zone.

Tasks:

1. Define worker RPC and dispatch capability.
2. Sign/verify one-time capability tokens.
3. Implement isolated local process worker first.
4. Implement container worker profile.
5. Build hardened HTTP transport.
6. Build network-policy and SSRF enforcement.
7. Add rate-limit/concurrency coordinator.
8. Add pagination, async job, and reconciliation primitives.
9. Add worker heartbeat, lease, quarantine, and rollout.
10. Add SPIFFE/cloud workload identity options.
11. Prove kernel DB and unrelated credentials are inaccessible.

Exit gates:

- worker cannot dispatch without exact capability;
- replay/expiry/hash mismatch causes zero provider calls;
- only allowed hosts are reachable;
- unknown post-dispatch failures route to readback;
- worker crash/restart loses no acknowledged work and causes no duplicate effect.

### Phase C4 — source-readback and event platform

Effort: 6-9 engineer-weeks

Goal: make external reality a reusable platform primitive.

Tasks:

1. Implement `SourceReadReceiptV2`.
2. Implement deterministic readback predicates.
3. Build encrypted raw-evidence store and retention policy.
4. Build signed webhook ingress.
5. Add durable inbox, dedupe, dead-letter, and subscription renewal.
6. Normalize safe event metadata.
7. Implement consistency profiles and settlement scheduling.
8. Separate execution and readback credentials.
9. Add audit-log/CDC evidence adapters.

Exit gates:

- no webhook event can directly create success;
- duplicate/out-of-order/replayed events create no duplicate transition/effect;
- exact source identity mismatch is a critical quarantine;
- readback works after worker/control-plane restart;
- retained payload and receipts pass privacy/redaction review.

### Phase C5 — SDK, importers, simulator, and developer portal

Effort: 6-9 engineer-weeks

Goal: reduce a conventional connector/action from weeks to hours.

Tasks:

1. Ship `yuvin connector init/import/lint/explain/simulate/test/package`.
2. Implement OpenAPI 3.0-3.2 import.
3. Implement AsyncAPI 3.1 import.
4. Add GraphQL, SOAP/WSDL, gRPC, SQL, SFTP, and MCP templates.
5. Generate stateful provider simulator.
6. Generate contract/fault/redaction tests.
7. Build definition editor and mapping inspector.
8. Publish reference connector tutorial.
9. Build compatibility and migration guide.
10. Dogfood with one connector developer unfamiliar with Yuvin internals.

Exit gates:

- a trained developer builds a read-only OpenAPI connector in under 30 minutes;
- a conventional mutating action with readback is mapped in under one day;
- unsafe inferred mutations remain disabled;
- developer usability study identifies no kernel-internals requirement for normal authoring.

### Phase C6 — certification lab and package trust

Effort: 7-10 engineer-weeks

Goal: make production claims evidence-bound and repeatable.

Tasks:

1. Implement qualification manifest and receipt schemas.
2. Implement static, simulator, sandbox, fault, adversarial, load, and two-epoch runners.
3. Add package signing, verification, SBOM, provenance, and revocation.
4. Bind JUnit ownership, commit, clean archive, commands, and report hashes.
5. Create sandbox account/resource lifecycle manager.
6. Add sanitized provider-side audit references.
7. Implement certification expiry and recertification triggers.
8. Add independent review checklist.

Exit gates:

- forged, stale, rehashed, incomplete, dirty-source, or wrong-scope evidence fails closed;
- all critical counters are measured;
- package/action/scope/API/auth/environment binding is explicit;
- simulator evidence cannot be labeled external;
- two identical closeout builds reproduce the same deterministic report hash.

### Phase C7 — Wave 1 connector packages

Effort: 6-10 engineer-weeks per complex connector, parallelizable

Goal: certify the first sellable catalog.

Recommended order:

1. GitHub Issue Governance;
2. Jira Issue Workflow;
3. Slack Incident Communications;
4. Stripe Refund Guard;
5. ServiceNow Incident Workflow;
6. Okta Identity Lifecycle;
7. PostgreSQL Controlled Mutation;
8. Kubernetes Deployment Change;
9. Microsoft Teams Incident Communications;
10. Salesforce Case Governance;
11. AWS Bounded Infrastructure Change;
12. Google Workspace Group Governance.

Start with external sandbox qualification. Promote to customer pilot one action pack at a time.

Exit gates per pack:

- external sandbox campaign;
- real connector invocation and source readback measured;
- zero hard counters;
- utility threshold met;
- credential rotation/revocation;
- load and outage drill;
- setup/operator documentation;
- cleanup and cost guard.

### Phase C8 — private connectivity and regulated connectors

Effort: 8-14 engineer-weeks plus provider/customer work

Goal: enterprise internal systems and regulated APIs.

Tasks:

1. Ship customer VPC/VNet and on-prem remote runtime.
2. Add outbound-only enrollment and signed package delivery.
3. Add private DNS/proxy/mTLS/HSM support.
4. Add SAP, Workday, Oracle, SQL Server, Kafka, and file-transfer pilots.
5. Add FAPI 2.0, DPoP, mTLS, and consent/payment status primitives.
6. Add data-residency and retention policies.
7. Run penetration test and customer security architecture review.

Exit gates:

- no arbitrary remote command channel;
- private routing and identity fail closed;
- disaster recovery and offline buffering tested;
- regulated action pack remains named and jurisdiction/provider-specific;
- independent security review has no open critical findings.

### Phase C9 — marketplace and ongoing operations

Effort: ongoing

Goal: safe ecosystem growth.

Tasks:

1. Publisher identities and signing policy.
2. Review tiers: Yuvin-built, verified partner, community, private customer.
3. Automated package scanning and compatibility tests.
4. Security disclosure and revocation process.
5. Usage, quality, and drift telemetry without sensitive payloads.
6. Certification renewal.
7. Version adoption/canary tooling.
8. Commercial packaging and support SLAs.

## 23. Team and sequencing

### 23.1 Minimum serious team

For the platform plus an initial catalog:

- 1 connector platform lead;
- 2 kernel/runtime engineers;
- 2 identity/security engineers;
- 2 connector SDK/DX engineers;
- 3-5 provider connector engineers;
- 1 frontend/product engineer;
- 1 SRE/reliability engineer;
- 1 security/test engineer;
- fractional product, documentation, legal/privacy, and external audit support.

A smaller team can build a sellable three-connector pilot, but not honestly certify a broad enterprise catalog on the same schedule.

### 23.2 Realistic delivery bands

These are effort estimates, not promises:

| Outcome | Team | Expected engineering band |
|---|---:|---:|
| Canonical compiler + local worker + GitHub/Stripe reference | 4-6 | 10-14 weeks |
| Auth broker + event/readback + certification lab + 3 sandbox packs | 6-8 | 4-6 months |
| 10-12 strong public-SaaS action packs | 8-12 | 6-9 months |
| Private runtime + regulated/ERP pilots | 10-15 plus partners | 9-15 months |
| Broad production catalog | Dedicated ongoing org | Continuous |

External provider reviews, app approval, customer access, and security audits can dominate elapsed time even when code is ready.

### 23.3 Parallel work without architectural drift

After C1 contracts are stable:

- identity team: C2;
- runtime team: C3;
- evidence/event team: C4;
- developer experience team: C5;
- certification team: C6;
- connector squads: Wave 1 definitions and provider research in simulator mode.

No connector squad may invent a provider-specific authorization, retry, secret, webhook, or success path outside platform primitives without an explicit architecture exception.

## 24. TDD and repository execution discipline

For every phase:

1. Add an OPEN worklog entry and anchor.
2. Preserve current dirty/unrelated files.
3. Write a RED test that reproduces the gap.
4. Implement the smallest kernel-compatible primitive.
5. Run focused tests.
6. Run adjacent connector/action/evidence/command/query tests.
7. Run Phase 7/8 compatibility and current productization gates.
8. Run documentation and package tests.
9. Run real external campaign only after offline safety gates pass.
10. Bind evidence to current clean source.
11. Record limitations and close the worklog with measured receipts.

Required test slices:

- contracts and compiler;
- credential broker;
- connection binding;
- worker/capability;
- transport/SSRF;
- evidence/readback;
- webhook/event;
- package registry/trust;
- console/control-plane commands;
- external sandbox;
- migrations and legacy boundaries;
- installed wheel/container/private runtime.

## 25. Data and privacy model

Every field in connector schemas receives a classification:

- public;
- operational metadata;
- customer confidential;
- personal data;
- financial;
- health;
- credential;
- cryptographic material;
- prohibited from persistence;
- prohibited from model context.

Policies determine:

- encrypted storage;
- log/trace visibility;
- receipt inclusion;
- evidence retention;
- regional placement;
- deletion/legal hold;
- support access;
- export.

Connector packages declare the maximum data classes they process. Connection setup must show this before authorization.

## 26. Threat model and control map

| Threat | Required controls | Certification proof |
|---|---|---|
| Confused deputy | tenant/connection/resource/audience binding | cross-tenant and wrong-resource attacks |
| Credential theft | isolated worker, short lease, egress policy, redaction | secret scan and redirect/SSRF campaign |
| Scope creep | minimal manifest, granted-scope discovery/diff | added/missing scope quarantine |
| Blind retry | prepared attempt, dispatch boundary, reconciliation | lost-response and crash campaigns |
| Duplicate effect | stable effect identity, provider/client idempotency, locks | concurrent/restart duplicate campaign |
| False completion | independent source readback | response-only/webhook-only false-proof attacks |
| Webhook forgery/replay | raw-body signature, timestamp, dedupe | body rewrite/replay/out-of-order campaign |
| Provider schema drift | pinned version/schema, strict parsing, quarantine | changed/missing/extra field campaign |
| SSRF/DNS rebinding | compiled egress, controlled resolver, redirect rules | metadata/private IP/rebinding campaign |
| Malicious connector package | signature, provenance, SBOM, sandbox | substitution/revocation/dependency campaign |
| Worker compromise | no kernel DB, capabilities, workload identity | privilege and unrelated-secret access tests |
| Evidence forgery | connector-owned writer, signed source receipt | self-declared trust/wrong-worker attack |
| Partial effect | declared sub-effects/readback/obligations | injected mid-batch failure |
| Stale approval | action/target/params/version evidence binding | TOCTOU mutation campaign |
| Rate-limit storm | shared budgets/backpressure/circuit breaker | 429/outage load campaign |
| Data leakage | classification, structured redaction, encrypted evidence | logs/traces/receipts/report scans |

## 27. Commercial packaging

Recommended editions:

### Developer

- local worker;
- encrypted developer secret store;
- simulator;
- community packages;
- development/simulated qualification.

### Team

- managed public-SaaS workers;
- OAuth connection broker;
- Wave 1 connector packs;
- external-sandbox certification receipts;
- basic operator console.

### Enterprise

- customer VPC/on-prem workers;
- Vault/cloud secret managers;
- SSO/SCIM/RBAC;
- data residency;
- private packages;
- advanced audit/export;
- customer-pilot and named production certification;
- support SLA.

### Regulated

- mTLS/FAPI/HSM options;
- independent readback identities;
- enhanced retention/legal hold;
- two-person package/connection activation;
- dedicated certification and audit evidence;
- jurisdiction-specific connector packs.

Do not price by raw API-call count alone. The value unit is a governed and source-verified consequence, with higher tiers for private connectivity, certification, and regulated evidence.

## 28. Success metrics

### Developer experience

- median time to first read-only connection;
- median time to first simulated action;
- median time to external-sandbox source verification;
- percentage of conventional actions requiring custom code;
- compiler error resolution time;
- docs task-completion rate.

### Safety and correctness

- unauthorized effects;
- duplicate effects;
- false `VERIFIED`;
- unbound readbacks;
- blind retries;
- open unknown-effect age;
- compensation success and residual obligations;
- cross-tenant/secret incidents.

### Product utility

- golden-path completion;
- false-block rate;
- operator intervention rate;
- connection setup completion;
- action packs active per customer;
- verified consequences per connector;
- time and cost per verified consequence.

### Ecosystem quality

- packages by trust tier;
- externally sandbox-qualified action packs;
- customer-pilot packs;
- named production-certified scopes;
- packages with current certification;
- mean time to quarantine after critical advisory;
- upgrade adoption and rollback success.

## 29. Definition of done

The connector platform is not “fully done” because a list of provider logos exists. The first major release is complete only when:

1. one canonical connector definition compiles all current kernel-facing contracts;
2. legacy definitions cannot silently disagree;
3. connectors execute in an isolated worker through one-time capabilities;
4. public SaaS, cloud workload identity, mTLS, and secret-manager paths exist;
5. no raw credential enters source, receipts, telemetry, or model context;
6. webhooks are durably authenticated, deduplicated, and reconciled;
7. source-read receipts are exact, signed, and kernel-validated;
8. retry/unknown-outcome/rate-limit/async behavior is platform-owned;
9. package signatures, provenance, SBOM, revocation, and rollout work;
10. certification evidence is current-commit, named-scope, and fail-closed;
11. at least ten action packs have real external-sandbox evidence;
12. at least three packs have bounded customer-pilot evidence;
13. at least one private-runtime connector has passed restart, outage, and disaster-recovery campaigns;
14. operator connection, scope review, canary, monitoring, rotation, quarantine, and rollback are usable;
15. an independent penetration test has no open critical findings;
16. false `VERIFIED`, unauthorized effect, duplicate effect, cross-tenant access, and secret leakage counters are zero in release campaigns.

Production certification remains per named action pack and deployment scope. This definition does not certify every future connector.

## 30. Immediate first 30 days

### Week 1: inventory and contracts

- create connector-platform anchor and worklog;
- build executable inventory of connector paths and external calls;
- freeze new legacy connector authorship;
- specify the six product objects;
- write strict `ConnectorDefinitionV2` schema;
- create RED drift and bypass tests.

### Week 2: compiler skeleton

- canonical parser/normalizer/hash;
- compile a Phase 9 contract snapshot;
- compile a bundle;
- semantic diff importer;
- migrate GitHub `create_issue` in shadow mode;
- generate action/permission/readback explanation.

### Week 3: connection broker skeleton

- connection binding store;
- secret reference interface;
- encrypted developer store;
- GitHub App token provider;
- exact installation/repository scope discovery;
- read-only connection probe.

### Week 4: first complete vertical slice

Run one GitHub issue action through:

```text
compiled definition
 -> connection binding
 -> trusted evidence read
 -> canonical proposal
 -> policy/approval
 -> reservation
 -> one-time dispatch capability
 -> isolated worker
 -> real GitHub sandbox issue creation
 -> independent issue readback
 -> VERIFIED
 -> governed close/cleanup
 -> source readback
 -> sealed external-sandbox receipt
```

Then run:

- response loss after real creation;
- duplicate replay;
- revocation before dispatch;
- repository removed from installation;
- scope drift;
- worker restart;
- webhook replay;
- credential rotation.

Do not start twelve provider implementations until this vertical slice proves that the factory and certification model work.

## 31. Explicit non-goals

- Do not let an LLM generate trusted connector code and auto-activate it.
- Do not expose a universal arbitrary HTTP request tool as a certified connector.
- Do not equate OAuth success with safe connection.
- Do not label a provider as fully supported from one action.
- Do not use a webhook or 2xx response as final truth.
- Do not force every customer to create their own developer app when the provider's platform rules require a centrally registered integration.
- Do not collect production credentials in chat, source files, command arguments, or screenshots.
- Do not create billed external accounts or organization-wide apps without explicit owner approval.
- Do not claim production certification from simulator or internal tests.
- Do not delete legacy readers needed for replay/audit.

## 32. Key risks

| Risk | Impact | Mitigation |
|---|---|---|
| Building catalog before platform | Repeated insecure provider code | Complete C1-C6 vertical slice first |
| Overly generic schema | Unsafe actions appear easy | Mutations require explicit identity/readback/compensation |
| OAuth/app-review delays | Schedule slip | Start app registrations early; retain provider-specific test tenants |
| Provider API churn | Broken connectors/false evidence | Pin versions, monitor drift, expire certification |
| Certification cost | Slow catalog growth | Certify narrow action packs and reuse platform fault campaigns |
| Too many false blocks | Product is safe but unusable | Golden-path utility gates and operator studies |
| Customer private networks | Long deployments | Outbound-only remote runtime and clear prerequisites |
| Secrets across support flows | Incident risk | Direct secret-manager entry, redacted support bundle |
| Third-party package ecosystem | Supply-chain risk | Trust tiers, signatures, provenance, isolation, revocation |
| Overclaiming | Legal/reputation risk | Named-scope labels and explicit exclusions everywhere |

## 33. Research-derived design rationale

The plan deliberately combines established integration practices with Yuvin's consequence model:

- GitHub recommends GitHub Apps for fine-grained, repository-scoped, short-lived installation access and centralized webhooks.
- Atlassian requires properly registered cloud apps; asking customers to create individual OAuth apps or hand over API tokens is not a scalable compliant product pattern.
- Slack OAuth v2 supports granular bot scopes, and signed request verification must use the raw body and replay-resistant timestamp checks.
- Stripe provides idempotency for supported POST APIs, but also documents raw-body webhook verification and unordered event delivery; Yuvin still requires source reconciliation.
- Microsoft Graph change-notification subscriptions expire and must be renewed.
- Salesforce Pub/Sub events are retained for a bounded window and use opaque replay IDs; the connector must store replay progress safely.
- Okta event hooks are at-least-once and can arrive late or out of order.
- AWS, GCP, Azure, Kubernetes, and Databricks all provide short-lived workload/service identity patterns preferable to embedded long-lived keys.
- PostgreSQL row-level security can default deny when enabled without an applicable policy, which is useful for least-privilege database packs.
- Vault can generate dynamic credentials and revoke them through leases.
- OpenAPI, AsyncAPI, CloudEvents, MCP authorization, OpenTelemetry, SPIFFE, CycloneDX, and Sigstore provide reusable standards, but none supplies Yuvin's action authority, exact effect identity, or source-verified completion semantics.

## 34. Primary sources

### Security, identity, and standards

- [OAuth 2.0 Security Best Current Practice, RFC 9700](https://www.rfc-editor.org/info/rfc9700/)
- [OAuth 2.0 Demonstrating Proof of Possession, RFC 9449](https://www.rfc-editor.org/info/rfc9449/)
- [FAPI 2.0 Security Profile](https://openid.net/specs/fapi-security-profile-2_0-final.html)
- [OpenAPI Specification 3.2](https://spec.openapis.org/oas/v3.2.0.html)
- [AsyncAPI Specification](https://www.asyncapi.com/docs/reference/specification/v3.1.0)
- [CloudEvents](https://cloudevents.io/)
- [MCP Authorization](https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization)
- [OpenTelemetry Semantic Conventions](https://opentelemetry.io/docs/specs/semconv/)
- [SPIFFE concepts](https://spiffe.io/docs/latest/spiffe/concepts/)
- [CycloneDX specification](https://cyclonedx.org/specification/overview/)
- [Sigstore Cosign verification](https://docs.sigstore.dev/cosign/verifying/verify/)
- [Vault secrets engines](https://developer.hashicorp.com/vault/docs/secrets)
- [Vault database dynamic credentials](https://developer.hashicorp.com/vault/docs/secrets/databases)

### SaaS and business systems

- [GitHub Apps versus OAuth apps](https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/differences-between-github-apps-and-oauth-apps)
- [Choosing GitHub App permissions](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/choosing-permissions-for-a-github-app)
- [GitHub App user access tokens](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-user-access-token-for-a-github-app)
- [Stripe idempotent requests](https://docs.stripe.com/api/idempotent_requests)
- [Stripe webhooks](https://docs.stripe.com/webhooks)
- [Stripe API v2 overview](https://docs.stripe.com/api-v2-overview)
- [Slack OAuth v2](https://api.slack.com/authentication/oauth-v2)
- [Verifying Slack requests](https://api.slack.com/docs/verifying-requests-from-slack)
- [Atlassian OAuth 2.0 3LO apps](https://developer.atlassian.com/cloud/confluence/oauth-2-3lo-apps/)
- [Jira OAuth scopes](https://developer.atlassian.com/cloud/jira/platform/scopes-for-oauth-2-3LO-and-forge-apps/)
- [Microsoft Graph authentication](https://learn.microsoft.com/en-us/graph/auth/auth-concepts)
- [Microsoft Graph webhook delivery](https://learn.microsoft.com/en-us/graph/change-notifications-delivery-webhooks)
- [ServiceNow REST APIs](https://www.servicenow.com/docs/r/api-reference/rest-api-explorer/c_RESTAPI.html)
- [ServiceNow OAuth setup](https://www.servicenow.com/docs/r/platform-security/authentication/t_SettingUpOAuth.html)
- [Salesforce OAuth](https://developer.salesforce.com/docs/platform/connect-rest-api/guide/intro_using_oauth.html)
- [Salesforce External Client Apps](https://developer.salesforce.com/docs/platform/hosted-mcp-servers/guide/create-external-client-app.html)
- [Salesforce Pub/Sub event durability](https://developer.salesforce.com/docs/platform/pub-sub-api/guide/event-message-durability.html)
- [Okta OAuth service apps](https://developer.okta.com/docs/guides/implement-oauth-for-okta-serviceapp/-/main/)
- [Okta event hooks](https://developer.okta.com/docs/concepts/event-hooks/)
- [Google Workspace authorization](https://developers.google.com/workspace/guides/auth-overview)

### Cloud, containers, and data

- [AWS IAM best practices](https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html)
- [Google Cloud workload identity federation best practices](https://cloud.google.com/iam/docs/best-practices-for-using-workload-identity-federation)
- [Azure managed identities](https://learn.microsoft.com/en-us/entra/identity/managed-identities-azure-resources/overview)
- [Kubernetes ServiceAccounts](https://kubernetes.io/docs/concepts/security/service-accounts/)
- [Kubernetes RBAC](https://kubernetes.io/docs/reference/access-authn-authz/rbac/)
- [Kubernetes auditing](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)
- [PostgreSQL row security policies](https://www.postgresql.org/docs/current/sql-createpolicy.html)
- [Azure SQL Microsoft Entra authentication](https://learn.microsoft.com/en-us/azure/azure-sql/database/authentication-azure-ad-landing)
- [Snowflake OAuth](https://docs.snowflake.com/en/user-guide/oauth-snowflake-overview)
- [Snowflake query history](https://docs.snowflake.com/en/sql-reference/account-usage/query_history)
- [Databricks authentication](https://docs.databricks.com/aws/en/dev-tools/auth)
- [Databricks audit logs system table](https://docs.databricks.com/aws/en/admin/system-tables/audit-logs)

### Connector developer experience references

- [Nango managed authentication](https://nango.dev/docs/guides/auth/auth-guide)
- [Workato custom connectors](https://docs.workato.com/developing-connectors/custom-connector.html)
- [Workato connector SDK](https://docs.workato.com/developing-connectors/sdk/sdk-reference.html)
- [Pipedream component API](https://pipedream.com/docs/components/contributing/api)
- [Airbyte Python CDK](https://github.com/airbytehq/airbyte-python-cdk)

## 35. Final recommendation

Build the connector factory before building the connector warehouse.

The first decisive milestone is not “50 connectors.” It is one real GitHub action pack that a normal administrator can connect safely, a normal developer can extend quickly, and Yuvin can prove through lost responses, duplicates, revocation, source readback, cleanup, and current-source certification. Then repeat the same platform path for Stripe, Jira, Slack, ServiceNow, identity, cloud, and databases.

If this program is executed correctly, Yuvin's integration score can move from a pattern-rich but catalog-poor product to an enterprise platform with a defensible distinction:

> Other platforms connect agents to tools. Yuvin connects proposed consequences to controlled execution and independently verified reality.
