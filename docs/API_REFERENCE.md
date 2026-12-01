# Consequence Layer API Reference

The API is mounted by `create_yuvin_app()` under the sole `governance` profile.
OpenAPI endpoints are available only when `YUVIN_DEV_API_DOCS=1`.

## Health and profile

- `GET /api/health` — cheap liveness.
- `GET /api/ready` — service ownership and readiness.
- `GET /api/health/deep` — bounded deeper health inspection.
- `GET /api/profile/status` — read-only profile and state-root status.

## Proposals and canonical actions

- `POST /api/v1/action-proposals` — submit a governed proposal.
- `GET /api/v1/action-proposals/{proposal_id}` — inspect admission status.
- `GET /api/v1/actions` — list canonical actions.
- `GET /api/v1/actions/{action_id}` — read canonical action state.
- `GET /api/v1/actions/{action_id}/timeline` — read the receipt timeline.
- `POST /api/v1/actions/{action_id}/commands/{command}` — issue a
  version-bound canonical command.

## Operator projections

- `GET /api/v2/action-cases` and `GET /api/v2/action-cases/{action_id}` —
  tenant-scoped action-case projections; both require a server-trusted principal.
- `GET /api/v2/action-cases/{action_id}/proof-graph` — secret-free proof graph;
  requires a server-trusted principal.
- `GET /api/v2/action-cases/{action_id}/investigation` — authenticated,
  tenant-scoped, read-only investigation advice.
- `GET /api/v2/action-cases/{action_id}/commands` — allowed descriptors.
- `POST /api/v2/action-cases/{action_id}/commands/{command}` — descriptor-bound
  command envelope delegated to the canonical service.
- `GET /api/v2/commands/{command_id}` — durable command recovery.
- `GET /api/v2/intervention-cases` — operator intervention queue.
- `GET /api/v2/readiness` — runtime, worker, and connector readiness.
- `GET /api/v2/connectors` — selected connector catalog.
- `GET /api/v2/release-qualification` — bounded release qualification view.
- `GET /api/v2/operations` — tenant-scoped action-state counts and mandatory
  operational drill list; requires a trusted principal.

Tenant-scoped action-case, proof-graph, and intervention reads require a trusted
principal; they do not create an anonymous default-tenant viewer. Caller-supplied
identity headers are display metadata only. Health, readiness, and connector
catalog reads remain explicitly public; Passport reads remain role-protected.

Product-control uses only candidate-bound commands with server-issued
descriptors and durable command identities:

- `POST /api/v2/product-control/{record_type}/commands/{command}/descriptor` —
  compile and bind a candidate to an authenticated principal and command ID.
- `POST /api/v2/product-control/{record_type}/commands/{command}` — submit the
  bound command envelope.
- `GET /api/v2/product-control/commands/{command_id}` — recover durable command
  status.

These routes do not bypass the canonical kernel.

### Investigation projection

Investigation requires a server-trusted principal even where adjacent read routes
permit anonymous projections. An absent principal returns HTTP 401
`trusted_principal_required`; missing or cross-tenant actions return a bounded
404 `action_query_error`. The principal determines the tenant. Query parameters
do not override tenant/model configuration or inject observations.

The response uses `schema_version="yuvin.api.v2.investigation.v1"`, UTC
`generated_at`, and `data={case, decision, read_only: true, writer: "none"}`.
Case/decision identity and state version come from the canonical read model.
Every decision has `advisory_only=true`, `can_authorize=false`,
`can_execute=false`, and `can_verify=false`.

The current projection has unknown connector identity and no diagnostic
deadline. Its evidence/authority/attempt/readback observations remain unknown;
internal descriptor/proof-hold metadata does not prove an external outcome.
The endpoint neither fetches provider evidence nor calls a command service.
Only administrator configuration `YUVIN_DECISION_MODEL_PATH` selects the
optional model; invalid configuration falls back to the deterministic runbook.
See the [decision workbench guide](DECISION_WORKBENCH.md) for the exact schema,
input limits, model statuses, and offline CLI commands.

## Selected connector operations

- `POST /api/v2/connectors/{connector_id}/actions/{action_type}/qualification-campaigns`
  — run a bounded selected-action qualification campaign in a test or sandbox
  environment.
- `POST /api/v2/connectors/stripe/webhooks/{endpoint_id}` — admit the retained
  zero-business-effect Stripe webhook ingress.

## Consequence Passport

- `GET /api/v2/consequence-passports/trust-bundle`
- `POST /api/v2/consequence-passports/issuance`
- `GET /api/v2/action-cases/{action_id}/consequence-passport`
- `GET /api/v2/consequence-passports/{intent_id}`
- `GET /api/v2/consequence-passports/{intent_id}/download`

Passport responses are secret-free evidence envelopes, not certification of a
connector or deployment.

## Authentication and errors

Production command routes require a server-trusted principal. CLI display
metadata is not a substitute for trusted middleware identity. State/version
conflicts, missing evidence, invalid descriptors, and failed readback return
bounded reason codes and do not advance canonical state.
