# Consequence Layer Architecture

## Runtime composition

`create_yuvin_app()` builds one application and one service container. The
container owns the governance services, persistence bundle, connector runtime,
operator projections, workers, and route handlers. `governance` is the sole
runtime profile.

```text
external proposer or MCP client
            |
            v
proposal firewall and evidence admission
            |
            v
policy + approval + revocation + authorization lease
            |
            v
effect reservation + semantic lock + dispatch capability
            |
            v
GitHub or Stripe governed connector attempt
            |
            v
trusted source readback + settlement/compensation
            |
            v
canonical receipt chain and optional Consequence Passport
```

## Canonical kernel

`yuvin/kernel/action_lifecycle.py` defines the state graph and artifact
requirements. The transition service is the only canonical state writer.
Commands must carry the expected state and version; effect-bearing transitions
also require current ownership, reservations, a prepared attempt, and the
execution membrane.

The main successful path is:

```text
PROPOSED -> EVIDENCE_VERIFIED -> PENDING_APPROVAL -> AUTHORIZED
         -> RESERVED -> EXECUTING -> READBACK_PENDING -> VERIFIED
```

Settlement and compensation are explicit durable branches. `VERIFIED` alone
is successful.

## Persistence

SQLite is the local default. The `postgres` package extra provides PostgreSQL
pooling for deployments that qualify that topology. Canonical action,
authority, proposal, evidence, work, qualification, and receipt records share
one persistence ownership model. Both backends expose a transaction-domain
identity and an artifact materialization contract so reservation, execution,
readback, and outcome closure do not depend on filesystem-path equality. A
readback transition and its connector-attempt resolution commit together.

## Product interfaces

- `yuvin/app.py` assembles the FastAPI application.
- `yuvin/service_container.py` owns the service graph.
- `yuvin/operator/routes/` mounts canonical health, profile, proposal, action,
  product-control, connector, passport, and operator projection routes.
- `yuvin/operator/static/console/` contains the packaged console.
- `yuvin/cli.py` provides operator commands.
- `yuvin/connectors/github/` and `yuvin/connectors/stripe/` contain the selected
  connector packages.
- `yuvin_passport/` is the public Passport verification package.

## Security boundaries

Proposers cannot authorize, dispatch, transition, or certify their own work.
The connector membrane receives a bounded capability, records the attempt, and
separates provider response from source readback. Secrets are resolved at the
runtime boundary and are not copied into definitions, receipts, manifests, or
the console.

Migration crosses a separate recipient-key sealed boundary. Import creates one
fresh target only; the runtime does not reinterpret an existing state root.
