# Consequence Layer

Consequence Layer is a governed execution boundary for consequential actions proposed by
AI systems. It admits evidence, evaluates policy and approval, reserves the
effect, controls connector dispatch, verifies the outcome at the source of
truth, and records an auditable receipt chain.

`VERIFIED` is the only successful canonical action state. A model assertion,
approval, connector response, or HTTP success is not proof that the intended
real-world outcome occurred.

## Try it without provider credentials

With Python 3.11 or newer in a virtual environment, run the following test. It uses a simulated GitHub provider and an isolated local state
store. It exercises proposal, approval, dispatch and readback without a GitHub
token, Stripe key or model account.

```sh
git clone https://github.com/yuvin-labs/yuvin-consequence-layer.git
cd yuvin-consequence-layer
python -m pip install -e ".[dev]"
python -m pytest -q tests/test_yuvin_github_action_pack_runtime.py::test_github_create_issue_runtime_reaches_verified_through_canonical_flow
```

Expect one passing test. It checks that the approved request creates one
simulated issue and that a separate provider read supports the `VERIFIED` state.
Start here when evaluating the alpha.

## Install and start

Consequence Layer requires Python 3.11 or newer. From the repository:

```powershell
py -3 -m pip install -e .
yuvin doctor
yuvin serve
```

Open the operator console at:

```text
http://127.0.0.1:8765/console
```

`governance` is the only runtime profile. The kernel cannot be disabled or
replaced by another profile.

## State migration

Migration is an explicit recipient-key sealed export followed by import into
an absent destination. Keep the recipient private key outside the export
bundle and protect it using the operator's normal key-management controls.

```powershell
yuvin state export `
  --state-root C:\yuvin\source-state `
  --export-root C:\yuvin\sealed-export `
  --command-id migration-export-001 `
  --recipient-public-key-file C:\yuvin\keys\recipient-public.key `
  --canonical-projection

yuvin state import `
  --export-manifest C:\yuvin\sealed-export\manifest.json `
  --target-state-root C:\yuvin\governance-state `
  --command-id migration-import-001 `
  --recipient-private-key-file C:\yuvin\keys\recipient-private.key
```

Import requires a fresh target. If the target exists, including residue from
an interrupted attempt, Consequence Layer returns `target_state_root_exists` without
changing it. After preserving any evidence required by policy, the operator
must delete and recreate the target as an absent path before a new import.
Only authenticated sealed-v2 bundles are accepted. `--canonical-projection`
exports the allowlisted canonical action chain from an ordinary app database; it
is not a full database backup or disaster-recovery contract.

## Governed action flow

```text
proposal -> evidence -> policy/approval -> reservation -> dispatch
         -> source readback -> VERIFIED | settlement | compensation | failure
```

Every command is bound to the action identity, tenant, expected state, expected
state version, command identity, and admitted artifacts. Unknown, stale,
ambiguous, or contradictory evidence fails closed.

## Product surfaces

- `/console` is the canonical operator interface.
- `/api/v1/action-proposals` accepts governed proposals.
- `/api/v1/actions` reads and commands canonical actions.
- `/api/v2/action-cases` provides tenant-scoped operator projections and proof
  graphs; those reads require a server-trusted principal.
- `/api/v2/product-control/{record_type}/commands/{command}` is the sole
  candidate-bound product-control command path; descriptors and durable status
  use the adjacent canonical product-control routes.
- `/api/v2/readiness` reports runtime and connector readiness.
- `/api/health` and `/api/ready` expose liveness and readiness.
- `yuvin` is the canonical CLI; `yuvin-passport` verifies and inspects
  Consequence Passport artifacts.

The selected packaged actions are GitHub `create_issue` and `close_issue`, plus
Stripe `issue_refund`. Stripe webhook ingress is retained as a separate
zero-business-effect capability. A packaged definition or passing local test
is not production qualification for any action, account, identity provider,
readback source, or deployment.

Consequence Passport is a secret-free, signed evidence envelope. Passport
issuance reports what Consequence Layer observed; it does not turn an unqualified connector
or deployment into a certified one.

## Documentation

- [Product definition](PRODUCT.md)
- [Contributing and sharing feedback](CONTRIBUTING.md)
- [Security reporting](SECURITY.md)
- [ConsequenceBench evaluation project](https://github.com/yuvin-labs/consequencebench)
- [Architecture](ARCHITECTURE.md)
- [Directory map](DIRECTORY_MAP.md)
- [Documentation hub](docs/README.md)
- [Getting started](docs/GETTING_STARTED.md)
- [Action lifecycle](docs/ACTION_LIFECYCLE.md)
- [Operator guide](docs/YUVIN_OPERATOR_GUIDE.md)
- [Deployment](docs/YUVIN_DEPLOYMENT.md)
- [Extraction release record](docs/YUVIN_EXTRACTION_RELEASE_RECORD.md)

## Readiness statement

Repository verification is not independent production certification. Before a
deployment, qualify its exact policy, identity provider, connector action,
source readback, compensation behavior, database topology, backup/restore,
monitoring, accessibility, and incident procedures.

Consequence Layer is available under the [MIT License](LICENSE). Third-party code retains its own license notices.
