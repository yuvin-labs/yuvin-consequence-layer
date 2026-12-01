# Consequence Layer Deployment

## Runtime profile and persistence

`governance` is the sole Consequence Layer profile. SQLite is the local default. Install
`yuvin[postgres]` only for a PostgreSQL deployment whose pool, schema,
multi-worker fencing, backup, recovery, monitoring, and failover procedures
have been qualified.

Set a dedicated state location and trusted identity configuration using the
deployment's secret manager and service controls. Do not bake secrets into the
wheel, connector definitions, console assets, or receipts.

## State migration

Prepare a recipient X25519 key pair through the deployment's approved key
workflow. Export with the public key and import with the private key:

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

The destination must be a fresh target with an absent path. If it already
exists or contains residue from an interrupted attempt, import returns
`target_state_root_exists` and leaves it unchanged. Preserve required audit
evidence, then delete and recreate the target as an absent path before a new
import. Consequence Layer accepts authenticated sealed-v2 bundles only.

`--canonical-projection` exports only the allowlisted canonical action-chain
tables from an ordinary application database. It is not a full database or
disaster-recovery backup; full recovery remains a separate operator contract.

## Deployment gates

Before service exposure, verify:

- trusted principal resolution and authorization policy;
- exact GitHub or Stripe action qualification;
- provider credential scope and rotation;
- effect identity, idempotency, and rate-limit behavior;
- independent source readback and compensation behavior;
- durable workers, leases, queues, and receipt publication; local PostgreSQL
  multi-instance lease/outbox tests are development conformance, not a
  deployment-scale failover qualification;
- database backup, restore, recovery point, and failover evidence;
- logs, metrics, alerting, accessibility, and incident runbooks.

Repository-local release checks do not establish enterprise certification.
Consequence Passport records are bounded evidence, not a certification seal.
