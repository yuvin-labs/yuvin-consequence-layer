# Consequence Layer Security Model

## Trust boundary

External proposers, models, and MCP clients may submit bounded proposals and
evidence candidates. They cannot authorize, reserve, dispatch, transition,
verify, or certify their own actions.

## Authority and execution

- Policy, approval, identity, evidence, revocation, and lease state close
  authorization for one exact attempt.
- Reservations and semantic locks establish current effect ownership.
- A prepared connector attempt and one-time capability fence dispatch.
- Provider response is recorded separately from source-of-truth readback.
- `VERIFIED` requires trusted, identity-bound readback of the exact requested
  consequence, not only a provider acknowledgement or effect marker.
- Immediate readback and delayed settlement must satisfy the same outcome
  predicate; a profile-bound settlement requires its exact reconciliation claim.
- Missing, stale, unknown, or contradictory inputs fail closed.
- The legacy local-operator token fallback is permitted only in `local_token` or
  `test` mode. Production OIDC/JWKS and trusted-proxy modes do not accept it.
- Tenant-scoped action-case, proof-graph, and intervention reads require a
  server-resolved principal; they do not create an anonymous default-tenant view.
- A command binding is reserved before mutation and recovery matches the full
  request fingerprint. A failed attempt can be retried; a reserved binding
  reconstructs its committed result and rejects changed requests.
- Readback transition, attempt resolution, artifact materialization, and outbox
  publication share one backend transaction domain; failure rolls back the
  logical outcome instead of leaving a split success/attempt record.
- PostgreSQL process leases use database time and lease epochs; overlapping
  workers cannot claim the same deployment role/shard, and stale lease
  completion fails closed.
- SQLite and PostgreSQL expose the same transaction-domain and artifact
  materialization contract; backend-specific path checks are not the authority.

## Secrets

Connector definitions, receipts, release manifests, console assets, and
Consequence Passports must not contain credential values. Runtime resolution
uses bounded secret references. Diagnostic and audit outputs emit fingerprints
or redacted placeholders only.

## State migration

Export seals the observed source for one recipient public key. Import requires
the matching private key, authenticates the sealed-v2 envelope and inventory,
validates canonical records, and creates one fresh target. Existing targets are
not inspected, reused, resumed, or modified by import. The canonical projection
export contains only the allowlisted action-chain tables; unknown tables are
omitted rather than admitted into the narrow importer.

## Deployment responsibility

The packaged kernel does not certify an identity provider, connector account,
database topology, backup system, monitoring stack, or incident process.
Operators must qualify those controls for each deployment and keep recipient
private keys outside export bundles.
