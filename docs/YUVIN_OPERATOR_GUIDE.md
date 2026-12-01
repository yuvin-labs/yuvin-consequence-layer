# Consequence Layer Operator Guide

## Start and inspect

```powershell
yuvin doctor
yuvin serve
```

Open `http://127.0.0.1:8765/console`. The console is a projection over the
canonical services; it is not a second state writer.

Use `yuvin actions list`, `yuvin actions show <action-id>`, and server-issued
command descriptors to inspect or command work. Confirm the action identity,
tenant, expected state/version, evidence, approval, reservation, connector
attempt, and source readback before acting.

For product-control work, submit the complete candidate to
`POST /api/v2/product-control/{record_type}/commands/{command}/descriptor`,
then send that candidate and the returned descriptor to
`POST /api/v2/product-control/{record_type}/commands/{command}`. Recover the
durable result at `GET /api/v2/product-control/commands/{command_id}`.

## Migrate state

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

Import requires a fresh target. An existing target—including an interrupted
attempt—is rejected with `target_state_root_exists` and left byte-for-byte
untouched. Preserve incident evidence if required, then delete and recreate
the target as an absent path before beginning a new import. `--canonical-projection`
limits the export to the allowlisted canonical action chain; it is not a full
disaster-recovery backup. Do not reuse the
existing target. Only authenticated sealed-v2 input is accepted.

## Incident handling

- Treat ambiguous execution as externally uncertain until trusted readback.
- Never infer success from a provider response alone.
- Preserve command, attempt, reservation, readback, settlement, and
  compensation receipts.
- Rotate exposed credentials outside Consequence Layer and update bounded references.
- Qualify recovery, backup, and database procedures for the deployed topology.

Consequence Passport artifacts are secret-free audit evidence. They do not
replace source-system investigation or deployment qualification.
