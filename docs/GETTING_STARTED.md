# Getting Started with Consequence Layer

## Requirements

- Python 3.11 or newer;
- a writable state location;
- loopback access for local operation.

Install and inspect the sole profile:

```powershell
py -3 -m pip install -e .
yuvin profile
yuvin doctor
yuvin serve
```

Open `http://127.0.0.1:8765/console`. The profile command reports
`governance`; no alternate runtime profile is supported.

## Create an Action Pack

Generate a non-activating GitHub starter, then validate it:

```powershell
yuvin connectors starters
yuvin connectors init github-issue --output .\yuvin-action-packs
yuvin connectors validate --file .\yuvin-action-packs\github-issue.yaml
```

Generation and validation do not authorize a provider call. Installation,
binding, and per-action qualification are separate governed steps. See
[Action Packs](ACTION_PACKS.md) and [Connectors](CONNECTORS.md).

## Migrate state

Use the recipient's X25519 key pair and keep the private key outside the
bundle:

```powershell
yuvin state export `
  --state-root C:\yuvin\source-state `
  --export-root C:\yuvin\sealed-export `
  --command-id migration-export-001 `
  --recipient-public-key-file C:\yuvin\keys\recipient-public.key

yuvin state import `
  --export-manifest C:\yuvin\sealed-export\manifest.json `
  --target-state-root C:\yuvin\governance-state `
  --command-id migration-import-001 `
  --recipient-private-key-file C:\yuvin\keys\recipient-private.key
```

The import destination must be a fresh target: its path must not exist. An
existing target or interrupted-attempt residue produces
`target_state_root_exists` and is left untouched. Preserve required evidence,
then delete and recreate the target as an absent path before starting a new
import. Consequence Layer accepts authenticated sealed-v2 bundles only.

## Next steps

- Learn the [canonical action lifecycle](ACTION_LIFECYCLE.md).
- Review the [security model](SECURITY_MODEL.md).
- Follow the [operator guide](YUVIN_OPERATOR_GUIDE.md).
- Qualify the intended [deployment](YUVIN_DEPLOYMENT.md).
