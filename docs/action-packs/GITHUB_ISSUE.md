# Consequence Layer GitHub Issue Action Pack

`github-issue` is the first packaged Consequence Layer Action Pack starter. It describes
one `create_issue` action for one repository that has been independently
identified by trusted connection configuration.

Generate it with:

```powershell
yuvin connectors init github-issue --output ./yuvin-action-packs
```

## What it declares

The starter is intentionally specific:

- HTTPS egress is limited to `api.github.com`.
- A GitHub App private-key credential is named by
  `github_app_private_key_ref`; no key, token, or secret value is in the file
  or CLI receipt. Runtime dispatch mints short-lived installation tokens.
- The agent may provide only the repository ID, title, and body allowed by the
  schemas.
- Repository identity is resolved through trusted connection configuration.
- `create_issue` requires explicit approval and verified repository evidence.
- An exact effect identity and reconcile-before-retry rule avoid blind duplicate
  issue creation.
- The source readback is the GitHub issue API, and an unknown outcome fails
  closed until it is resolved.

## What it does not do

The starter cannot authenticate, call GitHub, activate a connector, or claim
an issue was created. Those steps are normal Consequence Layer deployment work, not
template generation. An HTTP 2xx response is not a successful outcome;
canonical `VERIFIED` requires source-bound readback.

## Safe customization boundary

Keep the declared provider operation, readback identity, recovery semantics,
and credential reference aligned with the real GitHub adapter you qualify. Do
not copy this YAML for another provider merely by changing the name. Each
provider needs its own source truth, duplicate prevention, permission scope,
and recovery rules.

Read [the authoring guide](AUTHORING.md) before defining another action and
[the deployment guide](DEPLOYMENT.md) before enabling an effect-bearing
connection.
