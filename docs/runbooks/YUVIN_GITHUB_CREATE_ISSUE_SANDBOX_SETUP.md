# Consequence Layer GitHub `create_issue` Sandbox Setup

This runbook prepares one bounded GitHub issue-creation qualification in a
disposable repository. It must not be used against a production repository.

## Prerequisites

Provide deployment-owned GitHub resources:

1. a private disposable repository with Issues enabled;
2. a GitHub App installed only on that repository;
3. app permissions limited to `metadata:read` and `issues:write`;
4. the app private key in the approved Consequence Layer secret provider, never in source,
   command history, reports, or environment output;
5. a ready connection for the selected tenant, sandbox environment, and exact
   repository identity;
6. an installed Consequence Layer package built from the source commit being qualified.

Use a repository-scoped GitHub App installation. The connection identity must
bind the non-secret app, installation, repository, repository-name, and node
identifiers used for request mapping and independent readback.

## Create and compile the Action Pack

Generate the packaged starter in an operator-owned temporary directory:

```powershell
yuvin connectors init github-issue --output .\tmp\action-packs
yuvin connectors validate --file .\tmp\action-packs\github-issue.yaml
yuvin connectors compile `
  --file .\tmp\action-packs\github-issue.yaml `
  --tenant local-sandbox `
  --environment sandbox `
  --output .\tmp\action-packs\github-issue.compiled.json
```

The starter and compiler do not authenticate, create a connection, or call
GitHub. Their receipts must remain secret-free.

## Install and bind the sandbox connection

```powershell
yuvin connectors install `
  --file .\tmp\action-packs\github-issue.compiled.json `
  --tenant local-sandbox `
  --environment sandbox

yuvin connectors bind `
  --connector github `
  --connection github-sandbox `
  --tenant local-sandbox `
  --environment sandbox `
  --secret-ref developer_encrypted:github_app_private_key_ref:v1 `
  --resource repository:<repository_id> `
  --identity-json '<deployment-owned-identity-json>'
```

If the configuration meta-action requires approval, complete it through the
authenticated operator surface. Do not bypass governance by editing runtime
state.

## Admit selected-action qualification evidence

Run no more than the explicitly authorized disposable effects, and verify each
result by an independent GitHub read:

```powershell
yuvin connectors qualify `
  --connector github `
  --action create_issue `
  --connection github-sandbox `
  --tenant local-sandbox `
  --environment sandbox `
  --resource repository:<repository_id> `
  --campaign-id github-create-issue-qualification `
  --max-effect-count 2 `
  --confirm-external-effects `
  --evidence-file .\qualification-evidence.json
```

The evidence file uses schema
`yuvin.action_pack_qualification_evidence_bundle.v1` and contains exactly one
case observation for every canonical qualification dimension. A successful
create/read/close slice may be included in those observations, but it is not
by itself a complete qualification matrix or production certification.

## Stop conditions

Stop immediately if repository identity is ambiguous, scope or credential
resolution drifts, readiness fails, a duplicate or unknown provider outcome
appears, source readback cannot bind the exact issue, or any secret reaches a
receipt.

## Evidence handling

Retain the source commit, package hash, permission and repository scope,
secret-free request templates, provider response hashes, independent readback,
canonical action receipts, and cleanup result in the deployment's governed
audit store. Do not commit credentials, authorization headers, raw provider or
customer payloads, or machine-local absolute paths.
