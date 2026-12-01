# Consequence Layer Action Pack Deployment

An Action Pack becomes effect-bearing only through a qualified Consequence Layer runtime
binding for one tenant, environment, connector release, action, and source
connection. This separation lets teams review a declaration in Git without
accidentally shipping credentials or live access.

## Required deployment controls

Before a provider call, the deployer must:

1. Store the credential in the approved secret provider.
2. Bind a verified connection identity, permitted resource scope, and fixed
   egress policy.
3. Qualify duplicate, revocation, failure, partial-effect, readback, and
   recovery behavior for that exact scope.
4. Install the canonical runtime binding: trusted evidence acquisition,
   deterministic request mapping, controlled worker adapter, and source reader.
5. Let the normal action lifecycle gather evidence, apply policy and approval,
   reserve the effect, execute through the membrane, and complete independent
   source readback.

If one of these controls is absent, Consequence Layer must block the action instead of
falling back to a generic connector call.

## Selected-action qualification evidence

`yuvin connectors qualify` now has a product path for admitting qualification
evidence, but it is intentionally strict. The command may activate a selected
action only when the deployment supplies a complete secret-free evidence bundle:

```powershell
yuvin connectors qualify `
  --connector github `
  --action create_issue `
  --connection github-sandbox `
  --environment sandbox `
  --resource repository:<repository_id> `
  --campaign-id github-create-issue-qualification `
  --max-effect-count 2 `
  --confirm-external-effects `
  --evidence-file .\qualification-evidence.json
```

The evidence file is a JSON object with schema
`yuvin.action_pack_qualification_evidence_bundle.v1`. It contains:

- the exact tested 40-character source commit;
- a base64 package artifact;
- base64 source files with repository-relative paths;
- exactly one case observation for each of the 13 qualification dimensions.

The product API delegates to the signed `ConnectorActionQualificationV1`
runner and then reconciles runtime readiness. A golden-path report or a
two-action live report remains useful evidence, but it cannot activate runtime
authority unless it is part of a complete 13-dimension bundle.

## SaaS APIs and private ERP/database systems

Use one Action Pack for the complete business consequence. Keep the
effect-bearing write and source evidence/readback responsibilities distinct:

```text
Consequence Layer canonical action
      |
      +-- approved SaaS or ERP API write, or a governed human ERP task
      |
      +-- read-only named database view or approved read API
              for evidence and source readback
```

For a private ERP, use its approved API for the write or create a governed
human task. Database access is limited to named read-only evidence views or
approved read APIs. A connection string, database-write capability, arbitrary
URL, or credential value never belongs in an Action Pack.

## Private connector gateway

A future gateway may run inside the company's network and keep the credential
and internal network access local. It receives only exact, capability-bound
work from Consequence Layer and returns redacted source observations. It cannot be a
second action store or a remote-command tunnel.

After deployment, operators use the [Consequence Layer operator guide](../YUVIN_OPERATOR_GUIDE.md)
to review evidence, approval, readback, and recovery. This documentation does
not claim a provider is qualified; qualification is action- and deployment-specific.
