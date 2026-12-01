# Consequence Layer Action Pack Developer Guide

Use an Action Pack when an agent needs to propose a consequential change in a
SaaS product, an ERP workflow, or another source system. A pack is a strict,
reviewable declaration of the action. It never gives an agent a raw API token
or broad network access.

## Quick start from a checkout

Install a checkout you are authorised to use, then inspect the available
starters:

```powershell
py -3 -m pip install -e .
yuvin connectors starters
```

Generate the GitHub Issue starter into your own working directory:

```powershell
yuvin connectors init github-issue --output ./yuvin-action-packs
```

The command writes `github-issue.yaml` only once and returns a secret-free,
non-executing receipt. It does not connect to GitHub or overwrite an existing
file.

Validate and compile the declaration for review:

```powershell
yuvin connectors validate --file ./yuvin-action-packs/github-issue.yaml
yuvin connectors compile `
  --file ./yuvin-action-packs/github-issue.yaml `
  --tenant example-team `
  --environment sandbox `
  --output ./yuvin-action-packs/github-issue.compiled.json
```

Compilation produces immutable contract artifacts. It does not create a
connection, obtain a credential, reserve an effect, call GitHub, or certify a
live action.

## Choose the next guide

- Start from the exact declaration and constraints in the
  [GitHub Issue starter](GITHUB_ISSUE.md).
- Define a new action and its safety boundary with the
  [authoring guide](AUTHORING.md).
- Prepare a qualified SaaS or private-system deployment with the
  [deployment guide](DEPLOYMENT.md).

## Source layout

The maintained source has one home:

```text
yuvin/kernel/action_packs/
  starters.py                         # starter catalog and safe rendering
  templates/github-issue.yaml         # packaged declaration
docs/action-packs/                     # developer documentation
```

Python integrations use `yuvin.kernel.action_packs`. Installed distributions
include the starter template, so `yuvin connectors init` does not depend on a
repository checkout.
