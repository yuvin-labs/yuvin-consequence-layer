# Consequence Layer Action Packs

An Action Pack is a reviewable, non-secret connector action definition. It
describes the proposed consequence, input schema, policy/evidence requirements,
idempotency identity, source readback, and compensation contract.

## Safe authoring flow

```powershell
yuvin connectors starters
yuvin connectors init github-issue --output .\yuvin-action-packs
yuvin connectors validate --file .\yuvin-action-packs\github-issue.yaml
yuvin connectors compile --file .\yuvin-action-packs\github-issue.yaml
```

Generation, validation, and compilation do not activate the pack or call a
provider. Installation and binding require an operator decision; execution
still passes through the canonical lifecycle.

## Requirements

- Never place credentials or customer payloads in a pack.
- Use bounded secret references resolved at runtime.
- Define stable consequence and idempotency identities.
- Define independent source readback that binds the exact requested consequence
  (for example title/body or closure reason), not only a provider marker.
- Declare compensation where the provider action supports it.
- Treat unknown provider behavior as unqualified.

Detailed guides:

- [Action Pack index](action-packs/README.md)
- [Authoring](action-packs/AUTHORING.md)
- [Deployment](action-packs/DEPLOYMENT.md)
- [GitHub issue starter](action-packs/GITHUB_ISSUE.md)
