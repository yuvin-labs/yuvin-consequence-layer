# Consequence Layer Connectors

Consequence Layer packages exactly three provider actions: GitHub `create_issue` and
`close_issue`, plus Stripe `issue_refund`. A connector definition declares
bounded evidence, credential references, idempotency, readback, and
compensation contracts; it does not contain a credential or grant execution
authority.

## Packaged content

- `yuvin/connectors/github/` contains the two-action GitHub Issues definition,
  documentation, selected client, and runtime binding.
- `yuvin/connectors/stripe/` contains the one-action refund definition,
  documentation, webhook ingress, selected refund adapter, and runtime binding.
- `yuvin/connectors/schemas/` contains connector and Passport schemas.

## Operator workflow

```powershell
yuvin connectors starters
yuvin connectors validate --file .\connector.yaml
yuvin connectors compile --file .\connector.yaml
yuvin connectors install --file .\connector.yaml
yuvin connectors bind --connector-id <id> --action-type <action>
yuvin connectors qualify --connector-id <id> --action-type <action>
yuvin connectors status --connector-id <id>
```

Validation, compilation, installation, binding, and qualification are distinct
steps. None bypasses policy, approval, effect ownership, prepared attempt, or
source readback.

## Qualification limits

Qualification is action-, identity-, account-, and environment-specific. A
package can be structurally valid while credentials, provider policy, webhook
authenticity, rate limits, source readback, or compensation remain unqualified.
The release therefore does not claim universal connector certification.

See the packaged [GitHub](../yuvin/connectors/github/README.md) and
[Stripe](../yuvin/connectors/stripe/README.md) documentation.
