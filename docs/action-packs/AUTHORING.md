# Consequence Layer Action Pack Authoring

Author an Action Pack around one business consequence, not around a generic
API client. The question is not “which endpoint can the agent call?” It is
“what exact real-world effect is being governed, and how can Consequence Layer prove it?”

## Required decisions before writing YAML

For every action, specify all of the following:

1. **Action boundary** — one named change, a bounded target schema, and a
   bounded parameter schema.
2. **Authority** — which agent-supplied fields are safe, which values must come
   from trusted resolution, and which values the kernel generates.
3. **Evidence and approval** — the exact source evidence and human or policy
   approval required before reservation.
4. **Effect identity** — the stable fields that make repeated attempts refer to
   the same logical consequence.
5. **Provider operation** — one approved operation, a fixed egress policy, and
   a named secret reference rather than a credential value.
6. **Readback** — an authoritative source, returned identity fields, expected
   states, and consistency expectations.
7. **Failure and recovery** — the duplicate, partial-effect, retry, and
   compensation behavior that fails closed when the source truth is unknown.

## Non-negotiable rules

- Do not put credentials, connection strings, raw SQL, stored procedures,
  arbitrary URLs, or shell commands in a pack.
- Do not treat an adapter return value as proof of a completed effect.
- Do not let an external proposal source authorize, execute, transition, or
  certify an action.
- Do not make a broad “run any query” or “call any endpoint” action. Split
  distinct business consequences into separately reviewed actions.
- Do not reuse another provider's readback or recovery logic without proving it
  is semantically correct for the new provider.

The declaration format and compiler rules are defined in the
[Consequence Layer connector contract](../CONNECTORS.md). A pack becomes executable only
after the deployment requirements in the [deployment guide](DEPLOYMENT.md) are
satisfied.
