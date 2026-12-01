# MCP client integration

Consequence Layer exposes a local **stdio MCP server** for standards-compatible MCP clients. It is a proposal-and-read boundary, not a privileged execution channel.

An MCP client may:

- list the three published Consequence Layer action contracts (`stripe.issue_refund`,
  `github.create_issue`, and `github.close_issue`);
- submit a bounded action proposal; and
- read its canonical status.

It cannot approve an action, change policy, reserve an effect, invoke a connector, retry execution, or declare an action successful. Only `VERIFIED` means success, after Consequence Layer's normal evidence, authorization, reservation, execution, and source-readback path.

## Prerequisites

Install Consequence Layer in the Python environment used by the MCP host. Configure the server process with values controlled by the local operator, not by an agent prompt:

| Variable | Required | Meaning |
|---|---:|---|
| `YUVIN_MCP_AGENT_ID` | Yes | Stable provenance label for this client, such as `claude-code:workstation-1`. |
| `YUVIN_TENANT_ID` | Yes | Existing Consequence Layer tenant shared by the MCP proposal surface and operator console. |
| `YUVIN_STATE_DIR` | Recommended | The local Consequence Layer state root. It must be the same root used by the Consequence Layer operator surface. |
| `YUVIN_RUNTIME_PROFILE` | Recommended | Explicit installation profile, normally `governance` for a new root. |

The stdio process treats those values as **host configuration**. This is appropriate only when the MCP host and its configuration are trusted by the local operator. It is not a substitute for OAuth/OIDC or remote multi-tenant agent authentication.

The historical `YUVIN_MCP_TENANT_ID` and `YUVIN_TRUSTED_TENANT` names are
read-only migration aliases. If either is present alongside `YUVIN_TENANT_ID`,
all configured values must match or Consequence Layer refuses startup with
`tenant_configuration_mismatch`. New deployments must use only
`YUVIN_TENANT_ID`.

## Registration

Register this command in any MCP client that supports the standard stdio transport:

```json
{
  "command": "py",
  "args": ["-3", "-m", "yuvin.mcp_server"],
  "cwd": "C:\\path\\to\\your\\installed-yuvin-project",
  "env": {
    "YUVIN_MCP_AGENT_ID": "codex:operator-workstation",
    "YUVIN_TENANT_ID": "tenant-a",
    "YUVIN_STATE_DIR": "C:\\path\\to\\yuvin-state",
    "YUVIN_RUNTIME_PROFILE": "governance"
  }
}
```

On macOS or Linux, use the same `env` values with `command: "python3"` and `args: ["-m", "yuvin.mcp_server"]`.

The server implements JSON-RPC over newline-delimited stdio and negotiates the baseline MCP tool lifecycle. This lets standard local MCP clients, including coding-agent clients, connect without adopting Consequence Layer's Python API. Remote Streamable HTTP is not exposed by this local server yet.

## Tool contract

| Tool | Effect |
|---|---|
| `yuvin_list_actions` | Lists declared connector/action proposal contracts. Listing is not authorization or a production-readiness promise. |
| `yuvin_propose_action` | Creates a canonical proposal only. It requires a stable `idempotency_key`, typed `target`, and typed `parameters`. It never invokes the external provider. |
| `yuvin_get_action_status` | Returns the canonical action state for a proposal in the configured tenant. |

For an effect-bearing request, the client must persist and reuse the same idempotency key when retrying the same intended business action. A call result that says `PROPOSED`, `AUTHORIZED`, or `EXECUTING` is not success. Treat only `VERIFIED` as successful.

State-bearing results include `label`, `business_status`, `successful`, and
`next_safe_step`. Proposal results also return safe evidence reason codes such
as `evidence.required`. Undeclared action identifiers are rejected as
`connector.action_not_declared` for a selected provider or `connector.unknown`
for an unknown provider; they cannot be reached by skipping discovery and
submitting the identifier directly.

## Operational boundary

The first release is intentionally local stdio. It offers broad local client compatibility, but does not yet provide remote transport, OAuth brokering, dynamic tenant selection, or client-authenticated identity. Do not expose its state directory or this command through an untrusted remote service.
