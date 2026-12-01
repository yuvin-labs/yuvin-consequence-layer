# GitHub Issues Action Catalog

| Action | Consequence | Required readback |
|---|---|---|
| `create_issue` | Create one issue in the bound repository | Exact repository and effect-token issue lookup |
| `close_issue` | Close one identified open issue | Exact repository, issue number, node ID, and closed state |

The package manifest and runtime registry must contain this exact two-action
set. Any other GitHub action identifier is rejected as
`connector.action_not_declared`.
