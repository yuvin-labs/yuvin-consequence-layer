# GitHub Issues Connector Architecture

1. A proposal names `create_issue` or `close_issue` and the bound repository.
2. Trusted evidence binds repository and existing issue identity as needed.
3. Policy and approval authorize the exact consequence.
4. The kernel reserves the effect and semantic lock.
5. The worker mints a repository-scoped credential and dispatches once.
6. Independent GitHub issue readback verifies the selected contract.
7. Only matching source evidence can move the action to `VERIFIED`.

Agents never receive the credential, dispatch capability, or canonical state
writer. The connector cannot approve its own action, and no compatibility or
general GitHub mutation surface is part of this package.
