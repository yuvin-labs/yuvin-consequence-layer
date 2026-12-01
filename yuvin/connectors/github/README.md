# GitHub Issues Connector

The packaged GitHub connector contains exactly two governed actions:
`create_issue` and `close_issue`. It is not a general GitHub API client.

Both contracts bind repository and issue identity, require approval, execute
through the canonical membrane, and require source-of-truth GitHub readback
before Consequence Layer can record `VERIFIED`.

## Source layout

- `client.py`: selected issue dispatch and independent issue readers.
- `runtime_binding.py`: canonical `create_issue` dispatch and readback wiring.
- `definitions/github.connector.v2.yaml`: the two packaged action contracts.
- `connector.package.v1.json`: console-safe catalog and qualification data.
- `docs/`: selected-action architecture, catalog, security, operations, and
  qualification guidance.

Credentials remain server-held secret references. No broad repository,
workflow, release, secret, deployment, merge, or membership action is
declared or packaged.
