# GitHub Issues Connector Operations

## Configure

1. Create a repository-scoped GitHub App or bounded sandbox credential.
2. Grant only issue-write and metadata-read permissions.
3. Store the credential through Consequence Layer's secret provider.
4. Bind the exact tenant, environment, installation, and repository.
5. Qualify and activate only `create_issue` and `close_issue`.

## Monitor and recover

Monitor canonical state, attempt ownership, source-readback age, duplicate
effect counters, permission drift, and rate limits. After an ambiguous timeout,
reconcile the effect token and issue identity before any retry. Never treat an
HTTP response alone as success.
