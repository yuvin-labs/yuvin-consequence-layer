# Consequence Layer Documentation

## Canonical product documentation

- [Getting started](GETTING_STARTED.md)
- [Action lifecycle](ACTION_LIFECYCLE.md)
- [API reference](API_REFERENCE.md)
- [Security model](SECURITY_MODEL.md)
- [Connectors](CONNECTORS.md)
- [Action Packs](ACTION_PACKS.md)
- [MCP clients](MCP_CLIENTS.md)
- [Operator guide](YUVIN_OPERATOR_GUIDE.md)
- [Deployment](YUVIN_DEPLOYMENT.md)
- [Development](DEVELOPMENT.md)
- [Decision workbench](DECISION_WORKBENCH.md)
- [Release evidence](RELEASE_EVIDENCE.md)
- [Pilot runbook](PILOT_RUNBOOK.md)
- [Extraction release record](YUVIN_EXTRACTION_RELEASE_RECORD.md)

The canonical operator surface is `/console`. `governance` is the only runtime
profile. The packaged actions are GitHub `create_issue`/`close_issue` and
Stripe `issue_refund`; Stripe webhook ingress is a separate zero-effect
capability.

## Historical engineering evidence

The extraction release record identifies the immutable pre-extraction Git archive.
Historical engineering evidence is audit context, not current product
operation or a roadmap. Historical source remains outside the active product tree
and is recoverable only through that archive.

Active extraction and sealed-migration remediation records are retained for
auditability. They do not add product namespaces, profiles, routes, or release
claims.
