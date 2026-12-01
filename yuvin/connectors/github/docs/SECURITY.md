# GitHub Issues Connector Security

- Credentials are server-held references and never enter proposals or receipts.
- Only `create_issue` and `close_issue` are declared.
- Repository, issue, contract, effect-token, and readback identities stay bound.
- Provider responses cannot produce `VERIFIED`.
- Lost responses reconcile through independent issue readback.
- Revocation before dispatch releases ownership without invoking GitHub.

The package makes no organization-wide, release, workflow, secret, deployment,
merge, membership, penetration-test, load, or disaster-recovery claim.
