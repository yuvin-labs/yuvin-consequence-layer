# Stripe Refund Connector Qualification

`issue_refund` has deterministic contract, dispatch, idempotency, monetary-
bound, lost-response, and source-readback coverage in Stripe test mode. This
release does not claim complete thirteen-dimension qualification, live-mode
money movement, PCI compliance, merchant or legal configuration, production
load, disaster recovery, or independent security certification.

Qualification remains bound to the exact action, definition hash, runtime
implementation, connection, account, mode, identity, and evidence bundle. The
webhook ingress is verified separately and does not promote refund authority.
