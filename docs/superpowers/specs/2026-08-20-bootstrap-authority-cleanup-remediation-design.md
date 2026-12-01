# Bootstrap authority cleanup remediation design

## Goal

Eliminate the fallback bootstrap-authority cleanup race without weakening the existing DPAPI/private-file authority boundary or deleting an attacker-substituted record.

## Decision

Fallback authority publication uses an in-memory payload and one terminal file-descriptor-backed publish:

1. Encode and bound-validate the authority payload in memory; no credential-bearing temporary pathname is created.
2. Atomically create the final record with `O_CREAT|O_EXCL` and `O_NOFOLLOW` where supported in a validated owner-private, non-reparse authority directory.
3. Validate the still-open final descriptor for regular-file type, ownership, restrictive mode, and identity *before writing the credential*. If validation fails, close it and return a bounded error; no credential has been written.
4. Write and `fsync` the already validated descriptor, then close it. Do not run a final-path validation/unlink cleanup branch. All later reads revalidate the final path before authentication and fail closed if it changes, links, loses required mode/ownership, or is malformed.

The exclusive descriptor is the terminal publish boundary. A concurrent replacement after close is an authentication denial at later read, not a deletion action by the publisher. This supersedes the earlier candidate-hard-link design because a path-based hard link cannot prove that its source name still resolves to the inode that was validated.

## Security properties

- A plaintext fallback credential is never written before the final descriptor passes privacy/type/owner validation.
- A failed pre-write validation creates no readable credential and needs no credential-bearing pathname cleanup.
- A final authority record is never overwritten; `EEXIST`, reparse, foreign identity, or failed exclusive create returns a bounded error.
- A failed issuance cannot authenticate state selection.
- DPAPI behavior remains unchanged.
- The documented same-OS-user limitation of fallback storage remains; it is not a rationale for deleting foreign files.

## Test contracts

1. A forced final-descriptor pre-write validation failure leaves no readable credential.
2. A pre-existing/replaced final record is never overwritten or deleted by failed publication.
3. Publication never calls `os.link` or creates credential-bearing temporary paths; the final descriptor owns the issued bytes.
4. A successful private-file fallback authority can be loaded and verified exactly as before.
5. Windows DPAPI authority issuance/verification remains available through its current path.
6. Selector/settings still convert authority publication/read errors to stable migration-required behavior.

## Non-goals

- No changes to the canonical governance runtime, routes, state migration format, or Phase 8 suite selection.
- No external key management service or deployment change.
