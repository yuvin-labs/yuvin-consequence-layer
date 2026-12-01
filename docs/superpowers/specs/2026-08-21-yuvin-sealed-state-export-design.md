# Yuvin sealed state export remediation

## Problem

Task 10’s raw-file export implementation reached its bounded review cap. Even with descriptor-held staging, a directory could be published before a later plaintext materialization step. A post-publication failure or target-root replacement could therefore leave or redirect plaintext. No named plaintext staging/directory-publish design can provide the required confidentiality and identity guarantees across Windows and POSIX filesystem fault models.

## Decision

Replace raw-file export with a portable recipient-encrypted bundle. This supersedes the raw-copy portions of original Task 10 while retaining its copy-only source, strict canonical-record validation, and explicit state CLI goals.

The bundle contains only authenticated ciphertext and an outer, secret-free envelope. It never materializes source plaintext into an export directory. A destination-path interruption may leave ciphertext, but it cannot leave decryptable state data without the operator’s recipient private key.

## Public interface

The command names remain:

```text
yuvin state export --state-root <path> --export-root <path> --command-id <id>
  --recipient-public-key-file <path>

yuvin state import --export-manifest <path> --target-state-root <path> --command-id <id>
  --recipient-private-key-file <path>
```

The two key-file options are required. Keys are canonical base64-encoded 32-byte X25519 values. They are read with no-follow/regular-file checks, are never printed, and are held only in memory. The recipient fingerprint is SHA-256 of the public key and is safe to include in receipts.

## Bundle format

`yuvin.state_backup.v2` has a secret-free outer manifest with:

- schema version, command ID, UTC timestamp, recipient fingerprint;
- an X25519 sealed-box wrapped 32-byte AES-256 content key;
- random payload identifiers, ciphertext SHA-256 values and byte counts only;
- an encrypted index payload identifier; and
- `source_mutation_count: 0`.

Every source regular file is read through a no-follow descriptor and sealed using AES-256-GCM with a fresh random nonce and associated data `(schema_version, command_id, payload_id)`. The encrypted index holds the original relative paths, plaintext hashes, byte counts, payload IDs and source observation hash. Relative paths and source names are not exposed in the outer manifest.

The export directory is created with exclusive command-ID semantics. It may contain only ciphertext, the outer manifest, and an incomplete/complete receipt marker. A failure before complete-marker publication leaves fail-closed incomplete ciphertext. If the marker is published and the subsequent named-directory identity check fails, the held bundle may remain as a fully valid sealed bundle at a displaced path. The command still fails and does not attest that the requested destination succeeded. Neither case permits pathname cleanup, source-plaintext publication, or writes/deletion in a foreign replacement; a bundle is valid only when its complete marker and outer/index bindings verify at the path from which it is imported.

## Import and canonical target

Import opens the outer manifest and every ciphertext payload through no-follow descriptor snapshots. It unwraps the content key in memory, authenticates/decrypts the encrypted index and each payload in memory, validates every plaintext hash, and rejects unknown/missing/duplicate payload IDs before it opens a target root.

Only `action_state.sqlite3` from the validated encrypted index is deserialized in memory. The existing strict v2 allowlists, exact nested schemas, global command/event/receipt uniqueness, transition validation, rejection digest, and no-claim-on-rejection semantics remain mandatory.

After all validation succeeds, the importer creates the fresh canonical target through the existing identity-held target/claim discipline. It writes only canonical v2 tables and a durable import receipt. The pilot importer is strictly new-target-only: any existing final target entry, including interrupted migration residue, fails as `target_state_root_exists` without inspecting, authenticating, reusing, resuming, claiming, deleting, or changing that target. The operator must explicitly delete or recreate the target before another import. A freshly published target is claimed only within the same invocation and remains root-identity, inventory, receipt, database, and provenance bound. No exported source plaintext is ever written to the export directory or re-opened by pathname after validation.

## Security and platform constraints

- No raw source file or relative path is published outside encrypted authenticated payloads.
- Export reads source only after validating source root/key/destination preconditions; source is never opened writable.
- All source, key, manifest and bundle reads reject symlinks/reparse points and retain descriptor identity through each read.
- A valid bundle requires both outer-manifest integrity and encrypted-index/payload authentication; ciphertext tombstones are not importable.
- A wrong/mismatched private key, malformed key, foreign extra payload, missing payload, changed ciphertext, duplicate ID, unknown outer field or index field fails with a bounded secret-free error and no target claim.
- Encrypted-index records are validated in their parsed list rather than copied into a second normalized record container; the outer parsed index object is released before data payload processing.
- Completed export ciphertext files are flushed and closed one at a time. The final directory identity remains held through complete-marker publication. A pre-marker failure may leave incomplete ciphertext residue; a post-marker named-identity failure may leave a complete sealed bundle at a displaced path. Both return failure without attesting the requested destination, publish no source plaintext, preserve foreign contents, and perform no raceable pathname removal.
- An existing import target always fails with the same secret-free `target_state_root_exists` result and remains byte-for-byte untouched, regardless of whether its contents look forged, self-consistent, or interrupted.
- Windows, POSIX and DrvFs are supported because export publication writes ciphertext only. Filesystem capability preflight still rejects paths that cannot create an exclusive command directory or safely read no-follow regular files, before source copy.
- Existing raw `yuvin.state_backup.v1` manifests are rejected with an explicit migration-required error. No compatibility/raw-import fallback exists.

## Verification

Required regression coverage includes:

1. source bytes and source mutation count unchanged after export;
2. no plaintext file bytes or relative source path appear in export directory or outer manifest;
3. a pre-marker ciphertext-publication fault leaves only incomplete ciphertext and cannot be imported as complete;
4. export/source/manifest/key path swaps and symlinks fail closed without foreign deletion;
5. import with a correct key preserves verified canonical v2 action records; wrong key/tampered/extra/missing ciphertext fails before target creation or claim;
6. invalid v2 data, sidecars, duplicate global evidence IDs and unknown fields remain rejected;
7. proposal/status-only CLI behavior and profile-migrate absence remain unchanged;
8. Windows and WSL ext4 happy-path plus DrvFs ciphertext-only path checks pass.
9. forged/self-consistent and interrupted existing targets cannot enter the claim writer or resume and remain untouched;
10. maximum-sized encrypted indexes do not duplicate the parsed file-record container, and many-file export does not retain one descriptor per ciphertext.
11. a post-marker named-identity failure returns failure while preserving foreign contents and may leave a complete, authenticated sealed bundle only at the displaced path, without attesting requested-destination success.
