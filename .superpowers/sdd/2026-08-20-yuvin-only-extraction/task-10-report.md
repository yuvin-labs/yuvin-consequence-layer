# Task 10 report — explicit canonical Yuvin state migration

## Boundary and review ruling

- Plan: `docs/superpowers/plans/2026-08-20-yuvin-only-extraction.md`, Task 10.
- Accepted base: `1f413e7f35060c1bdfceec6b1e10dd1626a8e564`.
- Initial Task 10 commit: `eb00211`.
- The round-one security ruling supersedes the original partial-import wording: any invalid/unknown/duplicate canonical material rejects the whole import before target publication and before governance claim. A rejection receipt reports zero imported actions, `complete_import: false`, and `governance_claim_status: not_claimed`; it never creates a target root.
- Recovery remains only copy-only export followed by strict canonical import. The source is never opened writable, no compatibility facade is restored, and `profile-migrate` remains absent.

## Review TDD and root causes

The review regressions initially produced `14 failed, 12 passed`. They traced to five shared design faults: rejection state was discarded before bootstrap, manifest membership was mistaken for a stable export inventory, nested JSON was admitted through coercive constructors, lexical path checks were separated from later pathname opens, and the receipt was rewritten after governance claim.

Additional adversarial RED cycles reproduced the remaining race/failure edges:

- destination ancestor swap left the exclusively created file in an attacker-controlled directory because Windows cannot unlink it until its descriptor closes: `1 failed`;
- target staging ancestor swap exposed the same close-before-cleanup defect in durable writes: `1 failed`;
- SQLite pathname URI use violated the descriptor/no-follow boundary: `1 failed`;
- a source mutation during manifest finalization escaped the first final inventory pass: `1 failed`;
- a forged resume receipt with an unknown secret-bearing field was accepted and returned: `1 failed`.

Final focused migration GREEN is `38 passed`. The suite includes deterministic Windows junction/reparse swaps for source, export destination, exported SQLite, and import target paths; platforms without directory-link support skip only those individual probes.

## Copy-only atomic export

Export captures a sorted recursive inventory of every regular file and directory, including path identity, SHA-256, and size. It rejects all symlink/reparse/special entries and source/export overlap. Each source file is opened by a no-follow descriptor; ancestor identities, opened-file identity, pre-copy hash, post-copy source hash, destination hash, and byte count must agree.

Output is built in a randomized exclusive sibling staging directory. Destination files are exclusive-created and durably flushed. Parent identities are checked before open, immediately after open, after write, and before publication. On failure, cleanup occurs only after the descriptor closes and only when the pathname still names the exact exclusively created file identity. The final command directory is published by one rename only after the manifest is durable and a second full source inventory/hash pass still equals the initial snapshot. Failed unpublished staging artifacts cannot block an exact command retry or overwrite foreign command content.

The printable `YuvinStateBackupReceiptV1` contains only sorted hashes and bounded metadata; operator paths and relative filenames remain out of the receipt.

## Stable export and descriptor-safe SQLite import

Import strictly parses the manifest, validates its exact fields and ordered unique paths, and captures the complete export directory inventory. Actual files/directories must equal the manifest-derived inventory plus `manifest.json`; this rejects unmanifested files and late `-wal`, `-shm`, or `-journal` sidecars. Declared SQLite sidecars fail as `canonical_action_database_not_checkpointed`. The complete identity/hash inventory is compared again after record validation and immediately before target publication.

SQLite never receives the export pathname. The database bytes are read through the same no-follow, ancestor-identity-checked descriptor boundary, size-bounded, deserialized into a private in-memory SQLite connection, and queried with `PRAGMA query_only = ON`. This removes the former URI reopen race while keeping the exported source byte-for-byte read-only and preventing SQLite sidecar creation.

## Strict all-or-nothing canonical records

Only `action_records_v2`, `action_creation_commands_v2`, and `action_transitions_v2` are read. Missing tables/columns are fatal; unknown tables/columns, orphan rows, duplicate action identities, and invalid action chains produce deterministic sorted rejection hashes and prevent all writes/claims.

`ActionIdentity` and every `ArtifactRef` require the exact v2 field set, exact v2 schema string, exact string value types, duplicate-key-free JSON, and exact identity binding. Duplicate artifact refs are rejected. Records additionally require exact canonical states, positive integer versions, UTC timestamps, replay-bound creation evidence, unique command/event/receipt identities, contiguous allowed transitions, required transition evidence, final-state equality, and exact last-transition binding.

## Publication, receipt, claim, and retry state machine

A valid target database and final receipt are constructed and fsynced in randomized staging. The receipt is immutable and truthfully records `governance_claim_status: not_claimed_at_receipt`: it describes the durable instant before the bootstrap-authority-backed claim. There is no post-claim receipt rewrite and therefore no state where a successful claim can be followed by a failed receipt finalization.

The complete staged inventory and export inventory are verified before one target rename. Only after the final target identity/inventory is verified does `InstallationProfileStore.backfill_existing_profile` claim governance. A pre-claim authority failure returns only `governance_claim_failed`; the published root remains explicitly migration-required, with its final receipt and canonical DB intact. An exact retry verifies the receipt's exact field set/types/bindings and target DB hash before retrying the same claim. Foreign, altered, secret-bearing, or mismatched target content is rejected without cleanup or overwrite.

## Bounded API/CLI behavior

Public export/import APIs convert unexpected mkdir/open/fsync/rename/SQLite/installation failures to bounded `YuvinStateMigrationError` reason codes. Tests inject private path-bearing OS and authority errors and prove they do not escape. Rejection receipts and CLI output contain only hashes/counts/bounded status.

The exact recovery CLI remains:

```text
yuvin state export --state-root <path> --export-root <path> --command-id <id>
yuvin state import --export-manifest <path> --target-state-root <path> --command-id <id>
```

All values are required. A rejected import prints its secret-free rejection receipt and exits nonzero. `profile-status` points to backup-then-canonical-import recovery; `profile-migrate` is absent.

## Verification

- Required migration/profile/CLI gate: `65 passed, 1 skipped in 4.91s`.
- Adjacent installation authority/store/claim/classifier/settings and canonical lifecycle gate: `43 passed, 2 skipped in 3.26s`.
- Ruff on changed Python: `All checks passed!`.
- Changed Python compilation: exit 0.
- `git diff --check`: exit 0 (line-ending warnings only).
- Active migration scan: no removed AgentOS facade import; `profile-migrate` occurs only in negative absence tests.

## Deliberate quiescing requirement

Operators must stop or quiesce the legacy writer and checkpoint `action_state.sqlite3` before export. Export detects changes across repeated complete inventories, and import rejects every observed SQLite sidecar, but no userspace copier can guarantee a coherent multi-file SQLite snapshot while a writer is allowed to create a new WAL immediately after the final observation. The migration therefore fails closed on any observed sidecar or inventory race and does not claim live-writer snapshot support.

No source mutation, compatibility shim, removed facade import, connector dispatch, action transition, or provider call is introduced by Task 10.

## Security review fix round 2

Accepted source base: `3902369` (`fix: make Yuvin state migration fail closed`). The preserved review regressions first reproduced `9 failed, 38 passed`. They isolated five remaining boundary faults: the parser still received a pathname after inventory verification; command/event/receipt uniqueness was scoped to one action; failure cleanup reopened and unlinked a pathname after closing its descriptor; a published target could be swapped before the governance store opened it; and retry accepted a DB/receipt pair without a complete owned-target provenance inventory.

The repair now passes the exact captured, manifest-hash-verified SQLite bytes into the private in-memory parser. Cross-action command, event, and receipt identifiers are checked globally and produce deterministic secret-free rejection hashes before any target write. Randomized stage roots carry an open guard for their complete write lifetime, so Windows refuses ancestor renames before exclusive child creation; unpublished failures are atomically quarantined under a fresh name and removed only after the moved root retains the captured identity. The former per-file `lstat`-then-`unlink` cleanup helper is absent.

Fresh targets contain a receipt-bound 32-byte provenance marker registered as a Yuvin control marker. Resume accepts exactly the canonical DB, immutable receipt, provenance marker, and receipt directory—no missing or foreign entry—and verifies all three through held no-follow descriptors. Those descriptors, the root identity, and the complete pre-claim inventory remain checked through store construction and governance claim. On Windows the held file descriptors also deny target-directory rename; on other platforms every pathname boundary is revalidated before claim and any identity change fails closed. A failed claim leaves the exact three-file pre-claim inventory retryable; copied DB/receipt material, added content, altered provenance, or unknown receipt fields cannot authenticate retry.

The adversarial fixture was corrected to close its SQLite connection explicitly (`sqlite3.Connection` commits but does not close on context-manager exit), allowing the intended swap/restore probe on Windows. Its migration-required assertions use the repository's canonical blank-string profile sentinel rather than `None`; no production profile-selection contract changed.

Fresh verification for this round:

- focused adversarial migration: `47 passed in 3.51s`;
- required migration/profile/CLI gate: `74 passed, 1 skipped in 5.01s`;
- adjacent bootstrap authority/store/claim/concurrency/classifier/settings/lifecycle gate: `43 passed, 2 skipped in 2.91s`;
- Ruff on all changed Python: `All checks passed!`;
- changed Python compilation: exit 0;
- `git diff --check`: exit 0 (line-ending warnings only).

## Security review fix round 3

Accepted source base: `68c9ab9` (`fix: hold state migration authority through claim`). The final independent review reproduced two P1 races. First, the migration held target file descriptors but `InstallationProfileStore` still created its SQLite claim and binding marker through the canonical pathname, so a swap/restore inside `backfill_existing_profile` could redirect writes. Second, failure cleanup identity-checked a quarantine pathname and then recursively removed it, leaving a swap window that could delete a foreign tree; cleanup failure could also retain secret-bearing discard content. The two new regressions were RED (`2 failed`) before implementation.

The claim writer now separates the logical canonical root from an identity-authenticated I/O root. Migration opens and verifies the exact target directory, holds that authority for inventory validation, receipt/DB/provenance validation, store construction, the complete SQLite/marker backfill, and post-claim identity checks, and supplies the held root plus its authenticated canonical identity to the store. Windows denies target deletion sharing through the directory handle; descriptor-root platforms write through `/proc/self/fd` or `/dev/fd`. Database location binding continues to hash the logical canonical pathname. A deterministic swap/restore inside `backfill_existing_profile` proves no claim file or marker can be redirected into a foreign replacement.

Staging no longer has a pathname cleanup or quarantine architecture. Every staged file is exclusively opened with DELETE authority and armed for exact-handle delete-on-close before its first byte is written. If that facility is unavailable, migration fails before copying secret content. Publication disarms all exact file handles before closing and performing the one final rename. Failure disposal closes only the owned file handles and marks/closes owned directory handles in reverse order; it performs no `lstat`-then-unlink, pathname delete, recursive traversal, `shutil.rmtree`, or discard rename. Deterministic disposal-time swap probes are blocked by the held root handle, foreign content survives, and injected copy/receipt failures leave no secret-bearing staging residue.

Fresh verification for round 3:

- focused adversarial migration: `51 passed`;
- required migration/profile/CLI gate: `78 passed, 1 skipped`;
- adjacent bootstrap authority/store/claim/concurrency/classifier/settings/lifecycle gate: `43 passed, 2 skipped`;
- Ruff on all changed Python: `All checks passed!`;
- changed Python compilation: exit 0;
- cleanup scan: no `shutil`, `rmtree`, `_discard_owned_stage`, stage guard, or pathname unlink in `yuvin/state_migration.py`;
- `git diff --check`: exit 0 (line-ending warnings only).

## Security review fix round 4

Accepted source base: `f64007c` (`fix: anchor migration claim and stage disposal`). The next independent review found three remaining boundary faults. Windows publication disarmed delete-on-close handles sequentially and swallowed re-arm/disposal failures; a later failure could therefore strand a disarmed secret. A failure after the installation profile database and signed staged binding marker were created left a non-bootable claim that exact retry rejected. The public export/import feature also rejected every non-Windows host instead of using the descriptor-relative primitives available on POSIX.

The Windows stage now records each exact handle's delete disposition. A publication disarm is attempted once per handle; any failure aborts publication and re-arms every staged file through bounded exact-handle retries before any handle closes. Disposal likewise arms all file handles before closing them and reports, rather than suppresses, any disposition failure. The new fault regression fails the second publication disarm and the next six cleanup-arm operations; the stage is still fully removed and a foreign sibling is unchanged.

Migration claims now derive a stable identity seed from the immutable receipt, exact provenance bytes, target action database hash, command, export hash, and held root identity. The external bootstrap authority can recover only an exact existing record for that seed. A signed staged binding marker is durable before SQLite claim creation; exact retry accepts only the canonical migration files plus the precise profile database/staged-or-final binding artifacts, and a final binding marker is never accepted without its authenticated claim database. The retry database must have the exact reference schema, exact seeded identity when present, a valid bounded event chain, and the same command. Unknown files, unknown SQLite schema/content, mismatched identity, or foreign additions fail closed and are never deleted or overwritten. A failed mid-claim remains migration-required and non-bootable; an unmodified exact retry completes governance claim.

POSIX staging holds the parent and every stage directory through `openat`-style descriptors, creates files and directories relative to those descriptors with no-follow/exclusive flags, inventories and opens the published target relative to the held root, publishes through descriptor-relative rename, and disposes only identity-matched entries relative to owned directory descriptors. Directory-fsync and disposal capabilities are preflighted before source bytes are copied; an unavailable primitive fails with no secret copy or stage residue. WSL exercised descriptor-relative export, import publication, anchored claim, and disposal successfully. Its system Python 3.10 SQLite lacks `Connection.deserialize`, so the WSL boundary probe bypassed only canonical record parsing/serialization; the full canonical parser remains covered by the Windows Python 3.12 pytest gate.

Fresh verification for round 4:

- focused migration: `56 passed, 2 skipped`;
- required migration/profile/CLI gate: `83 passed, 3 skipped`;
- adjacent bootstrap authority/store/claim/concurrency/classifier/settings/lifecycle: `43 passed, 2 skipped`;
- WSL POSIX success probe: `{"backup_files":1,"complete":true,"imported":0,"target":true}`;
- WSL POSIX unavailable-directory-fsync probe: `secure_stage_disposal_unavailable`, zero stage residue, zero secret copies;
- Ruff on all changed Python: `All checks passed!`;
- changed Python compilation: exit 0;
- cleanup/platform scan: no non-Windows rejection, recursive deletion, `shutil`, or pathname cleanup; POSIX unlink operations are descriptor-relative;
- `git diff --check`: exit 0 (line-ending warnings only).

## Security review fix round 5

Accepted source base: `7238990` (`fix: make migration publication and claim retry atomic`). The fourth scoped re-review reproduced four P1 final-component faults: Windows released stage disposal authority before fallible rename, permanent re-arm failures could strand plaintext, POSIX cleanup could unlink a swapped foreign entry after a successful name stat, and trusted claim publication could replace a swapped staged binding marker after only partial field validation. The three Windows/marker regressions were RED (`3 failed`) before implementation.

All named stage files now contain only AES-256-GCM ciphertext. The per-operation key exists only in process memory; every sealed file is authenticated before the directory rename, and plaintext is materialized through the already-open authenticated file descriptor only after that atomic publication boundary. A failed or unsupported rename can leave an opaque ciphertext tombstone but cannot leave recoverable plaintext. Failure disposal closes owned descriptors only. POSIX has no `stat(name)`/`unlink(name)` or directory removal path; Windows delete-on-close is defense in depth rather than a confidentiality dependency.

Publication capability is tested on the actual destination filesystem before source copy. Windows performs an empty-stage rename/rename-back before opening a source file. POSIX requires `renameat2(RENAME_NOREPLACE)`, probes it with an empty stage, and uses the same no-replace primitive for final publication. Filesystems without that primitive, including the tested WSL DrvFs mount, return `secure_stage_publication_unsupported` before copy. WSL ext4 `/tmp` remains supported.

Trusted migration binding publication no longer replaces the staged marker. It reconstructs the exact signed marker from the receipt-bound identity, requires the complete staged payload to equal it, validates the full bootstrap-authority proof and root binding, then publishes the final marker with `O_CREAT|O_EXCL` through the held descriptor. A raced final component is never overwritten or removed. A swapped foreign staged marker survives but is never promoted; the final marker bytes exactly equal the authenticated held payload.

Fresh verification for round 5:

- required migration/profile/CLI gate: `86 passed, 5 skipped`;
- adjacent bootstrap authority/store/claim/concurrency/classifier/settings/lifecycle gate: `43 passed, 2 skipped`;
- WSL ext4 supported publication and POSIX fault suite: `4 passed`;
- WSL anchored empty-import claim probe: `{"backup_files":1,"complete":true,"binding_exact":true,"target":true}`; canonical parsing was bypassed only because the installed Python 3.10 SQLite lacks `Connection.deserialize`, as already documented in round 4;
- WSL DrvFs unsupported-preflight regression: `1 passed`, with source copy count zero and no plaintext output;
- Ruff on changed Python: `All checks passed!`;
- changed Python compilation: exit 0;
- cleanup scan: `yuvin/state_migration.py` contains no pathname unlink, remove, rmdir, recursive deletion, quarantine, or marker replacement;
- `git diff --check`: exit 0 (line-ending warnings only).
