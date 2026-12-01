# Task 2 report — authenticated in-memory sealed state import

## Scope and base

- Base: `06ce4bebbaa642b434969917456f262ef951bac4`.
- Implemented Task 2 sealed-v2 bundle import, canonical-record handoff, receipt binding, and mandatory private-key CLI behavior.
- Migrated the retained migration/profile regressions from raw-v1 fixtures and plaintext export paths to recipient-key and sealed-bundle helpers.
- Did not add a raw-v1 fallback, plaintext materializer, alternate state writer, or profile-migrate command.

## Implemented boundary

- Import first strictly parses the exact eight-field `yuvin.state_backup.v2` outer manifest. Raw `yuvin.state_backup_manifest.v1` input exits as `sealed_state_export_required` before any target operation.
- The recipient private-key file is read through the retained no-follow regular-file snapshot. Its content must be exact canonical base64 for 32 X25519 bytes. The derived public-key SHA-256 must equal the outer recipient fingerprint before sealed-box unwrap.
- The bundle inventory must contain exactly `manifest.json`, `complete.json`, one `payloads/` directory, and one ciphertext file for every unique random outer payload ID. Missing, extra, linked/reparse, changed, incorrectly sized, or hash-mismatched entries fail before target creation.
- `complete.json` is strict duplicate-key JSON with the exact v2 receipt allowlist and must bind the outer command, timestamp, recipient fingerprint, manifest SHA-256, payload counts/bytes, completion state, and zero source mutations.
- The sealed-box content key and AES-256-GCM index/payloads are opened only in memory. Associated data remains exactly schema version, export command ID, and payload ID. No decrypted source byte is written under the export root.
- The encrypted index has exact top-level and per-file allowlists, canonical paths/hashes/counts, sorted unique paths, unique non-index payload IDs, and a one-to-one binding to every outer ciphertext payload. Duplicate JSON keys, unknown fields, reused/foreign/missing payload IDs, wrong plaintext hashes, and SQLite sidecars fail closed.
- Only the authenticated in-memory `action_state.sqlite3` bytes enter `_read_valid_canonical_records`. The existing exact v2 schemas, nested identity/artifact validation, terminal-chain validation, global command/event/receipt uniqueness, deterministic rejection digest, and no-target-on-rejection behavior are unchanged.
- After all bundle and canonical checks, identity-held target staging/publication and the governance-claim writer emit only canonical v2 tables, provenance, and the durable migration receipt. Per the later user-approved pilot ruling, the importer is new-target-only: an existing final target always fails as `target_state_root_exists`, remains untouched, and cannot enter authentication, reuse, resume, or claim logic. The claim helper is reachable only for the target freshly published by the current invocation and requires its exact root identity and pre-claim inventory.
- The migration receipt adds only `bundle_schema_version` and `recipient_public_key_fingerprint`; both are exact durable claim-binding fields and are included in the claim identity seed. It contains no key, ciphertext, source value, relative source path, or operator filesystem path.
- Import opens the authenticated index and each expected data ciphertext exactly once after the metadata snapshot, holds only the current payload, and completes a final metadata identity/change check before returning canonical database bytes. It never reopens the bundle during canonical validation or target writes, so a later foreign export-directory mutation cannot redirect either stage.

## TDD evidence

Initial RED:

```text
5 failed, 77 deselected
```

The happy import failed as `sealed_state_import_not_implemented`; tampered, extra, missing, and wrong-key cases failed with that placeholder instead of their required bounded reasons.

Initial GREEN:

```text
6 passed, 76 deselected
```

Expanded encrypted-index/key/completion faults:

```text
7 passed, 69 deselected
```

Full migrated migration suite:

```text
72 passed, 4 skipped
```

The four Windows skips are the explicit POSIX descriptor-relative probes. On Linux/WSL ext4 those probes pass.

## Verification

```text
pytest tests/test_yuvin_state_migration.py tests/test_yuvin_profile_selection.py tests/test_yuvin_profile_cli.py -q
99 passed, 5 skipped

pytest tests/test_yuvin_installation_claim.py tests/test_yuvin_installation_claim_concurrency.py tests/test_yuvin_installation_profile_store.py tests/test_yuvin_state_root_classifier.py tests/test_action_lifecycle.py tests/test_action_lifecycle_v2_contracts.py -q
25 passed

WSL 2 / Ubuntu 22.04 / Python 3.12 / ext4 basetemp, selected POSIX sealed export/import and fault probes
4 passed, 72 deselected

python -m ruff check yuvin/state_migration.py yuvin/cli.py tests/test_yuvin_state_migration.py tests/test_yuvin_profile_selection.py
All checks passed

python -m py_compile yuvin/state_migration.py yuvin/cli.py yuvin/installation_store.py tests/test_yuvin_state_migration.py tests/test_yuvin_profile_selection.py
exit 0

git diff --check
exit 0 (line-ending conversion warnings only)
```

## Platform evidence

- Windows: full migration/profile/CLI and adjacent canonical integrity gates pass.
- WSL ext4: correct-key sealed export/import plus POSIX directory-fsync, completion-marker, and no-named-unlink fault probes pass `4/4`.
- WSL DrvFs: the native happy export reaches a bounded `export_complete_marker_failed` because DrvFs returns `EINVAL` for `renameat2(RENAME_NOREPLACE)`. The command directory contains ciphertext only and no complete marker; the three ciphertext-fault probes pass. This is an existing Task 1 complete-marker publication capability limitation, not a raw fallback or plaintext exposure. Task 3 platform acceptance should classify or remediate this capability result before claiming universal DrvFs export support.

## Files changed

- `yuvin/state_migration.py`
- `tests/test_yuvin_state_migration.py`
- `tests/test_yuvin_profile_selection.py`
- `WORKLOG.md`
- `docs/superpowers/specs/2026-08-21-yuvin-sealed-state-export-design.md`
- `docs/superpowers/plans/2026-08-21-yuvin-sealed-state-export-remediation.md`
- `.superpowers/sdd/2026-08-21-yuvin-sealed-state-export-remediation/task-2-brief.md`
- `.superpowers/sdd/2026-08-21-yuvin-sealed-state-export-remediation/task-2-report.md`
- `.superpowers/sdd/2026-08-21-yuvin-sealed-state-export-remediation/progress.md`

`yuvin/cli.py` already had the required private-key option from Task 1 and required no Task 2 source edit.

## Self-review

- No raw-v1 import branch reaches canonical validation.
- No plaintext export path or post-publication materializer exists in the Task 2 flow.
- Every malformed/tampered/wrong-key/index/marker case covered by this task leaves the target absent.
- The governance kernel remains the only canonical state writer and `VERIFIED` remains the only successful action terminal state.
- No security, readback, reservation, fresh-target claim, or sidecar validator was weakened. Existing-target retry was deliberately removed by the user-approved pilot ruling described in fix round 3.

## Strict-review fix round 1 — bounded sealed-bundle resources

Review source: `cd63e1a`. The review finding was reproduced: outer payload byte counts had no upper bound, full-tree inventory hashed unexpected entries before rejecting their names, and import retained every ciphertext until after index authentication. A hostile bundle could therefore select disk I/O, CPU, and RAM consumption before a target-free error.

The corrected boundary defines symmetric finite limits:

- source/data plaintext payload: 256 MiB maximum;
- data ciphertext payload: 256 MiB plus the exact 12-byte nonce and 16-byte GCM tag;
- encrypted index: 16 MiB plus nonce/tag;
- aggregate bundle ciphertext: 1 GiB.

Outer declared per-payload, encrypted-index, and aggregate sizes are rejected before bundle payload discovery. Bundle discovery streams no-follow `lstat` metadata and rejects unexpected names, entry overflow, observed per-payload size, and observed aggregate size before any ciphertext body read or hash. Expected ciphertext reads use the smaller validated declared/cap size, verify descriptor identity and SHA-256, and are never pre-hashed through a tree walk.

The encrypted index is now the first ciphertext opened and authenticated. Its bytes are released after strict parsing. Each indexed data ciphertext is then opened, hashed, decrypted, and released before the next payload; noncanonical plaintext is also released immediately, and only authenticated `action_state.sqlite3` bytes survive the loop. The final bundle check compares the bounded identity/size/time metadata snapshot without rereading payload bodies. Export performs the symmetric metadata preflight and bounded hashing, retains only outer records rather than all ciphertexts, and releases each plaintext/ciphertext before continuing.

Review TDD evidence:

```text
Initial import resource RED: 5 failed, 76 deselected
Symmetric export RED: 2 failed, 81 deselected
Bounded encrypted-index RED: 1 failed, 83 deselected
Final focused resource GREEN: 8 passed, 76 deselected
Full migration GREEN: 80 passed, 4 skipped
Required migration/profile/CLI GREEN: 107 passed, 5 skipped
Adjacent canonical integrity GREEN: 25 passed
```

The retained no-follow/descriptor identity behavior needed one test-fixture adjustment: the ancestor-swap probe now injects on the single expected payload descriptor open instead of the removed pre-hash plus second open. The same swap remains rejected by the descriptor identity guard. Fix round 3 later permits the resulting incomplete ciphertext directory to remain, consistently with the bundle's fail-closed residue rule.

Fresh WSL execution was not available in this fix round: Ubuntu 22.04 reports system Python 3.10.12, while both system Python and `/usr/bin/python3.12` lack `pytest` (`ModuleNotFoundError`). No fallback or platform-specific implementation was added. The earlier accepted ext4 evidence remains recorded above; all fresh required gates in this round are native Windows gates.

## Strict-review fix round 2 — pre-source encrypted-index accounting

Review source: `bb41148`. Round 1 bounded source entries/data bytes and the eventual index buffer, but its metadata preflight did not include JSON-escaped relative paths, fixed encrypted-index record framing, or the index payload's nonce/tag in the aggregate ciphertext projection. Long non-ASCII paths could therefore pass preflight, trigger source hashing/encryption, and only then fail index construction.

Export preflight now calculates the exact canonical `ensure_ascii=True`, sorted-key, compact-separator index size from metadata only. Fixed-length placeholder payload IDs, plaintext hashes, and observation hash have the exact production lengths; observed plaintext byte counts and each real relative path supply the variable fields. The calculation increments record-by-record and fails as soon as the 16 MiB index cap is crossed. It then includes the projected index bytes plus the exact 12-byte nonce and 16-byte tag in the 1 GiB aggregate ciphertext check. Both failures occur before state-root classification, destination creation, `_capture_tree_inventory`, source hashing, or source body reads.

The production index encoder now uses `JSONEncoder.iterencode` into a capped `BytesIO` buffer. It cannot accumulate serialized content above the validated cap, and the actual encoded/index-ciphertext totals must exactly match the metadata projection. Fix round 3 further removes the normalized record-list copy: import validates the parsed records in place and deletes the outer parsed index container before opening the first data payload.

Round-2 TDD and verification:

```text
RED: 3 failed, 83 deselected
Focused GREEN: 3 passed, 83 deselected
Full migration: 82 passed, 4 skipped
Migration/profile/CLI: 109 passed, 5 skipped
Adjacent canonical integrity: 25 passed
Ruff, py_compile, and git diff --check: pass
```

The two export regressions use reduced local caps. One proves canonical JSON escaping of many long non-ASCII paths is rejected before inventory/body access and leaves no export root. The other independently derives the canonical index byte count and sets the aggregate limit one byte below the encrypted-index nonce/tag total. The import lifetime probe proves the parsed raw index container is released before the first data ciphertext read.

## Strict-review fix round 3 — fresh-only pilot import and bounded descriptor lifetime

Review source: `2954467`. The user explicitly approved a simpler pilot operating rule that supersedes automatic existing-target retry: sealed import is new-target-only. After sealed bundle authentication and before any target traversal or canonical target write, a lexical existing final target check returns the stable secret-free `target_state_root_exists`. This applies equally to ordinary directories, self-consistent copied migration artifacts, forged content, and residue from a pre-claim or mid-claim interruption. The importer does not open, authenticate, inventory, reuse, resume, claim, delete, or modify the existing target; the operator must explicitly delete/recreate it before rerunning.

The old reachable `_resume_canonical_import_claim` branch and its claim-artifact admission logic were removed. The remaining private claim function is callable only after the current invocation has exclusively published a fresh target, and it requires the caller's exact published root identity and exact pre-claim inventory before opening the receipt, canonical database, or provenance. Fresh canonical validation, publication, durable receipt binding, identity-held descriptors, and governance claim semantics remain unchanged. A claim failure may leave an interrupted target, but a later command cannot resume it.

Encrypted-index validation now uses the parsed `files` list itself and normalizes only the already validated relative-path field in place. It no longer allocates a second list of record dictionaries. The outer parsed index dictionary and serialized index bytes are released before the first data ciphertext is opened, while sequential payload processing still retains only the authenticated canonical database bytes.

Every completed ciphertext file is now written, flushed, disarmed from Windows delete-on-close where applicable, and closed immediately. The exporter therefore retains no file descriptor per completed payload. It continues to hold the exact final directory identity until the complete marker is durably published. A failure before marker publication may leave an incomplete ciphertext-only directory. If the marker was published and the following named-identity check fails, the complete sealed bundle may remain at a displaced path; the command returns failure and does not attest requested-destination success. Neither case recursively removes or unlinks entries through a raceable pathname, publishes source plaintext, or writes/deletes foreign contents.

Round-3 TDD evidence:

```text
RED: 4 failed, 85 deselected
Focused GREEN: 4 passed, 85 deselected
Full migration: 85 passed, 4 skipped
```

The four focused regressions prove that a self-consistent copied target cannot reach the claim writer and remains byte-for-byte unchanged, an interrupted target cannot resume and remains unchanged, a test-local maximum encrypted index returns the same parsed record list from validation, and a many-small-file export retains zero completed ciphertext descriptors after each write.

Round-3 final verification:

```text
pytest tests/test_yuvin_state_migration.py tests/test_yuvin_profile_selection.py tests/test_yuvin_profile_cli.py -q
112 passed, 5 skipped

pytest tests/test_yuvin_installation_claim.py tests/test_yuvin_installation_claim_concurrency.py tests/test_yuvin_installation_profile_store.py tests/test_yuvin_state_root_classifier.py tests/test_action_lifecycle.py tests/test_action_lifecycle_v2_contracts.py -q
25 passed

pytest tests/test_yuvin_only_boundary.py -q
5 passed, 1 xfailed

python -m ruff check yuvin/state_migration.py yuvin/cli.py tests/test_yuvin_state_migration.py tests/test_yuvin_profile_selection.py tests/test_yuvin_profile_cli.py
All checks passed

python -m py_compile yuvin/state_migration.py yuvin/cli.py yuvin/installation_store.py tests/test_yuvin_state_migration.py tests/test_yuvin_profile_selection.py tests/test_yuvin_profile_cli.py
exit 0

git diff --check
exit 0 (line-ending conversion warnings only)
```

The boundary suite's one xfail is the retained planned Task 11 package-root deletion boundary, unrelated to sealed migration. No new WSL/platform claim was made in round 3; the earlier accepted ext4 and bounded DrvFs records remain unchanged.

An additional, non-required `tests/test_yuvin_documentation_contract.py` run reported `3 failed, 13 passed, 6 skipped`. The failures are the extraction branch's pre-existing stale document inventory: it omits four already tracked 20/21 August remediation documents and references thirteen legacy documents already removed from this worktree. The changed design, plan, brief, report, and progress files introduce no broken link identified by that run. Inventory regeneration/remediation was not broadened into this sealed-import fix.

## Review fix round 4 — fresh-target precedence and post-marker evidence

Review source: `839c9fbbcf0772fe27e75607c43902bca0924333`.

The fresh-target check previously ran only after sealed-bundle authentication and after the target/export overlap check. Consequently, an existing target nested below the bundle was first traversed as bundle inventory: files and directories failed as `sealed_export_inventory_invalid`, while a link failed as `sealed_export_link_or_reparse_rejected`. The importer now checks lexical target absence before manifest/bundle traversal, rechecks absence after bundle authentication to close the intervening race, and only then checks overlap. Existing files, directories, symlinks/reparse entries, forged targets, and interrupted targets therefore converge on exact `target_state_root_exists` without target-content traversal, mutation, resume, or governance claim. An absent target below the bundle still returns `target_overlaps_export`.

The exporter behavior was not expanded. The existing post-marker identity regression now proves the actual bounded outcome: after `complete.json` is published, a named-path replacement makes the command fail as `export_publish_identity_changed`; the foreign requested path remains byte-for-byte intact, the source remains unchanged, and the displaced directory retains a complete authenticated sealed bundle that the normal importer can validate. The failed export does not attest that the requested destination succeeded. No cleanup, resume, recovery protocol, raw fallback, plaintext publication, or foreign deletion was added. The design, plan, Task 1/2 reports, Task 2 brief, progress ledger, and historical worklog claim were corrected to distinguish this post-marker outcome from pre-marker incomplete ciphertext residue.

Round-4 TDD evidence:

```text
RED: py -3 -m pytest -q tests/test_yuvin_state_migration.py -k "existing_target_nested_inside_bundle_is_fresh_only"
3 failed, 89 deselected
file/directory: sealed_export_inventory_invalid
symlink: sealed_export_link_or_reparse_rejected

GREEN: py -3 -m pytest -q tests/test_yuvin_state_migration.py -k "existing_target_nested_inside_bundle_is_fresh_only or target_nested_inside_read_only_export or post_marker_identity_failure_leaves_complete_sealed_bundle_displaced"
5 passed, 87 deselected
```

Round-4 verification:

```text
py -3 -m pytest -q tests/test_yuvin_state_migration.py tests/test_yuvin_profile_selection.py tests/test_yuvin_profile_cli.py
115 passed, 5 skipped

py -3 -m pytest -q tests/test_yuvin_installation_claim.py tests/test_yuvin_installation_claim_concurrency.py tests/test_yuvin_installation_profile_store.py tests/test_yuvin_state_root_classifier.py tests/test_action_lifecycle.py tests/test_action_lifecycle_v2_contracts.py
25 passed

py -3 -m ruff check yuvin/state_migration.py yuvin/cli.py tests/test_yuvin_state_migration.py tests/test_yuvin_profile_selection.py tests/test_yuvin_profile_cli.py
All checks passed

py -3 -m py_compile yuvin/state_migration.py yuvin/cli.py yuvin/installation_store.py tests/test_yuvin_state_migration.py tests/test_yuvin_profile_selection.py tests/test_yuvin_profile_cli.py
exit 0

git diff --check
exit 0 (line-ending conversion warnings only)
```

The documentation contract remains at the exact prior extraction-branch baseline: `3 failed, 13 passed, 6 skipped` for the four tracked remediation documents absent from the stale inventory and thirteen removed legacy paths still listed there. No inventory regeneration or unrelated document restoration is included. No new WSL/platform claim is made in this round; the preserved sealed-v2 and earlier ext4/DrvFs evidence remains unchanged.
