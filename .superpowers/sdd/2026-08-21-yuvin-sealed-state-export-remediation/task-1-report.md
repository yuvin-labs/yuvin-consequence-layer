# Task 1 report — sealed state export

## Scope and base

- Base: `4630ef750c99df7864bd66cc88ed7edd5b4a5756`.
- Implemented only Task 1 export, outer-envelope validation, raw-v1 rejection, and mandatory CLI key-option parsing.
- Did not implement sealed payload/index decryption, canonical-record import, or target claiming; those remain Task 2.

## Root cause removed

The prior `_OwnedStage.publish` renamed an encrypted staging tree and then called `materialize_published_payload`, rewriting named published files to plaintext. A fault after any one rewrite could leave source plaintext in the public export directory. The export path no longer calls that materializer. `_CiphertextStage.publish_ciphertext` publishes bytes that are already safe to expose and never performs a plaintext rewrite.

## Implemented boundary

- The recipient public-key file is opened with the retained no-follow, regular-file, and ancestor/file-identity checks before any source regular-file descriptor is opened.
- Key text must be exact canonical base64 for 32 X25519 bytes; malformed/noncanonical values fail with `recipient_key_invalid`.
- Each export generates a fresh 32-byte AES-256-GCM content key. Every source file receives a random 128-bit payload ID and is authenticated with associated data `yuvin.state_backup.v2`, command ID, and payload ID.
- Relative paths, plaintext hashes/counts, payload bindings, and the source observation hash exist only in an authenticated encrypted index payload.
- The X25519 recipient public key wraps the content key through PyNaCl `SealedBox`; the outer receipt carries only its SHA-256 fingerprint.
- `manifest.json` has the exact eight-field allowlist and its payload records contain only random ID, ciphertext SHA-256, and ciphertext byte count.
- `complete.json` is created last through an exclusive temporary metadata file and no-replace rename. A marker-publication fault leaves the command directory as ciphertext/outer metadata only and is never followed by recursive pathname cleanup.
- Public raw-v1 import is rejected as `sealed_state_export_required`. A structurally valid sealed outer envelope remains fail-closed as `sealed_state_import_not_implemented` until Task 2, without opening a private key or target root.
- CLI now requires `--recipient-public-key-file` for export and `--recipient-private-key-file` for import. `profile-migrate` remains absent.

## TDD evidence

Initial RED:

```text
4 failed, 63 deselected
```

The failures were the missing recipient-key API, raw plaintext export, absent complete-marker fault hook, and missing CLI key requirements.

Raw-v1 fallback RED:

```text
1 failed, 67 deselected
expected sealed_state_export_required; received canonical_action_database_missing
```

Focused GREEN:

```text
6 passed, 63 deselected
```

The focused coverage proves ciphertext-only publication, exact outer fields and ciphertext digests/counts, sealed-box/AES-GCM decryptability of the authenticated index, source immutability, recipient-key validation order, incomplete publication behavior, mandatory CLI key options, raw-v1 rejection, exact outer-envelope rejection, and no target creation before Task 2.

## Verification

```text
pytest focused sealed export / CLI: 6 passed, 63 deselected
pytest tests/test_yuvin_profile_cli.py -q: 3 passed
pytest tests/test_yuvin_state_migration.py -q --tb=no: 7 passed, 4 skipped, 58 Task-2-owned raw-contract failures
python -m py_compile yuvin/state_migration.py yuvin/cli.py: exit 0
python -m ruff check yuvin/state_migration.py yuvin/cli.py tests/test_yuvin_state_migration.py: All checks passed
git diff --check: exit 0 (line-ending conversion warnings only)
```

The full pre-remediation `tests/test_yuvin_state_migration.py` remains intentionally non-green at `58 failed, 7 passed, 4 skipped` in this task because its raw-import tests call the removed no-key/raw export interface and expect direct raw-v1 import. Retaining that fallback or implementing sealed decryption here would violate the task boundary. Task 2 owns migration of those tests together with authenticated in-memory import.

## Files changed

- `yuvin/state_migration.py`
- `yuvin/cli.py`
- `tests/test_yuvin_state_migration.py`
- `WORKLOG.md`
- `.superpowers/sdd/2026-08-21-yuvin-sealed-state-export-remediation/task-1-report.md`

## Self-review

- No source plaintext bytes or source relative path strings are written to a named bundle file outside AES-GCM ciphertext.
- No private key is read or printed by Task 1.
- Receipts contain no source/export/target path.
- No raw v1 compatibility export or public import fallback remains.
- No recursive deletion, pathname unlink cleanup, or plaintext-stage cleanup was introduced.

## Strict-review fix round 1

Reviewed source: `fe717b00f0d1515c1a715ae77d7cb2e1e4e94ef6`.

The strict review found three gaps and this round closes all three:

1. Structurally valid canonical base64 could still encode a low-order Curve25519 point. `_read_x25519_public_key` now performs a real PyNaCl sealed-box trial using fresh in-memory bytes before source discovery. Every trial failure maps exactly to `recipient_key_invalid`; the adversarial test records zero source-file opens.
2. Export no longer creates or renames a named staging directory. The exact final command-ID directory is created exclusively as an incomplete ciphertext bundle, its identity is captured and held immediately, every ciphertext/manifest write is followed by identity verification, and the held directory authority remains live until the only publication event: exclusive `complete.json` marker creation. A foreign-directory swap is blocked by the Windows handle hold or fails closed through the POSIX identity check without writing or deleting the foreign payload.
3. Outer manifests are parsed by `_strict_json_loads`, so duplicate keys fail as `export_manifest_invalid`. `created_at_utc` is checked through the retained canonical `_valid_utc_timestamp` validator instead of accepting any nonempty text.

TDD evidence:

```text
RED: 4 failed, 69 deselected
GREEN: 4 passed, 69 deselected
expanded sealed export/CLI: 10 passed, 63 deselected
```

The encryption, AAD, random payload-ID, encrypted-index, exact outer allowlist, complete-marker fault, no-raw-fallback, and no-target-before-authentication boundaries remain unchanged.

## Strict-review fix round 2

Reviewed source: `d6215645ad75e465ac765ad09a9e6ef35fe64e08`.

- `_valid_utc_timestamp` now accepts only exact seconds-resolution `YYYY-MM-DDTHH:MM:SSZ` text and validates the calendar value by parsing and exact round-trip formatting. Space separators, missing seconds, fractional seconds, offsets, and invalid calendar values fail closed. The strict duplicate-key parser remains in place.
- Complete-marker publication is followed by `require_named_identity` while the final bundle directory is still held. On POSIX this compares the held directory descriptor identity and the named command path to the captured identity. A deterministic post-marker replacement now fails as `export_publish_identity_changed`; the foreign named path receives neither `complete.json` nor source bytes and no successful receipt returns.
- Because `complete.json` was already durably published before that final identity check, the owned directory may remain at the displaced path as a fully valid sealed bundle. This is not a successful requested-destination export or an exporter attestation: the command returns failure, the requested path is foreign and untouched, source plaintext remains sealed, and no cleanup or recovery protocol runs.

TDD and verification:

```text
RED: 4 failed, 73 deselected
GREEN: 4 passed, 73 deselected
expanded sealed export/CLI: 14 passed, 63 deselected
profile CLI: 3 passed
Ruff, Python compilation, and git diff check: passed
```
