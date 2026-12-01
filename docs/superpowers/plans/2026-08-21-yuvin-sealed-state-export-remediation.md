# Yuvin Sealed State Export Remediation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace the unsafe raw state-export publication with a portable recipient-encrypted bundle that never publishes source plaintext and imports canonical records only after complete in-memory authentication and validation.

**Architecture:** `export_legacy_state_root` creates an AES-256-GCM encrypted payload bundle with a sealed X25519 content key and encrypted source index. Its public outer manifest contains only ciphertext metadata and recipient fingerprint. `import_canonical_state_export` reads the bundle through no-follow descriptor snapshots, decrypts/authenticates in memory, then reuses the existing strict v2 canonical-record and identity-held target-claim flow. No raw v1 export or raw fallback remains.

**Tech Stack:** Python 3.11+, `cryptography` AES-GCM, PyNaCl X25519 sealed boxes, SQLite in-memory deserialize, Typer CLI, pytest, Windows and WSL filesystem probes.

**Spec:** `docs/superpowers/specs/2026-08-21-yuvin-sealed-state-export-design.md`

## Global Constraints

- Source state root is never opened writable and all source/key/manifest/bundle reads reject symlink/reparse paths.
- Export command names remain `yuvin state export` and `yuvin state import`; recipient key-file arguments are required and never printed.
- Export directory contains no plaintext source bytes or plaintext relative source paths, even after publication fault.
- AES content key is fresh per export, AES-256-GCM payload authentication is mandatory, and X25519 recipient key fingerprint is SHA-256 public-key digest.
- A malformed, incomplete, tampered, extra, missing, wrong-key, raw-v1, or invalid-v2 bundle creates no target governance claim.
- Existing strict canonical-record validation, global evidence-ID uniqueness, source sidecar rejection, fresh target identity/claim binding, and proposal/status-only product boundary remain required.
- Pilot import is new-target-only. Any existing final target entry, including interrupted residue, returns `target_state_root_exists` without target-content authentication, reuse, resume, claim, deletion, or mutation; the operator must delete/recreate it before rerunning.
- Encrypted index records are validated in place and their outer parsed container is discarded before the sequential data loop. Completed export ciphertext descriptors are flushed and closed individually while the final directory identity hold remains live through complete-marker publication.
- A failure before complete-marker publication may leave only incomplete ciphertext. A post-marker named-identity failure may instead leave a fully valid sealed bundle at a displaced path; the command returns failure, does not attest requested-destination success, and neither writes/deletes foreign contents nor publishes source plaintext.
- No compatibility raw import, migration shim, or recursive pathname cleanup is permitted.

---

### Task 1: Implement sealed bundle export and outer-envelope validation

**Files:**
- Modify: `yuvin/state_migration.py`
- Modify: `yuvin/cli.py`
- Modify: `tests/test_yuvin_state_migration.py`

**Interfaces:**
- Consumes `source_root: Path`, `export_root: Path`, `command_id: str`, `recipient_public_key_file: Path`.
- Produces outer `yuvin.state_backup.v2` manifest path and secret-free `YuvinStateBackupReceiptV2` mapping.

- [ ] **Step 1: Add failing sealed-export tests**

```python
def test_export_publishes_only_ciphertext_and_hides_source_paths(tmp_path):
    source = make_source_with_bytes(tmp_path, {"a-secret.txt": b"secret", "action_state.sqlite3": fixture_db_bytes()})
    public_key, _private_key = write_x25519_keypair(tmp_path)
    receipt = export_legacy_state_root(source, tmp_path / "exports", "backup-1", recipient_public_key_file=public_key)
    outer = json.loads(Path(receipt["export_manifest_path"]).read_text("utf-8"))
    published = list((tmp_path / "exports" / "backup-1").rglob("*"))
    assert outer["schema_version"] == "yuvin.state_backup.v2"
    assert b"secret" not in b"".join(path.read_bytes() for path in published if path.is_file())
    assert "a-secret.txt" not in json.dumps(outer, sort_keys=True)
    assert receipt["source_mutation_count"] == 0

def test_export_rejects_bad_recipient_before_source_open(tmp_path, monkeypatch):
    opened = []
    monkeypatch.setattr(state_migration, "_open_source_regular_file", lambda *a, **k: opened.append(a) or fail())
    with pytest.raises(YuvinStateMigrationError, match="recipient_key_invalid"):
        export_legacy_state_root(make_source(tmp_path), tmp_path / "exports", "backup-1", recipient_public_key_file=bad_key(tmp_path))
    assert opened == []
```

- [ ] **Step 2: Run export RED tests**

Run: `pytest tests/test_yuvin_state_migration.py -q -k "ciphertext_and_hides_source_paths or bad_recipient_before_source_open"`

Expected: FAIL because raw v1 publication/CLI do not require recipient key and emit plaintext paths/files.

- [ ] **Step 3: Implement sealed export primitives**

Add internal immutable structures and helpers in `state_migration.py`:

```python
@dataclass(frozen=True)
class _SealedPayload:
    payload_id: str
    ciphertext: bytes
    ciphertext_sha256: str

def _read_x25519_public_key(path: Path) -> PublicKey: ...
def _seal_payload(key: bytes, *, payload_id: str, command_id: str, plaintext: bytes) -> bytes: ...
def _write_ciphertext_exclusive(stage: _CiphertextStage, payload: _SealedPayload) -> None: ...
```

Use a random 32-byte content key, X25519 `SealedBox(public_key).encrypt(content_key)`, random payload IDs, AES-GCM associated data exactly `b"yuvin.state_backup.v2\0" + command_id.encode() + b"\0" + payload_id.encode()`. Encrypt index metadata with the same mechanism. Outer manifest has an exact allowlist and never includes source relative paths.

- [ ] **Step 4: Make ciphertext publication fault-safe**

Write incomplete ciphertext stage/outer manifest only; atomically publish complete marker after all ciphertext/hash writes. Never decrypt/materialize source data. Before marker publication, preserve ciphertext only and make import reject the absent complete marker. Add one fault-injection test for that incomplete case and retain the post-marker named-identity regression proving that a displaced bundle may be complete while the command fails, does not attest requested-destination success, and leaves source plaintext and foreign contents untouched.

- [ ] **Step 5: Wire exact CLI arguments**

`state export` requires `--recipient-public-key-file`; `state import` requires `--recipient-private-key-file`. CLI prints receipt only and rejects raw v1 paths with bounded exit code. Keep `profile-migrate` absent.

- [ ] **Step 6: Verify and commit**

Run:

```powershell
pytest tests/test_yuvin_state_migration.py tests/test_yuvin_profile_cli.py -q
python -m py_compile yuvin/state_migration.py yuvin/cli.py
git diff --check
```

Commit: `fix: export Yuvin state as sealed bundle`

### Task 2: Implement in-memory sealed import and preserve canonical target semantics

**Files:**
- Modify: `yuvin/state_migration.py`
- Modify: `yuvin/cli.py`
- Modify: `tests/test_yuvin_state_migration.py`

**Interfaces:**
- Consumes v2 outer manifest, `recipient_private_key_file: Path`, target root and command ID.
- Produces existing canonical import receipt shape augmented only with `bundle_schema_version` and recipient fingerprint; creates target only after all bundle and v2 validation.

- [ ] **Step 1: Add failing sealed-import tests**

```python
def test_import_decrypts_only_in_memory_and_preserves_verified_v2_record(tmp_path):
    manifest, private_key = make_complete_sealed_bundle(tmp_path, verified_v2_db())
    receipt = import_canonical_state_export(manifest, tmp_path / "target", "import-1", recipient_private_key_file=private_key)
    assert receipt["complete_import"] is True
    assert receipt["imported_action_count"] == 1
    assert_no_plaintext_export_files(tmp_path / "bundle")

@pytest.mark.parametrize("mutator", [tamper_ciphertext, add_foreign_payload, remove_payload, wrong_private_key])
def test_import_rejects_untrusted_bundle_before_target_claim(tmp_path, mutator):
    manifest, private_key = make_complete_sealed_bundle(tmp_path, verified_v2_db())
    mutator(manifest)
    with pytest.raises(YuvinStateMigrationError):
        import_canonical_state_export(manifest, tmp_path / "target", "import-1", recipient_private_key_file=private_key)
    assert not (tmp_path / "target").exists()
```

- [ ] **Step 2: Run import RED tests**

Run: `pytest tests/test_yuvin_state_migration.py -q -k "decrypts_only_in_memory or rejects_untrusted_bundle_before_target_claim"`

Expected: FAIL because raw v1 import does not consume encrypted index/payloads or recipient private key.

- [ ] **Step 3: Implement descriptor-backed bundle decryption**

Read outer manifest, payload files and private key with no-follow descriptor snapshots. Enforce exact outer/index field sets and one-to-one payload IDs. Use `SealedBox(private_key).decrypt` then AES-GCM decrypt into bytes only. Verify ciphertext hashes and plaintext hashes before calling the existing `_read_valid_canonical_records_from_bytes` path. Reject every anomaly with bounded code; do not create/open target before all checks pass.

- [ ] **Step 4: Use the canonical fresh-target claim flow**

Pass only the validated in-memory SQLite bytes to canonical import validation. Preserve existing all-record preflight, no-claim-on-rejection, fresh target identity anchoring, claim validation, and marker handling. Reject every existing target lexically with `target_state_root_exists` and do not authenticate or resume it; a claim failure leaves an interrupted target that the operator must explicitly delete/recreate. Ensure receipts contain only bundle schema/fingerprint/counts/digests—not keys, ciphertext, relative paths or source values.

- [ ] **Step 5: Add cross-platform and raw-v1 regressions**

Run Windows suite plus WSL ext4 happy path and DrvFs ciphertext-only/preflight behavior. Add tests that raw v1 manifests return `sealed_state_export_required`, wrong key cannot create target, and published ciphertext tombstones cannot pass complete-bundle validation.

- [ ] **Step 6: Verify and commit**

Run:

```powershell
pytest tests/test_yuvin_state_migration.py tests/test_yuvin_profile_selection.py tests/test_yuvin_profile_cli.py -q
python -m py_compile yuvin/state_migration.py yuvin/cli.py yuvin/installation_store.py
git diff --check
```

Commit: `fix: import sealed Yuvin state bundle in memory`

### Task 3: Package proof and remediation acceptance

**Files:**
- Modify: `yuvin/retained_module_closure.v1.json` only if AST dependencies change
- Modify: `WORKLOG.md`
- Modify: `tests/test_yuvin_state_migration.py`
- Create: `.superpowers/sdd/2026-08-21-yuvin-sealed-state-export-remediation/task-1-report.md`

**Interfaces:**
- Consumes sealed export/import implementation and closure scanner.
- Produces reproducible proof that no raw-state export/migration compatibility surface remains.

- [ ] **Step 1: Add final product-boundary test**

```python
def test_no_raw_state_export_or_post_publish_plaintext_materializer():
    source = (ROOT / "yuvin" / "state_migration.py").read_text("utf-8")
    assert "yuvin.state_backup.v1" not in source
    assert "_materialize_sealed_file" not in source
    assert "recipient_public_key_file" in source
    assert "recipient_private_key_file" in source
```

- [ ] **Step 2: Run final remediation gates**

Run:

```powershell
pytest tests/test_yuvin_state_migration.py tests/test_yuvin_profile_selection.py tests/test_yuvin_profile_cli.py tests/test_yuvin_only_boundary.py -q
python scripts/build_yuvin_dependency_closure.py --verify yuvin/retained_module_closure.v1.json
python scripts/check_yuvin_product_boundary.py
python -m py_compile yuvin/state_migration.py yuvin/cli.py yuvin/installation_store.py
git diff --check
```

- [ ] **Step 3: Record platform/result evidence and commit**

Update report and WORKLOG with exact Windows/WSL supported behavior and any capability-preflight cases. Commit: `test: prove sealed Yuvin state export boundary`.
