# Bootstrap Authority Cleanup Remediation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Remove the bootstrap-authority post-publication cleanup TOCTOU without leaving fallback credentials or deleting foreign records.

**Architecture:** Build the authority payload in memory and create the final authority file once through an exclusive no-follow descriptor. Validate the open final descriptor before writing the credential; do not create credential-bearing temporary paths or perform final-path cleanup. Existing authority reads remain the enforcement point for a later tampered/replaced final record.

**Tech Stack:** Python 3.12, `os` no-follow/exclusive file operations, `pytest`, Windows DPAPI, Git.

**Spec:** `docs/superpowers/specs/2026-08-20-bootstrap-authority-cleanup-remediation-design.md`

## Global Constraints

- Work only in `yuvin/bootstrap_authority.py` and its directly related authority/selector tests unless a test reveals a strict caller contract gap.
- Use `apply_patch`; preserve the archive refs, the user-owned primary-checkout reports, and the canonical governance product boundary.
- Preserve current-user DPAPI behavior and the documented same-OS-user private-file fallback limitation.
- A failure must be bounded, fail closed, and must never expose a credential or unlink a foreign record.
- Use test-first development: show the new regression fail before modifying production code.
- Do not install dependencies or alter package locks.

---

### Task 1: Publish through a validated final descriptor without cleanup races

**Files:**
- Modify: `yuvin/bootstrap_authority.py`
- Modify: `tests/test_yuvin_bootstrap_authority.py`
- Modify if strictly required by an existing contract: `tests/test_yuvin_profile_selection.py`, `tests/test_yuvin_app_settings.py`

**Interfaces:**
- Consumes: the existing fallback authority directory, record identifier, `BootstrapAuthorityError`, and private-file/DPAPI issuance paths.
- Produces: a final private-file authority record only after final-descriptor validation and an error path that cannot unlink a substituted final record.

- [ ] **Step 1: Write failing descriptor-publication regressions**

Add focused tests that force final-descriptor validation to fail before credential write and assert no readable credential remains. Add a second test that places a foreign final record before publication, verifies exclusive create preserves its bytes, and proves the issuer neither overwrites nor unlinks it. Add a third test that makes `os.link` raise if called and verifies real fallback issuance succeeds, proving no temporary-source pathname can be substituted. Keep the existing successful fallback/DPAPI tests as behavior anchors.

```python
def test_private_file_descriptor_validation_failure_never_writes_credential(tmp_path, monkeypatch):
    store = _private_file_store(tmp_path)
    monkeypatch.setattr(store, "_validate_open_final_descriptor", _raise_bounded_validation_error)

    with pytest.raises(BootstrapAuthorityError):
        store.issue(_request(tmp_path / "state"))

    final = _final_record_path(store)
    assert not final.exists() or b"credential" not in final.read_bytes()


def test_foreign_final_record_is_preserved_when_exclusive_publish_fails(tmp_path):
    store = _private_file_store(tmp_path)
    final = _final_record_path(store)
    final.parent.mkdir(mode=0o700)
    original = b"foreign-record"
    final.write_bytes(original)

    with pytest.raises(BootstrapAuthorityError):
        store.issue(_request(tmp_path / "state"))

    assert final.read_bytes() == original
```

- [ ] **Step 2: Run the tests and confirm the old publication order fails**

Run:

```powershell
py -3 -m pytest -q tests/test_yuvin_bootstrap_authority.py -k "descriptor_validation_failure or foreign_final_record or no_hard_link"
```

Expected: at least the descriptor-validation and no-`os.link` tests fail against the prior candidate hard-link behavior; record the precise failure in the task report.

- [ ] **Step 3: Implement pre-write final-descriptor validation and terminal publish**

Refactor the fallback issue flow to encode payload in memory, then create `final_path` once using exclusive/no-follow descriptor flags. Validate the descriptor before any credential bytes are written. Write and `fsync` the payload only after validation succeeds, then close the descriptor. Delete temporary candidate/hard-link logic and every final-path unlink cleanup branch. Keep final authority reads validating final type, owner, mode, no-follow identity, payload bounds, and HMAC/DPAPI behavior.

The implementation must satisfy these rules:

```python
fd = os.open(final_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW, 0o600)
try:
    _validate_open_final_descriptor(fd, final_path)
    _write_all_and_fsync(fd, payload)
except Exception:
    # Error before payload write must leave no credential; never pathname-unlink a final record.
    raise
finally:
    os.close(fd)
```

Do not call `os.link` for fallback publication and do not add pathname cleanup of `final_path`. A foreign final record found at create/read time is denied or preserved, never deleted.

- [ ] **Step 4: Run focused authority and selection verification**

Run:

```powershell
py -3 -m pytest -q tests/test_yuvin_bootstrap_authority.py tests/test_yuvin_profile_selection.py tests/test_yuvin_app_settings.py tests/test_yuvin_installation_claim.py tests/test_yuvin_installation_profile_store.py
py -3 -m py_compile yuvin/bootstrap_authority.py tests/test_yuvin_bootstrap_authority.py
git diff --check
```

Expected: all tests pass except existing platform-gated link skips; compile and diff checks succeed.

- [ ] **Step 5: Commit the narrow fix and write evidence**

```powershell
git add yuvin/bootstrap_authority.py tests/test_yuvin_bootstrap_authority.py
git commit -m "fix: publish bootstrap authority through validated descriptor"
```

Write a plan-scoped task report that records the RED output, final tests, compilation/diff check, changed files, commit ID, and confirmation that no final-path cleanup remains.

## Self-review

- Spec coverage: Task 1 covers final-descriptor-first validation, exclusive terminal publication, credential non-leakage, foreign-file preservation, existing private-file/DPAPI behavior, and stable fail-closed caller behavior.
- Placeholder scan: no implementation steps rely on TBD language; the expected contract and test commands are explicit.
- Type consistency: the plan uses existing authority store errors and issuance interface; no public API changes are introduced.
