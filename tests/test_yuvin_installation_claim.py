import json
import os


def _file_snapshot(root):
    return {path.name: path.read_bytes() for path in sorted(root.iterdir()) if path.is_file()}


def test_new_install_claim_persists_governance_without_action_mutation(tmp_path):
    from yuvin.installation_claim import claim_new_install_profile

    result = claim_new_install_profile(tmp_path / "state", created_by_release="test-release")

    assert result.claimed is True
    assert result.record.profile_id == "governance"
    assert result.record.generation == 1
    assert result.action_mutation_count == 0
    assert result.connector_invocation_count == 0
    assert (tmp_path / "state" / "installation_profile.sqlite3").exists()


def test_new_install_claim_refuses_existing_root(tmp_path):
    from yuvin.installation_claim import claim_new_install_profile

    state = tmp_path / "state"
    state.mkdir()
    (state / "action_state.sqlite3").write_text("", encoding="utf-8")

    result = claim_new_install_profile(state, created_by_release="test-release")

    assert result.claimed is False
    assert result.record is None
    assert not (state / "installation_profile.sqlite3").exists()


def test_new_install_claim_preserves_existing_corrupt_profile_db_without_intent(tmp_path):
    from yuvin.installation_claim import claim_new_install_profile

    state = tmp_path / "state"
    state.mkdir()
    db = state / "installation_profile.sqlite3"
    db.write_bytes(b"")
    before = db.read_bytes()

    result = claim_new_install_profile(state, created_by_release="test-release")

    assert result.claimed is False
    assert result.record is None
    assert db.read_bytes() == before
    assert not (state / ".yuvin_installation_bootstrap_intent.json").exists()
    assert not (state / ".yuvin_installation_binding.json").exists()


def test_new_install_claim_refuses_orphan_bootstrap_sidecars_without_intent(tmp_path):
    from yuvin.installation_claim import claim_new_install_profile
    from yuvin.state_root_markers import (
        INSTALLATION_BOOTSTRAP_INTENT_TMP_MARKER,
        INSTALLATION_PROFILE_JOURNAL,
        INSTALLATION_PROFILE_SHM,
        INSTALLATION_PROFILE_WAL,
    )

    cases = {
        "wal_only": {INSTALLATION_PROFILE_WAL: b"orphan-wal"},
        "shm_only": {INSTALLATION_PROFILE_SHM: b"orphan-shm"},
        "wal_and_shm": {
            INSTALLATION_PROFILE_WAL: b"orphan-wal",
            INSTALLATION_PROFILE_SHM: b"orphan-shm",
        },
        "journal_only": {INSTALLATION_PROFILE_JOURNAL: b"orphan-journal"},
        "bootstrap_intent_tmp_only": {INSTALLATION_BOOTSTRAP_INTENT_TMP_MARKER: b"partial-intent"},
    }

    for label, files in cases.items():
        state = tmp_path / label
        state.mkdir()
        for name, body in files.items():
            (state / name).write_bytes(body)
        before = _file_snapshot(state)

        result = claim_new_install_profile(state, created_by_release="test-release")

        assert result.claimed is False
        assert result.record is None
        assert _file_snapshot(state) == before
        assert not (state / "installation_profile.sqlite3").exists()
        assert not (state / ".yuvin_installation_binding.json").exists()


def test_new_install_claim_recovers_crash_after_commit_before_marker(tmp_path):
    import pytest

    from yuvin.installation_claim import claim_new_install_profile
    from yuvin.installation_store import InstallationProfileStore, InstallationProfileStoreError

    state = tmp_path / "state"
    with pytest.raises(InstallationProfileStoreError, match="after commit"):
        claim_new_install_profile(state, created_by_release="test-release", crash_after="after_commit_before_publish_marker")

    recovered = claim_new_install_profile(state, created_by_release="test-release")
    status = InstallationProfileStore(state, created_by_release="test-release").status()

    assert recovered.record is not None
    assert status.chain_valid is True
    assert status.current.profile_id == "governance"
    assert status.generation == 1
    assert (state / ".yuvin_installation_binding.json").exists()
    assert not (state / ".yuvin_installation_binding.json.staged").exists()
    assert not (state / ".yuvin_installation_bootstrap_intent.json").exists()


def test_new_install_claim_recovers_schema_only_bootstrap_crash_with_valid_intent(tmp_path):
    import pytest

    from yuvin.installation_claim import claim_new_install_profile
    from yuvin.installation_store import InstallationProfileStore, InstallationProfileStoreError

    state = tmp_path / "state"
    with pytest.raises(InstallationProfileStoreError, match="after schema"):
        claim_new_install_profile(state, created_by_release="test-release", crash_after="after_schema")

    recovered = claim_new_install_profile(state, created_by_release="test-release")
    status = InstallationProfileStore(state, created_by_release="test-release").status()

    assert recovered.record is not None
    assert status.chain_valid is True
    assert status.current.profile_id == "governance"
    assert not (state / ".yuvin_installation_bootstrap_intent.json").exists()


def test_bootstrap_recovery_uses_private_external_authority_without_state_root_secret(tmp_path):
    import pytest

    from yuvin.installation_claim import claim_new_install_profile
    from yuvin.installation_store import InstallationProfileStore, InstallationProfileStoreError

    state = tmp_path / "state"
    with pytest.raises(InstallationProfileStoreError, match="after schema"):
        claim_new_install_profile(
            state,
            created_by_release="test-release",
            crash_after="after_schema",
        )

    intent = json.loads(
        (state / ".yuvin_installation_bootstrap_intent.json").read_text(encoding="utf-8")
    )
    authority_files = list((tmp_path / ".yuvin-bootstrap-authority").glob("*.json"))
    assert len(authority_files) == 1
    authority = json.loads(authority_files[0].read_text(encoding="utf-8"))
    assert "protected_credential" not in intent
    assert intent["authority_proof"].startswith("hmac-sha256:")
    assert authority["state_root_identity_hash"] == intent["state_root_identity_hash"]
    assert authority["generation"] == 1
    assert authority["protection_kind"] == (
        "windows_dpapi_current_user" if os.name == "nt" else "private_file"
    )

    recovered = claim_new_install_profile(state, created_by_release="test-release")
    status = InstallationProfileStore(state, created_by_release="test-release").status()

    assert recovered.record is not None
    assert status.chain_valid is True
    assert "protected_credential" not in json.dumps(status.to_dict())
    assert authority["protected_credential"] not in json.dumps(status.to_dict())


def test_new_install_claim_recovers_valid_intent_with_sqlite_sidecars(tmp_path):
    import pytest

    from yuvin.installation_claim import claim_new_install_profile
    from yuvin.installation_store import InstallationProfileStore, InstallationProfileStoreError
    from yuvin.state_root_markers import INSTALLATION_PROFILE_JOURNAL, INSTALLATION_PROFILE_SHM, INSTALLATION_PROFILE_WAL

    state = tmp_path / "state"
    with pytest.raises(InstallationProfileStoreError, match="after schema"):
        claim_new_install_profile(state, created_by_release="test-release", crash_after="after_schema")

    for name in (INSTALLATION_PROFILE_WAL, INSTALLATION_PROFILE_SHM, INSTALLATION_PROFILE_JOURNAL):
        (state / name).write_bytes(b"")

    recovered = claim_new_install_profile(state, created_by_release="test-release")
    status = InstallationProfileStore(state, created_by_release="test-release").status()

    assert recovered.record is not None
    assert recovered.record.profile_id == "governance"
    assert status.chain_valid is True
    assert status.generation == 1
    assert (state / ".yuvin_installation_binding.json").exists()
    assert not (state / ".yuvin_installation_bootstrap_intent.json").exists()


def test_new_install_claim_recovers_all_intent_marked_bootstrap_crashes(tmp_path):
    import pytest

    from yuvin.installation_claim import claim_new_install_profile
    from yuvin.installation_store import InstallationProfileStore, InstallationProfileStoreError

    crash_points = (
        "after_schema",
        "after_staged_marker",
        "after_identity_before_event",
        "after_event_before_commit",
        "after_commit_before_publish_marker",
    )

    for crash_after in crash_points:
        state = tmp_path / crash_after
        with pytest.raises(InstallationProfileStoreError):
            claim_new_install_profile(state, created_by_release="test-release", crash_after=crash_after)

        assert (state / ".yuvin_installation_bootstrap_intent.json").exists()

        recovered = claim_new_install_profile(state, created_by_release="test-release")
        status = InstallationProfileStore(state, created_by_release="test-release").status()

        assert recovered.record is not None
        assert recovered.record.profile_id == "governance"
        assert status.chain_valid is True
        assert status.generation == 1
        assert (state / ".yuvin_installation_binding.json").exists()
        assert not (state / ".yuvin_installation_bootstrap_intent.json").exists()
