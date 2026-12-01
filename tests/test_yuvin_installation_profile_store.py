import os
import shutil

import pytest


def test_installation_profile_store_bootstraps_idempotent_governance_chain(tmp_path):
    from yuvin.installation_store import InstallationProfileStore

    state = tmp_path / "state"
    store = InstallationProfileStore(state, created_by_release="test-release", clock=lambda: "2026-07-23T00:00:00Z")

    record = store.bootstrap_new_install()
    status = store.status()
    reaffirmed = store.record_profile_event(
        profile_id="governance",
        reason_code="operator_explicit_migration",
        expected_generation=1,
        actor_kind="operator",
        actor_id="person@example.com",
        command_id="cmd-governance",
    )
    replay = store.record_profile_event(
        profile_id="governance",
        reason_code="operator_explicit_migration",
        expected_generation=1,
        actor_kind="operator",
        actor_id="person@example.com",
        command_id="cmd-governance",
    )

    assert record.profile_id == "governance"
    assert status.current.profile_id == "governance"
    assert reaffirmed.profile_id == "governance"
    assert reaffirmed.generation == 2
    assert replay.record_hash == reaffirmed.record_hash
    assert store.status().generation == 2


def test_installation_profile_store_rejects_alternate_profile_and_stale_generation(tmp_path):
    from yuvin.installation_store import InstallationProfileStore, InstallationProfileStoreError

    store = InstallationProfileStore(tmp_path / "state", created_by_release="test-release")
    store.bootstrap_new_install()

    with pytest.raises(ValueError, match="unsupported Consequence Layer profile"):
        store.record_profile_event(
            profile_id="legacy_full",
            reason_code="operator_explicit_rollback",
            expected_generation=1,
            command_id="cmd-alternate",
        )

    with pytest.raises(InstallationProfileStoreError, match="stale profile generation"):
        store.record_profile_event(
            profile_id="governance",
            reason_code="operator_explicit_migration",
            expected_generation=0,
            command_id="cmd-stale",
        )


def test_installation_profile_store_rejects_copied_and_moved_canonical_location(tmp_path):
    from yuvin.installation_store import InstallationProfileStore

    state = tmp_path / "state"
    copied = tmp_path / "copied"
    moved = tmp_path / "moved"
    store = InstallationProfileStore(state, created_by_release="test-release")
    store.bootstrap_new_install()
    shutil.copytree(state, copied)
    os.rename(state, moved)

    copied_status = InstallationProfileStore(
        copied,
        created_by_release="test-release",
    ).status()
    moved_status = InstallationProfileStore(
        moved,
        created_by_release="test-release",
    ).status()

    assert copied_status.chain_valid is False
    assert "location mismatch" in copied_status.failure_reason
    assert moved_status.chain_valid is False
    assert "location mismatch" in moved_status.failure_reason
