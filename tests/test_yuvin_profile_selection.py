from __future__ import annotations

import os
import base64
import hashlib
import json
import shutil
import sqlite3
import subprocess
from dataclasses import replace

import pytest
from nacl.public import PrivateKey


def _make_directory_link_or_skip(link, target):
    try:
        link.symlink_to(target, target_is_directory=True)
        return
    except (NotImplementedError, OSError) as symlink_error:
        if os.name == "nt" and target.exists():
            result = subprocess.run(
                ["cmd.exe", "/d", "/c", "mklink", "/J", str(link), str(target)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            if result.returncode == 0:
                return
        pytest.skip(f"directory links unavailable: {type(symlink_error).__name__}")


def test_profile_selector_claims_governance_only_for_new_root(tmp_path):
    from yuvin.profile_selection import select_installation_profile

    state = tmp_path / "new-state"
    decision = select_installation_profile(
        state_root=state,
        environ={},
        created_by_release="test-release",
    )
    repeat = select_installation_profile(
        state_root=state,
        environ={},
        created_by_release="test-release",
    )

    assert decision.effective_profile_id == "governance"
    assert decision.selection_source == "new_install_claim"
    assert decision.persistence_changed is True
    assert decision.migration_required is False
    assert decision.action_mutation_count == 0
    assert repeat.effective_profile_id == "governance"
    assert repeat.selection_source == "persisted_installation"
    assert repeat.persistence_changed is False


@pytest.mark.parametrize(
    "crash_after",
    (
        "after_schema",
        "after_staged_marker",
        "after_identity_before_event",
        "after_event_before_commit",
        "after_commit_before_publish_marker",
    ),
)
def test_profile_selector_recovers_all_self_authenticating_bootstrap_crashes(
    tmp_path,
    crash_after,
):
    from yuvin.installation_claim import claim_new_install_profile
    from yuvin.installation_store import InstallationProfileStore, InstallationProfileStoreError
    from yuvin.profile_selection import select_installation_profile

    state = tmp_path / crash_after
    with pytest.raises(InstallationProfileStoreError):
        claim_new_install_profile(
            state,
            created_by_release="test-release",
            crash_after=crash_after,
        )

    recovered = select_installation_profile(
        state_root=state,
        environ={},
        created_by_release="test-release",
    )
    repeated = select_installation_profile(
        state_root=state,
        environ={},
        created_by_release="test-release",
    )
    status = InstallationProfileStore(
        state,
        created_by_release="test-release",
    ).status()

    assert recovered.effective_profile_id == "governance"
    assert recovered.selection_source == "new_install_claim"
    assert recovered.migration_required is False
    assert status.chain_valid is True
    assert status.current is not None
    assert status.current.profile_id == "governance"
    assert status.generation == 1
    assert repeated.effective_profile_id == "governance"
    assert repeated.selection_source == "persisted_installation"
    assert repeated.persisted_generation == 1


def test_profile_selector_rejects_root_swapped_to_link_before_inner_claim(
    tmp_path,
    monkeypatch,
):
    import yuvin.profile_selection as profile_selection
    from yuvin.installation_claim import claim_new_install_profile

    source = tmp_path / "source"
    swapped = tmp_path / "swapped"
    profile_selection.select_installation_profile(
        state_root=source,
        environ={},
        created_by_release="test-release",
    )
    real_claim = claim_new_install_profile

    def swap_then_claim(state_root, **kwargs):
        _make_directory_link_or_skip(swapped, source)
        return real_claim(state_root, **kwargs)

    monkeypatch.setattr(
        profile_selection,
        "claim_new_install_profile",
        swap_then_claim,
    )

    decision = profile_selection.select_installation_profile(
        state_root=swapped,
        environ={},
        created_by_release="test-release",
    )

    assert decision.effective_profile_id == ""
    assert decision.selection_source == "migration_required"
    assert decision.migration_required is True
    assert decision.persisted_profile_id is None


def test_profile_selector_rejects_root_identity_change_after_claim(
    tmp_path,
    monkeypatch,
):
    import yuvin.installation_claim as installation_claim
    from yuvin.profile_selection import select_installation_profile
    from yuvin.state_root_classifier import classify_state_root

    state = tmp_path / "state"
    classifier_calls = 0

    def change_post_claim_identity(state_root):
        nonlocal classifier_calls
        classifier_calls += 1
        observation = classify_state_root(state_root)
        if classifier_calls == 3:
            return replace(
                observation,
                root_identity_hash="sha256:" + "0" * 64,
                observation_hash="",
            )
        return observation

    monkeypatch.setattr(
        installation_claim,
        "classify_state_root",
        change_post_claim_identity,
    )

    decision = select_installation_profile(
        state_root=state,
        environ={},
        created_by_release="test-release",
    )

    assert classifier_calls == 3
    assert decision.effective_profile_id == ""
    assert decision.selection_source == "migration_required"
    assert decision.migration_required is True


@pytest.mark.parametrize("fixture_name", ["existing", "ambiguous"])
def test_existing_or_ambiguous_root_requires_migration_without_mutation(
    tmp_path,
    fixture_name,
):
    from yuvin.profile_selection import select_installation_profile

    state = tmp_path / fixture_name
    state.mkdir()
    marker = state / (
        "action_state.sqlite3" if fixture_name == "existing" else "unknown.txt"
    )
    marker.write_bytes(b"legacy")
    before = marker.read_bytes()

    decision = select_installation_profile(
        state_root=state,
        environ={},
        created_by_release="test-release",
    )

    assert decision.effective_profile_id == ""
    assert decision.selection_source == "migration_required"
    assert decision.migration_required is True
    assert decision.persistence_changed is False
    assert marker.read_bytes() == before
    assert not (state / "installation_profile.sqlite3").exists()


def test_profile_selector_rejects_fully_copied_installation_claim(tmp_path):
    from yuvin.profile_selection import select_installation_profile

    source = tmp_path / "source"
    copied = tmp_path / "copied"
    select_installation_profile(
        state_root=source,
        environ={},
        created_by_release="test-release",
    )
    shutil.copytree(source, copied)

    decision = select_installation_profile(
        state_root=copied,
        environ={},
        created_by_release="test-release",
    )

    assert decision.effective_profile_id == ""
    assert decision.selection_source == "migration_required"
    assert decision.migration_required is True
    assert decision.profile_chain_valid is False


def test_profile_selector_rejects_fabricated_predictable_bootstrap_intent(tmp_path):
    from yuvin.bootstrap_authority import BootstrapAuthorityError, BootstrapAuthorityStore
    from yuvin.installation_store import INSTALLATION_BOOTSTRAP_INTENT_SCHEMA_VERSION
    from yuvin.profile_selection import select_installation_profile
    from yuvin.state_root_classifier import classify_state_root

    state = tmp_path / "fabricated"
    state.mkdir()
    root_identity_hash = classify_state_root(state).root_identity_hash
    location = os.path.normcase(str(state.resolve())).replace("\\", "/")
    database = str((state / "installation_profile.sqlite3").resolve()).replace("\\", "/")
    authority = BootstrapAuthorityStore(state)
    record_id = authority.issue(
        installation_id="00000000-0000-0000-0000-000000000001",
        state_root_identity_hash=root_identity_hash,
        generation=1,
        created_at_utc="2026-08-20T00:00:00Z",
        created_by_release="test-release",
    )
    marker = {
        "schema_version": INSTALLATION_BOOTSTRAP_INTENT_SCHEMA_VERSION,
        "installation_id": "00000000-0000-0000-0000-000000000001",
        "binding_nonce_hash": "sha256:" + "1" * 64,
        "state_root_location_hash": "sha256:" + hashlib.sha256(location.encode()).hexdigest(),
        "state_root_identity_hash": root_identity_hash,
        "bootstrap_authority_record_id": record_id,
        "authority_generation": 1,
        "bootstrap_recovery_nonce_hash": "sha256:" + "2" * 64,
        "created_at_utc": "2026-08-20T00:00:00Z",
        "created_by_release": "test-release",
        "database_location_hash": "sha256:" + hashlib.sha256(database.encode()).hexdigest(),
    }
    encoded = json.dumps(marker, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    marker["intent_hash"] = "sha256:" + hashlib.sha256(encoded).hexdigest()
    marker["authority_proof"] = "hmac-sha256:" + "0" * 64
    (state / ".yuvin_installation_bootstrap_intent.json").write_text(
        json.dumps(marker, sort_keys=True),
        encoding="utf-8",
    )

    proof_validation_failure = ""
    real_validate = BootstrapAuthorityStore.validate

    def observe_real_proof_validation(self, *args, **kwargs):
        nonlocal proof_validation_failure
        try:
            return real_validate(self, *args, **kwargs)
        except BootstrapAuthorityError as exc:
            proof_validation_failure = str(exc)
            raise

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(BootstrapAuthorityStore, "validate", observe_real_proof_validation)
        decision = select_installation_profile(
            state_root=state,
            environ={},
            created_by_release="test-release",
        )

    assert proof_validation_failure == "bootstrap authority proof mismatch"
    assert decision.effective_profile_id == ""
    assert decision.selection_source == "migration_required"
    assert decision.migration_required is True
    assert not (state / ".yuvin_installation_binding.json").exists()


@pytest.mark.parametrize(
    "corruption_kind",
    (
        "authority_generation",
        "binding_generation",
        "identity_generation",
        "event_generation",
    ),
)
def test_hostile_malformed_installation_data_is_bounded_at_selector_and_settings(
    tmp_path,
    corruption_kind,
):
    from yuvin.app_settings import YuvinAppSettings
    from yuvin.profile_selection import select_installation_profile
    from yuvin.state_migration import YuvinLegacyStateMigrationRequired

    state = tmp_path / corruption_kind
    created = select_installation_profile(
        state_root=state,
        environ={},
        created_by_release="test-release",
    )
    assert created.effective_profile_id == "governance"
    hostile = "fake-secret-C:/operator/private/state"
    if corruption_kind == "authority_generation":
        authority_path = next((tmp_path / ".yuvin-bootstrap-authority").glob("*.json"))
        payload = json.loads(authority_path.read_text(encoding="utf-8"))
        payload["generation"] = hostile
        authority_path.write_text(json.dumps(payload), encoding="utf-8")
    elif corruption_kind == "binding_generation":
        binding_path = state / ".yuvin_installation_binding.json"
        payload = json.loads(binding_path.read_text(encoding="utf-8"))
        payload["authority_generation"] = hostile
        binding_path.write_text(json.dumps(payload), encoding="utf-8")
    else:
        with sqlite3.connect(state / "installation_profile.sqlite3") as conn:
            if corruption_kind == "identity_generation":
                conn.execute(
                    "UPDATE installation_identity SET authority_generation = ? WHERE singleton_id = 1",
                    (hostile,),
                )
            else:
                conn.execute(
                    "UPDATE installation_profile_events SET generation = ?",
                    (hostile,),
                )

    decision = select_installation_profile(
        state_root=state,
        environ={},
        created_by_release="test-release",
    )

    assert decision.effective_profile_id == ""
    assert decision.selection_source == "migration_required"
    assert decision.migration_required is True
    assert hostile not in json.dumps(decision.to_dict())
    with pytest.raises(YuvinLegacyStateMigrationRequired) as exc_info:
        YuvinAppSettings.resolve(
            {"state_root": str(state), "release_id": "test-release"},
            environ={},
        )
    assert str(exc_info.value).startswith("state_migration_required:")
    assert hostile not in str(exc_info.value)


def test_profile_selector_rejects_parent_junction_alias(tmp_path):
    from yuvin.profile_selection import select_installation_profile

    target_parent = tmp_path / "target-parent"
    target_parent.mkdir()
    target_state = target_parent / "state"
    select_installation_profile(
        state_root=target_state,
        environ={},
        created_by_release="test-release",
    )
    alias_parent = tmp_path / "alias-parent"
    _make_directory_link_or_skip(alias_parent, target_parent)

    decision = select_installation_profile(
        state_root=alias_parent / "state",
        environ={},
        created_by_release="test-release",
    )

    assert decision.effective_profile_id == ""
    assert decision.selection_source == "migration_required"
    assert decision.migration_required is True
    assert decision.state_root_classification == "ambiguous"


def test_profile_selector_rejects_status_aba_record_from_substituted_root(
    tmp_path,
    monkeypatch,
):
    from yuvin.bootstrap_authority import BootstrapAuthorityStore
    from yuvin.installation_store import InstallationProfileStore
    from yuvin.profile_selection import select_installation_profile

    state = tmp_path / "state"
    select_installation_profile(
        state_root=state,
        environ={},
        created_by_release="test-release",
    )
    authority_path = BootstrapAuthorityStore(state).record_path
    authority_a = authority_path.read_bytes()
    root_b = tmp_path / "root-b"
    state.rename(root_b)
    authority_path.unlink()
    select_installation_profile(
        state_root=state,
        environ={},
        created_by_release="test-release",
    )
    authority_b = authority_path.read_bytes()
    root_a = tmp_path / "root-a"
    real_status = InstallationProfileStore.status
    swapped = False

    def status_during_aba(store, *args, **kwargs):
        nonlocal swapped
        if swapped:
            return real_status(store, *args, **kwargs)
        swapped = True
        state.rename(root_a)
        root_b.rename(state)
        authority_path.write_bytes(authority_a)
        try:
            return real_status(store, *args, **kwargs)
        finally:
            state.rename(root_b)
            root_a.rename(state)
            authority_path.write_bytes(authority_b)

    monkeypatch.setattr(InstallationProfileStore, "status", status_during_aba)

    decision = select_installation_profile(
        state_root=state,
        environ={},
        created_by_release="test-release",
    )

    assert swapped is True
    assert decision.effective_profile_id == ""
    assert decision.selection_source == "migration_required"
    assert decision.migration_required is True


def test_profile_selector_rejects_live_link_to_persisted_governance_root(tmp_path):
    from yuvin.profile_selection import select_installation_profile

    source = tmp_path / "source"
    link = tmp_path / "linked"
    select_installation_profile(
        state_root=source,
        environ={},
        created_by_release="test-release",
    )
    _make_directory_link_or_skip(link, source)

    decision = select_installation_profile(
        state_root=link,
        environ={},
        created_by_release="test-release",
    )

    assert decision.effective_profile_id == ""
    assert decision.selection_source == "migration_required"
    assert decision.migration_required is True
    assert decision.state_root_classification == "ambiguous"


def test_profile_selector_rejects_broken_root_link(tmp_path):
    from yuvin.profile_selection import select_installation_profile

    link = tmp_path / "broken"
    _make_directory_link_or_skip(link, tmp_path / "missing-target")

    try:
        decision = select_installation_profile(
            state_root=link,
            environ={},
            created_by_release="test-release",
        )
    except FileExistsError:
        pytest.fail("broken root link was treated as a new installation")

    assert decision.effective_profile_id == ""
    assert decision.selection_source == "migration_required"
    assert decision.migration_required is True
    assert decision.state_root_classification == "ambiguous"


def test_profile_selector_rejects_persisted_root_with_ambiguous_observation(
    tmp_path,
    monkeypatch,
):
    from yuvin.installation_profile import StateRootObservation
    from yuvin.profile_selection import select_installation_profile

    state = tmp_path / "state"
    select_installation_profile(
        state_root=state,
        environ={},
        created_by_release="test-release",
    )
    monkeypatch.setattr(
        "yuvin.profile_selection.classify_state_root",
        lambda _root: StateRootObservation(
            classification="ambiguous",
            root_existed=True,
            writable=True,
            failure_reason="forced_ambiguous_observation",
        ),
    )

    decision = select_installation_profile(
        state_root=state,
        environ={},
        created_by_release="test-release",
    )

    assert decision.effective_profile_id == ""
    assert decision.selection_source == "migration_required"
    assert decision.migration_required is True
    assert decision.state_root_classification == "ambiguous"


def test_existing_state_root_requires_explicit_export_before_app_boot(tmp_path):
    from yuvin.app_settings import YuvinAppSettings
    from yuvin.state_migration import YuvinLegacyStateMigrationRequired

    state = tmp_path / "existing"
    state.mkdir()
    (state / "action_state.sqlite3").write_bytes(b"legacy")

    with pytest.raises(
        YuvinLegacyStateMigrationRequired,
        match="state_migration_required",
    ) as exc_info:
        YuvinAppSettings.resolve({"state_root": str(state)}, environ={})

    message = str(exc_info.value)
    assert str(state) not in message
    assert "action_state.sqlite3" not in message


def test_profile_selector_accepts_only_a_fresh_explicit_canonical_import(tmp_path):
    from yuvin.profile_selection import select_installation_profile
    from yuvin.state_migration import export_legacy_state_root, import_canonical_state_export

    source = tmp_path / "source"
    source.mkdir()
    with sqlite3.connect(source / "action_state.sqlite3") as connection:
        connection.executescript(
            """
            CREATE TABLE action_records_v2 (
                tenant_id TEXT, action_id TEXT, identity_json TEXT, state TEXT,
                state_version INTEGER, last_transition_id TEXT, created_at TEXT,
                updated_at TEXT, schema_version TEXT
            );
            CREATE TABLE action_creation_commands_v2 (
                tenant_id TEXT, command_id TEXT, action_id TEXT,
                command_fingerprint TEXT, event_id TEXT, receipt_id TEXT, created_at TEXT
            );
            CREATE TABLE action_transitions_v2 (
                tenant_id TEXT, transition_id TEXT, action_id TEXT, from_state TEXT,
                to_state TEXT, expected_state_version INTEGER, state_version INTEGER,
                command_id TEXT, command_actor_principal_id TEXT, reason_code TEXT,
                evidence_refs_json TEXT, event_id TEXT, receipt_id TEXT,
                created_at TEXT, schema_version TEXT
            );
            """
        )
    export_root = tmp_path / "exports"
    private_key = PrivateKey.generate()
    public_key_file = tmp_path / "recipient-public.key"
    private_key_file = tmp_path / "recipient-private.key"
    public_key_file.write_bytes(base64.b64encode(bytes(private_key.public_key)))
    private_key_file.write_bytes(base64.b64encode(bytes(private_key)))
    export_legacy_state_root(
        source,
        export_root=export_root,
        command_id="backup-1",
        recipient_public_key_file=public_key_file,
    )
    target = tmp_path / "target"
    import_canonical_state_export(
        export_root / "backup-1" / "manifest.json",
        target_state_root=target,
        command_id="import-1",
        recipient_private_key_file=private_key_file,
    )

    decision = select_installation_profile(
        state_root=target,
        environ={},
        created_by_release="test-release",
    )
    assert decision.effective_profile_id == "governance"
    assert decision.selection_source == "persisted_installation"
    assert decision.migration_required is False


def test_legacy_profile_override_is_rejected(tmp_path):
    from yuvin.app_settings import YuvinAppSettings

    with pytest.raises(ValueError, match="unsupported Consequence Layer profile"):
        YuvinAppSettings.resolve(
            {"state_root": str(tmp_path), "profile_id": "legacy_full"},
            environ={},
        )


def test_non_yuvin_profile_environment_fallback_is_ignored(tmp_path):
    from yuvin.app_settings import YuvinAppSettings

    settings = YuvinAppSettings.resolve(
        {"state_root": str(tmp_path / "state")},
        environ={
            "IGM_RUNTIME_PROFILE": "legacy_full",
            "IGM_DASHBOARD_HOST": "192.0.2.10",
            "IGM_DASHBOARD_PORT": "9999",
        },
    )

    assert settings.profile_id == "governance"
    assert settings.host == "127.0.0.1"
    assert settings.port == 8765
