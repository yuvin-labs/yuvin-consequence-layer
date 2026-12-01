from pathlib import Path

import pytest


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
def test_app_settings_recovers_supported_governance_bootstrap_crashes(
    tmp_path,
    crash_after,
):
    from yuvin.app_settings import YuvinAppSettings
    from yuvin.installation_claim import claim_new_install_profile
    from yuvin.installation_store import InstallationProfileStoreError

    state = tmp_path / crash_after
    with pytest.raises(InstallationProfileStoreError):
        claim_new_install_profile(
            state,
            created_by_release="test-release",
            crash_after=crash_after,
        )

    settings = YuvinAppSettings.resolve(
        {"state_root": str(state)},
        environ={"YUVIN_RELEASE_ID": "test-release"},
    )
    repeated = YuvinAppSettings.resolve(
        {"state_root": str(state)},
        environ={"YUVIN_RELEASE_ID": "test-release"},
    )

    assert settings.profile_id == "governance"
    assert settings.profile_decision is not None
    assert settings.profile_decision.selection_source == "new_install_claim"
    assert repeated.profile_decision is not None
    assert repeated.profile_decision.selection_source == "persisted_installation"


def test_default_settings_are_frozen_and_redacted(tmp_path):
    from dataclasses import FrozenInstanceError

    from yuvin.app_settings import YuvinAppSettings

    settings = YuvinAppSettings.resolve(
        {
            "state_root": str(tmp_path),
            "action_db_path": str(tmp_path / "actions.sqlite3"),
            "console_asset_root": str(tmp_path / "console"),
        },
        environ={},
    )

    assert settings.profile_id == "governance"
    assert settings.profile_decision.selection_source == "new_install_claim"
    assert settings.reader_mode == "required"
    assert settings.surface_mode == "canonical"
    assert settings.action_db_path == Path(tmp_path / "actions.sqlite3")
    diagnostic = settings.diagnostic_dict()
    assert diagnostic["action_db_path"] == "<configured>"
    assert str(tmp_path) not in str(diagnostic)
    assert settings.settings_hash() == settings.settings_hash()
    with pytest.raises(FrozenInstanceError):
        settings.surface_mode = "compatibility"


def test_existing_unrecorded_settings_require_state_migration(tmp_path):
    from yuvin.app_settings import YuvinAppSettings
    from yuvin.state_migration import YuvinLegacyStateMigrationRequired

    (tmp_path / "action_state.sqlite3").write_text("", encoding="utf-8")

    with pytest.raises(YuvinLegacyStateMigrationRequired):
        YuvinAppSettings.resolve(
            {
                "state_root": str(tmp_path),
                "action_db_path": str(tmp_path / "action_state.sqlite3"),
                "console_asset_root": str(tmp_path / "console"),
            },
            environ={},
        )


def test_default_console_asset_root_is_package_local_not_cwd(tmp_path, monkeypatch):
    from yuvin.app_settings import DEFAULT_CONSOLE_ASSET_ROOT, YuvinAppSettings

    monkeypatch.chdir(tmp_path)
    settings = YuvinAppSettings.resolve(
        {
            "state_root": str(tmp_path / "state"),
            "action_db_path": str(tmp_path / "state" / "actions.sqlite3"),
        },
        environ={},
    )

    assert settings.console_asset_root == DEFAULT_CONSOLE_ASSET_ROOT
    assert settings.console_asset_root != tmp_path / "dashboard" / "static" / "console"


def test_unknown_modes_and_profile_route_pack_mismatch_fail_closed(tmp_path):
    from yuvin.app_settings import YuvinAppSettings

    with pytest.raises(ValueError, match="surface mode"):
        YuvinAppSettings.resolve({"surface_mode": "float"}, environ={})
    with pytest.raises(ValueError, match="action reader mode"):
        YuvinAppSettings.resolve({"reader_mode": "float"}, environ={})
    with pytest.raises(ValueError, match="route pack"):
        YuvinAppSettings.resolve(
            {
                "profile_id": "governance",
                "enabled_route_pack_ids": ("canonical_core", "research_lab"),
                "state_root": str(tmp_path),
                "action_db_path": str(tmp_path / "actions.sqlite3"),
            },
            environ={},
        )


def test_non_loopback_local_token_requires_production_identity_provider(tmp_path):
    from yuvin.app_settings import YuvinAppSettings

    with pytest.raises(ValueError, match="loopback-only"):
        YuvinAppSettings.resolve(
            {
                "host": "0.0.0.0",
                "state_root": str(tmp_path),
                "action_db_path": str(tmp_path / "actions.sqlite3"),
            },
            environ={},
        )

    settings = YuvinAppSettings.resolve(
        {
            "host": "0.0.0.0",
            "state_root": str(tmp_path),
            "action_db_path": str(tmp_path / "actions.sqlite3"),
        },
        environ={"YUVIN_PRODUCTION_IDENTITY_PROVIDER": "trusted-proxy"},
    )
    assert settings.auth_mode == "trusted_proxy"

    oidc_settings = YuvinAppSettings.resolve(
        {
            "host": "0.0.0.0",
            "state_root": str(tmp_path / "oidc"),
            "action_db_path": str(tmp_path / "oidc" / "actions.sqlite3"),
        },
        environ={"YUVIN_PRODUCTION_IDENTITY_PROVIDER": "oidc_jwks"},
    )
    assert oidc_settings.auth_mode == "oidc_jwks"


def test_postgresql_backend_requires_dsn_and_never_exposes_it_in_diagnostics(
    tmp_path,
):
    from yuvin.app_settings import YuvinAppSettings

    with pytest.raises(ValueError, match="PostgreSQL DSN"):
        YuvinAppSettings.resolve(
            {
                "state_root": str(tmp_path),
                "storage_backend": "postgresql",
            },
            environ={},
        )

    dsn = "postgresql://operator:secret@database.internal/yuvin"
    settings = YuvinAppSettings.resolve(
        {
            "state_root": str(tmp_path),
            "storage_backend": "postgresql",
            "postgres_dsn": dsn,
            "postgres_schema": "tenant_shard_1",
        },
        environ={},
    )

    assert settings.storage_backend == "postgresql"
    assert settings.postgres_dsn == dsn
    assert settings.postgres_schema == "tenant_shard_1"
    diagnostic = settings.diagnostic_dict()
    assert diagnostic["postgres_dsn"] == "<configured>"
    assert dsn not in str(diagnostic)
    assert "secret" not in settings.settings_hash()


def test_qualification_trust_is_immutable_secret_references_and_redacted(
    tmp_path,
):
    from yuvin.app_settings import YuvinAppSettings

    settings = YuvinAppSettings.resolve(
        {
            "state_root": str(tmp_path),
            "action_db_path": str(tmp_path / "actions.sqlite3"),
            "qualification_environment_id": "sandbox",
            "qualification_evidence_tenant_id": "qualification-authority",
            "qualification_evidence_action_id": "qualification-ingress",
            "qualification_tested_source_commit": "a" * 40,
            "qualification_tested_package_hash": "sha256:" + "b" * 64,
            "qualification_signer_root_refs": {
                "release-signer-1": "env://TEST_QUALIFICATION_SIGNER_KEY",
            },
            "qualification_executor_root_refs": {
                "sandbox-executor-1": "env://TEST_QUALIFICATION_EXECUTOR_KEY",
            },
            "qualification_validator_root_refs": {
                "sandbox-validator-1": "env://TEST_QUALIFICATION_VALIDATOR_KEY",
            },
        },
        environ={},
    )

    assert settings.qualification_signer_root_refs == (
        ("release-signer-1", "env://TEST_QUALIFICATION_SIGNER_KEY"),
    )
    assert settings.qualification_executor_root_refs == (
        ("sandbox-executor-1", "env://TEST_QUALIFICATION_EXECUTOR_KEY"),
    )
    assert settings.qualification_validator_root_refs == (
        ("sandbox-validator-1", "env://TEST_QUALIFICATION_VALIDATOR_KEY"),
    )
    diagnostic = settings.diagnostic_dict()
    assert diagnostic["connector_qualification"]["environment_id"] == "sandbox"
    assert diagnostic["connector_qualification"]["signer_root_count"] == 1
    assert "TEST_QUALIFICATION_SIGNER_KEY" not in str(diagnostic)
    assert "env://" not in str(diagnostic)
    assert "TEST_QUALIFICATION_SIGNER_KEY" not in settings.settings_hash()


def test_qualification_trust_rejects_raw_keys_and_cross_role_root_reuse(
    tmp_path,
):
    from yuvin.app_settings import YuvinAppSettings

    base = {
        "state_root": str(tmp_path),
        "action_db_path": str(tmp_path / "actions.sqlite3"),
    }
    with pytest.raises(ValueError, match="secret_reference_invalid"):
        YuvinAppSettings.resolve(
            {
                **base,
                "qualification_signer_root_refs": {
                    "release-signer-1": "raw-key-material-is-not-a-reference",
                },
            },
            environ={},
        )

    with pytest.raises(ValueError, match="trust_root_role_separation"):
        YuvinAppSettings.resolve(
            {
                **base,
                "qualification_signer_root_refs": {
                    "shared-key": "env://TEST_QUALIFICATION_SIGNER_KEY",
                },
                "qualification_validator_root_refs": {
                    "shared-key": "env://TEST_QUALIFICATION_VALIDATOR_KEY",
                },
            },
            environ={},
        )
