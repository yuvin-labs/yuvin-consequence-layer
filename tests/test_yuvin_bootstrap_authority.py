from __future__ import annotations

import json
import os
import subprocess

import pytest


def _assert_migration_required(decision) -> None:
    assert decision.effective_profile_id == ""
    assert decision.selection_source == "migration_required"
    assert decision.migration_required is True


def _make_link_or_skip(link, target, *, directory: bool = False) -> None:
    try:
        link.symlink_to(target, target_is_directory=directory)
        return
    except (NotImplementedError, OSError) as exc:
        if os.name == "nt" and directory and target.exists():
            result = subprocess.run(
                ["cmd.exe", "/d", "/c", "mklink", "/J", str(link), str(target)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            if result.returncode == 0:
                return
        pytest.skip(f"links unavailable: {type(exc).__name__}")


def _fail_final_record_close(monkeypatch, authority, store, hostile_detail: str):
    real_open = authority.os.open
    real_close = authority.os.close
    state = {"final_fd": None, "failure_injected": False}
    final_path = os.path.normcase(os.path.abspath(os.fspath(store.record_path)))

    def capture_final_open(path, flags, *args, **kwargs):
        fd = real_open(path, flags, *args, **kwargs)
        opened_path = os.path.normcase(os.path.abspath(os.fspath(path)))
        if opened_path == final_path and flags & os.O_EXCL:
            state["final_fd"] = fd
        return fd

    def fail_after_real_close(fd):
        if fd == state["final_fd"] and not state["failure_injected"]:
            state["failure_injected"] = True
            real_close(fd)
            raise OSError(hostile_detail)
        return real_close(fd)

    monkeypatch.setattr(authority.os, "open", capture_final_open)
    monkeypatch.setattr(authority.os, "close", fail_after_real_close)
    return state


def test_selector_rejects_planted_authority_directory_file_without_credential(tmp_path):
    from yuvin.profile_selection import select_installation_profile

    authority_path = tmp_path / ".yuvin-bootstrap-authority"
    planted = b"attacker-controlled-authority-path"
    authority_path.write_bytes(planted)

    decision = select_installation_profile(
        state_root=tmp_path / "state",
        environ={},
        created_by_release="test-release",
    )

    _assert_migration_required(decision)
    assert authority_path.read_bytes() == planted
    assert not (tmp_path / "state" / "installation_profile.sqlite3").exists()


def test_selector_rejects_planted_authority_directory_link_without_credential(tmp_path):
    from yuvin.profile_selection import select_installation_profile

    target = tmp_path / "attacker-authority"
    target.mkdir()
    authority_path = tmp_path / ".yuvin-bootstrap-authority"
    _make_link_or_skip(authority_path, target, directory=True)

    decision = select_installation_profile(
        state_root=tmp_path / "state",
        environ={},
        created_by_release="test-release",
    )

    _assert_migration_required(decision)
    assert list(target.iterdir()) == []


def test_selector_rejects_planted_authority_record_link_without_credential(tmp_path):
    from yuvin.bootstrap_authority import BootstrapAuthorityStore
    from yuvin.profile_selection import select_installation_profile

    state = tmp_path / "state"
    store = BootstrapAuthorityStore(state)
    store.authority_root.mkdir(mode=0o700)
    target = tmp_path / "attacker-record.json"
    planted = b"attacker-record-must-not-be-overwritten"
    target.write_bytes(planted)
    _make_link_or_skip(store.record_path, target)

    decision = select_installation_profile(
        state_root=state,
        environ={},
        created_by_release="test-release",
    )

    _assert_migration_required(decision)
    assert target.read_bytes() == planted


def test_selector_ignores_planted_unused_temporary_link_without_touching_target(
    tmp_path,
):
    import yuvin.bootstrap_authority as authority
    from yuvin.profile_selection import select_installation_profile

    state = tmp_path / "state"
    store = authority.BootstrapAuthorityStore(state)
    store.authority_root.mkdir(mode=0o700)
    target = tmp_path / "attacker-temp.json"
    planted = b"attacker-temp-must-not-be-overwritten"
    target.write_bytes(planted)
    planted_temp = store.authority_root / f".{store.record_path.name}.predictable.tmp"
    _make_link_or_skip(planted_temp, target)

    decision = select_installation_profile(
        state_root=state,
        environ={},
        created_by_release="test-release",
    )

    assert decision.effective_profile_id == "governance"
    assert decision.migration_required is False
    assert target.read_bytes() == planted


def test_private_file_fallback_permission_hardening_failure_denies_installation(
    tmp_path,
    monkeypatch,
):
    import yuvin.bootstrap_authority as authority
    from yuvin.profile_selection import select_installation_profile

    monkeypatch.setattr(
        authority,
        "_protect_credential",
        lambda credential: ("private_file", credential),
    )

    def deny_chmod(*_args, **_kwargs):
        raise PermissionError("attacker-private-path")

    monkeypatch.setattr(authority.os, "chmod", deny_chmod)

    decision = select_installation_profile(
        state_root=tmp_path / "state",
        environ={},
        created_by_release="test-release",
    )

    _assert_migration_required(decision)
    authority_root = tmp_path / ".yuvin-bootstrap-authority"
    assert not authority_root.exists() or list(authority_root.glob("*.json")) == []
    assert "attacker-private-path" not in json.dumps(decision.to_dict())


def test_private_file_fallback_rejects_unverified_open_mode(tmp_path, monkeypatch):
    import yuvin.bootstrap_authority as authority
    from yuvin.profile_selection import select_installation_profile

    monkeypatch.setattr(
        authority,
        "_protect_credential",
        lambda credential: ("private_file", credential),
    )
    monkeypatch.setattr(authority.os, "chmod", lambda *_args, **_kwargs: None)

    decision = select_installation_profile(
        state_root=tmp_path / "state",
        environ={},
        created_by_release="test-release",
    )

    _assert_migration_required(decision)
    authority_root = tmp_path / ".yuvin-bootstrap-authority"
    assert not authority_root.exists() or list(authority_root.glob("*.json")) == []


def test_private_file_fallback_rejects_wrong_owner(tmp_path, monkeypatch):
    import yuvin.bootstrap_authority as authority
    from yuvin.profile_selection import select_installation_profile

    monkeypatch.setattr(
        authority,
        "_protect_credential",
        lambda credential: ("private_file", credential),
    )
    monkeypatch.setattr(authority.os, "geteuid", lambda: 2**31, raising=False)

    decision = select_installation_profile(
        state_root=tmp_path / "state",
        environ={},
        created_by_release="test-release",
    )

    _assert_migration_required(decision)
    authority_root = tmp_path / ".yuvin-bootstrap-authority"
    assert not authority_root.exists() or list(authority_root.glob("*.json")) == []


def test_private_file_descriptor_validation_failure_never_writes_credential(
    tmp_path,
    monkeypatch,
):
    import yuvin.bootstrap_authority as authority

    store = authority.BootstrapAuthorityStore(tmp_path / "state")
    monkeypatch.setattr(
        authority,
        "_protect_credential",
        lambda credential: ("private_file", credential),
    )
    monkeypatch.setattr(
        authority,
        "_validate_private_ownership_and_mode",
        lambda _value: None,
    )
    reached_descriptor_validation = False

    def fail_descriptor_validation(*_args, **_kwargs):
        nonlocal reached_descriptor_validation
        reached_descriptor_validation = True
        raise authority.BootstrapAuthorityError(
            "bootstrap authority descriptor is invalid"
        )

    monkeypatch.setattr(
        store,
        "_validate_open_final_descriptor",
        fail_descriptor_validation,
        raising=False,
    )

    def forbid_credential_write(*_args, **_kwargs):
        raise AssertionError("credential write reached before descriptor validation")

    monkeypatch.setattr(authority.os, "write", forbid_credential_write)
    hostile_close_detail = "attacker-close-path-and-credential"
    close_state = _fail_final_record_close(
        monkeypatch,
        authority,
        store,
        hostile_close_detail,
    )

    with pytest.raises(
        authority.BootstrapAuthorityError,
        match="^bootstrap authority descriptor is invalid$",
    ) as caught:
        store.issue(
            installation_id="installation-a",
            state_root_identity_hash="sha256:root-a",
            generation=1,
            created_at_utc="2026-08-20T00:00:00Z",
            created_by_release="test-release",
        )

    assert reached_descriptor_validation is True
    assert close_state["failure_injected"] is True
    assert hostile_close_detail not in str(caught.value)
    assert store.record_path.exists()
    assert store.record_path.read_bytes() == b""


def test_private_file_final_descriptor_close_failure_is_bounded(
    tmp_path,
    monkeypatch,
):
    import yuvin.bootstrap_authority as authority

    store = authority.BootstrapAuthorityStore(tmp_path / "state")
    monkeypatch.setattr(
        authority,
        "_protect_credential",
        lambda credential: ("private_file", credential),
    )
    monkeypatch.setattr(
        authority,
        "_validate_private_ownership_and_mode",
        lambda _value: None,
    )
    hostile_close_detail = "attacker-close-path-and-credential"
    close_state = _fail_final_record_close(
        monkeypatch,
        authority,
        store,
        hostile_close_detail,
    )

    with pytest.raises(
        authority.BootstrapAuthorityError,
        match="^bootstrap authority record could not be closed$",
    ) as caught:
        store.issue(
            installation_id="installation-a",
            state_root_identity_hash="sha256:root-a",
            generation=1,
            created_at_utc="2026-08-20T00:00:00Z",
            created_by_release="test-release",
        )

    assert close_state["failure_injected"] is True
    assert hostile_close_detail not in str(caught.value)
    record = json.loads(store.record_path.read_text(encoding="utf-8"))
    assert record["protection_kind"] == "private_file"
    assert record["protected_credential"]


def test_foreign_final_record_is_preserved_when_exclusive_publish_fails(
    tmp_path,
    monkeypatch,
):
    import yuvin.bootstrap_authority as authority

    store = authority.BootstrapAuthorityStore(tmp_path / "state")
    foreign = b"foreign-record-must-not-be-removed"
    monkeypatch.setattr(
        authority,
        "_protect_credential",
        lambda credential: ("private_file", credential),
    )
    monkeypatch.setattr(
        authority,
        "_validate_private_ownership_and_mode",
        lambda _value: None,
    )
    store.authority_root.mkdir(mode=0o700)
    store.record_path.write_bytes(foreign)

    with pytest.raises(
        authority.BootstrapAuthorityError,
        match="^bootstrap authority record already exists$",
    ):
        store.issue(
            installation_id="installation-a",
            state_root_identity_hash="sha256:root-a",
            generation=1,
            created_at_utc="2026-08-20T00:00:00Z",
            created_by_release="test-release",
        )

    assert store.record_path.read_bytes() == foreign
    assert list(store.authority_root.glob("*.tmp")) == []


def test_private_file_fallback_uses_no_hard_link(tmp_path, monkeypatch):
    import yuvin.bootstrap_authority as authority

    store = authority.BootstrapAuthorityStore(tmp_path / "state")
    monkeypatch.setattr(
        authority,
        "_protect_credential",
        lambda credential: ("private_file", credential),
    )
    monkeypatch.setattr(
        authority,
        "_validate_private_ownership_and_mode",
        lambda _value: None,
    )

    def forbid_hard_link(*_args, **_kwargs):
        raise AssertionError("hard-link publication is forbidden")

    monkeypatch.setattr(authority.os, "link", forbid_hard_link)

    record_id = store.issue(
        installation_id="installation-a",
        state_root_identity_hash="sha256:root-a",
        generation=1,
        created_at_utc="2026-08-20T00:00:00Z",
        created_by_release="test-release",
    )

    record = json.loads(store.record_path.read_text(encoding="utf-8"))
    assert record["record_id"] == record_id
    assert record["protection_kind"] == "private_file"
    assert record["protected_credential"]
    assert list(store.authority_root.glob("*.tmp")) == []
