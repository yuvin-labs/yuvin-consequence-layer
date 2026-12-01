import json


def test_state_root_classifier_only_empty_or_absent_is_new(tmp_path):
    from yuvin.state_root_classifier import classify_state_root

    missing = classify_state_root(tmp_path / "missing")
    empty = tmp_path / "empty"
    empty.mkdir()
    empty_observation = classify_state_root(empty)
    existing = tmp_path / "existing"
    existing.mkdir()
    (existing / "action_state.sqlite3").write_text("", encoding="utf-8")
    existing_observation = classify_state_root(existing)
    ambiguous = tmp_path / "ambiguous"
    ambiguous.mkdir()
    (ambiguous / "notes.txt").write_text("unknown", encoding="utf-8")
    ambiguous_observation = classify_state_root(ambiguous)

    assert missing.classification == "new"
    assert empty_observation.classification == "new"
    assert existing_observation.classification == "existing"
    assert "canonical_action_state_db" in existing_observation.marker_ids
    assert ambiguous_observation.classification == "ambiguous"
    assert ambiguous_observation.unknown_entry_count == 1


def test_state_root_classifier_rejects_junction_in_parent_component(tmp_path):
    import os
    import subprocess

    import pytest

    from yuvin.state_root_classifier import classify_state_root

    target = tmp_path / "target"
    state = target / "state"
    state.mkdir(parents=True)
    alias = tmp_path / "alias"
    try:
        alias.symlink_to(target, target_is_directory=True)
    except (NotImplementedError, OSError) as symlink_error:
        if os.name != "nt":
            pytest.skip(f"directory links unavailable: {type(symlink_error).__name__}")
        result = subprocess.run(
            ["cmd.exe", "/d", "/c", "mklink", "/J", str(alias), str(target)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if result.returncode != 0:
            pytest.skip("directory junctions unavailable")

    observation = classify_state_root(alias / "state")

    assert observation.classification == "ambiguous"
    assert observation.is_symlink_or_reparse_point is True
    assert observation.failure_reason == "state_root_ancestor_is_link"


def test_state_root_classifier_symlink_is_ambiguous(tmp_path):
    from yuvin.state_root_classifier import classify_state_root

    target = tmp_path / "target"
    target.mkdir()
    link = tmp_path / "link"
    try:
        link.symlink_to(target, target_is_directory=True)
    except OSError:
        return

    observation = classify_state_root(link)

    assert observation.classification == "ambiguous"
    assert observation.is_symlink_or_reparse_point is True


def test_state_root_classifier_treats_profile_sidecars_and_temp_markers_as_existing(tmp_path):
    from yuvin.state_root_classifier import classify_state_root
    from yuvin.state_root_markers import (
        INSTALLATION_BOOTSTRAP_INTENT_TMP_MARKER,
        INSTALLATION_PROFILE_JOURNAL,
        INSTALLATION_PROFILE_SHM,
        INSTALLATION_PROFILE_WAL,
    )

    cases = {
        "wal": (INSTALLATION_PROFILE_WAL, "installation_profile_wal"),
        "shm": (INSTALLATION_PROFILE_SHM, "installation_profile_shm"),
        "journal": (INSTALLATION_PROFILE_JOURNAL, "installation_profile_journal"),
        "intent_tmp": (INSTALLATION_BOOTSTRAP_INTENT_TMP_MARKER, "installation_bootstrap_intent_tmp_marker"),
    }

    for label, (entry_name, marker_id) in cases.items():
        state = tmp_path / label
        state.mkdir()
        (state / entry_name).write_bytes(b"orphan")

        observation = classify_state_root(state)

        assert observation.classification == "existing"
        assert marker_id in observation.marker_ids
        assert observation.unknown_entry_count == 0


def test_state_root_classifier_reports_unavailable_when_filesystem_identity_is_missing(
    tmp_path,
    monkeypatch,
):
    import yuvin.state_root_classifier as classifier

    state = tmp_path / "state"
    state.mkdir()

    def missing_identity(_path, _value):
        raise OSError("fake-secret-C:/operator/private/state")

    monkeypatch.setattr(classifier, "_identity_component", missing_identity)

    observation = classifier.classify_state_root(state)

    assert observation.classification == "unavailable"
    assert observation.root_identity_hash == ""
    assert observation.failure_reason == "state_root_identity_unavailable"
    assert "fake-secret" not in json.dumps(observation.to_dict())
