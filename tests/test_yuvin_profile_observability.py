def test_profile_observability_is_redacted_and_read_only(tmp_path):
    from yuvin.observability import profile_selection_observation, projection_mismatch_observation
    from yuvin.profile_selection import select_installation_profile

    decision = select_installation_profile(state_root=tmp_path / "state", environ={}, created_by_release="test-release")
    event = profile_selection_observation(decision)
    mismatch = projection_mismatch_observation(mismatches=0, profile_id=decision.effective_profile_id)

    assert event["counters"]["profile_selection_action_mutation_count"] == 0
    assert event["counters"]["startup_connector_invocation_count"] == 0
    assert "observation_hash" in event
    assert str(tmp_path) not in str(event)
    assert mismatch["counters"]["unclassified_mismatch_count"] == 0
