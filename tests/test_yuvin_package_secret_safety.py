from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_console_package_assets_do_not_contain_known_secret_patterns():
    import scripts.build_yuvin_release as release

    payload = release.build_release_manifest()

    assert payload["console_build_manifest"]["secret_violation_count"] == 0
    assert payload["failure_count"] == 0


def test_release_inputs_exclude_user_state_and_test_artifacts():
    import scripts.build_yuvin_release as release

    payload = release.build_release_manifest()

    assert ".pytest_tmp" in payload["sdist_forbidden_parts"]
    assert ".env" in payload["sdist_forbidden_parts"]
    assert "node_modules" in payload["sdist_forbidden_parts"]
    assert payload["python_artifact_manifest"]["wheel"]["forbidden_content_count"] == 0
    assert payload["python_artifact_manifest"]["sdist"]["forbidden_content_count"] == 0
    assert payload["python_artifact_manifest"]["wheel"]["historical_namespace_count"] == 0
    assert payload["python_artifact_manifest"]["sdist"]["historical_namespace_count"] == 0
