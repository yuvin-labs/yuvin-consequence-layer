from concurrent.futures import ThreadPoolExecutor


def test_concurrent_new_install_claim_creates_one_generation(tmp_path):
    from yuvin.installation_claim import claim_new_install_profile
    from yuvin.installation_store import InstallationProfileStore

    state = tmp_path / "state"

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(
            pool.map(
                lambda _: claim_new_install_profile(state, created_by_release="test-release"),
                range(2),
            )
        )

    status = InstallationProfileStore(state, created_by_release="test-release").status()

    assert status.chain_valid is True
    assert status.generation == 1
    assert status.current.profile_id == "governance"
    assert sum(1 for result in results if result.claimed) == 1
    assert all(result.record is not None for result in results)
