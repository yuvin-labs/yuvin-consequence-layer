from __future__ import annotations

import sqlite3

import pytest

from tests.test_consequence_assurance_profile_intake_binding import (
    _candidate,
    _contract,
    _principal,
    _profile,
)


def _row_count(path, table: str) -> int:
    with sqlite3.connect(path) as connection:
        return int(connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])


def _authorized_guard_factory(*, captured: dict[str, object] | None = None):
    from yuvin.kernel.consequence_passport_claim_records import (
        ActionProposalGuardDecisionV1,
    )

    def factory(**kwargs):
        envelope = kwargs["envelope"]
        profile = kwargs["assurance_profile"]
        decision = ActionProposalGuardDecisionV1.issue(
            tenant_id=envelope.tenant_id,
            action_id=envelope.canonical_action_id,
            state_version=kwargs["state_version"],
            assurance_profile_hash=profile.profile_hash,
            proposal_snapshot_hash=envelope.envelope_hash,
            guard_decision_id=f"guard:{envelope.canonical_action_id}",
            guard_policy_hash="sha256:" + "d" * 64,
            grant_hash="sha256:" + "e" * 64,
            agent_principal_hash="sha256:" + "f" * 64,
            allowed_tools_hash="sha256:" + "0" * 64,
            revocation_watermark="guard-revocation-0",
            authorized=True,
            reason_codes=("guard.authorized",),
        )
        if captured is not None:
            captured["calls"] = int(captured.get("calls", 0)) + 1
            captured["decision"] = decision
        return decision

    return factory


def _build_intake(
    tmp_path,
    *,
    guard_required: bool = True,
    guard_factory=None,
    claim_store=None,
):
    from yuvin.kernel.action_proposal_intake import (
        CanonicalProposalIntakeService,
    )
    from yuvin.kernel.action_state_store import SQLiteActionStateStore
    from yuvin.kernel.connector_contract_registry import (
        InMemoryConnectorContractRegistry,
    )
    from yuvin.kernel.consequence_assurance_profiles import (
        ConsequenceAssuranceProfileV1,
        SQLiteConsequenceAssuranceProfileStore,
    )
    from yuvin.kernel.consequence_passport_claim_records import (
        SQLiteConsequencePassportClaimStore,
    )

    database = tmp_path / "governance.sqlite3"
    action_store = SQLiteActionStateStore(database)
    profile_store = SQLiteConsequenceAssuranceProfileStore(database)
    base_profile = _profile(_contract())
    profile = ConsequenceAssuranceProfileV1.issue(
        **{
            **base_profile.to_dict(),
            "guard_decision_required": guard_required,
            "profile_hash": "",
        }
    )
    profile_store.activate(profile)
    claims = claim_store or SQLiteConsequencePassportClaimStore(database)
    intake = CanonicalProposalIntakeService.build_for_tests(
        action_store=action_store,
        contract_registry=InMemoryConnectorContractRegistry((_contract(),)),
        auto_admit_evidence=False,
        assurance_profile_store=profile_store,
        assurance_profile_resolver=lambda **kwargs: profile_store.resolve_active_for_contract(
            tenant_id=kwargs["tenant_id"],
            environment_id="sandbox",
            contract=kwargs["connector_contract"],
        ),
        proposal_guard_claim_store=claim_store,
        proposal_guard_decision_factory=guard_factory,
    )
    return intake, database, profile_store, profile, claims


def _assert_creation_rolled_back(database) -> None:
    assert _row_count(database, "action_records_v2") == 0
    assert _row_count(database, "action_assurance_profile_bindings_v1") == 0
    assert _row_count(database, "action_proposal_guard_decisions_v1") == 0


def test_guard_required_profile_persists_one_authorized_exact_guard_with_creation_bundle(
    tmp_path,
):
    captured: dict[str, object] = {}
    from yuvin.kernel.consequence_passport_claim_records import (
        SQLiteConsequencePassportClaimStore,
    )

    configured_claims = SQLiteConsequencePassportClaimStore(
        tmp_path / "governance.sqlite3"
    )
    intake, database, _profiles, profile, _claims = _build_intake(
        tmp_path,
        guard_factory=_authorized_guard_factory(captured=captured),
        claim_store=configured_claims,
    )

    accepted = intake.submit(_candidate(), principal=_principal())

    decision = captured["decision"]
    assert decision.tenant_id == "tenant-a"
    assert decision.action_id == accepted.canonical_action_id
    assert decision.state_version == 1
    assert decision.assurance_profile_hash == profile.profile_hash
    assert decision.proposal_snapshot_hash == intake.query(
        accepted.canonical_proposal_id, tenant_id="tenant-a"
    ).envelope_hash
    assert configured_claims.guard_decision_for_action_state(
        tenant_id="tenant-a",
        action_id=accepted.canonical_action_id,
        state_version=1,
    ) == decision
    assert _row_count(database, "action_records_v2") == 1
    assert _row_count(database, "action_assurance_profile_bindings_v1") == 1
    assert _row_count(database, "action_proposal_guard_decisions_v1") == 1
    replay = intake.submit(_candidate(), principal=_principal())
    assert replay.idempotent_replay is True
    assert captured["calls"] == 1


def test_guard_required_profile_replay_fails_closed_if_its_durable_guard_is_missing(
    tmp_path,
):
    from yuvin.kernel.consequence_passport_claim_records import (
        SQLiteConsequencePassportClaimStore,
    )

    claims = SQLiteConsequencePassportClaimStore(tmp_path / "governance.sqlite3")
    intake, database, _profiles, _profile_value, _claims = _build_intake(
        tmp_path,
        guard_factory=_authorized_guard_factory(),
        claim_store=claims,
    )
    accepted = intake.submit(_candidate(), principal=_principal())
    with sqlite3.connect(database) as connection:
        connection.execute(
            "DELETE FROM action_proposal_guard_decisions_v1 "
            "WHERE tenant_id = ? AND action_id = ?",
            ("tenant-a", accepted.canonical_action_id),
        )

    with pytest.raises(ValueError, match="guard_decision_missing"):
        intake.submit(_candidate(), principal=_principal())

    assert _row_count(database, "action_records_v2") == 1
    assert _row_count(database, "action_assurance_profile_bindings_v1") == 1
    assert _row_count(database, "action_proposal_guard_decisions_v1") == 0


def test_guard_required_profile_fails_closed_without_trusted_factory_or_store(tmp_path):
    intake, database, _profiles, _profile_value, _claims = _build_intake(tmp_path)

    with pytest.raises(ValueError, match="proposal_guard.configuration_required"):
        intake.submit(_candidate(), principal=_principal())

    _assert_creation_rolled_back(database)


@pytest.mark.parametrize("failure", ("unauthorized", "mismatched"))
def test_guard_factory_rejection_rolls_back_action_profile_and_guard(tmp_path, failure):
    from yuvin.kernel.consequence_passport_claim_records import (
        ActionProposalGuardDecisionV1,
        SQLiteConsequencePassportClaimStore,
    )

    database = tmp_path / "governance.sqlite3"
    claims = SQLiteConsequencePassportClaimStore(database)

    def invalid_factory(**kwargs):
        envelope = kwargs["envelope"]
        profile = kwargs["assurance_profile"]
        return ActionProposalGuardDecisionV1.issue(
            tenant_id=envelope.tenant_id,
            action_id=envelope.canonical_action_id,
            state_version=2 if failure == "mismatched" else kwargs["state_version"],
            assurance_profile_hash=profile.profile_hash,
            proposal_snapshot_hash=envelope.envelope_hash,
            guard_decision_id=f"guard:{envelope.canonical_action_id}",
            guard_policy_hash="sha256:" + "d" * 64,
            grant_hash="sha256:" + "e" * 64,
            agent_principal_hash="sha256:" + "f" * 64,
            allowed_tools_hash="sha256:" + "0" * 64,
            revocation_watermark="guard-revocation-0",
            authorized=failure != "unauthorized",
            reason_codes=("guard.denied",),
        )

    intake, database, _profiles, _profile_value, _claims = _build_intake(
        tmp_path,
        guard_factory=invalid_factory,
        claim_store=claims,
    )

    with pytest.raises(ValueError, match="proposal_guard"):
        intake.submit(_candidate(), principal=_principal())

    _assert_creation_rolled_back(database)


def test_guard_write_failure_rolls_back_action_profile_and_guard(tmp_path):
    from yuvin.kernel.consequence_passport_claim_records import (
        SQLiteConsequencePassportClaimStore,
    )

    class FailingClaimStore(SQLiteConsequencePassportClaimStore):
        def record_guard_decision_on_connection(self, connection, decision):
            super().record_guard_decision_on_connection(connection, decision)
            raise RuntimeError("test.guard_write_failure")

    database = tmp_path / "governance.sqlite3"
    claims = FailingClaimStore(database)
    intake, database, _profiles, _profile_value, _claims = _build_intake(
        tmp_path,
        guard_factory=_authorized_guard_factory(),
        claim_store=claims,
    )

    with pytest.raises(RuntimeError, match="guard_write_failure"):
        intake.submit(_candidate(), principal=_principal())

    _assert_creation_rolled_back(database)


def test_profile_without_guard_requirement_preserves_creation_behavior(tmp_path):
    intake, database, _profiles, _profile_value, _claims = _build_intake(
        tmp_path,
        guard_required=False,
    )

    accepted = intake.submit(_candidate(), principal=_principal())

    assert accepted.canonical_state == "PROPOSED"
    assert _row_count(database, "action_records_v2") == 1
    assert _row_count(database, "action_assurance_profile_bindings_v1") == 1
    assert _row_count(database, "action_proposal_guard_decisions_v1") == 0
