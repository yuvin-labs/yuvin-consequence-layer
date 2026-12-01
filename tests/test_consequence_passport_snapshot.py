from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone

import pytest


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _contract():
    from yuvin.kernel.action_proposal_intake_contracts import (
        ConnectorActionContractSnapshotV2,
    )

    return ConnectorActionContractSnapshotV2(
        connector_id="stripe",
        connector_release_id="stripe-payments-v2",
        connector_spec_hash="sha256:" + "1" * 64,
        action_type="issue_refund",
        risk_tier="high",
        approval_required=True,
        effect_bearing=True,
        readback_required=True,
        idempotency_fields=("order_id",),
        target_schema={"required": ["order_id"]},
        parameter_schema={"required": ["order_id", "reason"]},
        allowed_agent_supplied_fields=("order_id", "reason"),
        trusted_resolver_fields=("customer_id",),
        kernel_generated_fields=("effect_token",),
        secret_reference_fields=(),
        evidence_requirements=("refund_proof",),
        readback_identity_fields=("order_id",),
        canonical_source_identity_rules={"order_id": "$.order_id"},
        connector_implementation_hash="sha256:" + "2" * 64,
    )


def _profile(contract, *, guard_decision_required: bool = True):
    from yuvin.kernel.consequence_assurance_profiles import (
        ConsequenceAssuranceProfileV1,
    )

    return ConsequenceAssuranceProfileV1.issue(
        tenant_id="tenant-a",
        environment_id="sandbox",
        profile_id="support-refund",
        revision_id="r1",
        connector_id=contract.connector_id,
        action_type=contract.action_type,
        action_contract_hash=contract.contract_hash,
        guard_decision_required=guard_decision_required,
        required_reconciliation_sources=("stripe", "crm", "accounting"),
        required_transition_states=("RESERVED", "READBACK_PENDING", "VERIFIED"),
        required_evidence_requirements=("refund_proof",),
        required_reservation_types=("effect", "semantic_lock"),
        max_blocking_open_obligations=0,
    )


def _candidate() -> dict[str, object]:
    from yuvin.kernel.action_proposal_intake_contracts import sha256_payload

    payload: dict[str, object] = {
        "provider_id": "test-agent",
        "provider_model_id": "test-model",
        "provider_request_id": "request-1",
        "provider_proposal_id": "proposal-1",
        "idempotency_key": "refund-order-123-proposal-1",
        "connector_id": "stripe",
        "action_type": "issue_refund",
        "target_claim": {"order_id": "order-123"},
        "parameters_claim": {"order_id": "order-123", "reason": "damaged"},
        "claimed_evidence_handles": (),
        "expected_external_mutation": True,
        "proposal_created_at": _now_iso(),
    }
    payload["provider_payload_hash"] = sha256_payload(payload)
    return payload


def _principal():
    from yuvin.kernel.action_command_contracts import TrustedActionPrincipal

    return TrustedActionPrincipal(
        tenant_id="tenant-a",
        principal_id="agent:test",
        roles=("proposal_submitter",),
        trust_source="test",
    )


def _authorized_guard_factory(**kwargs):
    """Test-only trusted factory; no proposal candidate supplies this fact."""

    from yuvin.kernel.consequence_passport_claim_records import (
        ActionProposalGuardDecisionV1,
    )
    from yuvin.kernel.consequence_passport_reconciliation_gate import (
        consequence_passport_identifier_hash_v2,
    )

    envelope = kwargs["envelope"]
    profile = kwargs["assurance_profile"]
    return ActionProposalGuardDecisionV1.issue(
        tenant_id=envelope.tenant_id,
        action_id=envelope.canonical_action_id,
        state_version=kwargs["state_version"],
        assurance_profile_hash=profile.profile_hash,
        proposal_snapshot_hash=envelope.envelope_hash,
        guard_decision_id=f"guard:{envelope.canonical_action_id}",
        guard_policy_hash="sha256:" + "d" * 64,
        grant_hash="sha256:" + "e" * 64,
        agent_principal_hash=consequence_passport_identifier_hash_v2(
            envelope.requesting_principal_id
        ),
        allowed_tools_hash="sha256:" + "0" * 64,
        revocation_watermark="guard-revocation-0",
        authorized=True,
        reason_codes=("guard.authorized",),
    )


def _artifact(kind, artifact_id: str, action_id: str, *, payload=None):
    from yuvin.kernel.action_lifecycle import ArtifactRef
    from yuvin.kernel.action_proposal_intake_contracts import sha256_payload

    payload = payload or {"kind": kind.value, "record": artifact_id}
    return ArtifactRef(
        tenant_id="tenant-a",
        kind=kind,
        artifact_id=artifact_id,
        subject_action_id=action_id,
        source_system="test-source",
        content_sha256=sha256_payload(payload),
    ), payload


def _admitted_evidence_decision_payload(envelope, contract) -> dict[str, object]:
    from yuvin.kernel.action_evidence_contracts import (
        ActionEvidenceDecisionV2,
    )

    return ActionEvidenceDecisionV2(
        tenant_id=envelope.tenant_id,
        provider_proposal_id=envelope.provider_proposal_id,
        canonical_proposal_id=envelope.canonical_proposal_id,
        canonical_action_id=envelope.canonical_action_id,
        action_type=envelope.action_type,
        connector_spec_hash=contract.connector_spec_hash,
        target_hash=envelope.target_hash,
        parameter_bounds_hash=envelope.parameters_hash,
        intent_fingerprint=envelope.intent_fingerprint,
        source_artifact_hashes={"refund_proof": "sha256:" + "a" * 64},
        verifier_id="trusted-evidence-verifier",
        verifier_build_id="trusted-evidence-verifier-r1",
        tool_version="trusted-evidence-tool-r1",
        issuer_id="trusted-evidence-source",
        policy_snapshot_hash="sha256:" + "b" * 64,
        freshness_window="2026-08-03T12:00:00Z/2026-08-04T12:00:00Z",
        admission_status="admitted",
        negative_evidence_coverage_complete=True,
    ).to_dict()


def _seed_verified_action(tmp_path):
    from yuvin.kernel.action_artifact_store import SQLiteActionArtifactRegistry
    from yuvin.kernel.action_lifecycle import ArtifactKind
    from yuvin.kernel.action_proposal_intake import CanonicalProposalIntakeService
    from yuvin.kernel.action_proposal_intake_contracts import canonical_json
    from yuvin.kernel.action_state_store import SQLiteActionStateStore
    from yuvin.kernel.consequence_assurance_profiles import (
        SQLiteConsequenceAssuranceProfileStore,
    )
    from yuvin.kernel.consequence_passport_claim_records import (
        SQLiteConsequencePassportClaimStore,
    )
    from yuvin.kernel.connector_contract_registry import (
        InMemoryConnectorContractRegistry,
    )

    database = tmp_path / "governance.sqlite3"
    contract = _contract()
    profiles = SQLiteConsequenceAssuranceProfileStore(database)
    profile = _profile(contract)
    profiles.activate(profile)
    action_store = SQLiteActionStateStore(database)
    claim_store = SQLiteConsequencePassportClaimStore(database)
    intake = CanonicalProposalIntakeService.build_for_tests(
        action_store=action_store,
        contract_registry=InMemoryConnectorContractRegistry((contract,)),
        auto_admit_evidence=False,
        assurance_profile_store=profiles,
        assurance_profile_resolver=lambda **kwargs: profiles.resolve_active_for_contract(
            tenant_id=kwargs["tenant_id"],
            environment_id="sandbox",
            contract=kwargs["connector_contract"],
        ),
        proposal_guard_claim_store=claim_store,
        proposal_guard_decision_factory=_authorized_guard_factory,
    )
    accepted = intake.submit(_candidate(), principal=_principal())
    action_id = accepted.canonical_action_id
    envelope = intake.query(accepted.canonical_proposal_id, tenant_id="tenant-a")
    artifacts = SQLiteActionArtifactRegistry(database)
    evidence_payload = _admitted_evidence_decision_payload(envelope, contract)

    transitions = (
        ("PROPOSED", "EVIDENCE_VERIFIED", (ArtifactKind.EVIDENCE_DECISION,)),
        (
            "EVIDENCE_VERIFIED",
            "PENDING_APPROVAL",
            (ArtifactKind.EVIDENCE_DECISION, ArtifactKind.APPROVAL_REQUEST),
        ),
        (
            "PENDING_APPROVAL",
            "AUTHORIZED",
            (ArtifactKind.AUTHORITY_DECISION, ArtifactKind.POLICY_SNAPSHOT),
        ),
        (
            "AUTHORIZED",
            "RESERVED",
            (ArtifactKind.EFFECT_RESERVATION, ArtifactKind.SEMANTIC_LOCK_RESERVATION),
        ),
        ("RESERVED", "EXECUTING", (ArtifactKind.CONNECTOR_ATTEMPT,)),
        (
            "EXECUTING",
            "READBACK_PENDING",
            (ArtifactKind.CONNECTOR_OBSERVATION, ArtifactKind.READBACK_PLAN),
        ),
        ("READBACK_PENDING", "VERIFIED", (ArtifactKind.READBACK_DECISION,)),
    )
    transition_refs = []
    for version, (_from_state, _to_state, kinds) in enumerate(transitions, start=2):
        refs = []
        for offset, kind in enumerate(kinds, start=1):
            ref, payload = _artifact(
                kind,
                f"artifact-{version}-{offset}",
                action_id,
                payload=(evidence_payload if kind is ArtifactKind.EVIDENCE_DECISION else None),
            )
            artifacts.register_artifact(ref, payload=payload)
            refs.append(ref.to_dict())
        transition_refs.append(refs)
    with sqlite3.connect(database) as connection:
        for version, (from_state, to_state, _kinds) in enumerate(transitions, start=2):
            refs = transition_refs[version - 2]
            connection.execute(
                """
                INSERT INTO action_transitions_v2 (
                    tenant_id, transition_id, action_id, from_state, to_state,
                    expected_state_version, state_version, command_id,
                    command_actor_principal_id, reason_code, evidence_refs_json,
                    event_id, receipt_id, created_at, schema_version
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "tenant-a",
                    f"transition-{version}",
                    action_id,
                    from_state,
                    to_state,
                    version - 1,
                    version,
                    f"command-{version}",
                    "operator:test",
                    f"test.transition.{version}",
                    canonical_json(refs),
                    f"event-{version}",
                    f"receipt-{version}",
                    _now_iso(),
                    "yuvin.action_lifecycle.v2",
                ),
            )
        connection.execute(
            """
            UPDATE action_records_v2
               SET state = 'VERIFIED', state_version = 8,
                   last_transition_id = 'transition-8', updated_at = ?
             WHERE tenant_id = 'tenant-a' AND action_id = ?
            """,
            (_now_iso(), action_id),
        )
    _seed_durable_passport_backing(
        database=database,
        action_id=action_id,
        contract=contract,
        profile=profile,
    )
    return database, action_id


def _seed_durable_passport_backing(*, database, action_id: str, contract, profile) -> None:
    """Populate the co-located durable facts required by a Passport snapshot.

    The canonical lifecycle above remains deliberately direct so the snapshot
    tests can focus on read behaviour.  These records use the real authority,
    reservation, attempt, and closure contracts rather than inventing a second
    Passport-only schema.
    """
    from yuvin.kernel.action_authority_closure import (
        ApprovalRouteStepV2,
        CanonicalAuthorityClosureService,
    )
    from yuvin.kernel.action_authority_contracts import (
        ApprovalAttestationV2,
        GovernanceContextSnapshotV2,
        PolicyDecisionReceiptV2,
    )
    from yuvin.kernel.action_authority_store import SQLiteActionAuthorityStore
    from yuvin.kernel.action_closure_runtime import (
        ClosureDimensionSnapshotV1,
        OutcomeObservationV2,
        SQLiteClosureEvidenceStore,
        SQLiteRecoveryCaseStore,
    )
    from yuvin.kernel.action_state_store import SQLiteActionStateStore
    from yuvin.kernel.consequence_passport_claim_records import (
        ConsequenceReconciliationDecisionV2,
        ConsequenceReconciliationSourceObservationV1,
        SQLiteConsequencePassportClaimStore,
    )
    from yuvin.kernel.consequence_passport_reconciliation_gate import (
        consequence_passport_effect_reservation_hash_v2,
        consequence_passport_identifier_hash_v2,
    )
    from yuvin.kernel.consequence_passport_contracts_v2 import (
        sha256_consequence_passport_value_v2,
    )

    now = datetime(2026, 8, 3, 12, 0, tzinfo=timezone.utc)
    iso = lambda value: value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    action_store = SQLiteActionStateStore(database)
    identity = action_store.get_action_v2("tenant-a", action_id).identity
    context = GovernanceContextSnapshotV2.issue(
        tenant_id="tenant-a",
        environment="sandbox",
        workflow_id="support-refund",
        workflow_revision_id="support-refund-r1",
        action_id=action_id,
        proposal_id=identity.proposal_id,
        action_type=identity.action_type,
        effect_id="effect-refund-123",
        operation_id="refund-create-123",
        target_hash=identity.target_hash,
        parameters_hash=identity.parameters_hash,
        connector_id=contract.connector_id,
        connector_release_id=contract.connector_release_id,
        connector_contract_hash=contract.contract_hash,
        connection_binding_hash="sha256:" + "a" * 64,
        requester_principal_id=identity.requested_by_principal_id,
        identity_facts_hash="sha256:" + "b" * 64,
        evidence_digest="sha256:" + "c" * 64,
        external_authority_domain_id="stripe-test-domain",
        connector_qualification_hash="sha256:" + "d" * 64,
        consequence_profile_hash="sha256:" + "e" * 64,
        required_qualification_tier="sandbox",
        connector_implementation_hash=contract.connector_implementation_hash,
        state_version=3,
        captured_at=iso(now),
    )
    policy = PolicyDecisionReceiptV2.issue(
        context=context,
        policy_id="support-refund-policy",
        policy_revision_id="support-refund-policy-r1",
        policy_hash="sha256:" + "f" * 64,
        evaluator_build_hash="sha256:" + "0" * 64,
        ruleset_hash="sha256:" + "1" * 64,
        decision="require_approval",
        matched_rule_ids=("refund-requires-approval",),
        reason_codes=("approval_required",),
        approval_route_id="support-refund-route",
        evaluated_at=iso(now),
        max_authorization_lifetime_seconds=300,
        issuer_key_id="authority-test-key",
    )
    authority = SQLiteActionAuthorityStore(database)
    authority.put_governance_snapshot(context)
    authority.put_policy_decision(policy)
    closure = CanonicalAuthorityClosureService(
        store=authority, clock=lambda: now, issuer_key_id="authority-test-key"
    )
    closure.configure_route(
        tenant_id="tenant-a",
        action_id=action_id,
        route_id="support-refund-route",
        route_revision_id="support-refund-route-r1",
        route_hash="sha256:" + "2" * 64,
        steps=(
            ApprovalRouteStepV2(
                step_id="approval", required_roles=("refund_approver",),
                quorum=1, self_approval_allowed=False, expires_in_seconds=300,
            ),
        ),
    )
    attestation = ApprovalAttestationV2.issue_trusted(
        context=context,
        policy_decision=policy,
        route_id="support-refund-route",
        route_revision_id="support-refund-route-r1",
        route_hash="sha256:" + "2" * 64,
        step_id="approval",
        principal_id="operator:approver",
        eligible_roles=("refund_approver",),
        decision="approve",
        identity_session_hash="sha256:" + "3" * 64,
        identity_jti_hash="sha256:" + "4" * 64,
        acr="mfa",
        amr=("pwd", "otp"),
        auth_time=iso(now),
        issued_at=iso(now),
        expires_at=iso(now.replace(minute=5)),
        issuer_key_id="authority-test-key",
        signature="sha256:" + "5" * 64,
    )
    closure.record_attestation(attestation)
    action_store.reserve_consequence_ownership_v2(
        tenant_id="tenant-a", action_id=action_id, command_id="command-5",
        effect_id=context.effect_id,
        external_authority_domain_id=context.external_authority_domain_id,
        semantic_lock_id="lock-refund-123",
    )
    with sqlite3.connect(database) as connection:
        connection.execute(
            """
            INSERT INTO connector_attempts_v2 (
                tenant_id, attempt_id, action_id, action_state_version,
                connector_id, operation_id, effect_id, idempotency_key,
                request_hash, readback_plan_id, source_system, dispatch_status,
                consequence_ownership_epoch, cluster_generation, dispatch_lease_epoch,
                observation_json, created_at, updated_at
            ) VALUES (?, ?, ?, 6, ?, ?, ?, ?, ?, ?, ?, ?, 1, 1, 1, ?, ?, ?)
            """,
            (
                "tenant-a", "attempt-refund-123", action_id, contract.connector_id,
                context.operation_id, context.effect_id, "commit-refund-123",
                "sha256:" + "6" * 64, "readback-refund-123", "stripe",
                "READBACK_RESOLVED", json.dumps({"provider_receipt_hash": "sha256:" + "7" * 64}),
                _now_iso(), _now_iso(),
            ),
        )
    closure_store = SQLiteClosureEvidenceStore(database)
    observation = OutcomeObservationV2(
        tenant_id="tenant-a", action_id=action_id, action_state_version=7,
        effect_id=context.effect_id, attempt_id="attempt-refund-123",
        operation_id=context.operation_id, commit_token="commit-refund-123",
        readback_plan_id="readback-refund-123", source_system="stripe",
        source_reader_release_id="stripe-reader-r1", decision_id="readback-decision-123",
        verification_status="verified", consistency_status="consistent",
        observed_facts={"result": "succeeded"}, observed_at=iso(now),
    )
    closure_store.record_observation(observation)
    closure_store.record_dimensions(
        ClosureDimensionSnapshotV1(
            tenant_id="tenant-a", action_id=action_id, action_state_version=8,
            dispatch="response_observed", reality="confirmed", remedy="verified",
            obligation="none", uncertainty_class="none",
            source_observation_id=observation.observation_id, updated_at=iso(now),
        )
    )
    # These are the real typed durable records consumed by the snapshot
    # reader.  They are deliberately not evaluator objects or test-only
    # mappings: every source is hash-bound to the same attempt, reservation,
    # operation, commit, profile, and readback identity.
    claim_store = SQLiteConsequencePassportClaimStore(database)
    effect_reservation_hash = consequence_passport_effect_reservation_hash_v2(
        {
            "tenant_id": "tenant-a",
            "action_id": action_id,
            "effect_id": context.effect_id,
            "external_authority_domain_id": context.external_authority_domain_id,
            "command_id": "command-5",
            "consequence_ownership_epoch": 1,
        }
    )
    source_observations = tuple(
        ConsequenceReconciliationSourceObservationV1.issue(
            tenant_id="tenant-a",
            action_id=action_id,
            state_version=7,
            assurance_profile_hash=profile.profile_hash,
            attempt_id="attempt-refund-123",
            effect_reservation_hash=effect_reservation_hash,
            operation_token_hash=consequence_passport_identifier_hash_v2(
                context.operation_id
            ),
            commit_token_hash=consequence_passport_identifier_hash_v2(
                "commit-refund-123"
            ),
            readback_plan_id="readback-refund-123",
            source_id=source_id,
            external_receipt_hash=sha256_consequence_passport_value_v2(
                {"source_id": source_id, "kind": "external_receipt"}
            ),
            readback_payload_hash=sha256_consequence_passport_value_v2(
                {"source_id": source_id, "kind": "readback_payload"}
            ),
            verified=True,
        )
        for source_id in sorted(profile.required_reconciliation_sources)
    )
    for source in source_observations:
        claim_store.record_source_observation(source)
    claim_store.record_reconciliation_decision(
        ConsequenceReconciliationDecisionV2.issue(
            tenant_id="tenant-a",
            action_id=action_id,
            state_version=7,
            assurance_profile_hash=profile.profile_hash,
            attempt_id="attempt-refund-123",
            effect_reservation_hash=effect_reservation_hash,
            operation_token_hash=consequence_passport_identifier_hash_v2(
                context.operation_id
            ),
            commit_token_hash=consequence_passport_identifier_hash_v2(
                "commit-refund-123"
            ),
            readback_plan_id="readback-refund-123",
            reconciliation_decision_id="reconciliation-refund-123",
            required_source_ids=tuple(
                source.source_id for source in source_observations
            ),
            source_observations=source_observations,
            verified=True,
        )
    )
    # The reader requires all co-located product schemas to exist, even when
    # verified actions have no recovery or compensation records.
    SQLiteRecoveryCaseStore(database)


def test_snapshot_reader_loads_one_exact_verified_redacted_canonical_snapshot(tmp_path):
    from yuvin.kernel.consequence_passport_snapshot import (
        SQLiteCanonicalConsequenceSnapshotReader,
    )

    database, action_id = _seed_verified_action(tmp_path)

    snapshot = SQLiteCanonicalConsequenceSnapshotReader(database).load_canonical_snapshot(
        tenant_id="tenant-a",
        action_id=action_id,
        expected_state_version=8,
    )

    assert snapshot.action["state"] == "VERIFIED"
    assert snapshot.action["state_version"] == 8
    assert snapshot.proposal["canonical_action_id"] == action_id
    assert snapshot.contract["connector_id"] == "stripe"
    assert snapshot.descriptor["descriptor_hash"].startswith("sha256:")
    assert snapshot.assurance_profile["profile_id"] == "support-refund"
    assert snapshot.proposal_guard["authorized"] is True
    assert snapshot.proposal_guard["decision_hash"].startswith("sha256:")
    assert snapshot.evidence["status"] == "ADMITTED"
    assert snapshot.evidence["decision_hash"].startswith("sha256:")
    assert snapshot.evidence["source_artifact_hashes"] == {
        "refund_proof": "sha256:" + "a" * 64
    }
    assert snapshot.evidence["negative_evidence_coverage_complete"] is True
    assert len(snapshot.transition_chain) == 8
    assert all("occurred_at" in item for item in snapshot.transition_chain)
    assert all("actor_hash" in item for item in snapshot.transition_chain)
    assert all("evidence_refs_hash" in item for item in snapshot.transition_chain)
    assert len(snapshot.artifacts) == 11
    assert snapshot.authority["authorization_lease_hash"].startswith("sha256:")
    assert snapshot.reservation["effect_reservation_hash"].startswith("sha256:")
    assert snapshot.execution["attempt_id"] == "attempt-refund-123"
    assert snapshot.reality["outcome_observation_hash"].startswith("sha256:")
    assert snapshot.reality["reconciliation_decision_hash"].startswith("sha256:")
    assert set(snapshot.reality["source_hashes"]) == {"stripe", "crm", "accounting"}
    assert snapshot.obligations["blocking_open_count"] == 0
    rendered = json.dumps(snapshot.to_dict(), sort_keys=True)
    assert "order-123" not in rendered
    assert "damaged" not in rendered
    assert "target_claim" not in rendered
    assert "parameters_claim" not in rendered
    assert "payload_json" not in rendered
    assert "commit-refund-123" not in rendered
    assert "operator:approver" not in rendered


@pytest.mark.parametrize(
    ("mutate", "tenant_id", "expected_state_version", "reason"),
    (
        (None, "tenant-a", 7, "snapshot.state_version_mismatch"),
        (None, "tenant-b", 8, "snapshot.action_missing"),
        (
            "UPDATE action_records_v2 SET state = 'READBACK_PENDING'",
            "tenant-a",
            8,
            "snapshot.verified_state_required",
        ),
        (
            "DELETE FROM action_assurance_profile_bindings_v1",
            "tenant-a",
            8,
            "snapshot.assurance_binding_missing",
        ),
        (
            "UPDATE consequence_assurance_profile_revisions_v1 SET profile_hash = 'sha256:" + "f" * 64 + "'",
            "tenant-a",
            8,
            "snapshot.profile_revision_hash_mismatch",
        ),
        (
            "DELETE FROM action_transitions_v2 WHERE state_version = 5",
            "tenant-a",
            8,
            "snapshot.transition_chain_invalid",
        ),
    ),
)
def test_snapshot_reader_fails_closed_for_canonical_identity_and_profile_or_transition_drift(
    tmp_path, mutate, tenant_id, expected_state_version, reason
):
    from yuvin.kernel.consequence_passport_snapshot import (
        SQLiteCanonicalConsequenceSnapshotReader,
    )

    database, action_id = _seed_verified_action(tmp_path)
    if mutate:
        with sqlite3.connect(database) as connection:
            connection.execute(mutate)

    with pytest.raises(ValueError, match=reason):
        SQLiteCanonicalConsequenceSnapshotReader(database).load_canonical_snapshot(
            tenant_id=tenant_id,
            action_id=action_id,
            expected_state_version=expected_state_version,
        )


@pytest.mark.parametrize(
    "payload",
    (
        {"api_key": "sk_test_should_not_be_ported"},
        {"raw_customer_payload": "customer refund narrative"},
    ),
)
def test_snapshot_reader_fails_closed_when_artifact_payload_is_secret_like_or_raw(tmp_path, payload):
    from yuvin.kernel.action_proposal_intake_contracts import sha256_payload
    from yuvin.kernel.consequence_passport_snapshot import (
        SQLiteCanonicalConsequenceSnapshotReader,
    )

    database, action_id = _seed_verified_action(tmp_path)
    with sqlite3.connect(database) as connection:
        row = connection.execute(
            """
            SELECT artifact_kind, artifact_id, subject_action_id, artifact_json
              FROM action_artifacts_v1
             WHERE tenant_id = 'tenant-a'
             ORDER BY artifact_id
             LIMIT 1
            """
        ).fetchone()
        artifact = json.loads(row[3])
        artifact["content_sha256"] = sha256_payload(payload)
        connection.execute(
            """
            UPDATE action_artifacts_v1
               SET artifact_json = ?, payload_json = ?, content_sha256 = ?
             WHERE tenant_id = 'tenant-a' AND artifact_kind = ?
               AND artifact_id = ? AND subject_action_id = ?
            """,
            (
                json.dumps(artifact, sort_keys=True, separators=(",", ":")),
                json.dumps(payload, sort_keys=True, separators=(",", ":")),
                artifact["content_sha256"],
                row[0],
                row[1],
                row[2],
            ),
        )
        transition_rows = connection.execute(
            """
            SELECT transition_id, evidence_refs_json
              FROM action_transitions_v2
             WHERE tenant_id = 'tenant-a'
            """
        ).fetchall()
        for transition_id, raw_refs in transition_rows:
            refs = json.loads(raw_refs)
            changed = False
            for ref in refs:
                if ref["kind"] == row[0] and ref["artifact_id"] == row[1]:
                    ref["content_sha256"] = artifact["content_sha256"]
                    changed = True
            if changed:
                connection.execute(
                    "UPDATE action_transitions_v2 SET evidence_refs_json = ? WHERE transition_id = ?",
                    (json.dumps(refs, sort_keys=True, separators=(",", ":")), transition_id),
                )

    with pytest.raises(ValueError, match="snapshot.artifact_payload_unsafe"):
        SQLiteCanonicalConsequenceSnapshotReader(database).load_canonical_snapshot(
            tenant_id="tenant-a",
            action_id=action_id,
            expected_state_version=8,
        )


@pytest.mark.parametrize(
    ("mutation", "reason"),
    (
        (
            "DELETE FROM action_authorization_leases_v2",
            "snapshot.authority_lease_missing",
        ),
        (
            "UPDATE connector_attempts_v2 SET effect_id = 'effect-other'",
            "snapshot.connector_attempt_binding_mismatch",
        ),
        (
            "DELETE FROM action_closure_dimensions_v1",
            "snapshot.closure_dimensions_missing",
        ),
    ),
)
def test_snapshot_reader_fails_closed_for_durable_authority_execution_and_closure_drift(
    tmp_path, mutation, reason
):
    from yuvin.kernel.consequence_passport_snapshot import (
        SQLiteCanonicalConsequenceSnapshotReader,
    )

    database, action_id = _seed_verified_action(tmp_path)
    with sqlite3.connect(database) as connection:
        connection.execute(mutation)

    with pytest.raises(ValueError, match=reason):
        SQLiteCanonicalConsequenceSnapshotReader(database).load_canonical_snapshot(
            tenant_id="tenant-a", action_id=action_id, expected_state_version=8
        )


@pytest.mark.parametrize(
    ("mutation", "reason"),
    (
        (
            "DELETE FROM action_proposal_guard_decisions_v1",
            "snapshot.proposal_guard_missing",
        ),
        (
            "DELETE FROM consequence_reconciliation_decisions_v2",
            "snapshot.reconciliation_decision_missing",
        ),
    ),
)
def test_snapshot_reader_requires_profile_bound_durable_guard_and_reconciliation_claims(
    tmp_path, mutation, reason
):
    from yuvin.kernel.consequence_passport_snapshot import (
        SQLiteCanonicalConsequenceSnapshotReader,
    )

    database, action_id = _seed_verified_action(tmp_path)
    with sqlite3.connect(database) as connection:
        connection.execute(mutation)

    with pytest.raises(ValueError, match=reason):
        SQLiteCanonicalConsequenceSnapshotReader(database).load_canonical_snapshot(
            tenant_id="tenant-a", action_id=action_id, expected_state_version=8
        )


def test_snapshot_reader_fails_closed_for_tampered_admitted_evidence_or_transition_time(
    tmp_path,
):
    from yuvin.kernel.action_evidence_contracts import (
        ActionEvidenceDecisionV2,
    )
    from yuvin.kernel.action_proposal_intake_contracts import sha256_payload
    from yuvin.kernel.consequence_passport_snapshot import (
        SQLiteCanonicalConsequenceSnapshotReader,
    )

    database, action_id = _seed_verified_action(tmp_path / "evidence-tamper")
    with sqlite3.connect(database) as connection:
        row = connection.execute(
            """
            SELECT artifact_id, artifact_json, payload_json
              FROM action_artifacts_v1
             WHERE tenant_id = ? AND artifact_kind = 'evidence_decision'
             ORDER BY artifact_id LIMIT 1
            """,
            ("tenant-a",),
        ).fetchone()
        payload = json.loads(row[2])
        payload["negative_evidence_coverage_complete"] = False
        payload_without_hash = {
            key: value for key, value in payload.items() if key != "decision_hash"
        }
        payload["decision_hash"] = ActionEvidenceDecisionV2(
            **payload_without_hash
        ).decision_hash
        artifact = json.loads(row[1])
        artifact["content_sha256"] = sha256_payload(payload)
        connection.execute(
            """
            UPDATE action_artifacts_v1
               SET artifact_json = ?, payload_json = ?, content_sha256 = ?
             WHERE tenant_id = ? AND artifact_kind = 'evidence_decision'
               AND artifact_id = ?
            """,
            (
                json.dumps(artifact, sort_keys=True, separators=(",", ":")),
                json.dumps(payload, sort_keys=True, separators=(",", ":")),
                artifact["content_sha256"],
                "tenant-a",
                row[0],
            ),
        )
        for transition_id, raw_refs in connection.execute(
            "SELECT transition_id, evidence_refs_json FROM action_transitions_v2"
        ):
            refs = json.loads(raw_refs)
            if any(ref["artifact_id"] == row[0] for ref in refs):
                for ref in refs:
                    if ref["artifact_id"] == row[0]:
                        ref["content_sha256"] = artifact["content_sha256"]
                connection.execute(
                    "UPDATE action_transitions_v2 SET evidence_refs_json = ? WHERE transition_id = ?",
                    (json.dumps(refs, sort_keys=True, separators=(",", ":")), transition_id),
                )

    with pytest.raises(ValueError, match="snapshot.evidence_decision_binding_mismatch"):
        SQLiteCanonicalConsequenceSnapshotReader(database).load_canonical_snapshot(
            tenant_id="tenant-a", action_id=action_id, expected_state_version=8
        )

    database, action_id = _seed_verified_action(tmp_path / "transition-time-tamper")
    with sqlite3.connect(database) as connection:
        connection.execute(
            "UPDATE action_transitions_v2 SET created_at = 'not-a-timestamp' WHERE state_version = 2"
        )
    with pytest.raises(ValueError, match="snapshot.transition_occurred_at_invalid"):
        SQLiteCanonicalConsequenceSnapshotReader(database).load_canonical_snapshot(
            tenant_id="tenant-a", action_id=action_id, expected_state_version=8
        )
