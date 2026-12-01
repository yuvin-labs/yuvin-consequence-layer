"""Regression tests for the Phase 1 enterprise-readiness containment."""
from __future__ import annotations

from copy import deepcopy

import pytest
from fastapi.testclient import TestClient

from tests.test_action_command_service import (
    _actor,
    _command,
    _parameters,
    _pending_action,
    _target,
)
from tests.test_yuvin_github_action_pack_runtime import (
    _FakeGitHubIssueClient,
    _ServiceGraph,
    _factory_context,
)
from tests.test_yuvin_oidc_jwks_identity import _keypair, _oidc_env, _write_jwks
from tests.test_yuvin_stripe_refund_action_pack_runtime import (
    _FakeStripePaymentsAdapter,
    _ServiceGraph as _StripeServiceGraph,
    _factory_context as _stripe_factory_context,
    _flow_context as _stripe_flow_context,
)


def test_v2_action_case_reads_require_a_trusted_principal():
    from tests.test_decision_api import _client

    client, _ = _client()
    for path in (
        "/api/v2/action-cases",
        "/api/v2/action-cases/action-1",
        "/api/v2/action-cases/action-1/proof-graph",
        "/api/v2/intervention-cases",
    ):
        response = client.get(path)
        assert response.status_code == 401, (path, response.status_code, response.text)


def test_production_oidc_app_rejects_legacy_local_token_fallback(tmp_path, monkeypatch):
    from yuvin.app import create_yuvin_app
    from yuvin.app_settings import YuvinAppSettings
    from yuvin.service_container import YuvinServiceContainer

    _, jwks = _keypair()
    env = _oidc_env(_write_jwks(tmp_path, jwks))
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setenv("YUVIN_TRUSTED_OPERATOR_TOKEN", "legacy-token")

    settings = YuvinAppSettings.resolve(
        {
            "host": "0.0.0.0",
            "auth_mode": "oidc_jwks",
            "state_root": str(tmp_path / "state"),
        },
        environ=env,
    )
    container = YuvinServiceContainer.build(settings)
    app = create_yuvin_app(settings, container=container)
    client = TestClient(app)

    response = client.get(
        "/api/v2/action-cases",
        headers={
            "Authorization": "Bearer invalid",
            "x-yuvin-operator-token": "legacy-token",
        },
    )
    assert response.status_code == 401, response.text


def test_github_create_source_reader_rejects_wrong_title_or_body(tmp_path):
    from types import SimpleNamespace

    from yuvin.connectors.github.runtime_binding import (
        github_create_issue_runtime_factory,
    )
    from yuvin.kernel.action_lifecycle import ActionState
    from yuvin.kernel.action_proposal_intake_contracts import sha256_payload
    from yuvin.kernel.canonical_action_flow import CanonicalActionFlowContext
    from yuvin.kernel.connector_worker import GovernedConnectorExecutorRegistry

    fake = _FakeGitHubIssueClient()
    fake.issues_by_effect["effect-1"] = SimpleNamespace(
        found=True,
        number=99,
        node_id="I_wrong",
        id="wrong",
        state="open",
        effect_token="effect-1",
        raw={"title": "wrong title", "body": "wrong body"},
    )
    descriptor = SimpleNamespace(
        target={"repository_id": "repo-id-1"},
        parameters={
            "repository_id": "repo-id-1",
            "title": "Cooling pump alert",
            "body": "Check vibration trend.",
        },
    )
    graph = _ServiceGraph(
        GovernedConnectorExecutorRegistry(),
        fake,
        descriptor_store=SimpleNamespace(
            get_descriptor=lambda tenant_id, action_id: descriptor
        ),
    )
    context = _factory_context(tmp_path, service_graph=graph)
    binding = github_create_issue_runtime_factory().build(context)
    flow_context = CanonicalActionFlowContext(
        tenant_id="tenant-a",
        action_id="action-1",
        canonical_proposal_id="proposal-1",
        connector_id="github",
        action_type="create_issue",
        connector_contract_hash=context.action_contract.contract_hash,
        connector_release_id=context.action_contract.connector_release_id,
        state=ActionState.AUTHORIZED,
        state_version=3,
        effect_id="effect-1",
        operation_id="create_issue",
        idempotency_key="idem-1",
        request_hash="",
        readback_plan_id="readback-1",
        source_system="github",
        descriptor=descriptor,
        action_record=None,
        proposal_envelope=None,
        connector_contract=context.action_contract,
    )
    dispatch = binding.dispatch_request_builder(flow_context)
    request = SimpleNamespace(
        tenant_id="tenant-a",
        action_id="action-1",
        attempt_id="attempt-1",
        connector_id="github",
        action_state_version=7,
        operation_id="create_issue",
        effect_id="effect-1",
        commit_token="commit-1",
        request_hash=sha256_payload(dispatch),
        readback_plan_id="readback-1",
        source_system="github",
        reader_release_id="github.issue.reader@starter",
    )
    decision = binding.source_reader(request)
    assert decision.verification_status != "readback_verified"


def test_github_close_source_reader_rejects_wrong_closure_reason(tmp_path):
    from types import SimpleNamespace

    from yuvin.connectors.github.runtime_binding import (
        github_close_issue_runtime_factory,
    )
    from yuvin.kernel.action_lifecycle import ActionState
    from yuvin.kernel.action_proposal_intake_contracts import sha256_payload
    from yuvin.kernel.canonical_action_flow import CanonicalActionFlowContext
    from yuvin.kernel.connector_worker import GovernedConnectorExecutorRegistry

    fake = _FakeGitHubIssueClient()
    fake.issues_by_number[41] = SimpleNamespace(
        found=True,
        id="issue-id-41",
        number=41,
        node_id="I_issue_41",
        state="closed",
        raw={"state_reason": "not_planned"},
    )
    descriptor = SimpleNamespace(
        target={
            "repository_id": "repo-id-1",
            "issue_number": "41",
            "issue_node_id": "I_issue_41",
        },
        parameters={
            "repository_id": "repo-id-1",
            "issue_number": "41",
            "issue_node_id": "I_issue_41",
            "closure_reason": "completed",
        },
    )
    graph = _ServiceGraph(
        GovernedConnectorExecutorRegistry(),
        fake,
        descriptor_store=SimpleNamespace(
            get_descriptor=lambda tenant_id, action_id: descriptor
        ),
    )
    context = _factory_context(tmp_path, service_graph=graph, action_type="close_issue")
    binding = github_close_issue_runtime_factory().build(context)
    flow_context = CanonicalActionFlowContext(
        tenant_id="tenant-a",
        action_id="action-close-41",
        canonical_proposal_id="proposal-1",
        connector_id="github",
        action_type="close_issue",
        connector_contract_hash=context.action_contract.contract_hash,
        connector_release_id=context.action_contract.connector_release_id,
        state=ActionState.AUTHORIZED,
        state_version=3,
        effect_id="effect-1",
        operation_id="close_issue",
        idempotency_key="idem-1",
        request_hash="",
        readback_plan_id="readback-1",
        source_system="github",
        descriptor=descriptor,
        action_record=None,
        proposal_envelope=None,
        connector_contract=context.action_contract,
    )
    dispatch = binding.dispatch_request_builder(flow_context)
    request = SimpleNamespace(
        tenant_id="tenant-a",
        action_id="action-close-41",
        attempt_id="attempt-1",
        connector_id="github",
        action_state_version=7,
        operation_id="close_issue",
        effect_id="effect-1",
        commit_token="commit-1",
        request_hash=sha256_payload(dispatch),
        readback_plan_id="readback-1",
        source_system="github",
        reader_release_id="github.issue.reader@starter",
    )
    decision = binding.source_reader(request)
    assert decision.verification_status != "readback_verified"


def test_stripe_reconciliation_rejects_stale_all_verified_status(tmp_path):
    from types import SimpleNamespace

    from yuvin.connectors.stripe.runtime_binding import (
        RefundReconciliationObservationV1,
        stripe_refund_runtime_factory,
    )
    from yuvin.kernel.connector_reference_adapters_v2 import SourceReadObservationV2
    from yuvin.kernel.connector_worker import GovernedConnectorExecutorRegistry

    class MissingAdapter(_FakeStripePaymentsAdapter):
        def read_refund_by_effect(self, **kwargs):
            return SourceReadObservationV2(
                connector_id="stripe",
                source_system="stripe",
                operation="refund.read_by_effect",
                source_identity={
                    "account_id": "acct_test_runtime",
                    "refund_id": "",
                    "payment_intent_id": kwargs["payment_intent_id"],
                    "charge_id": kwargs["expected_charge_id"],
                    "amount_cents": str(kwargs["expected_amount_cents"]),
                    "currency": kwargs["expected_currency"],
                },
                observed_state="not_observed",
                payload_hash="sha256:" + "0" * 64,
            )

    reconciliation = RefundReconciliationObservationV1(
        assurance_mode="controlled_reconciliation",
        stripe_status="verified",
        crm_status="verified",
        accounting_status="verified",
        source_hashes={
            "stripe": "sha256:" + "0" * 64,
            "crm": "sha256:" + "1" * 64,
            "accounting": "sha256:" + "2" * 64,
        },
        reason_codes=("all_sources_verified",),
    )
    graph = _StripeServiceGraph(
        GovernedConnectorExecutorRegistry(),
        MissingAdapter(),
        reconciliation,
    )
    context = _stripe_factory_context(tmp_path, service_graph=graph)
    binding = stripe_refund_runtime_factory().build(context)
    dispatch = binding.dispatch_request_builder(_stripe_flow_context(context.action_contract))
    binding.executor(
        SimpleNamespace(
            tenant_id="tenant-a",
            action_id="action-1",
            attempt_id="attempt-1",
            idempotency_key="idem-1",
            dispatch_request=dispatch,
        )
    )
    request = SimpleNamespace(
        tenant_id="tenant-a",
        action_id="action-1",
        attempt_id="attempt-1",
        action_state_version=7,
        effect_id="effect-1",
        operation_id="issue_refund",
        commit_token="idem-1",
        readback_plan_id="readback-1",
        source_system="stripe_refund_reconciliation",
    )
    decision = binding.source_reader(request)
    assert decision.verification_status != "readback_verified"


def test_unjournaled_command_recovery_rejects_changed_target():
    from yuvin.kernel.action_command_journal import InMemoryActionCommandJournal
    from yuvin.kernel.action_command_service import ActionCommandError, ActionCommandService
    from yuvin.kernel.action_descriptor_store import InMemoryActionDescriptorStore

    transition, resolver, identity = _pending_action()
    descriptors = InMemoryActionDescriptorStore()
    descriptors.bind_descriptor(
        identity,
        target=_target(),
        parameters=_parameters(),
    )

    class CrashJournal:
        def get(self, *args):
            return None

        def record(self, **kwargs):
            raise RuntimeError("audit injected journal write failure")

    first = ActionCommandService(
        transition_service=transition,
        artifact_resolver=resolver,
        descriptor_store=descriptors,
        command_journal=CrashJournal(),
    )
    try:
        first.handle(_command("approve", command_id="audit-command"))
    except RuntimeError as exc:
        assert str(exc) == "audit injected journal write failure"
    else:
        raise AssertionError("expected journal failure")

    recovered = ActionCommandService(
        transition_service=transition,
        artifact_resolver=resolver,
        descriptor_store=descriptors,
        command_journal=InMemoryActionCommandJournal(),
    )
    with pytest.raises(ActionCommandError) as exc:
        recovered.handle(
            _command("deny", command_id="audit-command", actor=_actor("viewer"))
        )
    assert exc.value.code == "stale_action_state"


def test_passport_envelope_id_and_development_provider_class_are_bound():
    from yuvin.kernel.consequence_passport_signing_v2 import (
        verify_consequence_passport_envelope_v2,
    )
    from tests.test_consequence_passport_signing_v2 import _issue

    envelope, _signer, trust_bundle = _issue()

    tampered = deepcopy(envelope)
    tampered["envelope_id"] = "yce2_" + "0" * 32
    result = verify_consequence_passport_envelope_v2(
        tampered, pinned_trust_bundle=trust_bundle
    )
    assert result.valid is False

    tampered = deepcopy(envelope)
    tampered["signer"]["provider_class"] = "attacker-provider"
    result = verify_consequence_passport_envelope_v2(
        tampered, pinned_trust_bundle=trust_bundle
    )
    assert result.valid is False
