from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _digest(value: object) -> str:
    from yuvin.kernel.action_proposal_intake_contracts import (
        sha256_payload,
    )

    return sha256_payload(value)


def _stripe_bundle_and_contract(
    *,
    tenant_id: str = "tenant-a",
    environment_id: str = "sandbox",
):
    from yuvin.kernel.connector_bundle_registry import (
        connector_bundles_from_snapshot_registry,
    )
    from yuvin.kernel.connector_contract_registry import (
        production_connector_contract_registry,
    )

    source = production_connector_contract_registry()
    bundles = connector_bundles_from_snapshot_registry(
        source,
        tenant_id=tenant_id,
        environment_id=environment_id,
        qualification_tier="development",
    )
    bundle = next(item for item in bundles if item.connector_id == "stripe")
    return bundle, bundle.action_contract_map["issue_refund"]


def _connection(contract: Any, tmp_path: Path, *, tenant_id: str = "tenant-a"):
    from yuvin.kernel.connector_connections import (
        ConnectionBindingV1,
        ConnectorCredentialBroker,
        ConnectorSecretRefV1,
        EncryptedDeveloperSecretProvider,
        SQLiteConnectionBindingStore,
    )

    store = SQLiteConnectionBindingStore(tmp_path / "stripe-runtime.sqlite3")
    secret_ref = ConnectorSecretRefV1(
        tenant_id=tenant_id,
        connection_id="stripe-test-account",
        provider="developer_encrypted",
        name="stripe_api_key_ref",
        version="v1",
    )
    binding = ConnectionBindingV1.create(
        tenant_id=tenant_id,
        connection_id="stripe-test-account",
        connector_id=contract.connector_id,
        connector_release_id=contract.connector_release_id,
        auth_scheme_id="stripe_restricted_key",
        secret_refs=(secret_ref,),
        discovered_identity={
            "account_id": "acct_test_runtime",
            "account_mode": "test",
        },
        granted_scopes=("charges_refunds:write", "payment_intents:write"),
        required_scopes=("charges_refunds:write", "payment_intents:write"),
        allowed_resources=("acct_test_runtime",),
        status="ready",
        scope_drift=False,
        created_at="2026-08-12T00:00:00Z",
        expires_at="2027-08-12T00:00:00Z",
    )
    store.create(binding)
    provider = EncryptedDeveloperSecretProvider(tmp_path / "secrets")
    provider.put(secret_ref, "lease-only-stripe-key")
    return binding, ConnectorCredentialBroker(
        binding_store=store,
        secret_providers={"developer_encrypted": provider},
    )


def _profile_for(contract: Any):
    from yuvin.kernel.connector_consequence_profiles import (
        ConsequenceProfileV1,
    )

    return ConsequenceProfileV1.issue(
        profile_id="stripe.issue_refund@test-mode",
        connector_id=contract.connector_id,
        action_type=contract.action_type,
        connector_release_id=contract.connector_release_id,
        action_contract_hash=contract.contract_hash,
        implementation_build_hash=contract.connector_implementation_hash,
        provider_idempotency_semantics="PROVIDER_SCOPED_IDEMPOTENT",
        unsafe_retry_class="READBACK_BEFORE_RETRY",
        effect_identity_fields=(
            "payment_intent_id",
            "expected_charge_id",
            "amount_cents",
            "effect_token",
        ),
        partial_effect_modes=("refund_pending_or_failed_after_acceptance",),
        response_ambiguity_modes=("timeout_after_provider",),
        source_reader_release_id="stripe.refund.reconciler@test-mode",
        source_readback_profile_hash=_digest("stripe-refund-readback"),
        settlement_model="provider_eventual_with_conjunctive_reconciliation",
        reversibility_class="irreversible",
        compensation_program_id="stripe.refund.forward-correction@test-mode",
        authority_dimensions=("stripe_account", "payment_intent"),
        exposure_dimensions=("stripe.refund.amount_cents",),
        egress_policy_hash=_digest("egress"),
        credential_broker_policy_hash=_digest("credential"),
    )


class _EvidenceProvider:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    def acquire(self, request: Any) -> tuple[str, ...]:
        self.calls.append((request.action_id, request.connection_id))
        return ("evidence:stripe-refund-guard-1",)


class _ReconciliationReader:
    def __init__(self, observation: Any) -> None:
        self.observation = observation
        self.calls: list[Any] = []

    def read(self, request: Any) -> Any:
        from dataclasses import replace

        self.calls.append(request)
        stripe = dict(getattr(request, "stripe_observation", {}) or {})
        status = str(stripe.get("status") or "").strip().lower()
        stripe_status = "verified" if status in {
            "succeeded",
            "verified",
            "complete",
            "completed",
            "refunded",
        } else "unknown"
        hashes = dict(self.observation.source_hashes)
        hashes["stripe"] = str(stripe.get("payload_hash") or "")
        return replace(self.observation, stripe_status=stripe_status, source_hashes=hashes)


class _FakeStripePaymentsAdapter:
    def __init__(self) -> None:
        self.issue_calls: list[dict[str, Any]] = []
        self.read_calls: list[dict[str, Any]] = []

    def issue_refund(self, request: dict[str, Any], credentials: dict[str, str]):
        from yuvin.kernel.connector_reference_adapters_v2 import (
            ProviderMutationObservationV1,
        )

        self.issue_calls.append(
            {"request": dict(request), "credentials": dict(credentials)}
        )
        return ProviderMutationObservationV1(
            connector_id="stripe",
            action_type="issue_refund",
            provider_handle="re_test_runtime_1",
            request_hash=_digest(request),
            response_hash=_digest("stripe-refund-response"),
        )

    def read_refund_by_effect(
        self,
        *,
        payment_intent_id: str,
        effect_token: str,
        expected_charge_id: str,
        expected_amount_cents: int,
        expected_currency: str,
        credentials: dict[str, str],
    ):
        from yuvin.kernel.connector_reference_adapters_v2 import (
            SourceReadObservationV2,
        )

        self.read_calls.append(
            {
                "payment_intent_id": payment_intent_id,
                "effect_token": effect_token,
                "expected_charge_id": expected_charge_id,
                "expected_amount_cents": expected_amount_cents,
                "expected_currency": expected_currency,
                "credentials": dict(credentials),
            }
        )
        return SourceReadObservationV2(
            connector_id="stripe",
            source_system="stripe",
            operation="refund.read_by_effect",
            source_identity={
                "account_id": "acct_test_runtime",
                "refund_id": "re_test_runtime_1",
                "payment_intent_id": payment_intent_id,
                "charge_id": expected_charge_id,
                "amount_cents": str(expected_amount_cents),
                "currency": expected_currency,
            },
            observed_state="succeeded",
            payload_hash=_digest("stripe-readback"),
        )


class _ServiceGraph:
    def __init__(self, executor_registry: Any, adapter: Any, reconciliation: Any) -> None:
        self.executor_registry = executor_registry
        self.stripe_refund_evidence_provider = _EvidenceProvider()
        self.stripe_refund_reconciliation_reader = _ReconciliationReader(reconciliation)
        self._adapter = adapter

    def register_governed_connector_executor(self, executor: Any) -> Any:
        return self.executor_registry.register(executor)

    def stripe_payments_adapter_factory(self, *, account_id: str) -> Any:
        assert account_id == "acct_test_runtime"
        return self._adapter


def _factory_context(tmp_path: Path, *, service_graph: Any):
    from yuvin.kernel.action_packs.runtime_factories import (
        ActionPackRuntimeFactoryContextV1,
    )

    bundle, contract = _stripe_bundle_and_contract()
    binding, broker = _connection(contract, tmp_path)
    return ActionPackRuntimeFactoryContextV1(
        tenant_id="tenant-a",
        environment_id="sandbox",
        bundle=bundle,
        action_contract=contract,
        connection_binding=binding,
        qualification=SimpleNamespace(profile=_profile_for(contract)),
        credential_broker=broker,
        service_graph=service_graph,
    )


def _flow_context(contract: Any):
    from yuvin.kernel.action_lifecycle import ActionState
    from yuvin.kernel.canonical_action_flow import CanonicalActionFlowContext

    return CanonicalActionFlowContext(
        tenant_id="tenant-a",
        action_id="action-1",
        canonical_proposal_id="proposal-1",
        connector_id="stripe",
        action_type="issue_refund",
        connector_contract_hash=contract.contract_hash,
        connector_release_id=contract.connector_release_id,
        state=ActionState.AUTHORIZED,
        state_version=3,
        effect_id="effect-1",
        operation_id="issue_refund",
        idempotency_key="idem-1",
        request_hash="",
        readback_plan_id="readback-1",
        source_system="stripe_refund_reconciliation",
        descriptor=SimpleNamespace(
            target={"payment_intent_id": "pi_runtime_1"},
            parameters={
                "payment_intent_id": "pi_runtime_1",
                "expected_charge_id": "ch_runtime_1",
                "amount_cents": 1500,
                "expected_refundable_amount_cents": 1500,
                "currency": "usd",
                "reason": "requested_by_customer",
            },
        ),
        action_record=None,
        proposal_envelope=None,
        connector_contract=contract,
    )


def test_stripe_refund_factory_builds_secret_safe_binding_and_ports(tmp_path):
    from yuvin.connectors.stripe.runtime_binding import (
        RefundReconciliationObservationV1,
        StripeRefundRuntimeFactoryV1,
        stripe_refund_runtime_factory,
    )
    from yuvin.kernel.connector_worker import (
        GovernedConnectorExecutorRegistry,
    )

    adapter = _FakeStripePaymentsAdapter()
    reconciliation = RefundReconciliationObservationV1(
        assurance_mode="controlled_reconciliation",
        stripe_status="verified",
        crm_status="verified",
        accounting_status="verified",
        source_hashes={
            "stripe": _digest("stripe"),
            "crm": _digest("crm"),
            "accounting": _digest("accounting"),
        },
        reason_codes=("all_sources_verified",),
    )
    executor_registry = GovernedConnectorExecutorRegistry()
    service_graph = _ServiceGraph(executor_registry, adapter, reconciliation)
    context = _factory_context(tmp_path, service_graph=service_graph)
    factory = stripe_refund_runtime_factory()

    assert isinstance(factory, StripeRefundRuntimeFactoryV1)
    assert factory.key.connector_id == "stripe"
    assert factory.key.action_type == "issue_refund"
    assert factory.key.implementation_build_hash == (
        context.action_contract.connector_implementation_hash
    )

    binding = factory.build(context)
    flow_context = _flow_context(context.action_contract)
    dispatch = binding.dispatch_request_builder(flow_context)

    assert binding.key == ("tenant-a", "stripe", "issue_refund")
    assert binding.source_system == "stripe_refund_reconciliation"
    assert binding.reader_release_id == "stripe.refund.reconciler@test-mode"
    assert executor_registry.is_registered(binding.executor)
    assert binding.evidence_acquirer(flow_context) == (
        "evidence:stripe-refund-guard-1",
    )
    assert service_graph.stripe_refund_evidence_provider.calls == [
        ("action-1", "stripe-test-account")
    ]
    assert dispatch == {
        "payment_intent_id": "pi_runtime_1",
        "expected_charge_id": "ch_runtime_1",
        "amount_cents": 1500,
        "expected_refundable_amount_cents": 1500,
        "currency": "usd",
        "reason": "requested_by_customer",
    }
    assert "lease-only-stripe-key" not in str(dispatch)

    response = binding.executor(
        SimpleNamespace(
            tenant_id="tenant-a",
            action_id="action-1",
            attempt_id="attempt-1",
            idempotency_key="idem-1",
            dispatch_request=dispatch,
        )
    )
    assert response["status"] == "response_observed"
    assert response["provider_handle"] == "re_test_runtime_1"
    assert adapter.issue_calls == [
        {
            "request": {**dispatch, "idempotency_key": "idem-1"},
            "credentials": {"stripe_api_key_ref": "lease-only-stripe-key"},
        }
    ]

    decision = binding.source_reader(
        SimpleNamespace(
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
    )

    assert decision.verification_status == "readback_verified"
    assert decision.commit_token_observed is True
    assert decision.state == {
        "stripe": "verified",
        "crm": "verified",
        "accounting": "verified",
        "assurance_mode": "controlled_reconciliation",
        "source_hashes": {
            "stripe": _digest("stripe-readback"),
            "crm": reconciliation.source_hashes["crm"],
            "accounting": reconciliation.source_hashes["accounting"],
        },
        "stripe_observation_status": "succeeded",
        "stripe_observation_hash": _digest("stripe-readback"),
    }
    assert decision.metadata["assurance_mode"] == "controlled_reconciliation"
    assert adapter.read_calls == [
        {
            "payment_intent_id": "pi_runtime_1",
            "effect_token": "idem-1",
            "expected_charge_id": "ch_runtime_1",
            "expected_amount_cents": 1500,
            "expected_currency": "usd",
            "credentials": {"stripe_api_key_ref": "lease-only-stripe-key"},
        }
    ]


def test_stripe_refund_factory_fails_closed_without_reconciliation_port(tmp_path):
    from yuvin.connectors.stripe.runtime_binding import (
        stripe_refund_runtime_factory,
    )
    from yuvin.kernel.connector_worker import (
        GovernedConnectorExecutorRegistry,
    )

    service_graph = _ServiceGraph(
        GovernedConnectorExecutorRegistry(),
        _FakeStripePaymentsAdapter(),
        reconciliation=None,
    )
    service_graph.stripe_refund_reconciliation_reader = None
    context = _factory_context(tmp_path, service_graph=service_graph)

    try:
        stripe_refund_runtime_factory().build(context)
    except ValueError as exc:
        assert str(exc) == "stripe_refund_runtime.reconciliation_reader_required"
    else:
        raise AssertionError("factory built without deployment reconciliation reader")
