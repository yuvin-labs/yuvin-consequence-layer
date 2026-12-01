"""Packaged canonical runtime binding for Stripe ``issue_refund`` Action Packs.

This module turns an exact active bundle, ready connection, active
qualification, credential broker and deployment-owned evidence/reconciliation
ports into the callables required by ``CanonicalActionRuntimeBinding``.  It does
not own action state and it does not persist a second runtime activation record.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from yuvin.kernel.action_packs.runtime_factories import (
    ActionPackRuntimeFactoryContextV1,
    ActionPackRuntimeFactoryKeyV1,
)
from yuvin.kernel.action_lifecycle import ActionState
from yuvin.kernel.canonical_action_flow import (
    CanonicalActionFlowContext,
    CanonicalActionRuntimeBinding,
)
from yuvin.connectors.stripe.payments_adapter_v2 import (
    _StripePaymentsEffectPort,
)
from yuvin.kernel.readback import (
    ReadbackDecision,
    source_bound_readback_metadata,
)
from yuvin.kernel.stable_identity import stable_id


STRIPE_REFUND_RUNTIME_SCHEMA_VERSION = "yuvin.stripe_refund_runtime_factory.v1"
STRIPE_REFUND_RECONCILIATION_SCHEMA_VERSION = (
    "yuvin.stripe_refund_reconciliation_observation.v1"
)
STRIPE_ISSUE_REFUND_IMPLEMENTATION_HASH = (
    "sha256:28f1f5fdced0f636554c12c4f5132007feb95b6a9f58ef955f1e20d1a41eb0d6"
)
STRIPE_REFUND_SOURCE_SYSTEM = "stripe_refund_reconciliation"
_WORKER_ID = "stripe_issue_refund_runtime"
_READER_WORKER_ID = "stripe_issue_refund_source_reader"
_LEASE_SECONDS = 120


def _text(value: object, field_name: str) -> str:
    text = str(value or "").strip()
    if not text:
        raise ValueError(f"stripe_refund_runtime.{field_name}_required")
    return text


def _mapping(value: object, field_name: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"stripe_refund_runtime.{field_name}_mapping_required")
    return {str(key): item for key, item in value.items()}


def _positive_int(value: object, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"stripe_refund_runtime.{field_name}_invalid")
    return int(value)


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _graph_value(service_graph: object, name: str) -> Any:
    if isinstance(service_graph, Mapping):
        return service_graph.get(name)
    return getattr(service_graph, name, None)


def _required_graph_value(service_graph: object, name: str, reason: str) -> Any:
    value = _graph_value(service_graph, name)
    if value is None:
        raise ValueError(reason)
    return value


def _call_adapter_factory(service_graph: object, *, account_id: str, currency: str) -> Any:
    factory = _graph_value(service_graph, "stripe_payments_adapter_factory")
    if callable(factory):
        return factory(account_id=account_id)
    transport = _graph_value(service_graph, "stripe_transport")
    if transport is None:
        raise ValueError("stripe_refund_runtime.adapter_factory_required")
    maximum_refund_cents = int(_graph_value(service_graph, "stripe_maximum_refund_cents") or 50_000)
    maximum_payment_cents = int(_graph_value(service_graph, "stripe_maximum_payment_cents") or 100_000)
    return _StripePaymentsEffectPort(
        transport=transport,
        account_id=account_id,
        maximum_payment_cents=maximum_payment_cents,
        maximum_refund_cents=maximum_refund_cents,
        allowed_currencies=(currency,),
        test_mode_only=True,
    )


def _register_executor(service_graph: object, executor: Any) -> Any:
    registrar = getattr(service_graph, "register_governed_connector_executor", None)
    if callable(registrar):
        return registrar(executor)
    registry = _graph_value(service_graph, "governed_connector_executor_registry")
    register = getattr(registry, "register", None)
    if callable(register):
        return register(executor)
    return executor


def _account_identity(connection_binding: Any) -> dict[str, str]:
    discovered = _mapping(
        getattr(connection_binding, "discovered_identity", {}),
        "discovered_identity",
    )
    account_id = _text(discovered.get("account_id"), "account_id")
    account_mode = _text(discovered.get("account_mode"), "account_mode")
    if account_mode != "test":
        raise ValueError("stripe_refund_runtime.test_mode_required")
    resources = tuple(str(item or "").strip() for item in connection_binding.allowed_resources)
    if resources != (account_id,):
        raise ValueError("stripe_refund_runtime.account_resource_scope_mismatch")
    return {"account_id": account_id, "account_mode": account_mode}


def _dispatch_request(context: CanonicalActionFlowContext) -> dict[str, Any]:
    target = _mapping(context.descriptor.target, "target")
    parameters = _mapping(context.descriptor.parameters, "parameters")
    payment_intent_id = _text(parameters.get("payment_intent_id"), "payment_intent_id")
    if _text(target.get("payment_intent_id"), "target.payment_intent_id") != payment_intent_id:
        raise ValueError("stripe_refund_runtime.payment_intent_binding_mismatch")
    reason = _text(parameters.get("reason"), "reason")
    if reason not in {"duplicate", "fraudulent", "requested_by_customer"}:
        raise ValueError("stripe_refund_runtime.reason_invalid")
    currency = _text(parameters.get("currency"), "currency").casefold()
    if len(currency) != 3 or not currency.isalpha():
        raise ValueError("stripe_refund_runtime.currency_invalid")
    return {
        "payment_intent_id": payment_intent_id,
        "expected_charge_id": _text(parameters.get("expected_charge_id"), "expected_charge_id"),
        "amount_cents": _positive_int(parameters.get("amount_cents"), "amount_cents"),
        "expected_refundable_amount_cents": _positive_int(
            parameters.get("expected_refundable_amount_cents"),
            "expected_refundable_amount_cents",
        ),
        "currency": currency,
        "reason": reason,
    }


def _semantic_lock(context: Any) -> str:
    descriptor = getattr(context, "descriptor", None)
    parameters = _mapping(getattr(descriptor, "parameters", {}), "parameters")
    return stable_id(
        "stripe_refund_semantic_lock",
        {
            "connector_id": getattr(context, "connector_id", "stripe"),
            "action_type": getattr(context, "action_type", "issue_refund"),
            "payment_intent_id": _text(
                parameters.get("payment_intent_id"),
                "payment_intent_id",
            ),
            "expected_charge_id": _text(
                parameters.get("expected_charge_id"),
                "expected_charge_id",
            ),
            "amount_cents": _positive_int(parameters.get("amount_cents"), "amount_cents"),
        },
        n=32,
    )


@dataclass(frozen=True)
class RefundEvidenceRequestV1:
    tenant_id: str
    environment_id: str
    action_id: str
    connector_id: str
    action_type: str
    connection_id: str
    connection_binding_hash: str
    target: Mapping[str, Any]
    parameters: Mapping[str, Any]


@dataclass(frozen=True)
class RefundReconciliationRequestV1:
    tenant_id: str
    environment_id: str
    action_id: str
    action_state_version: int
    attempt_id: str
    connection_id: str
    connection_binding_hash: str
    payment_intent_id: str
    expected_charge_id: str
    amount_cents: int
    currency: str
    effect_id: str
    operation_id: str
    commit_token: str
    readback_plan_id: str
    stripe_observation: Mapping[str, Any]


@dataclass(frozen=True)
class RefundReconciliationObservationV1:
    assurance_mode: str
    stripe_status: str
    crm_status: str
    accounting_status: str
    source_hashes: Mapping[str, str]
    reason_codes: tuple[str, ...]
    schema_version: str = STRIPE_REFUND_RECONCILIATION_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != STRIPE_REFUND_RECONCILIATION_SCHEMA_VERSION:
            raise ValueError("stripe_refund_runtime.reconciliation_schema_invalid")
        assurance_mode = _text(self.assurance_mode, "assurance_mode")
        if assurance_mode not in {"controlled_reconciliation", "deployment_reconciliation"}:
            raise ValueError("stripe_refund_runtime.assurance_mode_invalid")
        object.__setattr__(self, "assurance_mode", assurance_mode)
        for name in ("stripe_status", "crm_status", "accounting_status"):
            status = _text(getattr(self, name), name)
            if status not in {"verified", "missing", "mismatch", "unknown"}:
                raise ValueError(f"stripe_refund_runtime.{name}_invalid")
            object.__setattr__(self, name, status)
        hashes = {str(key): _text(value, f"source_hashes.{key}") for key, value in dict(self.source_hashes).items()}
        required = {"stripe", "crm", "accounting"}
        if set(hashes) != required:
            raise ValueError("stripe_refund_runtime.reconciliation_sources_incomplete")
        object.__setattr__(self, "source_hashes", hashes)
        reasons = tuple(str(item or "").strip() for item in self.reason_codes if str(item or "").strip())
        if not reasons:
            reasons = ("all_sources_verified" if self.conjunctive else "reconciliation_incomplete",)
        object.__setattr__(self, "reason_codes", reasons)

    @property
    def conjunctive(self) -> bool:
        return (
            self.stripe_status == "verified"
            and self.crm_status == "verified"
            and self.accounting_status == "verified"
        )


def _coerce_reconciliation(value: Any) -> RefundReconciliationObservationV1:
    if isinstance(value, RefundReconciliationObservationV1):
        return value
    if isinstance(value, Mapping):
        return RefundReconciliationObservationV1(
            assurance_mode=str(value.get("assurance_mode") or ""),
            stripe_status=str(value.get("stripe_status") or value.get("stripe") or ""),
            crm_status=str(value.get("crm_status") or value.get("crm") or ""),
            accounting_status=str(value.get("accounting_status") or value.get("accounting") or ""),
            source_hashes=dict(value.get("source_hashes") or {}),
            reason_codes=tuple(value.get("reason_codes") or ()),
        )
    raise ValueError("stripe_refund_runtime.reconciliation_observation_required")


def _evidence_acquirer(
    flow_context: CanonicalActionFlowContext,
    *,
    environment_id: str,
    connection_binding: Any,
    service_graph: object,
) -> tuple[str, ...]:
    provider = _required_graph_value(
        service_graph,
        "stripe_refund_evidence_provider",
        "stripe_refund_runtime.evidence_provider_required",
    )
    request = RefundEvidenceRequestV1(
        tenant_id=flow_context.tenant_id,
        environment_id=environment_id,
        action_id=flow_context.action_id,
        connector_id=flow_context.connector_id,
        action_type=flow_context.action_type,
        connection_id=connection_binding.connection_id,
        connection_binding_hash=connection_binding.binding_hash,
        target=dict(flow_context.descriptor.target or {}),
        parameters=dict(flow_context.descriptor.parameters or {}),
    )
    acquire = getattr(provider, "acquire", None)
    values = acquire(request) if callable(acquire) else provider(request)
    return tuple(str(item or "").strip() for item in tuple(values or ()) if str(item or "").strip())


@dataclass
class _StripeRefundExecutor:
    context: ActionPackRuntimeFactoryContextV1
    account_identity: Mapping[str, str]
    service_graph: object
    now: Any
    dispatch_cache: dict[tuple[str, str], dict[str, Any]]
    governed_dispatch_executor: bool = True

    def __call__(self, execution_context: Any) -> dict[str, Any]:
        request = _mapping(execution_context.dispatch_request, "dispatch_request")
        lease = self.context.credential_broker.issue_lease(
            tenant_id=execution_context.tenant_id,
            connection_id=self.context.connection_binding.connection_id,
            connector_id=self.context.connection_binding.connector_id,
            connector_release_id=self.context.connection_binding.connector_release_id,
            deployment_id=f"environment:{self.context.environment_id}",
            worker_id=_WORKER_ID,
            action_id=execution_context.action_id,
            attempt_id=execution_context.attempt_id,
            required_secret_names=tuple(self.context.action_contract.secret_reference_fields),
            required_scopes=tuple(self.context.connection_binding.required_scopes),
            target_resource=self.account_identity["account_id"],
            ttl_seconds=_LEASE_SECONDS,
            now=self.now(),
        )
        credentials = lease.resolve_for_worker(
            worker_id=_WORKER_ID,
            action_id=execution_context.action_id,
            attempt_id=execution_context.attempt_id,
            now=self.now(),
        )
        currency = _text(request.get("currency"), "currency").casefold()
        adapter = _call_adapter_factory(
            self.service_graph,
            account_id=self.account_identity["account_id"],
            currency=currency,
        )
        enriched = {**request, "idempotency_key": _text(execution_context.idempotency_key, "idempotency_key")}
        self.dispatch_cache[
            (str(execution_context.action_id), str(execution_context.attempt_id))
        ] = dict(request)
        observation = adapter.issue_refund(enriched, credentials)
        return {
            "status": getattr(observation, "status", "response_observed"),
            "provider_handle": str(getattr(observation, "provider_handle", "") or ""),
            "provider_response_hash": str(getattr(observation, "response_hash", "") or ""),
        }


@dataclass
class _StripeRefundSourceReader:
    context: ActionPackRuntimeFactoryContextV1
    account_identity: Mapping[str, str]
    service_graph: object
    now: Any
    dispatch_cache: dict[tuple[str, str], dict[str, Any]]

    def __call__(self, request: Any) -> ReadbackDecision:
        dispatch = self._dispatch_for(request)
        lease = self.context.credential_broker.issue_lease(
            tenant_id=request.tenant_id,
            connection_id=self.context.connection_binding.connection_id,
            connector_id=self.context.connection_binding.connector_id,
            connector_release_id=self.context.connection_binding.connector_release_id,
            deployment_id=f"environment:{self.context.environment_id}",
            worker_id=_READER_WORKER_ID,
            action_id=request.action_id,
            attempt_id=request.attempt_id,
            required_secret_names=tuple(self.context.action_contract.secret_reference_fields),
            required_scopes=tuple(self.context.connection_binding.required_scopes),
            target_resource=self.account_identity["account_id"],
            ttl_seconds=_LEASE_SECONDS,
            now=self.now(),
        )
        credentials = lease.resolve_for_worker(
            worker_id=_READER_WORKER_ID,
            action_id=request.action_id,
            attempt_id=request.attempt_id,
            now=self.now(),
        )
        adapter = _call_adapter_factory(
            self.service_graph,
            account_id=self.account_identity["account_id"],
            currency=str(dispatch["currency"]),
        )
        stripe = adapter.read_refund_by_effect(
            payment_intent_id=str(dispatch["payment_intent_id"]),
            effect_token=str(request.commit_token),
            expected_charge_id=str(dispatch["expected_charge_id"]),
            expected_amount_cents=int(dispatch["amount_cents"]),
            expected_currency=str(dispatch["currency"]),
            credentials=credentials,
        )
        stripe_payload = {
            "status": getattr(stripe, "observed_state", ""),
            "payment_intent_id": str(getattr(stripe, "source_identity", {}).get("payment_intent_id") or ""),
            "amount_cents": int(str(getattr(stripe, "source_identity", {}).get("amount_cents") or "0")),
            "payload_hash": str(getattr(stripe, "payload_hash", "") or ""),
        }
        reconciliation = self._reconcile(request, dispatch, stripe_payload)
        state = {
            "stripe": reconciliation.stripe_status,
            "crm": reconciliation.crm_status,
            "accounting": reconciliation.accounting_status,
            "assurance_mode": reconciliation.assurance_mode,
            "source_hashes": dict(reconciliation.source_hashes),
            "stripe_observation_status": stripe_payload["status"],
            "stripe_observation_hash": stripe_payload["payload_hash"],
        }
        stripe_status = str(stripe_payload["status"] or "").strip().lower()
        stripe_hash = str(stripe_payload["payload_hash"] or "").strip()
        stripe_observation_verified = stripe_status in {
            "succeeded",
            "verified",
            "complete",
            "completed",
            "refunded",
        }
        stripe_hash_bound = reconciliation.source_hashes.get("stripe") == stripe_hash
        verified = (
            reconciliation.conjunctive
            and stripe_observation_verified
            and stripe_hash_bound
        )
        reason = reconciliation.reason_codes[0]
        if not verified:
            if not stripe_observation_verified:
                reason = "stripe_observation_not_verified"
            elif not stripe_hash_bound:
                reason = "stripe_observation_hash_mismatch"
        return ReadbackDecision(
            decision_id=stable_id(
                "stripe_refund_readback",
                {
                    "action_id": request.action_id,
                    "attempt_id": request.attempt_id,
                    "commit_token": request.commit_token,
                    "state": state,
                },
                n=18,
            ),
            plan_id=request.readback_plan_id,
            contract_id=f"stripe.issue_refund:{self.context.connection_binding.binding_hash}",
            source_system=request.source_system,
            observed=verified,
            commit_token_observed=verified,
            state=state,
            consistency_status="consistent" if verified else "unknown",
            verification_status="readback_verified" if verified else "unknown",
            reason=reason,
            needs_retry=not verified,
            needs_compensation=False,
            metadata=source_bound_readback_metadata(
                action_id=request.action_id,
                effect_id=request.effect_id,
                operation_id=request.operation_id,
                commit_token=request.commit_token,
                readback_plan_id=request.readback_plan_id,
                source_system=request.source_system,
                metadata={
                    "assurance_mode": reconciliation.assurance_mode,
                    "source_hashes": dict(reconciliation.source_hashes),
                },
            ),
        )

    def _dispatch_for(self, request: Any) -> dict[str, Any]:
        cached = self.dispatch_cache.get((str(request.action_id), str(request.attempt_id)))
        if cached is not None:
            return dict(cached)
        descriptor_store = _graph_value(self.service_graph, "descriptor_store")
        get_descriptor = getattr(descriptor_store, "get_descriptor", None)
        if callable(get_descriptor):
            descriptor = get_descriptor(request.tenant_id, request.action_id)
            if descriptor is not None:
                return _dispatch_request(
                    CanonicalActionFlowContext(
                        tenant_id=request.tenant_id,
                        action_id=request.action_id,
                        canonical_proposal_id="readback-recovery",
                        connector_id="stripe",
                        action_type="issue_refund",
                        connector_contract_hash=self.context.action_contract.contract_hash,
                        connector_release_id=self.context.action_contract.connector_release_id,
                        state=ActionState.READBACK_PENDING,
                        state_version=request.action_state_version,
                        effect_id=request.effect_id,
                        operation_id=request.operation_id,
                        idempotency_key=request.commit_token,
                        request_hash=request.request_hash,
                        readback_plan_id=request.readback_plan_id,
                        source_system=request.source_system,
                        descriptor=descriptor,
                        action_record=None,
                        proposal_envelope=None,
                        connector_contract=self.context.action_contract,
                    )
                )
        raise ValueError("stripe_refund_runtime.dispatch_request_unavailable")

    def _reconcile(
        self,
        request: Any,
        dispatch: Mapping[str, Any],
        stripe_payload: Mapping[str, Any],
    ) -> RefundReconciliationObservationV1:
        reader = _required_graph_value(
            self.service_graph,
            "stripe_refund_reconciliation_reader",
            "stripe_refund_runtime.reconciliation_reader_required",
        )
        reconciliation_request = RefundReconciliationRequestV1(
            tenant_id=request.tenant_id,
            environment_id=self.context.environment_id,
            action_id=request.action_id,
            action_state_version=int(request.action_state_version),
            attempt_id=request.attempt_id,
            connection_id=self.context.connection_binding.connection_id,
            connection_binding_hash=self.context.connection_binding.binding_hash,
            payment_intent_id=str(dispatch["payment_intent_id"]),
            expected_charge_id=str(dispatch["expected_charge_id"]),
            amount_cents=int(dispatch["amount_cents"]),
            currency=str(dispatch["currency"]),
            effect_id=request.effect_id,
            operation_id=request.operation_id,
            commit_token=str(request.commit_token),
            readback_plan_id=request.readback_plan_id,
            stripe_observation=dict(stripe_payload),
        )
        read = getattr(reader, "read", None)
        value = read(reconciliation_request) if callable(read) else reader(reconciliation_request)
        return _coerce_reconciliation(value)


@dataclass(frozen=True)
class StripeRefundRuntimeFactoryV1:
    key: ActionPackRuntimeFactoryKeyV1
    now: Any = _now_utc
    schema_version: str = STRIPE_REFUND_RUNTIME_SCHEMA_VERSION

    def build(
        self,
        context: ActionPackRuntimeFactoryContextV1,
    ) -> CanonicalActionRuntimeBinding:
        if context.bundle.connector_id != "stripe":
            raise ValueError("stripe_refund_runtime.connector_mismatch")
        if context.action_contract.action_type != "issue_refund":
            raise ValueError("stripe_refund_runtime.action_mismatch")
        if context.action_contract.connector_implementation_hash != self.key.implementation_build_hash:
            raise ValueError("stripe_refund_runtime.implementation_hash_mismatch")
        _required_graph_value(
            context.service_graph,
            "stripe_refund_evidence_provider",
            "stripe_refund_runtime.evidence_provider_required",
        )
        _required_graph_value(
            context.service_graph,
            "stripe_refund_reconciliation_reader",
            "stripe_refund_runtime.reconciliation_reader_required",
        )
        account = _account_identity(context.connection_binding)
        dispatch_cache: dict[tuple[str, str], dict[str, Any]] = {}
        executor = _StripeRefundExecutor(
            context=context,
            account_identity=account,
            service_graph=context.service_graph,
            now=self.now,
            dispatch_cache=dispatch_cache,
        )
        _register_executor(context.service_graph, executor)
        source_reader = _StripeRefundSourceReader(
            context=context,
            account_identity=account,
            service_graph=context.service_graph,
            now=self.now,
            dispatch_cache=dispatch_cache,
        )
        return CanonicalActionRuntimeBinding(
            tenant_id=context.tenant_id,
            connector_id="stripe",
            action_type="issue_refund",
            source_system=STRIPE_REFUND_SOURCE_SYSTEM,
            reader_release_id=context.qualification.profile.source_reader_release_id,
            evidence_acquirer=lambda flow_context: _evidence_acquirer(
                flow_context,
                environment_id=context.environment_id,
                connection_binding=context.connection_binding,
                service_graph=context.service_graph,
            ),
            executor=executor,
            source_reader=source_reader,
            dispatch_request_builder=_dispatch_request,
            operation_id="issue_refund",
            semantic_lock_factory=_semantic_lock,
        )


def stripe_refund_runtime_factory() -> StripeRefundRuntimeFactoryV1:
    return StripeRefundRuntimeFactoryV1(
        key=ActionPackRuntimeFactoryKeyV1(
            connector_id="stripe",
            action_type="issue_refund",
            implementation_build_hash=STRIPE_ISSUE_REFUND_IMPLEMENTATION_HASH,
        )
    )


__all__ = [
    "RefundEvidenceRequestV1",
    "RefundReconciliationObservationV1",
    "RefundReconciliationRequestV1",
    "STRIPE_ISSUE_REFUND_IMPLEMENTATION_HASH",
    "STRIPE_REFUND_RUNTIME_SCHEMA_VERSION",
    "STRIPE_REFUND_SOURCE_SYSTEM",
    "StripeRefundRuntimeFactoryV1",
    "stripe_refund_runtime_factory",
]
