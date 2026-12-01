"""The single durable product workflow for consequential Yuvin actions.

This module composes existing kernel-owned primitives.  It does not introduce a
second action store, transition service, approval authority, or connector
transport.  Its job is deliberately narrow: advance one canonical proposal
through trusted evidence, an approval request, guarded dispatch, and existing
source-readback/recovery workers.

Every connector must supply an exact runtime binding.  In particular, an
arbitrary callable is never enough to cause an effect: the executor object must
also be admitted to the app-scoped ``GovernedConnectorExecutorRegistry``.
"""
from __future__ import annotations

import asyncio
import json
import logging
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from typing import Any

from yuvin.kernel.action_command_contracts import TrustedActionPrincipal
from yuvin.kernel.action_command_work import ActionCommandWorkRequest
from yuvin.kernel.action_execution_attempts import ExecutionAttemptCommand
from yuvin.kernel.action_lifecycle import (
    ActionState,
    ArtifactKind,
    ArtifactRef,
    ComponentPrincipalContext,
    TERMINAL_ACTION_STATES,
    TransitionEvidence,
)
from yuvin.kernel.action_proposal_intake import (
    CanonicalProposalIntakeResult,
    CanonicalProposalIntakeService,
)
from yuvin.kernel.action_proposal_intake_contracts import canonical_json, sha256_payload
from yuvin.kernel.action_reservations import ConsequenceReservationCommand
from yuvin.kernel.action_transition_service import TransitionActionCommand
from yuvin.kernel.stable_identity import stable_id


LOGGER = logging.getLogger(__name__)
CANONICAL_ACTION_FLOW_OWNER = "canonical_action_flow"
CANONICAL_ACTION_FLOW_WORK_TYPE = "advance_canonical_action"
CANONICAL_ACTION_FLOW_SCHEMA_VERSION = "yuvin.canonical_action_flow.v1"

_RECOVERABLE_STATES = frozenset(
    {
        ActionState.PROPOSED,
        ActionState.EVIDENCE_VERIFIED,
        ActionState.AUTHORIZED,
        ActionState.RESERVED,
        ActionState.EXECUTING,
        ActionState.READBACK_PENDING,
        ActionState.SETTLEMENT_PENDING,
        ActionState.COMPENSATION_REQUIRED,
    }
)


def _text(value: Any, field_name: str) -> str:
    text = str(value or "").strip()
    if not text:
        raise ValueError(f"canonical_action_flow.{field_name}_required")
    return text


@dataclass(frozen=True)
class CanonicalActionFlowContext:
    """Kernel-derived context passed to connector-owned runtime hooks."""

    tenant_id: str
    action_id: str
    canonical_proposal_id: str
    connector_id: str
    action_type: str
    connector_contract_hash: str
    connector_release_id: str
    state: ActionState
    state_version: int
    effect_id: str
    operation_id: str
    idempotency_key: str
    request_hash: str
    readback_plan_id: str
    source_system: str
    descriptor: Any
    action_record: Any
    proposal_envelope: Any
    connector_contract: Any
    schema_version: str = CANONICAL_ACTION_FLOW_SCHEMA_VERSION


@dataclass(frozen=True)
class CanonicalActionRuntimeBinding:
    """One exact connector/action implementation admitted to the flow.

    ``evidence_acquirer`` receives no caller-provided evidence records.  It may
    return only handles that it acquired through the trusted source-evidence
    subsystem.  ``source_reader`` must independently return a source-bound
    readback decision.  ``executor`` is checked against the app-owned registry
    immediately before reservation/dispatch.
    """

    tenant_id: str
    connector_id: str
    action_type: str
    source_system: str
    reader_release_id: str
    evidence_acquirer: Callable[[CanonicalActionFlowContext], tuple[str, ...] | list[str]]
    executor: Any
    source_reader: Callable[[Any], Any]
    dispatch_request_builder: Callable[[CanonicalActionFlowContext], Mapping[str, Any]] | None = None
    operation_id: str = ""
    semantic_lock_factory: Callable[[CanonicalActionFlowContext], str] | None = None
    schema_version: str = CANONICAL_ACTION_FLOW_SCHEMA_VERSION

    def __post_init__(self) -> None:
        for field_name in (
            "tenant_id",
            "connector_id",
            "action_type",
            "source_system",
            "reader_release_id",
        ):
            object.__setattr__(self, field_name, _text(getattr(self, field_name), field_name))
        operation_id = str(self.operation_id or "").strip() or self.action_type
        object.__setattr__(self, "operation_id", operation_id)
        if not callable(self.evidence_acquirer):
            raise TypeError("canonical_action_flow.evidence_acquirer_callable_required")
        if not callable(self.executor):
            raise TypeError("canonical_action_flow.executor_callable_required")
        if not callable(self.source_reader):
            raise TypeError("canonical_action_flow.source_reader_callable_required")
        if self.dispatch_request_builder is not None and not callable(self.dispatch_request_builder):
            raise TypeError("canonical_action_flow.dispatch_request_builder_callable_required")
        if self.semantic_lock_factory is not None and not callable(self.semantic_lock_factory):
            raise TypeError("canonical_action_flow.semantic_lock_factory_callable_required")

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.tenant_id, self.connector_id, self.action_type)


class CanonicalActionRuntimeRegistry:
    """Exact runtime binding registry; no wildcard connector fallbacks exist."""

    def __init__(self) -> None:
        self._bindings: dict[tuple[str, str, str], CanonicalActionRuntimeBinding] = {}
        self._lock = threading.RLock()

    def register(self, binding: CanonicalActionRuntimeBinding) -> CanonicalActionRuntimeBinding:
        if not isinstance(binding, CanonicalActionRuntimeBinding):
            raise TypeError("canonical_action_flow.runtime_binding_required")
        with self._lock:
            existing = self._bindings.get(binding.key)
            if existing is not None and existing is not binding:
                raise ValueError(
                    "canonical_action_flow.runtime_binding_identity_drift:"
                    f"{binding.tenant_id}:{binding.connector_id}:{binding.action_type}"
                )
            self._bindings[binding.key] = binding
        return binding

    def reconcile_scope(
        self,
        *,
        tenant_id: str,
        bindings: tuple[CanonicalActionRuntimeBinding, ...],
    ) -> None:
        """Atomically replace derived runtime bindings for one tenant scope."""

        tenant = _text(tenant_id, "tenant_id")
        next_bindings: dict[tuple[str, str, str], CanonicalActionRuntimeBinding] = {}
        for binding in tuple(bindings):
            if not isinstance(binding, CanonicalActionRuntimeBinding):
                raise TypeError("canonical_action_flow.runtime_binding_required")
            if binding.tenant_id != tenant:
                raise ValueError("canonical_action_flow.runtime_binding_tenant_mismatch")
            existing = next_bindings.get(binding.key)
            if existing is not None and existing is not binding:
                raise ValueError(
                    "canonical_action_flow.runtime_binding_identity_drift:"
                    f"{binding.tenant_id}:{binding.connector_id}:{binding.action_type}"
                )
            next_bindings[binding.key] = binding
        with self._lock:
            retained = {
                key: binding
                for key, binding in self._bindings.items()
                if key[0] != tenant
            }
            retained.update(next_bindings)
            self._bindings = retained

    def resolve(
        self,
        *,
        tenant_id: str,
        connector_id: str,
        action_type: str,
    ) -> CanonicalActionRuntimeBinding | None:
        with self._lock:
            return self._bindings.get(
                (
                    str(tenant_id or "").strip(),
                    str(connector_id or "").strip(),
                    str(action_type or "").strip(),
                )
            )

    def bindings(self) -> tuple[CanonicalActionRuntimeBinding, ...]:
        """Return safe binding identities for readiness and operator reports."""

        with self._lock:
            return tuple(self._bindings[key] for key in sorted(self._bindings))

    @property
    def registration_count(self) -> int:
        with self._lock:
            return len(self._bindings)


@dataclass(frozen=True)
class CanonicalActionFlowResult:
    tenant_id: str
    action_id: str
    prior_state: str
    current_state: str
    state_version: int
    status: str
    blocked_reason: str = ""
    work_id: str = ""
    receipt_ids: tuple[str, ...] = ()
    schema_version: str = CANONICAL_ACTION_FLOW_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "tenant_id": self.tenant_id,
            "action_id": self.action_id,
            "prior_state": self.prior_state,
            "current_state": self.current_state,
            "state_version": self.state_version,
            "status": self.status,
            "blocked_reason": self.blocked_reason,
            "work_id": self.work_id,
            "receipt_ids": list(self.receipt_ids),
            "executed": False,
        }


class CanonicalActionFlowService:
    """Advance canonical actions without becoming a second state authority."""

    def __init__(
        self,
        *,
        proposal_intake_service: CanonicalProposalIntakeService,
        transition_service: Any,
        action_store: Any,
        artifact_registry: Any,
        descriptor_store: Any,
        contract_registry: Any,
        reservation_service: Any,
        execution_service: Any,
        source_readers: Any,
        closure_worker_runtime: Any,
        work_queue: Any,
        runtime_registry: CanonicalActionRuntimeRegistry,
        executor_registry: Any,
        action_authority_store: Any | None = None,
        intelligence_bridge: Any | None = None,
        worker_id: str = "kernel:canonical_action_flow",
    ) -> None:
        self._proposal_intake_service = proposal_intake_service
        self._transition_service = transition_service
        self._action_store = action_store
        self._artifact_registry = artifact_registry
        self._descriptor_store = descriptor_store
        self._contract_registry = contract_registry
        self._reservation_service = reservation_service
        self._execution_service = execution_service
        self._source_readers = source_readers
        self._closure_worker_runtime = closure_worker_runtime
        self._work_queue = work_queue
        self._runtime_registry = runtime_registry
        self._executor_registry = executor_registry
        self._action_authority_store = action_authority_store
        if intelligence_bridge is not None and not callable(getattr(intelligence_bridge, "advance", None)):
            raise TypeError("canonical_action_flow.intelligence_bridge_required")
        self._intelligence_bridge = intelligence_bridge
        self._worker_id = _text(worker_id, "worker_id")
        self._process_incarnation_id = stable_id(
            "canonical_action_flow_process",
            {"worker_id": self._worker_id, "service_id": id(self)},
            n=24,
        )
        self._background_task: asyncio.Task[None] | None = None
        self._background_stopping = False

    @property
    def transition_service(self) -> Any:
        return self._transition_service

    @property
    def artifact_registry(self) -> Any:
        return self._artifact_registry

    @property
    def runtime_registry(self) -> CanonicalActionRuntimeRegistry:
        return self._runtime_registry

    def submit(
        self,
        candidate: Any,
        *,
        principal: TrustedActionPrincipal,
        scope_id: str = "workspace-1",
    ) -> CanonicalProposalIntakeResult:
        """Use the canonical proposal writer, then durably start its workflow."""

        accepted = self.accept_proposal(
            candidate,
            principal=principal,
            scope_id=scope_id,
        )
        # Intake only advances trusted evidence and creates an approval request.
        # It cannot cross the authority boundary because a new action is not yet
        # AUTHORIZED.
        self.run_until_idle(max_cycles=16)
        current = self._get_action(principal.tenant_id, accepted.canonical_action_id)
        evidence_status = (
            "admitted"
            if current.state
            in {
                ActionState.EVIDENCE_VERIFIED,
                ActionState.PENDING_APPROVAL,
                ActionState.AUTHORIZED,
                ActionState.RESERVED,
                ActionState.EXECUTING,
                ActionState.READBACK_PENDING,
                ActionState.SETTLEMENT_PENDING,
                ActionState.VERIFIED,
            }
            else accepted.evidence_status
        )
        return replace(
            accepted,
            canonical_state=current.state.value,
            state_version=current.state_version,
            evidence_status=evidence_status,
            proof_hold_status="" if evidence_status == "admitted" else accepted.proof_hold_status,
        )

    def accept_proposal(
        self,
        candidate: Any,
        *,
        principal: TrustedActionPrincipal,
        scope_id: str = "workspace-1",
    ) -> CanonicalProposalIntakeResult:
        """Create and durably queue a proposal without running a connector.

        MCP uses this narrower entry point so an MCP tool call remains a strict
        proposal boundary even if it is replayed after a separate operator has
        approved the action.  The same durable flow worker later owns all
        non-proposal progression.
        """

        accepted = self._proposal_intake_service.submit(
            candidate,
            principal=principal,
            scope_id=scope_id,
            evidence_records=(),
        )
        self.enqueue_action(
            tenant_id=principal.tenant_id,
            action_id=accepted.canonical_action_id,
        )
        return accepted

    def after_action_command(self, result: Any) -> ActionCommandWorkRequest | None:
        """Durably wake the flow after a canonical operator command.

        This hook is deliberately enqueue-only.  Approval callers never invoke
        a connector inline; the leased worker owns later reservation/dispatch.
        """

        record = getattr(getattr(result, "view", None), "record", None)
        if record is None or record.state not in _RECOVERABLE_STATES:
            return None
        try:
            return self.enqueue_action(
                tenant_id=record.identity.tenant_id,
                action_id=record.identity.action_id,
            )
        except Exception:
            # A completed command must stay completed even if its follow-up
            # queue write is temporarily unavailable.  Startup recovery scans
            # the durable proposal bindings before the worker accepts work.
            LOGGER.exception("failed to enqueue canonical action follow-up")
            return None

    def enqueue_action(self, *, tenant_id: str, action_id: str) -> ActionCommandWorkRequest | None:
        record = self._get_action(tenant_id, action_id)
        if record.state not in _RECOVERABLE_STATES:
            return None
        command_id = stable_id(
            "canonical_action_flow_work",
            {
                "tenant_id": record.identity.tenant_id,
                "action_id": record.identity.action_id,
                "state": record.state.value,
                "state_version": record.state_version,
            },
            n=24,
        )
        return self._work_queue.enqueue(
            ActionCommandWorkRequest(
                tenant_id=record.identity.tenant_id,
                action_id=record.identity.action_id,
                command_id=command_id,
                work_type=CANONICAL_ACTION_FLOW_WORK_TYPE,
                owner_service=CANONICAL_ACTION_FLOW_OWNER,
                state_version=record.state_version,
                actor_principal_id="kernel:canonical_action_flow",
                payload={
                    "source_state": record.state.value,
                    "expected_state_version": record.state_version,
                    "schema_version": CANONICAL_ACTION_FLOW_SCHEMA_VERSION,
                },
            )
        )

    def recover_open_actions(self, *, limit: int = 1000) -> tuple[ActionCommandWorkRequest, ...]:
        """Re-enqueue product actions after a process failure or deployment."""

        recovered: list[ActionCommandWorkRequest] = []
        for binding in self._proposal_intake_service.list_action_bindings(limit=limit):
            tenant_id = str(binding["tenant_id"])
            action_id = str(binding["canonical_action_id"])
            try:
                work = self.enqueue_action(
                    tenant_id=tenant_id,
                    action_id=action_id,
                )
            except Exception:
                LOGGER.exception("failed to recover canonical action work")
                continue
            try:
                self.prime_runtime_source_reader(
                    tenant_id=tenant_id,
                    action_id=action_id,
                )
            except Exception:
                LOGGER.exception("failed to recover canonical action source reader")
            if work is not None:
                recovered.append(work)
        return tuple(recovered)

    def prime_runtime_source_reader(self, *, tenant_id: str, action_id: str) -> bool:
        """Register a volatile source reader for an already-open action.

        Runtime bindings are durable projections, but source-reader callables are
        process-local.  Restart recovery must therefore re-register the exact
        plan-scoped reader before old readback/settlement work can run.
        """

        record = self._get_action(tenant_id, action_id)
        if record.state not in {
            ActionState.READBACK_PENDING,
            ActionState.SETTLEMENT_PENDING,
            ActionState.COMPENSATION_REQUIRED,
        }:
            return False
        envelope = self._proposal_intake_service.query_for_action(
            record.identity.action_id,
            tenant_id=record.identity.tenant_id,
        )
        contract = self._contract_registry.resolve(
            envelope.connector_id,
            envelope.action_type,
        )
        if (
            contract.contract_hash != envelope.connector_contract_hash
            or contract.connector_spec_hash != envelope.connector_spec_hash
        ):
            return False
        binding = self._runtime_registry.resolve(
            tenant_id=record.identity.tenant_id,
            connector_id=envelope.connector_id,
            action_type=envelope.action_type,
        )
        if binding is None:
            return False
        descriptor = self._require_descriptor(record)
        context = self._context_for(
            record=record,
            envelope=envelope,
            contract=contract,
            binding=binding,
            descriptor=descriptor,
        )
        if context.operation_id != binding.operation_id:
            return False
        self._register_source_reader(binding=binding, context=context)
        return True

    def run_once(self) -> CanonicalActionFlowResult | None:
        claimed = self._work_queue.claim_next_due(
            owner_service=CANONICAL_ACTION_FLOW_OWNER,
            worker_id=self._worker_id,
            process_incarnation_id=self._process_incarnation_id,
        )
        if claimed is None:
            return None
        record = self._get_action(claimed.tenant_id, claimed.action_id)
        expected_state = ActionState(str(claimed.payload.get("source_state") or ""))
        if record.state != expected_state or record.state_version != claimed.state_version:
            self._complete_work(
                claimed,
                {
                    "owner_invoked": False,
                    "stale_work_discarded": True,
                    "expected_state": expected_state.value,
                    "expected_state_version": claimed.state_version,
                    "observed_state": record.state.value,
                    "observed_state_version": record.state_version,
                    "success_state_claimed": False,
                },
            )
            if record.state in _RECOVERABLE_STATES:
                self.enqueue_action(
                    tenant_id=record.identity.tenant_id,
                    action_id=record.identity.action_id,
                )
            return CanonicalActionFlowResult(
                tenant_id=claimed.tenant_id,
                action_id=claimed.action_id,
                prior_state=expected_state.value,
                current_state=record.state.value,
                state_version=record.state_version,
                status="stale_work_discarded",
                work_id=claimed.work_id,
            )
        try:
            result = self._advance(record)
        except Exception as exc:
            self._fail_work(
                claimed,
                {
                    "owner_invoked": True,
                    "error_type": type(exc).__name__,
                    "error_code": _safe_error_code(exc),
                    "success_state_claimed": False,
                },
            )
            return CanonicalActionFlowResult(
                tenant_id=claimed.tenant_id,
                action_id=claimed.action_id,
                prior_state=record.state.value,
                current_state=record.state.value,
                state_version=record.state_version,
                status="failed_closed",
                blocked_reason=_safe_error_code(exc),
                work_id=claimed.work_id,
            )
        self._complete_work(
            claimed,
            {
                "owner_invoked": True,
                "flow_result": result.to_dict(),
                "success_state_claimed": result.current_state == ActionState.VERIFIED.value,
            },
            receipt_id=result.receipt_ids[0] if result.receipt_ids else "",
        )
        current = self._get_action(claimed.tenant_id, claimed.action_id)
        if (
            current.state != record.state
            or current.state_version != record.state_version
        ) and current.state in _RECOVERABLE_STATES:
            self.enqueue_action(
                tenant_id=current.identity.tenant_id,
                action_id=current.identity.action_id,
            )
        return replace(result, work_id=claimed.work_id)

    def run_closure_once(self) -> bool:
        """Run at most one existing closure-kernel work item."""

        for owner_service in (
            "readback_kernel",
            "settlement_kernel",
            "compensation_kernel",
        ):
            try:
                completed = self._closure_worker_runtime.run_once(
                    owner_service=owner_service,
                    worker_id=self._worker_id,
                    process_incarnation_id=self._process_incarnation_id,
                )
            except ValueError as exc:
                # Small component tests may intentionally wire only the
                # readback kernel.  A production container provides all three
                # owners, and unrelated closure errors still propagate.
                if str(exc) != "unknown closure owner service":
                    raise
                continue
            if completed is not None:
                return True
        return False

    def run_until_idle(self, *, max_cycles: int = 64) -> tuple[CanonicalActionFlowResult, ...]:
        """Drain bounded local work; production normally uses ``start_background``."""

        results: list[CanonicalActionFlowResult] = []
        for _ in range(max(1, int(max_cycles))):
            result = self.run_once()
            closure_ran = self.run_closure_once()
            if result is not None:
                results.append(result)
            if result is None and not closure_ran:
                break
        return tuple(results)

    async def start_background(self, *, poll_interval_seconds: float = 0.25) -> None:
        """Start the app-lifespan worker that owns queued progression."""

        if self._background_task is not None and not self._background_task.done():
            return
        self._background_stopping = False
        self.recover_open_actions()
        self._background_task = asyncio.create_task(
            self._background_loop(max(0.05, float(poll_interval_seconds))),
            name="yuvin-canonical-action-flow",
        )

    async def stop_background(self) -> None:
        self._background_stopping = True
        task = self._background_task
        self._background_task = None
        if task is None:
            return
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass

    async def _background_loop(self, poll_interval_seconds: float) -> None:
        recovery_ticks = 0
        while not self._background_stopping:
            try:
                await asyncio.to_thread(self.run_until_idle, max_cycles=64)
            except Exception:
                LOGGER.exception("canonical action flow worker iteration failed")
            recovery_ticks += 1
            if recovery_ticks >= 240:
                # Roughly once a minute at the default cadence.  This makes the
                # post-commit/pre-enqueue crash window recoverable without
                # making a second state authority or a polling action writer.
                recovery_ticks = 0
                try:
                    await asyncio.to_thread(self.recover_open_actions)
                except Exception:
                    LOGGER.exception("canonical action flow recovery scan failed")
            await asyncio.sleep(poll_interval_seconds)

    def _advance(self, record: Any) -> CanonicalActionFlowResult:
        prior_state = record.state
        envelope = self._proposal_intake_service.query_for_action(
            record.identity.action_id,
            tenant_id=record.identity.tenant_id,
        )
        contract = self._contract_registry.resolve(
            envelope.connector_id,
            envelope.action_type,
        )
        if (
            contract.contract_hash != envelope.connector_contract_hash
            or contract.connector_spec_hash != envelope.connector_spec_hash
        ):
            return self._blocked(record, "connector_contract_snapshot_drift")
        if bool(contract.effect_bearing) and not bool(contract.readback_required):
            return self._blocked(record, "source_readback_required")
        if record.state is ActionState.EVIDENCE_VERIFIED:
            transitioned = self._request_approval(
                record=record,
                envelope=envelope,
                contract=contract,
            )
            return self._advanced(
                record,
                transitioned,
                receipt_ids=(transitioned.last_transition_id,),
            )
        if record.state is ActionState.PENDING_APPROVAL:
            return self._blocked(record, "approval_required")
        binding = self._runtime_registry.resolve(
            tenant_id=record.identity.tenant_id,
            connector_id=envelope.connector_id,
            action_type=envelope.action_type,
        )
        if binding is None:
            return self._blocked(record, "runtime_binding_unavailable")
        descriptor = self._require_descriptor(record)
        context = self._context_for(
            record=record,
            envelope=envelope,
            contract=contract,
            binding=binding,
            descriptor=descriptor,
        )
        if context.operation_id != binding.operation_id:
            return self._blocked(record, "operation_id_mismatch")

        if record.state is ActionState.PROPOSED:
            bridge_handles: tuple[str, ...] = ()
            if self._intelligence_bridge is not None:
                bridge_result = self._intelligence_bridge.advance(
                    flow_context=context,
                    action_record=record,
                    envelope=envelope,
                    contract_snapshot=contract,
                )
                rejection_ref = getattr(bridge_result, "rejection_artifact_ref", None)
                if rejection_ref is not None:
                    rejection_payload = getattr(bridge_result, "rejection_payload", None)
                    if not isinstance(rejection_payload, Mapping):
                        return self._blocked(record, "source_contradiction_payload_invalid")
                    self._register_artifact(rejection_ref, payload=rejection_payload)
                    rejected = self._transition_service.transition(
                        TransitionActionCommand(
                            tenant_id=record.identity.tenant_id,
                            action_id=record.identity.action_id,
                            expected_state=ActionState.PROPOSED,
                            expected_state_version=record.state_version,
                            to_state=ActionState.REJECTED,
                            command_id=stable_id(
                                "proof_memory_source_contradiction",
                                {"action_id": record.identity.action_id, "artifact_id": rejection_ref.artifact_id},
                                n=24,
                            ),
                            reason_code="proposal_quarantined",
                            evidence=TransitionEvidence(refs=(rejection_ref,)),
                        ),
                        principal=ComponentPrincipalContext(
                            tenant_id=record.identity.tenant_id,
                            principal_id="kernel:proof_carrying_memory_bridge",
                            component_class="proposal_firewall",
                            allowed_transition_roles=("proposal_firewall",),
                        ),
                    )
                    return self._advanced(
                        record,
                        rejected.record,
                        receipt_ids=(rejected.receipt_id,),
                    )
                if str(getattr(bridge_result, "blocked_reason", "")).strip():
                    return self._blocked(record, str(bridge_result.blocked_reason))
                bridge_handles = _evidence_handles(
                    getattr(bridge_result, "evidence_handles", ())
                )
            handles = tuple(
                dict.fromkeys(
                    (*bridge_handles, *_evidence_handles(binding.evidence_acquirer(context)))
                )
            )
            if not handles:
                return self._blocked(record, "trusted_evidence_unavailable")
            admitted = self._proposal_intake_service.admit_evidence(
                record.identity.action_id,
                principal=self._kernel_principal(record.identity.tenant_id),
                evidence_handles=handles,
            )
            current = self._get_action(record.identity.tenant_id, record.identity.action_id)
            if current.state is not ActionState.EVIDENCE_VERIFIED:
                return self._blocked(current, f"evidence_{admitted.evidence_status}")
            return self._advanced(record, current)

        if record.state in {ActionState.AUTHORIZED, ActionState.RESERVED, ActionState.EXECUTING}:
            return self._dispatch_or_recover(
                record=record,
                context=context,
                binding=binding,
            )

        if record.state in {
            ActionState.READBACK_PENDING,
            ActionState.SETTLEMENT_PENDING,
            ActionState.COMPENSATION_REQUIRED,
        }:
            self._register_source_reader(binding=binding, context=context)
            scheduled = self._closure_worker_runtime.schedule_action(
                tenant_id=record.identity.tenant_id,
                action_id=record.identity.action_id,
            )
            return CanonicalActionFlowResult(
                tenant_id=record.identity.tenant_id,
                action_id=record.identity.action_id,
                prior_state=prior_state.value,
                current_state=record.state.value,
                state_version=record.state_version,
                status="closure_scheduled" if scheduled is not None else "closure_already_scheduled",
                receipt_ids=(scheduled.work_id,) if scheduled is not None else (),
            )

        if record.state in TERMINAL_ACTION_STATES:
            return self._blocked(record, "terminal_action")
        return self._blocked(record, "state_not_flow_managed")

    def _dispatch_or_recover(
        self,
        *,
        record: Any,
        context: CanonicalActionFlowContext,
        binding: CanonicalActionRuntimeBinding,
    ) -> CanonicalActionFlowResult:
        if not bool(self._executor_registry.is_registered(binding.executor)):
            return self._blocked(record, "governed_executor_not_registered")
        self._register_source_reader(binding=binding, context=context)
        dispatch_request = self._dispatch_request(binding=binding, context=context)
        command = ExecutionAttemptCommand(
            tenant_id=context.tenant_id,
            action_id=context.action_id,
            expected_state_version=record.state_version,
            attempt_id=stable_id(
                "canonical_action_flow_attempt",
                {
                    "tenant_id": context.tenant_id,
                    "action_id": context.action_id,
                    "effect_id": context.effect_id,
                    "operation_id": context.operation_id,
                },
                n=24,
            ),
            connector_id=context.connector_id,
            operation_id=context.operation_id,
            effect_id=context.effect_id,
            idempotency_key=context.idempotency_key,
            request_hash=context.request_hash,
            readback_plan_id=context.readback_plan_id,
            source_system=context.source_system,
            dispatch_request=dispatch_request,
        )
        current = record
        receipt_ids: list[str] = []
        if current.state is ActionState.AUTHORIZED:
            semantic_lock_id = self._semantic_lock_id(binding=binding, context=context)
            reserved = self._reservation_service.reserve_after_authorization(
                ConsequenceReservationCommand(
                    tenant_id=context.tenant_id,
                    action_id=context.action_id,
                    expected_state_version=current.state_version,
                    command_id=stable_id(
                        "canonical_action_flow_reservation",
                        {
                            "tenant_id": context.tenant_id,
                            "action_id": context.action_id,
                            "effect_id": context.effect_id,
                        },
                        n=24,
                    ),
                    effect_id=context.effect_id,
                    semantic_lock_id=semantic_lock_id,
                    source_system="canonical_action_flow",
                )
            )
            current = reserved.record
            receipt_ids.append(str(reserved.receipt_id))
            if bool(reserved.duplicate_blocked):
                return self._advanced(record, current, receipt_ids=tuple(receipt_ids))
        if current.state is ActionState.RESERVED:
            executed = self._execution_service.execute_reserved(
                replace(command, expected_state_version=current.state_version),
                executor=binding.executor,
            )
            current = executed.record
            receipt_ids.append(str(executed.receipt_id))
        elif current.state is ActionState.EXECUTING:
            recovered = self._execution_service.recover_executing_to_readback(
                replace(command, expected_state_version=current.state_version),
                expected_state_version=current.state_version,
                observation={"outcome": "effect_possible_unknown"},
                reason_code="effect_possible_unknown",
            )
            current = recovered.record
            receipt_ids.append(str(recovered.receipt_id))
        if current.state in {
            ActionState.READBACK_PENDING,
            ActionState.SETTLEMENT_PENDING,
            ActionState.COMPENSATION_REQUIRED,
        }:
            scheduled = self._closure_worker_runtime.schedule_action(
                tenant_id=current.identity.tenant_id,
                action_id=current.identity.action_id,
            )
            if scheduled is not None:
                receipt_ids.append(scheduled.work_id)
        return self._advanced(record, current, receipt_ids=tuple(item for item in receipt_ids if item))

    def _request_approval(self, *, record: Any, envelope: Any, contract: Any) -> Any:
        evidence_ref = self._admitted_evidence_ref(record)
        payload = {
            "schema_version": CANONICAL_ACTION_FLOW_SCHEMA_VERSION,
            "tenant_id": record.identity.tenant_id,
            "action_id": record.identity.action_id,
            "canonical_proposal_id": envelope.canonical_proposal_id,
            "connector_id": contract.connector_id,
            "connector_contract_hash": contract.contract_hash,
            "intent_fingerprint": record.identity.intent_fingerprint,
            "evidence_artifact_id": evidence_ref.artifact_id,
            "state_version": record.state_version,
        }
        approval_ref = ArtifactRef(
            tenant_id=record.identity.tenant_id,
            kind=ArtifactKind.APPROVAL_REQUEST,
            artifact_id=stable_id("canonical_action_flow_approval_request", payload, n=24),
            subject_action_id=record.identity.action_id,
            source_system="canonical_action_flow",
            content_sha256=sha256_payload(payload),
        )
        self._register_artifact(approval_ref, payload=payload)
        result = self._transition_service.transition(
            TransitionActionCommand(
                tenant_id=record.identity.tenant_id,
                action_id=record.identity.action_id,
                expected_state=ActionState.EVIDENCE_VERIFIED,
                expected_state_version=record.state_version,
                to_state=ActionState.PENDING_APPROVAL,
                command_id=stable_id(
                    "canonical_action_flow_approval_transition",
                    {
                        "action_id": record.identity.action_id,
                        "state_version": record.state_version,
                        "approval_artifact_id": approval_ref.artifact_id,
                    },
                    n=24,
                ),
                reason_code="approval_required",
                evidence=TransitionEvidence(refs=(evidence_ref, approval_ref)),
            ),
            principal=ComponentPrincipalContext(
                tenant_id=record.identity.tenant_id,
                principal_id="kernel:canonical_action_flow",
                component_class="canonical_action_flow",
                allowed_transition_roles=("action_kernel",),
            ),
        )
        return result.record

    def _admitted_evidence_ref(self, record: Any) -> ArtifactRef:
        for transition in reversed(
            self._transition_service.transitions(
                record.identity.tenant_id,
                record.identity.action_id,
            )
        ):
            if transition.to_state is not ActionState.EVIDENCE_VERIFIED:
                continue
            for ref in transition.evidence_refs:
                if ref.kind is ArtifactKind.EVIDENCE_DECISION:
                    return ref
        raise ValueError("canonical_action_flow.admitted_evidence_missing")

    def _context_for(
        self,
        *,
        record: Any,
        envelope: Any,
        contract: Any,
        binding: CanonicalActionRuntimeBinding,
        descriptor: Any,
    ) -> CanonicalActionFlowContext:
        snapshot = None
        getter = getattr(self._action_authority_store, "governance_snapshot", None)
        if callable(getter):
            snapshot = getter(record.identity.tenant_id, record.identity.action_id)
        snapshot_effect_id = str(getattr(snapshot, "effect_id", "") or "").strip()
        snapshot_operation_id = str(getattr(snapshot, "operation_id", "") or "").strip()
        effect_id = snapshot_effect_id or record.identity.intent_fingerprint
        operation_id = snapshot_operation_id or binding.operation_id
        context = CanonicalActionFlowContext(
            tenant_id=record.identity.tenant_id,
            action_id=record.identity.action_id,
            canonical_proposal_id=envelope.canonical_proposal_id,
            connector_id=contract.connector_id,
            action_type=contract.action_type,
            connector_contract_hash=contract.contract_hash,
            connector_release_id=contract.connector_release_id,
            state=record.state,
            state_version=record.state_version,
            effect_id=effect_id,
            operation_id=operation_id,
            idempotency_key=stable_id(
                "canonical_action_flow_idempotency",
                {
                    "tenant_id": record.identity.tenant_id,
                    "action_id": record.identity.action_id,
                    "effect_id": effect_id,
                    "proposal_hash": envelope.envelope_hash,
                },
                n=32,
            ),
            request_hash="",
            readback_plan_id=stable_id(
                "canonical_action_flow_readback_plan",
                {
                    "tenant_id": record.identity.tenant_id,
                    "action_id": record.identity.action_id,
                    "effect_id": effect_id,
                    "connector_id": contract.connector_id,
                    "source_system": binding.source_system,
                },
                n=24,
            ),
            source_system=binding.source_system,
            descriptor=descriptor,
            action_record=record,
            proposal_envelope=envelope,
            connector_contract=contract,
        )
        if binding.dispatch_request_builder is None:
            return replace(
                context,
                request_hash=sha256_payload(
                    {
                        "target_hash": record.identity.target_hash,
                        "parameters_hash": record.identity.parameters_hash,
                        "connector_contract_hash": contract.contract_hash,
                    }
                ),
            )
        return replace(
            context,
            request_hash=sha256_payload(
                _dispatch_request(binding.dispatch_request_builder(context))
            ),
        )

    def _register_source_reader(
        self,
        *,
        binding: CanonicalActionRuntimeBinding,
        context: CanonicalActionFlowContext,
    ) -> None:
        self._source_readers.register(
            connector_id=context.connector_id,
            source_system=context.source_system,
            readback_plan_id=context.readback_plan_id,
            release_id=binding.reader_release_id,
            reader=binding.source_reader,
        )

    def _semantic_lock_id(
        self,
        *,
        binding: CanonicalActionRuntimeBinding,
        context: CanonicalActionFlowContext,
    ) -> str:
        if binding.semantic_lock_factory is not None:
            return _text(binding.semantic_lock_factory(context), "semantic_lock_id")
        target = getattr(context.descriptor, "target", None)
        if not isinstance(target, Mapping):
            target = {}
        return stable_id(
            "canonical_action_flow_semantic_lock",
            {
                "connector_id": context.connector_id,
                "action_type": context.action_type,
                "source_system": context.source_system,
                # A default lock must protect the external resource, not just
                # the effect token.  Bindings with richer provider semantics
                # can replace this conservative target-level lock explicitly.
                "target": dict(target),
            },
            n=32,
        )

    def _dispatch_request(
        self,
        *,
        binding: CanonicalActionRuntimeBinding,
        context: CanonicalActionFlowContext,
    ) -> Mapping[str, Any] | None:
        builder = binding.dispatch_request_builder
        if builder is None:
            return None
        request = _dispatch_request(builder(context))
        if sha256_payload(request) != context.request_hash:
            raise ValueError("canonical_action_flow.dispatch_request_nondeterministic")
        return request

    def _require_descriptor(self, record: Any) -> Any:
        require = getattr(self._descriptor_store, "require_descriptor", None)
        if not callable(require):
            raise ValueError("canonical_action_flow.descriptor_store_unavailable")
        return require(record.identity)

    def _register_artifact(self, ref: ArtifactRef, *, payload: Mapping[str, Any]) -> None:
        register = getattr(self._artifact_registry, "register_artifact", None)
        if callable(register):
            register(ref, payload=dict(payload))
            return
        add = getattr(self._artifact_registry, "add", None)
        if not callable(add):
            raise ValueError("canonical_action_flow.artifact_registry_unavailable")
        add(ref)

    def _kernel_principal(self, tenant_id: str) -> TrustedActionPrincipal:
        return TrustedActionPrincipal(
            tenant_id=tenant_id,
            principal_id="kernel:canonical_action_flow",
            roles=("action_kernel",),
            trust_source="yuvin_canonical_action_flow",
        )

    def _get_action(self, tenant_id: str, action_id: str) -> Any:
        getter = getattr(self._action_store, "get_action_v2", None)
        if not callable(getter):
            raise ValueError("canonical_action_flow.action_store_unavailable")
        record = getter(str(tenant_id or "").strip(), str(action_id or "").strip())
        if record is None:
            raise ValueError("canonical_action_flow.action_not_found")
        return record

    def _advanced(
        self,
        prior: Any,
        current: Any,
        *,
        receipt_ids: tuple[str, ...] = (),
    ) -> CanonicalActionFlowResult:
        return CanonicalActionFlowResult(
            tenant_id=current.identity.tenant_id,
            action_id=current.identity.action_id,
            prior_state=prior.state.value,
            current_state=current.state.value,
            state_version=current.state_version,
            status="advanced" if current.state != prior.state else "idempotent_replay",
            receipt_ids=tuple(item for item in receipt_ids if item),
        )

    def _blocked(self, record: Any, reason: str) -> CanonicalActionFlowResult:
        return CanonicalActionFlowResult(
            tenant_id=record.identity.tenant_id,
            action_id=record.identity.action_id,
            prior_state=record.state.value,
            current_state=record.state.value,
            state_version=record.state_version,
            status="blocked",
            blocked_reason=str(reason or "blocked"),
        )

    def _complete_work(
        self,
        work: ActionCommandWorkRequest,
        owner_result: Mapping[str, Any],
        *,
        receipt_id: str = "",
    ) -> None:
        self._work_queue.complete(
            work.work_id,
            owner_result=dict(owner_result),
            owner_receipt_id=receipt_id,
            expected_lease_id=work.lease_id,
            expected_lease_epoch=work.lease_epoch,
        )

    def _fail_work(self, work: ActionCommandWorkRequest, owner_result: Mapping[str, Any]) -> None:
        self._work_queue.fail(
            work.work_id,
            owner_result=dict(owner_result),
            expected_lease_id=work.lease_id,
            expected_lease_epoch=work.lease_epoch,
        )


def _evidence_handles(value: Any) -> tuple[str, ...]:
    if isinstance(value, str):
        raise ValueError("canonical_action_flow.evidence_handles_sequence_required")
    try:
        values = tuple(value or ())
    except TypeError as exc:
        raise ValueError("canonical_action_flow.evidence_handles_sequence_required") from exc
    handles = tuple(str(item or "").strip() for item in values if str(item or "").strip())
    if len(handles) != len(set(handles)):
        raise ValueError("canonical_action_flow.evidence_handles_duplicate")
    return handles


def _dispatch_request(value: Any) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError("canonical_action_flow.dispatch_request_mapping_required")
    try:
        # A canonical JSON round-trip rejects non-data objects and hands the
        # membrane a private copy rather than a mutable callback-owned object.
        return json.loads(canonical_json(dict(value)))
    except (TypeError, ValueError) as exc:
        raise ValueError("canonical_action_flow.dispatch_request_not_canonical_data") from exc


def _safe_error_code(exc: Exception) -> str:
    value = str(exc or "").strip()
    if value and len(value) <= 160 and all(ch.isalnum() or ch in "._:-" for ch in value):
        return value
    return "canonical_action_flow_failed"


__all__ = [
    "CANONICAL_ACTION_FLOW_OWNER",
    "CANONICAL_ACTION_FLOW_SCHEMA_VERSION",
    "CANONICAL_ACTION_FLOW_WORK_TYPE",
    "CanonicalActionFlowContext",
    "CanonicalActionFlowResult",
    "CanonicalActionFlowService",
    "CanonicalActionRuntimeBinding",
    "CanonicalActionRuntimeRegistry",
]
