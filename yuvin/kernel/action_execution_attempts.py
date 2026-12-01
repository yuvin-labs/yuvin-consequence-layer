"""Phase 3 durable execution membrane.

The membrane prepares connector attempts before transport and routes every
possible effect to readback. It never treats connector responses as success.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from yuvin.kernel.action_lifecycle import (
    ActionState,
    ArtifactKind,
    ArtifactRef,
    ComponentPrincipalContext,
    ConnectorAttemptStatus,
    TransitionEvidence,
    connector_attempt_effect_may_have_occurred,
    normalize_connector_attempt_status,
    validate_transition_evidence_v2,
)
from yuvin.kernel.action_transition_artifacts import (
    ArtifactResolver,
    InMemoryArtifactResolver,
    TransactionMaterializingArtifactResolver,
    resolve_transition_evidence,
)
from yuvin.kernel.action_transition_service import (
    TRANSITION_POLICY,
    TransitionActionCommand,
    TransitionActionResult,
    transition_command_fingerprint,
)
from yuvin.kernel.action_proposal_intake_contracts import sha256_payload
from yuvin.kernel.stable_identity import stable_id


ACTION_EXECUTION_ATTEMPT_SCHEMA_VERSION = "yuvin.action_execution_attempt.v1"


def _plain(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, datetime):
        return value.isoformat()
    if hasattr(value, "to_dict"):
        return _plain(value.to_dict())
    if isinstance(value, Mapping):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_plain(item) for item in value]
    return str(value)


@dataclass(frozen=True)
class ExecutionAttemptCommand:
    tenant_id: str
    action_id: str
    expected_state_version: int
    attempt_id: str
    connector_id: str
    operation_id: str
    effect_id: str
    idempotency_key: str
    request_hash: str
    readback_plan_id: str = ""
    source_system: str = "execution_membrane"
    dispatch_request: Mapping[str, Any] | None = None
    schema_version: str = ACTION_EXECUTION_ATTEMPT_SCHEMA_VERSION

    def __post_init__(self) -> None:
        for field_name in (
            "tenant_id",
            "action_id",
            "attempt_id",
            "connector_id",
            "operation_id",
            "effect_id",
            "idempotency_key",
            "request_hash",
        ):
            value = str(getattr(self, field_name) or "").strip()
            if not value:
                raise ValueError(f"{field_name} is required")
            object.__setattr__(self, field_name, value)
        if int(self.expected_state_version) < 1:
            raise ValueError("expected_state_version must be positive")
        object.__setattr__(self, "expected_state_version", int(self.expected_state_version))
        readback_plan_id = str(self.readback_plan_id or "").strip()
        object.__setattr__(self, "readback_plan_id", readback_plan_id or f"readback-plan:{self.attempt_id}")
        object.__setattr__(self, "source_system", str(self.source_system or "execution_membrane").strip())
        if self.dispatch_request is not None:
            if not isinstance(self.dispatch_request, Mapping):
                raise ValueError("dispatch_request must be a mapping")
            request = _plain(dict(self.dispatch_request))
            if sha256_payload(request) != self.request_hash:
                raise ValueError("dispatch_request hash does not match request_hash")
            object.__setattr__(self, "dispatch_request", request)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "action_id": self.action_id,
            "expected_state_version": self.expected_state_version,
            "attempt_id": self.attempt_id,
            "connector_id": self.connector_id,
            "operation_id": self.operation_id,
            "effect_id": self.effect_id,
            "idempotency_key": self.idempotency_key,
            "request_hash": self.request_hash,
            "readback_plan_id": self.readback_plan_id,
            "source_system": self.source_system,
            "schema_version": self.schema_version,
        }


@dataclass(frozen=True)
class ExecutionAttemptContext:
    tenant_id: str
    action_id: str
    attempt_id: str
    connector_id: str
    operation_id: str
    effect_id: str
    idempotency_key: str
    request_hash: str
    readback_plan_id: str
    dispatch_request: Mapping[str, Any] | None = None
    canonical_state_version: int = 0
    consequence_ownership_epoch: int = 0
    cluster_generation: int = 0
    database_lease_epoch: int = 0
    dispatch_status: ConnectorAttemptStatus | str = ConnectorAttemptStatus.DISPATCH_STARTED
    schema_version: str = ACTION_EXECUTION_ATTEMPT_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "dispatch_status", normalize_connector_attempt_status(self.dispatch_status))
        for field_name in (
            "canonical_state_version",
            "consequence_ownership_epoch",
            "cluster_generation",
            "database_lease_epoch",
        ):
            value = int(getattr(self, field_name) or 0)
            if value < 0:
                raise ValueError(f"{field_name} cannot be negative")
            object.__setattr__(self, field_name, value)
        if self.dispatch_request is not None:
            if not isinstance(self.dispatch_request, Mapping):
                raise ValueError("dispatch_request must be a mapping")
            request = _plain(dict(self.dispatch_request))
            if sha256_payload(request) != self.request_hash:
                raise ValueError("dispatch_request hash does not match request_hash")
            object.__setattr__(self, "dispatch_request", request)
        for field_name in (
            "tenant_id",
            "action_id",
            "attempt_id",
            "connector_id",
            "operation_id",
            "effect_id",
            "idempotency_key",
            "request_hash",
            "readback_plan_id",
        ):
            value = str(getattr(self, field_name) or "").strip()
            if not value:
                raise ValueError(f"{field_name} is required")
            object.__setattr__(self, field_name, value)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "action_id": self.action_id,
            "attempt_id": self.attempt_id,
            "connector_id": self.connector_id,
            "operation_id": self.operation_id,
            "effect_id": self.effect_id,
            "idempotency_key": self.idempotency_key,
            "request_hash": self.request_hash,
            "readback_plan_id": self.readback_plan_id,
            "canonical_state_version": self.canonical_state_version,
            "consequence_ownership_epoch": self.consequence_ownership_epoch,
            "cluster_generation": self.cluster_generation,
            "database_lease_epoch": self.database_lease_epoch,
            "dispatch_status": self.dispatch_status.value,
            "schema_version": self.schema_version,
        }


@dataclass(frozen=True)
class ExecutionAttemptResult:
    record: Any
    transition: Any
    attempt: Mapping[str, Any]
    execution_observation: Mapping[str, Any]
    event_id: str
    receipt_id: str
    idempotent_replay: bool = False
    schema_version: str = ACTION_EXECUTION_ATTEMPT_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "record": self.record.to_dict() if hasattr(self.record, "to_dict") else self.record,
            "transition": self.transition.to_dict() if hasattr(self.transition, "to_dict") else self.transition,
            "attempt": dict(self.attempt),
            "execution_observation": dict(self.execution_observation),
            "event_id": self.event_id,
            "receipt_id": self.receipt_id,
            "idempotent_replay": self.idempotent_replay,
            "schema_version": self.schema_version,
        }


class CanonicalActionExecutionMembrane:
    """Prepare durable connector attempts and route effects to readback."""

    def __init__(
        self,
        *,
        store: Any,
        artifact_resolver: ArtifactResolver | None = None,
    ) -> None:
        self._store = store
        self._artifact_resolver = artifact_resolver or InMemoryArtifactResolver(())

    def execute_reserved(
        self,
        command: ExecutionAttemptCommand,
        *,
        executor: Any,
        principal: ComponentPrincipalContext | None = None,
    ) -> ExecutionAttemptResult:
        prepare_atomically = getattr(self._store, "prepare_execution_attempt_and_transition_v2", None)
        if not callable(prepare_atomically):
            raise ValueError("durable execution attempt store required")
        if not callable(executor):
            raise ValueError("executor is required")

        actor = principal or _principal(command)
        executing_command = _transition_command_for_executing(command)
        executing_materializations = _execution_artifact_materializations(
            command,
            executing_command,
            store=self._store,
            resolver=self._artifact_resolver,
        )
        resolved = _resolve_and_validate(
            executing_command,
            actor,
            resolver=(
                TransactionMaterializingArtifactResolver(
                    self._artifact_resolver,
                    executing_materializations,
                )
                if executing_materializations
                else self._artifact_resolver
            ),
        )
        executing_ids = _transition_ids(executing_command)
        executing_fingerprint = transition_command_fingerprint(
            executing_command,
            principal=actor,
            evidence=resolved.evidence,
        )
        prepared = prepare_atomically(
            executing_command,
            principal=actor,
            command_fingerprint=executing_fingerprint,
            resolved_evidence=resolved.evidence,
            transition_id=executing_ids["transition_id"],
            event_id=executing_ids["event_id"],
            receipt_id=executing_ids["receipt_id"],
            attempt_payload=_attempt_payload(command),
            artifact_materializations=executing_materializations,
            artifact_registry=self._artifact_resolver if executing_materializations else None,
        )
        executing_result = _transition_result_from_prepared(prepared)
        attempt = dict(prepared.get("attempt") or {})
        attempt_status = normalize_connector_attempt_status(
            attempt.get("dispatch_status") or ConnectorAttemptStatus.PREPARED
        )
        if attempt_status != ConnectorAttemptStatus.PREPARED:
            raise ValueError(f"connector attempt already dispatched: {command.attempt_id}")

        dispatch_started = self._store.update_connector_attempt_status_v2(
            tenant_id=command.tenant_id,
            attempt_id=command.attempt_id,
            expected_status=ConnectorAttemptStatus.PREPARED,
            to_status=ConnectorAttemptStatus.DISPATCH_STARTED,
            observation={"status": "dispatch_started", "effect_may_have_occurred": True},
        )
        context = _context_from_command(
            command,
            dispatch_status=ConnectorAttemptStatus.DISPATCH_STARTED,
            attempt=dispatch_started,
        )

        try:
            response = executor(context)
        except Exception as exc:
            observation = _exception_observation(command, exc)
            final_attempt = self._store.update_connector_attempt_status_v2(
                tenant_id=command.tenant_id,
                attempt_id=command.attempt_id,
                expected_status=ConnectorAttemptStatus.DISPATCH_STARTED,
                to_status=ConnectorAttemptStatus.READBACK_REQUIRED,
                observation=observation,
            )
            reason_code = "effect_possible_unknown"
        else:
            observation = _response_observation(command, response)
            self._store.update_connector_attempt_status_v2(
                tenant_id=command.tenant_id,
                attempt_id=command.attempt_id,
                expected_status=ConnectorAttemptStatus.DISPATCH_STARTED,
                to_status=ConnectorAttemptStatus.RESPONSE_OBSERVED,
                observation=observation,
            )
            final_attempt = self._store.update_connector_attempt_status_v2(
                tenant_id=command.tenant_id,
                attempt_id=command.attempt_id,
                expected_status=ConnectorAttemptStatus.RESPONSE_OBSERVED,
                to_status=ConnectorAttemptStatus.READBACK_REQUIRED,
                observation=observation,
            )
            reason_code = "connector_response_observed"

        readback_command = _transition_command_for_readback_pending(
            command,
            expected_state_version=int(getattr(executing_result.record, "state_version", 0) or 0),
            reason_code=reason_code,
            observation=observation,
        )
        readback_materializations = _readback_pending_artifact_materializations(
            command,
            readback_command,
            observation=observation,
            store=self._store,
            resolver=self._artifact_resolver,
        )
        readback = _submit_transition(
            self._store,
            readback_command,
            principal=actor,
            resolver=self._artifact_resolver,
            artifact_materializations=readback_materializations,
        )
        return ExecutionAttemptResult(
            record=readback.record,
            transition=readback.transition,
            attempt=final_attempt or dispatch_started,
            execution_observation=observation,
            event_id=readback.event_id,
            receipt_id=readback.receipt_id,
            idempotent_replay=bool(prepared.get("idempotent_replay") or readback.idempotent_replay),
        )

    def recover_executing_to_readback(
        self,
        command: ExecutionAttemptCommand,
        *,
        expected_state_version: int,
        observation: Mapping[str, Any],
        reason_code: str = "effect_possible_unknown",
        principal: ComponentPrincipalContext | None = None,
    ) -> ExecutionAttemptResult:
        """Recover an already-started attempt without invoking the connector.

        The caller must supply a trusted observation derived from durable
        connector/journal state.  This method only advances attempt bookkeeping
        and the canonical action into readback; it never replays external work.
        """

        canonical_observation = _canonical_recovery_observation(command, observation)
        actor = principal or _principal(command)
        readback_command = _transition_command_for_readback_pending(
            command,
            expected_state_version=int(expected_state_version),
            reason_code=reason_code,
            observation=canonical_observation,
        )
        readback_materializations = _readback_pending_artifact_materializations(
            command,
            readback_command,
            observation=canonical_observation,
            store=self._store,
            resolver=self._artifact_resolver,
        )
        attempt_reader = getattr(self._store, "connector_attempt_v2", None)
        if not callable(attempt_reader):
            raise ValueError("durable execution attempt reader required")
        attempt = attempt_reader(command.tenant_id, command.attempt_id)
        if attempt is None:
            raise ValueError("connector attempt missing during recovery")
        status = normalize_connector_attempt_status(attempt.get("dispatch_status"))
        final_attempt = dict(attempt)
        if status == ConnectorAttemptStatus.DISPATCH_STARTED:
            if canonical_observation["status"] == "response_observed":
                final_attempt = self._store.update_connector_attempt_status_v2(
                    tenant_id=command.tenant_id,
                    attempt_id=command.attempt_id,
                    expected_status=ConnectorAttemptStatus.DISPATCH_STARTED,
                    to_status=ConnectorAttemptStatus.RESPONSE_OBSERVED,
                    observation=canonical_observation,
                )
                status = ConnectorAttemptStatus.RESPONSE_OBSERVED
            else:
                final_attempt = self._store.update_connector_attempt_status_v2(
                    tenant_id=command.tenant_id,
                    attempt_id=command.attempt_id,
                    expected_status=ConnectorAttemptStatus.DISPATCH_STARTED,
                    to_status=ConnectorAttemptStatus.READBACK_REQUIRED,
                    observation=canonical_observation,
                )
                status = ConnectorAttemptStatus.READBACK_REQUIRED
        if status == ConnectorAttemptStatus.RESPONSE_OBSERVED:
            final_attempt = self._store.update_connector_attempt_status_v2(
                tenant_id=command.tenant_id,
                attempt_id=command.attempt_id,
                expected_status=ConnectorAttemptStatus.RESPONSE_OBSERVED,
                to_status=ConnectorAttemptStatus.READBACK_REQUIRED,
                observation=canonical_observation,
            )
            status = ConnectorAttemptStatus.READBACK_REQUIRED
        if status != ConnectorAttemptStatus.READBACK_REQUIRED:
            raise ValueError(
                f"connector attempt is not recoverable to readback: {status.value}"
            )

        readback = _submit_transition(
            self._store,
            readback_command,
            principal=actor,
            resolver=self._artifact_resolver,
            artifact_materializations=readback_materializations,
        )
        return ExecutionAttemptResult(
            record=readback.record,
            transition=readback.transition,
            attempt=final_attempt,
            execution_observation=canonical_observation,
            event_id=readback.event_id,
            receipt_id=readback.receipt_id,
            idempotent_replay=readback.idempotent_replay,
        )


def _transition_result_from_prepared(prepared: Mapping[str, Any]) -> TransitionActionResult:
    result = prepared.get("transition_result")
    if not isinstance(result, TransitionActionResult):
        raise ValueError("execution preparation did not return a transition result")
    return result


def _principal(command: ExecutionAttemptCommand) -> ComponentPrincipalContext:
    return ComponentPrincipalContext(
        tenant_id=command.tenant_id,
        principal_id="kernel:execution_membrane",
        component_class="execution_membrane",
        allowed_transition_roles=("execution_membrane",),
    )


def _artifact(
    command: ExecutionAttemptCommand,
    kind: ArtifactKind,
    artifact_id: str,
    payload: Mapping[str, Any],
) -> ArtifactRef:
    return ArtifactRef(
        tenant_id=command.tenant_id,
        kind=kind,
        artifact_id=artifact_id,
        subject_action_id=command.action_id,
        subject_effect_id=command.effect_id,
        source_system=command.source_system,
        content_sha256=sha256_payload(dict(payload)),
    )


def _transition_command_for_executing(command: ExecutionAttemptCommand) -> TransitionActionCommand:
    attempt_ref = _artifact(
        command,
        ArtifactKind.CONNECTOR_ATTEMPT,
        f"connector-attempt:{command.attempt_id}",
        _connector_attempt_artifact_payload(command),
    )
    return TransitionActionCommand(
        tenant_id=command.tenant_id,
        action_id=command.action_id,
        expected_state=ActionState.RESERVED,
        expected_state_version=command.expected_state_version,
        to_state=ActionState.EXECUTING,
        command_id=stable_id("execution_prepare_command", command.to_dict(), n=18),
        reason_code="connector_invocation_prepared",
        evidence=TransitionEvidence(refs=(attempt_ref,), operation_id=command.operation_id),
    )


def _transition_command_for_readback_pending(
    command: ExecutionAttemptCommand,
    *,
    expected_state_version: int,
    reason_code: str,
    observation: Mapping[str, Any],
) -> TransitionActionCommand:
    observation_ref = _artifact(
        command,
        ArtifactKind.CONNECTOR_OBSERVATION,
        stable_id(
            "connector-observation",
            {
                "tenant_id": command.tenant_id,
                "action_id": command.action_id,
                "attempt_id": command.attempt_id,
                "observation_status": str(observation.get("status") or ""),
            },
            n=18,
        ),
        _connector_observation_artifact_payload(command, observation=observation),
    )
    readback_ref = _artifact(
        command,
        ArtifactKind.READBACK_PLAN,
        f"readback-plan:{command.readback_plan_id}",
        _readback_plan_artifact_payload(command, observation=observation),
    )
    return TransitionActionCommand(
        tenant_id=command.tenant_id,
        action_id=command.action_id,
        expected_state=ActionState.EXECUTING,
        expected_state_version=expected_state_version,
        to_state=ActionState.READBACK_PENDING,
        command_id=stable_id(
            "execution_readback_pending_command",
            {
                "tenant_id": command.tenant_id,
                "action_id": command.action_id,
                "attempt_id": command.attempt_id,
                "expected_state_version": expected_state_version,
                "reason_code": reason_code,
            },
            n=18,
        ),
        reason_code=reason_code,
        evidence=TransitionEvidence(
            refs=(observation_ref, readback_ref),
            operation_id=command.operation_id,
            commit_token=command.idempotency_key,
        ),
    )


def _resolve_and_validate(
    command: TransitionActionCommand,
    principal: ComponentPrincipalContext,
    *,
    resolver: ArtifactResolver,
) -> Any:
    roles, reason_codes = TRANSITION_POLICY[(command.expected_state, command.to_state)]
    if roles.isdisjoint(principal.allowed_transition_roles):
        raise ValueError("principal role cannot perform execution transition")
    if command.reason_code not in reason_codes:
        raise ValueError(f"reason_code not allowed for execution: {command.reason_code}")
    resolved = resolve_transition_evidence(
        command.evidence,
        resolver=resolver,
        tenant_id=command.tenant_id,
        action_id=command.action_id,
    )
    validate_transition_evidence_v2(
        command.expected_state,
        command.to_state,
        resolved.evidence,
        tenant_id=command.tenant_id,
        action_id=command.action_id,
    )
    return resolved


def _submit_transition(
    store: Any,
    command: TransitionActionCommand,
    *,
    principal: ComponentPrincipalContext,
    resolver: ArtifactResolver,
    artifact_materializations: tuple[tuple[ArtifactRef, Mapping[str, Any]], ...] = (),
) -> TransitionActionResult:
    from yuvin.kernel.action_transition_service import CanonicalActionTransitionService

    return CanonicalActionTransitionService(
        store=store,
        artifact_resolver=resolver,
    ).transition(
        command,
        principal=principal,
        artifact_materializations=artifact_materializations,
    )


def _connector_attempt_artifact_payload(command: ExecutionAttemptCommand) -> dict[str, Any]:
    return {
        "schema_version": ACTION_EXECUTION_ATTEMPT_SCHEMA_VERSION,
        "artifact_kind": ArtifactKind.CONNECTOR_ATTEMPT.value,
        **_attempt_payload(command),
    }


def _connector_observation_artifact_payload(
    command: ExecutionAttemptCommand,
    *,
    observation: Mapping[str, Any],
) -> dict[str, Any]:
    return {
        "schema_version": ACTION_EXECUTION_ATTEMPT_SCHEMA_VERSION,
        "artifact_kind": ArtifactKind.CONNECTOR_OBSERVATION.value,
        "tenant_id": command.tenant_id,
        "action_id": command.action_id,
        "attempt_id": command.attempt_id,
        "effect_id": command.effect_id,
        "operation_id": command.operation_id,
        "observation": _plain(observation),
    }


def _readback_plan_artifact_payload(
    command: ExecutionAttemptCommand,
    *,
    observation: Mapping[str, Any],
) -> dict[str, Any]:
    return {
        "schema_version": ACTION_EXECUTION_ATTEMPT_SCHEMA_VERSION,
        "artifact_kind": ArtifactKind.READBACK_PLAN.value,
        "tenant_id": command.tenant_id,
        "action_id": command.action_id,
        "attempt_id": command.attempt_id,
        "effect_id": command.effect_id,
        "operation_id": command.operation_id,
        "readback_plan_id": command.readback_plan_id,
        "source_system": command.source_system,
        "commit_token_hash": sha256_payload({"commit_token": command.idempotency_key}),
        "observation_status": str(observation.get("status") or ""),
    }


def _execution_artifact_materializations(
    command: ExecutionAttemptCommand,
    transition_command: TransitionActionCommand,
    *,
    store: Any,
    resolver: ArtifactResolver,
) -> tuple[tuple[ArtifactRef, dict[str, Any]], ...]:
    if not _supports_atomic_materialization(store, resolver):
        raise ValueError("same_domain_artifact_materialization_required")
    materializations = tuple(
        (ref, _connector_attempt_artifact_payload(command))
        for ref in transition_command.evidence.refs
    )
    if any(sha256_payload(payload) != ref.content_sha256 for ref, payload in materializations):
        raise ValueError("connector attempt artifact materialization hash mismatch")
    return materializations


def _readback_pending_artifact_materializations(
    command: ExecutionAttemptCommand,
    transition_command: TransitionActionCommand,
    *,
    observation: Mapping[str, Any],
    store: Any,
    resolver: ArtifactResolver,
) -> tuple[tuple[ArtifactRef, dict[str, Any]], ...]:
    if not _supports_atomic_materialization(store, resolver):
        raise ValueError("same_domain_artifact_materialization_required")
    materializations = tuple(
        (
            ref,
            (
                _connector_observation_artifact_payload(command, observation=observation)
                if ref.kind is ArtifactKind.CONNECTOR_OBSERVATION
                else _readback_plan_artifact_payload(command, observation=observation)
            ),
        )
        for ref in transition_command.evidence.refs
    )
    if any(sha256_payload(payload) != ref.content_sha256 for ref, payload in materializations):
        raise ValueError("readback pending artifact materialization hash mismatch")
    return materializations


def _supports_atomic_materialization(store: Any, resolver: ArtifactResolver) -> bool:
    store_domain = getattr(store, "transaction_domain_id", None)
    resolver_domain = getattr(resolver, "transaction_domain_id", None)
    return bool(
        store_domain is not None
        and resolver_domain is not None
        and str(store_domain) == str(resolver_domain)
        and callable(getattr(resolver, "register_artifact_on_connection", None))
    )


def _attempt_payload(command: ExecutionAttemptCommand) -> dict[str, Any]:
    return {
        "tenant_id": command.tenant_id,
        "action_id": command.action_id,
        "action_state_version": command.expected_state_version + 1,
        "attempt_id": command.attempt_id,
        "connector_id": command.connector_id,
        "operation_id": command.operation_id,
        "effect_id": command.effect_id,
        "idempotency_key": command.idempotency_key,
        "request_hash": command.request_hash,
        "readback_plan_id": command.readback_plan_id,
        "source_system": command.source_system,
        "dispatch_status": ConnectorAttemptStatus.PREPARED.value,
    }


def _context_from_command(
    command: ExecutionAttemptCommand,
    *,
    dispatch_status: ConnectorAttemptStatus,
    attempt: Mapping[str, Any] | None = None,
) -> ExecutionAttemptContext:
    attempt_payload = dict(attempt or {})
    return ExecutionAttemptContext(
        tenant_id=command.tenant_id,
        action_id=command.action_id,
        attempt_id=command.attempt_id,
        connector_id=command.connector_id,
        operation_id=command.operation_id,
        effect_id=command.effect_id,
        idempotency_key=command.idempotency_key,
        request_hash=command.request_hash,
        readback_plan_id=command.readback_plan_id,
        dispatch_request=command.dispatch_request,
        canonical_state_version=int(
            attempt_payload.get("action_state_version") or 0
        ),
        consequence_ownership_epoch=int(
            attempt_payload.get("consequence_ownership_epoch") or 0
        ),
        cluster_generation=int(attempt_payload.get("cluster_generation") or 0),
        database_lease_epoch=int(
            attempt_payload.get("dispatch_lease_epoch") or 0
        ),
        dispatch_status=dispatch_status,
    )


def _response_observation(command: ExecutionAttemptCommand, _response: Any) -> dict[str, Any]:
    """Record only the command-bound fact that a response was observed."""

    return _canonical_observation(command, status="response_observed")


def _exception_observation(command: ExecutionAttemptCommand, _exc: Exception) -> dict[str, Any]:
    """Record only the command-bound fact that dispatch may have taken effect."""

    return _canonical_observation(command, status="exception_after_dispatch")


def _canonical_recovery_observation(
    command: ExecutionAttemptCommand,
    observation: Mapping[str, Any],
) -> dict[str, Any]:
    """Project recovery input to a single, command-bound outcome category."""

    if not isinstance(observation, Mapping):
        raise ValueError("unsafe_connector_observation")
    normalized = {str(key): value for key, value in observation.items()}
    if set(normalized) != {"outcome"}:
        raise ValueError("unsafe_connector_observation")
    outcome = normalized["outcome"]
    if not isinstance(outcome, str):
        raise ValueError("unsafe_connector_observation")
    status_by_outcome = {
        "response_observed": "response_observed",
        "effect_possible_unknown": "exception_after_dispatch",
    }
    status = status_by_outcome.get(outcome)
    if status is None:
        raise ValueError("unsafe_connector_observation")
    return _canonical_observation(command, status=status)


def _canonical_observation(
    command: ExecutionAttemptCommand,
    *,
    status: str,
) -> dict[str, Any]:
    """Build the complete durable observation from fixed command facts only."""

    if status not in {"response_observed", "exception_after_dispatch"}:
        raise ValueError("unsafe_connector_observation")
    return {
        "status": status,
        "attempt_id": command.attempt_id,
        "operation_id": command.operation_id,
        "effect_id": command.effect_id,
        "dispatch_status": ConnectorAttemptStatus.READBACK_REQUIRED.value,
        "effect_may_have_occurred": connector_attempt_effect_may_have_occurred(
            ConnectorAttemptStatus.READBACK_REQUIRED
        ),
    }


def _transition_ids(command: TransitionActionCommand) -> dict[str, str]:
    state_version = command.expected_state_version + 1
    transition_id = stable_id(
        "action_state_transition",
        {
            "tenant_id": command.tenant_id,
            "action_id": command.action_id,
            "from_state": command.expected_state.value,
            "to_state": command.to_state.value,
            "expected_state_version": command.expected_state_version,
            "state_version": state_version,
            "command_id": command.command_id,
        },
        n=18,
    )
    event_id = stable_id(
        "action_state_transition_event",
        {"tenant_id": command.tenant_id, "transition_id": transition_id},
        n=24,
    )
    receipt_id = stable_id(
        "action_state_transition_receipt",
        {"tenant_id": command.tenant_id, "event_id": event_id, "transition_id": transition_id},
        n=24,
    )
    return {"transition_id": transition_id, "event_id": event_id, "receipt_id": receipt_id}


__all__ = [
    "ACTION_EXECUTION_ATTEMPT_SCHEMA_VERSION",
    "CanonicalActionExecutionMembrane",
    "ExecutionAttemptCommand",
    "ExecutionAttemptContext",
    "ExecutionAttemptResult",
]
