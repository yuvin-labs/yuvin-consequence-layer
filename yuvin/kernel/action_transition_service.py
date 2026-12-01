"""Phase 3 canonical action transition service contracts.

The service owns validation and command fingerprints. Concrete stores own
atomic persistence and idempotent replay. This module intentionally avoids
SQLite or runtime-kernel imports.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Protocol

from yuvin.kernel.action_lifecycle import (
    ACTION_LIFECYCLE_V2_SCHEMA_VERSION,
    ActionIdentity,
    ActionState,
    ArtifactRef,
    ComponentPrincipalContext,
    TransitionEvidence,
    allowed_action_transition_v2,
    normalize_action_state,
    validate_transition_evidence_v2,
)
from yuvin.kernel.action_transition_artifacts import (
    ArtifactResolver,
    InMemoryArtifactResolver,
    resolve_transition_evidence,
)
from yuvin.kernel.action_proposal_intake_contracts import sha256_payload
from yuvin.kernel.stable_identity import stable_id


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class StoredActionRecord:
    identity: ActionIdentity
    state: ActionState | str
    state_version: int
    last_transition_id: str = ""
    created_at: str = field(default_factory=_now_iso)
    updated_at: str = field(default_factory=_now_iso)
    schema_version: str = ACTION_LIFECYCLE_V2_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "state", normalize_action_state(self.state))
        if int(self.state_version) < 1:
            raise ValueError("state_version must be positive")
        object.__setattr__(self, "state_version", int(self.state_version))
        object.__setattr__(self, "last_transition_id", str(self.last_transition_id or "").strip())

    def to_dict(self) -> dict[str, object]:
        return {
            "identity": self.identity.to_dict(),
            "state": self.state.value,
            "state_version": self.state_version,
            "last_transition_id": self.last_transition_id,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "schema_version": self.schema_version,
        }


@dataclass(frozen=True)
class StoredActionTransition:
    tenant_id: str
    transition_id: str
    action_id: str
    from_state: ActionState | str
    to_state: ActionState | str
    expected_state_version: int
    state_version: int
    command_id: str
    command_actor_principal_id: str
    reason_code: str
    evidence_refs: tuple[ArtifactRef, ...]
    created_at: str = field(default_factory=_now_iso)
    schema_version: str = ACTION_LIFECYCLE_V2_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "tenant_id", str(self.tenant_id or "").strip())
        object.__setattr__(self, "transition_id", str(self.transition_id or "").strip())
        object.__setattr__(self, "action_id", str(self.action_id or "").strip())
        object.__setattr__(self, "from_state", normalize_action_state(self.from_state))
        object.__setattr__(self, "to_state", normalize_action_state(self.to_state))
        object.__setattr__(self, "expected_state_version", int(self.expected_state_version))
        object.__setattr__(self, "state_version", int(self.state_version))
        object.__setattr__(self, "command_id", str(self.command_id or "").strip())
        object.__setattr__(
            self,
            "command_actor_principal_id",
            str(self.command_actor_principal_id or "").strip(),
        )
        object.__setattr__(self, "reason_code", str(self.reason_code or "").strip())
        object.__setattr__(self, "evidence_refs", tuple(self.evidence_refs or ()))
        for field_name in (
            "tenant_id",
            "transition_id",
            "action_id",
            "command_id",
            "command_actor_principal_id",
            "reason_code",
        ):
            if not getattr(self, field_name):
                raise ValueError(f"{field_name} is required")
        if self.expected_state_version < 1 or self.state_version != self.expected_state_version + 1:
            raise ValueError("transition versions must be positive and contiguous")

    def to_dict(self) -> dict[str, object]:
        return {
            "tenant_id": self.tenant_id,
            "transition_id": self.transition_id,
            "action_id": self.action_id,
            "from_state": self.from_state.value,
            "to_state": self.to_state.value,
            "expected_state_version": self.expected_state_version,
            "state_version": self.state_version,
            "command_id": self.command_id,
            "command_actor_principal_id": self.command_actor_principal_id,
            "reason_code": self.reason_code,
            "evidence_refs": [ref.to_dict() for ref in self.evidence_refs],
            "created_at": self.created_at,
            "schema_version": self.schema_version,
        }


@dataclass(frozen=True)
class CreateActionCommand:
    identity: ActionIdentity
    command_id: str
    reason_code: str
    admitted_artifact_refs: tuple[ArtifactRef, ...] = ()
    schema_version: str = ACTION_LIFECYCLE_V2_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if not isinstance(self.identity, ActionIdentity):
            raise TypeError("identity must be an ActionIdentity")
        command_id = str(self.command_id or "").strip()
        reason_code = str(self.reason_code or "").strip()
        if not command_id:
            raise ValueError("command_id is required")
        if not reason_code:
            raise ValueError("reason_code is required")
        object.__setattr__(self, "command_id", command_id)
        object.__setattr__(self, "reason_code", reason_code)
        object.__setattr__(self, "admitted_artifact_refs", tuple(self.admitted_artifact_refs or ()))


@dataclass(frozen=True)
class TransitionActionCommand:
    tenant_id: str
    action_id: str
    expected_state: ActionState | str
    expected_state_version: int
    to_state: ActionState | str
    command_id: str
    reason_code: str
    evidence: TransitionEvidence
    schema_version: str = ACTION_LIFECYCLE_V2_SCHEMA_VERSION

    def __post_init__(self) -> None:
        for field_name in ("tenant_id", "action_id", "command_id", "reason_code"):
            value = str(getattr(self, field_name) or "").strip()
            if not value:
                raise ValueError(f"{field_name} is required")
            object.__setattr__(self, field_name, value)
        object.__setattr__(self, "expected_state", normalize_action_state(self.expected_state))
        object.__setattr__(self, "to_state", normalize_action_state(self.to_state))
        if int(self.expected_state_version) < 1:
            raise ValueError("expected_state_version must be positive")
        object.__setattr__(self, "expected_state_version", int(self.expected_state_version))
        if not isinstance(self.evidence, TransitionEvidence):
            raise TypeError("evidence must be TransitionEvidence")


@dataclass(frozen=True)
class CreateActionResult:
    record: StoredActionRecord
    event_id: str
    receipt_id: str
    idempotent_replay: bool = False

    def to_dict(self) -> dict[str, object]:
        return {
            "record": self.record.to_dict(),
            "event_id": self.event_id,
            "receipt_id": self.receipt_id,
            "idempotent_replay": self.idempotent_replay,
        }


@dataclass(frozen=True)
class TransitionActionResult:
    record: StoredActionRecord
    transition: StoredActionTransition
    event_id: str
    receipt_id: str
    idempotent_replay: bool = False

    def to_dict(self) -> dict[str, object]:
        return {
            "record": self.record.to_dict(),
            "transition": self.transition.to_dict(),
            "event_id": self.event_id,
            "receipt_id": self.receipt_id,
            "idempotent_replay": self.idempotent_replay,
        }


class ActionStateStore(Protocol):
    def create_action_v2(
        self,
        command: CreateActionCommand,
        *,
        principal: ComponentPrincipalContext,
        command_fingerprint: str,
        event_id: str,
        receipt_id: str,
    ) -> CreateActionResult: ...

    def get_action_v2(self, tenant_id: str, action_id: str) -> StoredActionRecord | None: ...

    def transition_action_v2(
        self,
        command: TransitionActionCommand,
        *,
        principal: ComponentPrincipalContext,
        command_fingerprint: str,
        resolved_evidence: TransitionEvidence,
        transition_id: str,
        event_id: str,
        receipt_id: str,
    ) -> TransitionActionResult: ...

    def transitions_v2(self, tenant_id: str, action_id: str) -> tuple[StoredActionTransition, ...]: ...

    def transition_result_for_command_v2(
        self,
        tenant_id: str,
        command_id: str,
    ) -> TransitionActionResult | None: ...


CREATE_ACTION_ROLES: frozenset[str] = frozenset({"create_action", "proposal_firewall", "action_kernel"})
CREATE_ACTION_REASON_CODES: frozenset[str] = frozenset({"proposal_admitted"})


TRANSITION_POLICY: dict[tuple[ActionState, ActionState], tuple[frozenset[str], frozenset[str]]] = {
    (ActionState.PROPOSED, ActionState.EVIDENCE_VERIFIED): (
        frozenset({"evidence_verifier"}),
        frozenset({"evidence_admitted"}),
    ),
    (ActionState.PROPOSED, ActionState.REJECTED): (
        frozenset({"proposal_firewall", "policy_kernel"}),
        frozenset({"proposal_firewall_rejected", "proposal_quarantined", "policy_denied"}),
    ),
    (ActionState.PROPOSED, ActionState.CANCELLED): (
        frozenset({"command_service", "proposal_firewall"}),
        frozenset({"cancellation_requested"}),
    ),
    (ActionState.EVIDENCE_VERIFIED, ActionState.PENDING_APPROVAL): (
        frozenset({"action_kernel"}),
        frozenset({"approval_required"}),
    ),
    (ActionState.EVIDENCE_VERIFIED, ActionState.REJECTED): (
        frozenset({"proposal_firewall", "policy_kernel", "evidence_verifier"}),
        frozenset({"proposal_firewall_rejected", "proposal_quarantined", "evidence_conflicted", "policy_denied"}),
    ),
    (ActionState.EVIDENCE_VERIFIED, ActionState.CANCELLED): (
        frozenset({"command_service", "proposal_firewall"}),
        frozenset({"cancellation_requested"}),
    ),
    (ActionState.PENDING_APPROVAL, ActionState.AUTHORIZED): (
        frozenset({"authority"}),
        frozenset({"authorized_with_readback_required", "authority_quorum_closed"}),
    ),
    (ActionState.PENDING_APPROVAL, ActionState.DENIED): (
        frozenset({"authority", "operator_command"}),
        frozenset({"approval_denied", "policy_denied", "scope_denied", "mandate_denied"}),
    ),
    (ActionState.PENDING_APPROVAL, ActionState.EXPIRED): (
        frozenset({"authority_expiry_worker"}),
        frozenset({"approval_expired"}),
    ),
    (ActionState.PENDING_APPROVAL, ActionState.REVOKED): (
        frozenset({"authority", "policy_kernel"}),
        frozenset({"approval_revoked", "policy_snapshot_revoked"}),
    ),
    (ActionState.PENDING_APPROVAL, ActionState.CANCELLED): (
        frozenset({"command_service", "operator_command"}),
        frozenset({"cancellation_requested"}),
    ),
    (ActionState.AUTHORIZED, ActionState.RESERVED): (
        frozenset({"consequence_gateway"}),
        frozenset({"business_effect_reserved"}),
    ),
    (ActionState.AUTHORIZED, ActionState.DUPLICATE_BLOCKED): (
        frozenset({"consequence_gateway"}),
        frozenset({"duplicate_effect_reserved", "semantic_lock_conflict"}),
    ),
    (ActionState.AUTHORIZED, ActionState.EXPIRED): (
        frozenset({"authority_expiry_worker"}),
        frozenset({"approval_expired", "authority_expired"}),
    ),
    (ActionState.AUTHORIZED, ActionState.REVOKED): (
        frozenset({"authority", "policy_kernel"}),
        frozenset({"approval_revoked", "policy_snapshot_revoked"}),
    ),
    (ActionState.RESERVED, ActionState.EXECUTING): (
        frozenset({"action_kernel", "execution_membrane"}),
        frozenset({"connector_invocation_prepared"}),
    ),
    (ActionState.RESERVED, ActionState.REVOKED): (
        frozenset({"authority", "policy_kernel"}),
        frozenset({"policy_snapshot_revoked", "reservations_released"}),
    ),
    (ActionState.EXECUTING, ActionState.READBACK_PENDING): (
        frozenset({"action_kernel", "execution_membrane"}),
        frozenset({"connector_invocation_started", "connector_response_observed", "effect_possible_unknown"}),
    ),
    (ActionState.EXECUTING, ActionState.EXECUTION_FAILED): (
        frozenset({"action_kernel", "execution_membrane", "trusted_transport"}),
        frozenset({"effect_definitely_impossible", "no_dispatch_proven", "no_effect_proven"}),
    ),
    (ActionState.READBACK_PENDING, ActionState.VERIFIED): (
        frozenset({"readback_kernel"}),
        frozenset({"source_of_truth_verified"}),
    ),
    (ActionState.READBACK_PENDING, ActionState.SETTLEMENT_PENDING): (
        frozenset({"readback_kernel"}),
        frozenset({"source_lag", "settlement_pending", "readback_unavailable"}),
    ),
    (ActionState.READBACK_PENDING, ActionState.COMPENSATION_REQUIRED): (
        frozenset({"readback_kernel", "settlement_kernel"}),
        frozenset({"source_diverged", "compensation_required"}),
    ),
    (ActionState.SETTLEMENT_PENDING, ActionState.VERIFIED): (
        frozenset({"readback_kernel", "settlement_kernel"}),
        frozenset({"source_of_truth_verified", "settlement_verified"}),
    ),
    (ActionState.SETTLEMENT_PENDING, ActionState.COMPENSATION_REQUIRED): (
        frozenset({"settlement_kernel"}),
        frozenset({"settlement_deadline_exceeded", "source_diverged", "compensation_required"}),
    ),
    (ActionState.COMPENSATION_REQUIRED, ActionState.COMPENSATED): (
        frozenset({"compensation_kernel", "readback_kernel"}),
        frozenset({"compensation_verified"}),
    ),
    (ActionState.COMPENSATION_REQUIRED, ActionState.COMPENSATION_FAILED): (
        frozenset({"compensation_worker"}),
        frozenset({"compensation_exhausted", "compensation_failed", "non_compensatable"}),
    ),
}


class InMemoryActionStateStore:
    """Backend-neutral in-memory implementation of the v2 store protocol."""

    def __init__(self) -> None:
        self._records: dict[tuple[str, str], StoredActionRecord] = {}
        self._transitions: list[StoredActionTransition] = []
        self._commands: dict[tuple[str, str], tuple[str, CreateActionResult | TransitionActionResult]] = {}

    def create_action_v2(
        self,
        command: CreateActionCommand,
        *,
        principal: ComponentPrincipalContext,
        command_fingerprint: str,
        event_id: str,
        receipt_id: str,
    ) -> CreateActionResult:
        command_key = (command.identity.tenant_id, command.command_id)
        existing_command = self._commands.get(command_key)
        if existing_command is not None:
            fingerprint, stored_result = existing_command
            if fingerprint != command_fingerprint:
                raise ValueError(f"conflicting command_id reuse: {command.command_id}")
            if not isinstance(stored_result, CreateActionResult):
                raise ValueError(f"conflicting command_id reuse: {command.command_id}")
            return CreateActionResult(
                record=stored_result.record,
                event_id=stored_result.event_id,
                receipt_id=stored_result.receipt_id,
                idempotent_replay=True,
            )

        record_key = (command.identity.tenant_id, command.identity.action_id)
        existing = self._records.get(record_key)
        if existing is not None:
            if existing.identity != command.identity:
                raise ValueError(f"action identity mismatch for existing action_id: {command.identity.action_id}")
            result = CreateActionResult(
                record=existing,
                event_id=event_id,
                receipt_id=receipt_id,
                idempotent_replay=True,
            )
            self._commands[command_key] = (command_fingerprint, result)
            return result

        now = _now_iso()
        record = StoredActionRecord(
            identity=command.identity,
            state=ActionState.PROPOSED,
            state_version=1,
            created_at=now,
            updated_at=now,
        )
        result = CreateActionResult(record=record, event_id=event_id, receipt_id=receipt_id)
        self._records[record_key] = record
        self._commands[command_key] = (command_fingerprint, result)
        return result

    def get_action_v2(self, tenant_id: str, action_id: str) -> StoredActionRecord | None:
        return self._records.get((str(tenant_id or "").strip(), str(action_id or "").strip()))

    def transition_action_v2(
        self,
        command: TransitionActionCommand,
        *,
        principal: ComponentPrincipalContext,
        command_fingerprint: str,
        resolved_evidence: TransitionEvidence,
        transition_id: str,
        event_id: str,
        receipt_id: str,
    ) -> TransitionActionResult:
        command_key = (command.tenant_id, command.command_id)
        existing_command = self._commands.get(command_key)
        if existing_command is not None:
            fingerprint, stored_result = existing_command
            if fingerprint != command_fingerprint:
                raise ValueError(f"conflicting command_id reuse: {command.command_id}")
            if not isinstance(stored_result, TransitionActionResult):
                raise ValueError(f"conflicting command_id reuse: {command.command_id}")
            return TransitionActionResult(
                record=stored_result.record,
                transition=stored_result.transition,
                event_id=stored_result.event_id,
                receipt_id=stored_result.receipt_id,
                idempotent_replay=True,
            )

        record_key = (command.tenant_id, command.action_id)
        record = self._records.get(record_key)
        if record is None:
            raise ValueError(f"unknown action_id: {command.action_id}")
        if record.state != command.expected_state:
            raise ValueError(
                f"stale action state: expected {command.expected_state.value}, got {record.state.value}"
            )
        if record.state_version != command.expected_state_version:
            raise ValueError(
                "stale action state_version: "
                f"expected {command.expected_state_version}, got {record.state_version}"
            )

        now = _now_iso()
        next_version = record.state_version + 1
        transition = StoredActionTransition(
            tenant_id=command.tenant_id,
            transition_id=transition_id,
            action_id=command.action_id,
            from_state=record.state,
            to_state=command.to_state,
            expected_state_version=command.expected_state_version,
            state_version=next_version,
            command_id=command.command_id,
            command_actor_principal_id=principal.principal_id,
            reason_code=command.reason_code,
            evidence_refs=resolved_evidence.refs,
            created_at=now,
        )
        updated = StoredActionRecord(
            identity=record.identity,
            state=command.to_state,
            state_version=next_version,
            last_transition_id=transition.transition_id,
            created_at=record.created_at,
            updated_at=now,
        )
        result = TransitionActionResult(
            record=updated,
            transition=transition,
            event_id=event_id,
            receipt_id=receipt_id,
        )
        self._records[record_key] = updated
        self._transitions.append(transition)
        self._commands[command_key] = (command_fingerprint, result)
        return result

    def transitions_v2(self, tenant_id: str, action_id: str) -> tuple[StoredActionTransition, ...]:
        normalized_tenant = str(tenant_id or "").strip()
        normalized_action = str(action_id or "").strip()
        return tuple(
            transition
            for transition in self._transitions
            if transition.tenant_id == normalized_tenant and transition.action_id == normalized_action
        )

    def transition_result_for_command_v2(
        self,
        tenant_id: str,
        command_id: str,
    ) -> TransitionActionResult | None:
        existing = self._commands.get((str(tenant_id or "").strip(), str(command_id or "").strip()))
        if existing is None:
            return None
        _fingerprint, stored_result = existing
        if not isinstance(stored_result, TransitionActionResult):
            return None
        return TransitionActionResult(
            record=stored_result.record,
            transition=stored_result.transition,
            event_id=stored_result.event_id,
            receipt_id=stored_result.receipt_id,
            idempotent_replay=True,
        )

    def list_actions_v2(
        self,
        *,
        tenant_id: str,
        state_filter: Iterable[ActionState | str] = (),
        process_id: str = "",
        parent_action_id: str = "",
        limit: int = 100,
        cursor: str = "",
    ):
        from yuvin.kernel.action_query_store import filter_and_page_records

        return filter_and_page_records(
            self._records.values(),
            tenant_id=tenant_id,
            state_filter=state_filter,
            process_id=process_id,
            parent_action_id=parent_action_id,
            limit=limit,
            cursor=cursor,
        )


class _PreparedArtifactResolver:
    """Overlay only transaction-bound, hash-validated artifact preimages."""

    def __init__(
        self,
        delegate: ArtifactResolver,
        prepared: tuple[tuple[ArtifactRef, dict[str, Any]], ...],
    ) -> None:
        self._delegate = delegate
        self._prepared = {
            (ref.tenant_id, ref.kind, ref.artifact_id, ref.subject_action_id): ref
            for ref, _payload in prepared
        }

    def resolve_artifact(self, ref: ArtifactRef) -> ArtifactRef | None:
        prepared = self._prepared.get(
            (ref.tenant_id, ref.kind, ref.artifact_id, ref.subject_action_id)
        )
        if prepared is not None:
            return prepared if prepared == ref else None
        return self._delegate.resolve_artifact(ref)


class CanonicalActionTransitionService:
    """Validate and submit Phase 3 action-state commands to an injected store."""

    def __init__(
        self,
        *,
        store: ActionStateStore,
        artifact_resolver: ArtifactResolver | None = None,
        authorization_evidence_validator: object | None = None,
    ) -> None:
        self._store = store
        self._artifact_resolver = artifact_resolver or InMemoryArtifactResolver(())
        self._authorization_evidence_validator = authorization_evidence_validator

    def set_authorization_evidence_validator(self, validator: object) -> None:
        if self._authorization_evidence_validator is not None and self._authorization_evidence_validator is not validator:
            raise ValueError("authorization evidence validator is already configured")
        self._authorization_evidence_validator = validator

    def create(
        self,
        command: CreateActionCommand,
        *,
        principal: ComponentPrincipalContext,
    ) -> CreateActionResult:
        _validate_principal_for_tenant(command.identity.tenant_id, principal)
        if CREATE_ACTION_ROLES.isdisjoint(principal.allowed_transition_roles):
            raise ValueError("principal role cannot create actions")
        if command.reason_code not in CREATE_ACTION_REASON_CODES:
            raise ValueError(f"reason_code not allowed for action creation: {command.reason_code}")
        fingerprint = create_command_fingerprint(command, principal=principal)
        event_id = stable_id(
            "action_state_created_event",
            {
                "tenant_id": command.identity.tenant_id,
                "action_id": command.identity.action_id,
                "command_id": command.command_id,
            },
            n=24,
        )
        receipt_id = stable_id(
            "action_state_created_receipt",
            {
                "tenant_id": command.identity.tenant_id,
                "action_id": command.identity.action_id,
                "event_id": event_id,
            },
            n=24,
        )
        return self._store.create_action_v2(
            command,
            principal=principal,
            command_fingerprint=fingerprint,
            event_id=event_id,
            receipt_id=receipt_id,
        )

    def transition(
        self,
        command: TransitionActionCommand,
        *,
        principal: ComponentPrincipalContext,
        authority_bundle: object | None = None,
        artifact_materializations: tuple[tuple[ArtifactRef, Mapping[str, Any]], ...] = (),
        attempt_resolution: Mapping[str, Any] | None = None,
    ) -> TransitionActionResult:
        _validate_principal_for_tenant(command.tenant_id, principal)
        _validate_transition_policy(command, principal=principal)
        prepared_artifacts = self._prepared_artifact_materializations(
            command=command,
            materializations=artifact_materializations,
        )
        resolved = resolve_transition_evidence(
            command.evidence,
            resolver=(
                _PreparedArtifactResolver(self._artifact_resolver, prepared_artifacts)
                if prepared_artifacts
                else self._artifact_resolver
            ),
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
        if command.to_state == ActionState.AUTHORIZED:
            validate_authorization = getattr(
                self._authorization_evidence_validator,
                "validate_authorization_transition",
                None,
            )
            validate_staged = getattr(
                self._authorization_evidence_validator,
                "validate_staged_authorization_transition",
                None,
            )
            if authority_bundle is not None:
                if not callable(validate_staged):
                    raise ValueError("staged authorization evidence validator is required")
                validate_staged(
                    command=command,
                    resolved_evidence=resolved.evidence,
                    authority_bundle=authority_bundle,
                )
            elif command.reason_code == "authority_quorum_closed" and not callable(validate_authorization):
                raise ValueError("typed authorization evidence validator is required")
            elif callable(validate_authorization):
                validate_authorization(command=command, resolved_evidence=resolved.evidence)
        fingerprint = transition_command_fingerprint(command, principal=principal, evidence=resolved.evidence)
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
        kwargs = {
            "principal": principal,
            "command_fingerprint": fingerprint,
            "resolved_evidence": resolved.evidence,
            "transition_id": transition_id,
            "event_id": event_id,
            "receipt_id": receipt_id,
        }
        if authority_bundle is not None:
            if not self.supports_atomic_authority_bundle:
                raise ValueError("canonical store does not support atomic authority bundles")
            kwargs["authority_bundle"] = authority_bundle
            kwargs["authority_store"] = getattr(
                getattr(self._authorization_evidence_validator, "closure_service", None),
                "store",
                None,
            )
        if prepared_artifacts:
            if not self.supports_atomic_artifact_materializations:
                raise ValueError("canonical store does not support atomic artifact materializations")
            kwargs["artifact_materializations"] = prepared_artifacts
            kwargs["artifact_registry"] = self._artifact_resolver
        if attempt_resolution is not None:
            if not self.supports_attempt_resolution:
                raise ValueError("canonical store does not support atomic attempt resolution")
            kwargs["attempt_resolution"] = attempt_resolution
        return self._store.transition_action_v2(command, **kwargs)

    @property
    def supports_atomic_authority_bundle(self) -> bool:
        return hasattr(self._store, "path") and callable(
            getattr(
                getattr(self._authorization_evidence_validator, "closure_service", None),
                "store",
                None,
            )
            and getattr(
                getattr(self._authorization_evidence_validator, "closure_service", None).store,
                "persist_authorization_bundle_on_connection",
                None,
            )
        )

    @property
    def supports_atomic_artifact_materializations(self) -> bool:
        store_domain = getattr(self._store, "transaction_domain_id", None)
        resolver_domain = getattr(self._artifact_resolver, "transaction_domain_id", None)
        return bool(
            store_domain is not None
            and resolver_domain is not None
            and str(store_domain) == str(resolver_domain)
            and callable(
                getattr(self._artifact_resolver, "register_artifact_on_connection", None)
            )
        )

    @property
    def supports_attempt_resolution(self) -> bool:
        return bool(getattr(self._store, "supports_attempt_resolution_v2", False))

    @staticmethod
    def _prepared_artifact_materializations(
        *,
        command: TransitionActionCommand,
        materializations: tuple[tuple[ArtifactRef, Mapping[str, Any]], ...],
    ) -> tuple[tuple[ArtifactRef, dict[str, Any]], ...]:
        """Validate typed preimages before a transition can reference them."""

        if not materializations:
            return ()
        evidence_refs = {
            (ref.kind, ref.artifact_id, ref.subject_action_id, ref.content_sha256): ref
            for ref in command.evidence.refs
        }
        prepared: list[tuple[ArtifactRef, dict[str, Any]]] = []
        seen: set[tuple[object, str, str, str]] = set()
        for item in materializations:
            if not isinstance(item, tuple) or len(item) != 2:
                raise ValueError("artifact materialization is invalid")
            ref, payload = item
            if not isinstance(ref, ArtifactRef) or not isinstance(payload, Mapping):
                raise TypeError("artifact materialization requires a typed ref and mapping")
            key = (ref.kind, ref.artifact_id, ref.subject_action_id, ref.content_sha256)
            if key in seen or evidence_refs.get(key) != ref:
                raise ValueError("artifact materialization does not match transition evidence")
            normalized_payload = dict(payload)
            if sha256_payload(normalized_payload) != ref.content_sha256:
                raise ValueError("artifact materialization hash mismatch")
            seen.add(key)
            prepared.append((ref, normalized_payload))
        return tuple(prepared)

    def get_action(self, tenant_id: str, action_id: str) -> StoredActionRecord | None:
        return self._store.get_action_v2(tenant_id, action_id)

    def transitions(self, tenant_id: str, action_id: str) -> tuple[StoredActionTransition, ...]:
        return self._store.transitions_v2(tenant_id, action_id)

    def transition_result_for_command(self, tenant_id: str, command_id: str) -> TransitionActionResult | None:
        lookup = getattr(self._store, "transition_result_for_command_v2", None)
        if not callable(lookup):
            return None
        return lookup(tenant_id, command_id)


def _validate_principal_for_tenant(tenant_id: str, principal: ComponentPrincipalContext) -> None:
    if principal.tenant_id != str(tenant_id or "").strip():
        raise ValueError("principal tenant does not match command tenant")


def _validate_transition_policy(
    command: TransitionActionCommand,
    *,
    principal: ComponentPrincipalContext,
) -> None:
    if not allowed_action_transition_v2(command.expected_state, command.to_state):
        raise ValueError(f"illegal action transition: {command.expected_state.value} -> {command.to_state.value}")
    roles, reason_codes = TRANSITION_POLICY[(command.expected_state, command.to_state)]
    if roles.isdisjoint(principal.allowed_transition_roles):
        raise ValueError(
            "principal role cannot perform transition: "
            f"{command.expected_state.value} -> {command.to_state.value}"
        )
    if command.reason_code not in reason_codes:
        raise ValueError(
            "reason_code not allowed for transition "
            f"{command.expected_state.value} -> {command.to_state.value}: {command.reason_code}"
        )


def _artifact_ref_fingerprints(refs: Iterable[ArtifactRef]) -> list[dict[str, str]]:
    return [
        {
            "tenant_id": ref.tenant_id,
            "kind": ref.kind.value,
            "artifact_id": ref.artifact_id,
            "subject_action_id": ref.subject_action_id,
            "subject_effect_id": ref.subject_effect_id,
            "source_system": ref.source_system,
            "content_sha256": ref.content_sha256,
        }
        for ref in sorted(refs, key=lambda item: (item.tenant_id, item.kind.value, item.artifact_id))
    ]


def create_command_fingerprint(
    command: CreateActionCommand,
    *,
    principal: ComponentPrincipalContext,
) -> str:
    return stable_id(
        "action_creation_command",
        {
            "identity": command.identity.to_dict(),
            "command_id": command.command_id,
            "reason_code": command.reason_code,
            "command_actor_principal_id": principal.principal_id,
            "component_class": principal.component_class,
            "allowed_transition_roles": sorted(principal.allowed_transition_roles),
            "admitted_artifact_refs": _artifact_ref_fingerprints(command.admitted_artifact_refs),
            "schema_version": command.schema_version,
        },
        n=32,
    )


def transition_command_fingerprint(
    command: TransitionActionCommand,
    *,
    principal: ComponentPrincipalContext,
    evidence: TransitionEvidence,
) -> str:
    return stable_id(
        "action_transition_command",
        {
            "tenant_id": command.tenant_id,
            "action_id": command.action_id,
            "expected_state": command.expected_state.value,
            "expected_state_version": command.expected_state_version,
            "to_state": command.to_state.value,
            "command_id": command.command_id,
            "reason_code": command.reason_code,
            "command_actor_principal_id": principal.principal_id,
            "component_class": principal.component_class,
            "allowed_transition_roles": sorted(principal.allowed_transition_roles),
            "evidence_refs": _artifact_ref_fingerprints(evidence.refs),
            "expected_state_hash": evidence.expected_state_hash,
            "observed_state_hash": evidence.observed_state_hash,
            "operation_id": evidence.operation_id,
            "commit_token": evidence.commit_token,
            "schema_version": command.schema_version,
        },
        n=32,
    )


__all__ = [
    "CREATE_ACTION_REASON_CODES",
    "CREATE_ACTION_ROLES",
    "TRANSITION_POLICY",
    "ActionStateStore",
    "CanonicalActionTransitionService",
    "CreateActionCommand",
    "CreateActionResult",
    "InMemoryActionStateStore",
    "StoredActionRecord",
    "StoredActionTransition",
    "TransitionActionCommand",
    "TransitionActionResult",
    "create_command_fingerprint",
    "transition_command_fingerprint",
]
