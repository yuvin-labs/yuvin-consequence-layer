"""Phase 3 delayed-consequence ownership for settlement and compensation."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from yuvin.kernel.action_lifecycle import (
    ActionIdentity,
    ActionState,
    ArtifactKind,
    ArtifactRef,
    ComponentPrincipalContext,
    TransitionEvidence,
)
from yuvin.kernel.action_transition_artifacts import (
    ArtifactResolver,
    InMemoryArtifactResolver,
)
from yuvin.kernel.action_transition_service import (
    CanonicalActionTransitionService,
    CreateActionCommand,
    TransitionActionCommand,
)
from yuvin.kernel.action_proposal_intake_contracts import (
    sha256_payload,
)
from yuvin.kernel.readback import ReadbackDecision
from yuvin.kernel.stable_identity import stable_id


ACTION_DELAYED_CONSEQUENCE_SCHEMA_VERSION = "yuvin.action_delayed_consequence.v1"
COMPENSATION_CAPABILITY_MODES = frozenset({"manual", "adapter"})


@dataclass(frozen=True)
class _DelayedTransitionPlan:
    command: TransitionActionCommand
    artifact_materializations: tuple[tuple[ArtifactRef, Mapping[str, Any]], ...]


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


def _mapping(value: Any) -> dict[str, Any]:
    if isinstance(value, Mapping):
        return dict(value)
    to_dict = getattr(value, "to_dict", None)
    if callable(to_dict):
        converted = to_dict()
        if isinstance(converted, Mapping):
            return dict(converted)
    return {}


@dataclass(frozen=True)
class SettlementObligationCommand:
    tenant_id: str
    obligation_id: str
    action_id: str
    effect_id: str
    readback_plan_id: str
    watch_until: str
    expected_invariants: Mapping[str, Any] = field(default_factory=dict)
    lease_owner_id: str = ""
    process_incarnation_id: str = ""
    lease_ttl_seconds: int = 60
    observed_at: str = ""
    status: str = "pending_settlement"
    command_id: str = ""
    schema_version: str = ACTION_DELAYED_CONSEQUENCE_SCHEMA_VERSION

    def __post_init__(self) -> None:
        for field_name in ("tenant_id", "obligation_id", "action_id", "effect_id", "readback_plan_id", "watch_until"):
            value = str(getattr(self, field_name) or "").strip()
            if not value:
                raise ValueError(f"{field_name} is required")
            object.__setattr__(self, field_name, value)
        object.__setattr__(self, "lease_owner_id", str(self.lease_owner_id or "").strip())
        object.__setattr__(
            self,
            "process_incarnation_id",
            str(self.process_incarnation_id or "").strip() or self.lease_owner_id,
        )
        object.__setattr__(self, "status", str(self.status or "pending_settlement").strip())
        object.__setattr__(self, "lease_ttl_seconds", max(1, int(self.lease_ttl_seconds or 1)))
        object.__setattr__(self, "expected_invariants", dict(self.expected_invariants or {}))
        object.__setattr__(self, "observed_at", str(self.observed_at or "").strip())
        command_id = str(self.command_id or "").strip()
        if not command_id:
            command_id = stable_id("settlement_obligation_command", self.to_dict(include_command=False), n=18)
        object.__setattr__(self, "command_id", command_id)

    def to_dict(self, *, include_command: bool = True) -> dict[str, Any]:
        payload = {
            "tenant_id": self.tenant_id,
            "obligation_id": self.obligation_id,
            "action_id": self.action_id,
            "effect_id": self.effect_id,
            "readback_plan_id": self.readback_plan_id,
            "watch_until": self.watch_until,
            "expected_invariants": dict(self.expected_invariants),
            "lease_owner_id": self.lease_owner_id,
            "process_incarnation_id": self.process_incarnation_id,
            "lease_ttl_seconds": self.lease_ttl_seconds,
            "observed_at": self.observed_at,
            "status": self.status,
            "schema_version": self.schema_version,
        }
        if include_command:
            payload["command_id"] = self.command_id
        return payload


@dataclass(frozen=True)
class SettlementPollCommand:
    tenant_id: str
    action_id: str
    expected_state_version: int
    obligation_id: str
    effect_id: str
    operation_id: str
    commit_token: str
    readback_plan_id: str
    source_system: str
    lease_owner_id: str
    decision: ReadbackDecision
    obligation_lease_id: str = ""
    obligation_lease_epoch: int = 0
    compensation_plan_id: str = ""
    trusted_source_systems: tuple[str, ...] = ()
    command_id: str = ""
    schema_version: str = ACTION_DELAYED_CONSEQUENCE_SCHEMA_VERSION

    def __post_init__(self) -> None:
        for field_name in (
            "tenant_id",
            "action_id",
            "obligation_id",
            "effect_id",
            "operation_id",
            "commit_token",
            "readback_plan_id",
            "source_system",
            "lease_owner_id",
        ):
            value = str(getattr(self, field_name) or "").strip()
            if not value:
                raise ValueError(f"{field_name} is required")
            object.__setattr__(self, field_name, value)
        object.__setattr__(self, "expected_state_version", int(self.expected_state_version))
        if self.expected_state_version < 1:
            raise ValueError("expected_state_version must be positive")
        if not isinstance(self.decision, ReadbackDecision):
            raise TypeError("decision must be ReadbackDecision")
        object.__setattr__(self, "compensation_plan_id", str(self.compensation_plan_id or "").strip())
        object.__setattr__(
            self,
            "obligation_lease_id",
            str(self.obligation_lease_id or "").strip(),
        )
        if int(self.obligation_lease_epoch) < 0:
            raise ValueError("obligation_lease_epoch cannot be negative")
        object.__setattr__(
            self,
            "obligation_lease_epoch",
            int(self.obligation_lease_epoch),
        )
        object.__setattr__(
            self,
            "trusted_source_systems",
            tuple(str(item or "").strip() for item in self.trusted_source_systems if str(item or "").strip()),
        )
        command_id = str(self.command_id or "").strip()
        if not command_id:
            command_id = stable_id(
                "settlement_poll_transition_command",
                {
                    "tenant_id": self.tenant_id,
                    "action_id": self.action_id,
                    "expected_state_version": self.expected_state_version,
                    "obligation_id": self.obligation_id,
                    "decision_id": self.decision.decision_id,
                    "verification_status": self.decision.verification_status,
                    "consistency_status": self.decision.consistency_status,
                },
                n=18,
            )
        object.__setattr__(self, "command_id", command_id)


@dataclass(frozen=True)
class CompensationClaimCommand:
    tenant_id: str
    parent_action_id: str
    expected_parent_state_version: int
    parent_effect_id: str
    compensation_key: str
    claim_owner_id: str
    capability_mode: str
    process_incarnation_id: str = ""
    lease_ttl_seconds: int = 60
    observed_at: str = ""
    command_id: str = ""
    schema_version: str = ACTION_DELAYED_CONSEQUENCE_SCHEMA_VERSION

    def __post_init__(self) -> None:
        for field_name in (
            "tenant_id",
            "parent_action_id",
            "parent_effect_id",
            "compensation_key",
            "claim_owner_id",
            "capability_mode",
        ):
            value = str(getattr(self, field_name) or "").strip()
            if not value:
                raise ValueError(f"{field_name} is required")
            object.__setattr__(self, field_name, value)
        object.__setattr__(self, "expected_parent_state_version", int(self.expected_parent_state_version))
        if self.expected_parent_state_version < 1:
            raise ValueError("expected_parent_state_version must be positive")
        if self.capability_mode not in COMPENSATION_CAPABILITY_MODES:
            raise ValueError("capability_mode must be manual or adapter")
        object.__setattr__(self, "lease_ttl_seconds", max(1, int(self.lease_ttl_seconds or 1)))
        object.__setattr__(self, "observed_at", str(self.observed_at or "").strip())
        object.__setattr__(
            self,
            "process_incarnation_id",
            str(self.process_incarnation_id or "").strip() or self.claim_owner_id,
        )
        command_id = str(self.command_id or "").strip()
        if not command_id:
            command_id = stable_id(
                "compensation_claim_command",
                {
                    "tenant_id": self.tenant_id,
                    "parent_action_id": self.parent_action_id,
                    "parent_effect_id": self.parent_effect_id,
                    "compensation_key": self.compensation_key,
                    "claim_owner_id": self.claim_owner_id,
                    "capability_mode": self.capability_mode,
                },
                n=18,
            )
        object.__setattr__(self, "command_id", command_id)


@dataclass(frozen=True)
class CompensationChildActionCommand:
    tenant_id: str
    parent_action_id: str
    parent_effect_id: str
    compensation_key: str
    child_action_id: str
    action_type: str
    requested_by_principal_id: str
    scope_id: str
    target_hash: str
    parameters_hash: str
    intent_fingerprint: str
    compensation_lease_id: str = ""
    compensation_lease_epoch: int = 0
    process_id: str = ""
    proposal_id: str = ""
    command_id: str = ""
    schema_version: str = ACTION_DELAYED_CONSEQUENCE_SCHEMA_VERSION

    def __post_init__(self) -> None:
        for field_name in (
            "tenant_id",
            "parent_action_id",
            "parent_effect_id",
            "compensation_key",
            "child_action_id",
            "action_type",
            "requested_by_principal_id",
            "scope_id",
            "target_hash",
            "parameters_hash",
            "intent_fingerprint",
        ):
            value = str(getattr(self, field_name) or "").strip()
            if not value:
                raise ValueError(f"{field_name} is required")
            object.__setattr__(self, field_name, value)
        process_id = str(self.process_id or "").strip() or f"process:{self.child_action_id}"
        proposal_id = str(self.proposal_id or "").strip() or f"proposal:{self.child_action_id}"
        object.__setattr__(self, "process_id", process_id)
        object.__setattr__(self, "proposal_id", proposal_id)
        object.__setattr__(
            self,
            "compensation_lease_id",
            str(self.compensation_lease_id or "").strip(),
        )
        if int(self.compensation_lease_epoch) < 0:
            raise ValueError("compensation_lease_epoch cannot be negative")
        object.__setattr__(
            self,
            "compensation_lease_epoch",
            int(self.compensation_lease_epoch),
        )
        command_id = str(self.command_id or "").strip()
        if not command_id:
            command_id = stable_id(
                "compensation_child_create_command",
                {
                    "tenant_id": self.tenant_id,
                    "parent_action_id": self.parent_action_id,
                    "parent_effect_id": self.parent_effect_id,
                    "compensation_key": self.compensation_key,
                    "child_action_id": self.child_action_id,
                },
                n=18,
            )
        object.__setattr__(self, "command_id", command_id)


@dataclass(frozen=True)
class ExistingCompensationChildLinkCommand:
    tenant_id: str
    parent_action_id: str
    parent_effect_id: str
    compensation_key: str
    child_action_id: str
    compensation_lease_id: str = ""
    compensation_lease_epoch: int = 0
    command_id: str = ""
    schema_version: str = ACTION_DELAYED_CONSEQUENCE_SCHEMA_VERSION

    def __post_init__(self) -> None:
        for field_name in (
            "tenant_id",
            "parent_action_id",
            "parent_effect_id",
            "compensation_key",
            "child_action_id",
        ):
            value = str(getattr(self, field_name) or "").strip()
            if not value:
                raise ValueError(f"{field_name} is required")
            object.__setattr__(self, field_name, value)
        object.__setattr__(
            self,
            "compensation_lease_id",
            str(self.compensation_lease_id or "").strip(),
        )
        if int(self.compensation_lease_epoch) < 0:
            raise ValueError("compensation_lease_epoch cannot be negative")
        object.__setattr__(
            self,
            "compensation_lease_epoch",
            int(self.compensation_lease_epoch),
        )
        command_id = str(self.command_id or "").strip() or stable_id(
            "compensation_existing_child_link",
            {
                "tenant_id": self.tenant_id,
                "parent_action_id": self.parent_action_id,
                "parent_effect_id": self.parent_effect_id,
                "compensation_key": self.compensation_key,
                "child_action_id": self.child_action_id,
            },
            n=18,
        )
        object.__setattr__(self, "command_id", command_id)


@dataclass(frozen=True)
class CompensationResolutionCommand:
    tenant_id: str
    parent_action_id: str
    expected_parent_state_version: int
    parent_effect_id: str
    compensation_key: str
    child_action_id: str
    operation_id: str
    commit_token: str
    readback_plan_id: str
    source_system: str
    remediation_readback: ReadbackDecision
    command_id: str = ""
    schema_version: str = ACTION_DELAYED_CONSEQUENCE_SCHEMA_VERSION

    def __post_init__(self) -> None:
        for field_name in (
            "tenant_id",
            "parent_action_id",
            "parent_effect_id",
            "compensation_key",
            "child_action_id",
            "operation_id",
            "commit_token",
            "readback_plan_id",
            "source_system",
        ):
            value = str(getattr(self, field_name) or "").strip()
            if not value:
                raise ValueError(f"{field_name} is required")
            object.__setattr__(self, field_name, value)
        object.__setattr__(self, "expected_parent_state_version", int(self.expected_parent_state_version))
        if self.expected_parent_state_version < 1:
            raise ValueError("expected_parent_state_version must be positive")
        if not isinstance(self.remediation_readback, ReadbackDecision):
            raise TypeError("remediation_readback must be ReadbackDecision")
        command_id = str(self.command_id or "").strip()
        if not command_id:
            command_id = stable_id(
                "parent_compensation_verified_command",
                {
                    "tenant_id": self.tenant_id,
                    "parent_action_id": self.parent_action_id,
                    "expected_parent_state_version": self.expected_parent_state_version,
                    "parent_effect_id": self.parent_effect_id,
                    "compensation_key": self.compensation_key,
                    "child_action_id": self.child_action_id,
                    "decision_id": self.remediation_readback.decision_id,
                },
                n=18,
            )
        object.__setattr__(self, "command_id", command_id)


@dataclass(frozen=True)
class CompensationFailureCommand:
    tenant_id: str
    parent_action_id: str
    expected_parent_state_version: int
    parent_effect_id: str
    compensation_key: str
    child_action_id: str
    reason_code: str
    failure_evidence: Mapping[str, Any]
    command_id: str = ""
    schema_version: str = ACTION_DELAYED_CONSEQUENCE_SCHEMA_VERSION

    def __post_init__(self) -> None:
        for field_name in (
            "tenant_id",
            "parent_action_id",
            "parent_effect_id",
            "compensation_key",
            "child_action_id",
            "reason_code",
        ):
            value = str(getattr(self, field_name) or "").strip()
            if not value:
                raise ValueError(f"{field_name} is required")
            object.__setattr__(self, field_name, value)
        object.__setattr__(self, "expected_parent_state_version", int(self.expected_parent_state_version))
        if self.expected_parent_state_version < 1:
            raise ValueError("expected_parent_state_version must be positive")
        object.__setattr__(self, "failure_evidence", dict(self.failure_evidence or {}))
        command_id = str(self.command_id or "").strip()
        if not command_id:
            command_id = stable_id(
                "parent_compensation_failed_command",
                {
                    "tenant_id": self.tenant_id,
                    "parent_action_id": self.parent_action_id,
                    "expected_parent_state_version": self.expected_parent_state_version,
                    "parent_effect_id": self.parent_effect_id,
                    "compensation_key": self.compensation_key,
                    "child_action_id": self.child_action_id,
                    "reason_code": self.reason_code,
                    "failure_evidence": _plain(self.failure_evidence),
                },
                n=18,
            )
        object.__setattr__(self, "command_id", command_id)


@dataclass(frozen=True)
class DelayedConsequenceResult:
    record: Any | None = None
    transition: Any | None = None
    obligation: Mapping[str, Any] = field(default_factory=dict)
    compensation_claim: Mapping[str, Any] = field(default_factory=dict)
    applied: bool = False
    pending_reason: str = ""
    event_id: str = ""
    receipt_id: str = ""
    idempotent_replay: bool = False
    schema_version: str = ACTION_DELAYED_CONSEQUENCE_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "record": self.record.to_dict() if hasattr(self.record, "to_dict") else self.record,
            "transition": (
                self.transition.to_dict()
                if self.transition is not None and hasattr(self.transition, "to_dict")
                else self.transition
            ),
            "obligation": dict(self.obligation),
            "compensation_claim": dict(self.compensation_claim),
            "applied": self.applied,
            "pending_reason": self.pending_reason,
            "event_id": self.event_id,
            "receipt_id": self.receipt_id,
            "idempotent_replay": self.idempotent_replay,
            "schema_version": self.schema_version,
        }


class CanonicalActionDelayedConsequenceService:
    """Lease delayed consequences and close them through canonical transitions."""

    def __init__(
        self,
        *,
        store: Any,
        transition_service: CanonicalActionTransitionService,
        artifact_resolver: ArtifactResolver | None = None,
    ) -> None:
        self._store = store
        self._transition_service = transition_service
        self._artifact_resolver = artifact_resolver or InMemoryArtifactResolver(())

    def create_or_claim_settlement_obligation(
        self,
        command: SettlementObligationCommand,
    ) -> DelayedConsequenceResult:
        upsert = getattr(self._store, "upsert_action_obligation_v2", None)
        claim = getattr(self._store, "claim_action_obligation_lease_v2", None)
        if not callable(upsert) or not callable(claim):
            raise ValueError("delayed consequence store must support action obligations")
        obligation = upsert(
            tenant_id=command.tenant_id,
            obligation_id=command.obligation_id,
            action_id=command.action_id,
            effect_id=command.effect_id,
            readback_plan_id=command.readback_plan_id,
            watch_until=command.watch_until,
            status=command.status,
            payload={
                "expected_invariants": dict(command.expected_invariants),
                "command_id": command.command_id,
                "schema_version": command.schema_version,
            },
        )
        if command.lease_owner_id:
            leased = claim(
                tenant_id=command.tenant_id,
                obligation_id=command.obligation_id,
                owner_id=command.lease_owner_id,
                process_incarnation_id=command.process_incarnation_id,
                ttl_seconds=command.lease_ttl_seconds,
                now=command.observed_at,
            )
            if leased is None:
                return DelayedConsequenceResult(
                    record=_current_record(self._store, command.tenant_id, command.action_id),
                    obligation=obligation,
                    applied=False,
                    pending_reason="obligation_lease_unavailable",
                )
            obligation = leased
        return DelayedConsequenceResult(
            record=_current_record(self._store, command.tenant_id, command.action_id),
            obligation=obligation,
            applied=True,
            idempotent_replay=bool(obligation.get("idempotent_replay")),
        )

    def apply_settlement_poll(self, command: SettlementPollCommand) -> DelayedConsequenceResult:
        obligation = _action_obligation(self._store, command.tenant_id, command.obligation_id)
        if obligation.get("action_id") != command.action_id or obligation.get("effect_id") != command.effect_id:
            raise ValueError("settlement obligation is not bound to action/effect")
        if obligation.get("lease_owner_id") != command.lease_owner_id:
            return DelayedConsequenceResult(
                record=_current_record(self._store, command.tenant_id, command.action_id),
                obligation=obligation,
                applied=False,
                pending_reason="obligation_lease_required",
            )
        if command.obligation_lease_id and (
            obligation.get("lease_id") != command.obligation_lease_id
            or int(obligation.get("lease_epoch") or 0)
            != command.obligation_lease_epoch
        ):
            return DelayedConsequenceResult(
                record=_current_record(self._store, command.tenant_id, command.action_id),
                obligation=obligation,
                applied=False,
                pending_reason="stale_obligation_lease",
            )
        gap = _readback_binding_gap(
            command.decision,
            action_id=command.action_id,
            effect_id=command.effect_id,
            operation_id=command.operation_id,
            commit_token=command.commit_token,
            readback_plan_id=command.readback_plan_id,
            source_system=command.source_system,
            trusted_source_systems=command.trusted_source_systems,
        )
        if gap:
            return DelayedConsequenceResult(
                record=_current_record(self._store, command.tenant_id, command.action_id),
                obligation=obligation,
                applied=False,
                pending_reason=gap,
            )
        target = _settlement_target(command.decision)
        if target is None:
            return DelayedConsequenceResult(
                record=_current_record(self._store, command.tenant_id, command.action_id),
                obligation=obligation,
                applied=False,
                pending_reason="settlement_observation_unresolved",
            )

        transition_plan = _settlement_transition_command(
            command,
            target_state=target[0],
            reason_code=target[1],
        )
        transition_result = self._transition_service.transition(
            transition_plan.command,
            principal=_component_principal(command.tenant_id, "settlement_kernel"),
            **self._artifact_materialization_kwargs(transition_plan),
        )
        _update_obligation_status(
            self._store,
            tenant_id=command.tenant_id,
            obligation_id=command.obligation_id,
            status="settled" if target[0] == ActionState.VERIFIED else "compensation_required",
            observation={"decision_id": command.decision.decision_id, "action_state": target[0].value},
            expected_lease_id=command.obligation_lease_id,
            expected_lease_epoch=command.obligation_lease_epoch,
        )
        return DelayedConsequenceResult(
            record=transition_result.record,
            transition=transition_result.transition,
            obligation=_action_obligation(self._store, command.tenant_id, command.obligation_id),
            applied=True,
            event_id=transition_result.event_id,
            receipt_id=transition_result.receipt_id,
            idempotent_replay=transition_result.idempotent_replay,
        )

    def claim_compensation(self, command: CompensationClaimCommand) -> DelayedConsequenceResult:
        parent = _current_record(self._store, command.tenant_id, command.parent_action_id)
        if parent.state != ActionState.COMPENSATION_REQUIRED or parent.state_version != command.expected_parent_state_version:
            raise ValueError(
                "stale action state: "
                f"expected COMPENSATION_REQUIRED/{command.expected_parent_state_version}, "
                f"got {parent.state.value}/{parent.state_version}"
            )
        claim = getattr(self._store, "claim_compensation_v2", None)
        if not callable(claim):
            raise ValueError("delayed consequence store must support compensation claims")
        stored = claim(
            tenant_id=command.tenant_id,
            compensation_key=command.compensation_key,
            parent_action_id=command.parent_action_id,
            parent_effect_id=command.parent_effect_id,
            claim_owner_id=command.claim_owner_id,
            process_incarnation_id=command.process_incarnation_id,
            capability_mode=command.capability_mode,
            ttl_seconds=command.lease_ttl_seconds,
            now=command.observed_at,
            payload={
                "command_id": command.command_id,
                "manual_capability_notice": (
                    "manual_compensation_required" if command.capability_mode == "manual" else ""
                ),
            },
        )
        return DelayedConsequenceResult(
            record=parent,
            compensation_claim=stored,
            applied=True,
            idempotent_replay=bool(stored.get("idempotent_replay")),
        )

    def create_compensation_child_action(self, command: CompensationChildActionCommand) -> DelayedConsequenceResult:
        parent = _current_record(self._store, command.tenant_id, command.parent_action_id)
        if parent.state != ActionState.COMPENSATION_REQUIRED:
            raise ValueError(f"parent action is not compensation required: {parent.state.value}")
        claim = _compensation_claim(self._store, command.tenant_id, command.compensation_key)
        if claim.get("parent_action_id") != command.parent_action_id or claim.get("parent_effect_id") != command.parent_effect_id:
            raise ValueError("compensation claim is not bound to parent action/effect")

        create_result = self._transition_service.create(
            CreateActionCommand(
                identity=ActionIdentity(
                    tenant_id=command.tenant_id,
                    action_id=command.child_action_id,
                    process_id=command.process_id,
                    proposal_id=command.proposal_id,
                    action_type=command.action_type,
                    requested_by_principal_id=command.requested_by_principal_id,
                    scope_id=command.scope_id,
                    target_hash=command.target_hash,
                    parameters_hash=command.parameters_hash,
                    intent_fingerprint=command.intent_fingerprint,
                    parent_action_id=command.parent_action_id,
                    action_relationship="compensation_for",
                ),
                command_id=command.command_id,
                reason_code="proposal_admitted",
            ),
            principal=ComponentPrincipalContext(
                tenant_id=command.tenant_id,
                principal_id="kernel:compensation_kernel",
                component_class="compensation_kernel",
                allowed_transition_roles=("create_action",),
            ),
        )
        link = getattr(self._store, "link_compensation_child_v2", None)
        if not callable(link):
            raise ValueError("delayed consequence store must link compensation children")
        stored_claim = link(
            tenant_id=command.tenant_id,
            compensation_key=command.compensation_key,
            parent_action_id=command.parent_action_id,
            parent_effect_id=command.parent_effect_id,
            child_action_id=command.child_action_id,
            expected_lease_id=command.compensation_lease_id,
            expected_lease_epoch=command.compensation_lease_epoch,
        )
        return DelayedConsequenceResult(
            record=create_result.record,
            compensation_claim=stored_claim,
            applied=True,
            event_id=create_result.event_id,
            receipt_id=create_result.receipt_id,
            idempotent_replay=create_result.idempotent_replay or bool(stored_claim.get("idempotent_replay")),
        )

    def link_existing_compensation_child_action(
        self,
        command: ExistingCompensationChildLinkCommand,
    ) -> DelayedConsequenceResult:
        parent = _current_record(
            self._store,
            command.tenant_id,
            command.parent_action_id,
        )
        if parent.state != ActionState.COMPENSATION_REQUIRED:
            raise ValueError(
                f"parent action is not compensation required: {parent.state.value}"
            )
        claim = _compensation_claim(
            self._store,
            command.tenant_id,
            command.compensation_key,
        )
        _validate_claim_child(command, claim)
        child = _current_record(
            self._store,
            command.tenant_id,
            command.child_action_id,
        )
        link = getattr(self._store, "link_compensation_child_v2", None)
        if not callable(link):
            raise ValueError("delayed consequence store must link compensation children")
        stored_claim = link(
            tenant_id=command.tenant_id,
            compensation_key=command.compensation_key,
            parent_action_id=command.parent_action_id,
            parent_effect_id=command.parent_effect_id,
            child_action_id=command.child_action_id,
            expected_lease_id=command.compensation_lease_id,
            expected_lease_epoch=command.compensation_lease_epoch,
        )
        return DelayedConsequenceResult(
            record=child,
            compensation_claim=stored_claim,
            applied=True,
            receipt_id=stable_id(
                "compensation_child_link_receipt",
                {
                    "command_id": command.command_id,
                    "child_action_id": command.child_action_id,
                    "child_state_version": child.state_version,
                },
                n=18,
            ),
            idempotent_replay=bool(stored_claim.get("idempotent_replay")),
        )

    def complete_parent_compensation(self, command: CompensationResolutionCommand) -> DelayedConsequenceResult:
        parent = _current_record(self._store, command.tenant_id, command.parent_action_id)
        if (
            parent.state != ActionState.COMPENSATION_REQUIRED
            or parent.state_version != command.expected_parent_state_version
        ):
            raise ValueError(
                "stale action state: "
                f"expected COMPENSATION_REQUIRED/{command.expected_parent_state_version}, "
                f"got {parent.state.value}/{parent.state_version}"
            )
        claim = _compensation_claim(self._store, command.tenant_id, command.compensation_key)
        _validate_claim_child(command, claim)
        child = _current_record(self._store, command.tenant_id, command.child_action_id)
        if child.identity.parent_action_id and (
            child.identity.parent_action_id != command.parent_action_id
            or child.identity.action_relationship != "compensation_for"
        ):
            raise ValueError("compensation child is not linked to parent action")
        if child.state != ActionState.VERIFIED:
            return DelayedConsequenceResult(
                record=parent,
                compensation_claim=claim,
                applied=False,
                pending_reason="compensation_child_not_verified",
            )
        gap = _verified_readback_gap(
            command.remediation_readback,
            action_id=command.parent_action_id,
            effect_id=command.parent_effect_id,
            operation_id=command.operation_id,
            commit_token=command.commit_token,
            readback_plan_id=command.readback_plan_id,
            source_system=command.source_system,
        )
        if gap:
            return DelayedConsequenceResult(
                record=parent,
                compensation_claim=claim,
                applied=False,
                pending_reason="parent_remediation_readback_required",
            )

        transition_plan = _compensation_completed_transition_command(
            command,
            child_state_version=child.state_version,
        )
        transition_result = self._transition_service.transition(
            transition_plan.command,
            principal=_component_principal(command.tenant_id, "compensation_kernel"),
            **self._artifact_materialization_kwargs(transition_plan),
        )
        return DelayedConsequenceResult(
            record=transition_result.record,
            transition=transition_result.transition,
            compensation_claim=claim,
            applied=True,
            event_id=transition_result.event_id,
            receipt_id=transition_result.receipt_id,
            idempotent_replay=transition_result.idempotent_replay,
        )

    def fail_parent_compensation(self, command: CompensationFailureCommand) -> DelayedConsequenceResult:
        if not command.failure_evidence:
            return DelayedConsequenceResult(
                record=_current_record(self._store, command.tenant_id, command.parent_action_id),
                applied=False,
                pending_reason="compensation_failure_evidence_required",
            )
        parent = _current_record(self._store, command.tenant_id, command.parent_action_id)
        if (
            parent.state != ActionState.COMPENSATION_REQUIRED
            or parent.state_version != command.expected_parent_state_version
        ):
            raise ValueError(
                "stale action state: "
                f"expected COMPENSATION_REQUIRED/{command.expected_parent_state_version}, "
                f"got {parent.state.value}/{parent.state_version}"
            )
        claim = _compensation_claim(self._store, command.tenant_id, command.compensation_key)
        _validate_claim_child(command, claim)
        transition_plan = _compensation_failed_transition_command(command)
        transition_result = self._transition_service.transition(
            transition_plan.command,
            principal=_component_principal(command.tenant_id, "compensation_worker"),
            **self._artifact_materialization_kwargs(transition_plan),
        )
        return DelayedConsequenceResult(
            record=transition_result.record,
            transition=transition_result.transition,
            compensation_claim=claim,
            applied=True,
            event_id=transition_result.event_id,
            receipt_id=transition_result.receipt_id,
            idempotent_replay=transition_result.idempotent_replay,
        )

    def _artifact_materialization_kwargs(
        self,
        transition_plan: _DelayedTransitionPlan,
    ) -> dict[str, tuple[tuple[ArtifactRef, Mapping[str, Any]], ...]]:
        if self._transition_service.supports_atomic_artifact_materializations:
            return {
                "artifact_materializations": transition_plan.artifact_materializations,
            }
        return {}


def _component_principal(tenant_id: str, role: str) -> ComponentPrincipalContext:
    return ComponentPrincipalContext(
        tenant_id=tenant_id,
        principal_id=f"kernel:{role}",
        component_class=role,
        allowed_transition_roles=(role,),
    )


def _current_record(store: Any, tenant_id: str, action_id: str) -> Any:
    get_action = getattr(store, "get_action_v2", None)
    if not callable(get_action):
        raise ValueError("delayed consequence store must expose get_action_v2")
    record = get_action(tenant_id, action_id)
    if record is None:
        raise ValueError(f"unknown action_id: {action_id}")
    return record


def _action_obligation(store: Any, tenant_id: str, obligation_id: str) -> dict[str, Any]:
    getter = getattr(store, "action_obligation_v2", None)
    if not callable(getter):
        raise ValueError("delayed consequence store must expose action_obligation_v2")
    obligation = getter(tenant_id, obligation_id)
    if obligation is None:
        raise ValueError(f"unknown obligation_id: {obligation_id}")
    return dict(obligation)


def _compensation_claim(store: Any, tenant_id: str, compensation_key: str) -> dict[str, Any]:
    getter = getattr(store, "compensation_claim_v2", None)
    if not callable(getter):
        raise ValueError("delayed consequence store must expose compensation_claim_v2")
    claim = getter(tenant_id, compensation_key)
    if claim is None:
        raise ValueError(f"unknown compensation_key: {compensation_key}")
    return dict(claim)


def _update_obligation_status(
    store: Any,
    *,
    tenant_id: str,
    obligation_id: str,
    status: str,
    observation: Mapping[str, Any],
    expected_lease_id: str = "",
    expected_lease_epoch: int = 0,
) -> None:
    update = getattr(store, "update_action_obligation_status_v2", None)
    if callable(update):
        update(
            tenant_id=tenant_id,
            obligation_id=obligation_id,
            status=status,
            observation=observation,
            expected_lease_id=expected_lease_id,
            expected_lease_epoch=expected_lease_epoch,
        )


def _readback_binding_gap(
    decision: ReadbackDecision,
    *,
    action_id: str,
    effect_id: str,
    operation_id: str,
    commit_token: str,
    readback_plan_id: str,
    source_system: str,
    trusted_source_systems: tuple[str, ...] = (),
) -> str:
    trusted = trusted_source_systems or (source_system,)
    if decision.source_system not in trusted or decision.source_system != source_system:
        return "untrusted_readback_source"
    if decision.plan_id != readback_plan_id:
        return "readback_plan_mismatch"
    binding = _mapping(_mapping(decision.metadata).get("source_binding") or {})
    required = {
        "action_id": action_id,
        "effect_id": effect_id,
        "operation_id": operation_id,
        "commit_token": commit_token,
        "readback_plan_id": readback_plan_id,
        "source_system": source_system,
    }
    if any(str(binding.get(key) or "").strip() != value for key, value in required.items()):
        return "source_identity_binding_required"
    return ""


def _verified_readback_gap(decision: ReadbackDecision, **kwargs: Any) -> str:
    gap = _readback_binding_gap(decision, **kwargs)
    if gap:
        return gap
    status = str(decision.verification_status or "").strip().lower()
    consistency = str(decision.consistency_status or "").strip().lower()
    if status not in {"readback_verified", "verified", "source_of_truth_verified"}:
        return "readback_not_verified"
    if not decision.observed or not decision.commit_token_observed or consistency != "consistent":
        return "readback_not_source_verified"
    return ""


def _settlement_target(decision: ReadbackDecision) -> tuple[ActionState, str] | None:
    status = str(decision.verification_status or "").strip().lower()
    consistency = str(decision.consistency_status or "").strip().lower()
    if status in {"readback_verified", "verified", "source_of_truth_verified"}:
        if decision.observed and decision.commit_token_observed and consistency == "consistent":
            return (ActionState.VERIFIED, "settlement_verified")
        return None
    if status in {"needs_compensation", "compensation_required"} or consistency == "diverged":
        return (ActionState.COMPENSATION_REQUIRED, "source_diverged")
    if status in {"failed_settlement", "settlement_deadline_exceeded"}:
        return (ActionState.COMPENSATION_REQUIRED, "settlement_deadline_exceeded")
    return None


def _artifact_payload(
    *,
    tenant_id: str,
    action_id: str,
    effect_id: str,
    kind: ArtifactKind,
    artifact_id: str,
    payload: Mapping[str, Any],
) -> dict[str, Any]:
    return {
        "tenant_id": tenant_id,
        "action_id": action_id,
        "effect_id": effect_id,
        "kind": kind.value,
        "artifact_id": artifact_id,
        "payload": _plain(payload),
    }


def _materialized_artifact(
    *,
    tenant_id: str,
    action_id: str,
    effect_id: str,
    kind: ArtifactKind,
    artifact_id: str,
    source_system: str,
    payload: Mapping[str, Any],
) -> tuple[ArtifactRef, dict[str, Any]]:
    materialized_payload = _artifact_payload(
        tenant_id=tenant_id,
        action_id=action_id,
        effect_id=effect_id,
        kind=kind,
        artifact_id=artifact_id,
        payload=payload,
    )
    return (
        ArtifactRef(
            tenant_id=tenant_id,
            kind=kind,
            artifact_id=artifact_id,
            subject_action_id=action_id,
            subject_effect_id=effect_id,
            source_system=source_system,
            content_sha256=sha256_payload(materialized_payload),
        ),
        materialized_payload,
    )


def _settlement_transition_command(
    command: SettlementPollCommand,
    *,
    target_state: ActionState,
    reason_code: str,
) -> _DelayedTransitionPlan:
    materializations = [
        _materialized_artifact(
            tenant_id=command.tenant_id,
            action_id=command.action_id,
            effect_id=command.effect_id,
            kind=ArtifactKind.READBACK_DECISION,
            artifact_id=f"readback-decision:{command.decision.decision_id}",
            source_system=command.source_system,
            payload=command.decision.to_dict(),
        )
    ]
    if target_state == ActionState.COMPENSATION_REQUIRED:
        materializations.append(
            _materialized_artifact(
                tenant_id=command.tenant_id,
                action_id=command.action_id,
                effect_id=command.effect_id,
                kind=ArtifactKind.COMPENSATION_PLAN,
                artifact_id=command.compensation_plan_id
                or stable_id("settlement-compensation-plan", command.decision.to_dict(), n=18),
                source_system=command.source_system,
                payload={"reason_code": reason_code, "obligation_id": command.obligation_id},
            )
        )
    refs = tuple(ref for ref, _payload in materializations)
    transition_command = TransitionActionCommand(
        tenant_id=command.tenant_id,
        action_id=command.action_id,
        expected_state=ActionState.SETTLEMENT_PENDING,
        expected_state_version=command.expected_state_version,
        to_state=target_state,
        command_id=command.command_id,
        reason_code=reason_code,
        evidence=TransitionEvidence(
            refs=tuple(refs),
            operation_id=command.operation_id,
            commit_token=command.commit_token,
            observed_state_hash=stable_id("settlement-observed-state", command.decision.state, n=32),
        ),
    )
    return _DelayedTransitionPlan(
        command=transition_command,
        artifact_materializations=tuple(materializations),
    )


def _compensation_completed_transition_command(
    command: CompensationResolutionCommand,
    *,
    child_state_version: int,
) -> _DelayedTransitionPlan:
    child_ref, child_payload = _materialized_artifact(
        tenant_id=command.tenant_id,
        action_id=command.parent_action_id,
        effect_id=command.parent_effect_id,
        kind=ArtifactKind.COMPENSATION_CHILD_ACTION,
        artifact_id=f"compensation-child:{command.child_action_id}",
        source_system="compensation_kernel",
        payload={"child_action_id": command.child_action_id, "child_state_version": child_state_version},
    )
    readback_ref, readback_payload = _materialized_artifact(
        tenant_id=command.tenant_id,
        action_id=command.parent_action_id,
        effect_id=command.parent_effect_id,
        kind=ArtifactKind.COMPENSATION_READBACK,
        artifact_id=f"compensation-readback:{command.remediation_readback.decision_id}",
        source_system=command.source_system,
        payload=command.remediation_readback.to_dict(),
    )
    transition_command = TransitionActionCommand(
        tenant_id=command.tenant_id,
        action_id=command.parent_action_id,
        expected_state=ActionState.COMPENSATION_REQUIRED,
        expected_state_version=command.expected_parent_state_version,
        to_state=ActionState.COMPENSATED,
        command_id=command.command_id,
        reason_code="compensation_verified",
        evidence=TransitionEvidence(
            refs=(child_ref, readback_ref),
            operation_id=command.operation_id,
            commit_token=command.commit_token,
            observed_state_hash=stable_id("parent-remediation-state", command.remediation_readback.state, n=32),
        ),
    )
    return _DelayedTransitionPlan(
        command=transition_command,
        artifact_materializations=(
            (child_ref, child_payload),
            (readback_ref, readback_payload),
        ),
    )


def _compensation_failed_transition_command(command: CompensationFailureCommand) -> _DelayedTransitionPlan:
    failure_ref, failure_payload = _materialized_artifact(
        tenant_id=command.tenant_id,
        action_id=command.parent_action_id,
        effect_id=command.parent_effect_id,
        kind=ArtifactKind.COMPENSATION_FAILURE,
        artifact_id=stable_id(
            "compensation-failure",
            {
                "compensation_key": command.compensation_key,
                "child_action_id": command.child_action_id,
                "reason_code": command.reason_code,
                "failure_evidence": _plain(command.failure_evidence),
            },
            n=18,
        ),
        source_system="compensation_worker",
        payload=command.failure_evidence,
    )
    transition_command = TransitionActionCommand(
        tenant_id=command.tenant_id,
        action_id=command.parent_action_id,
        expected_state=ActionState.COMPENSATION_REQUIRED,
        expected_state_version=command.expected_parent_state_version,
        to_state=ActionState.COMPENSATION_FAILED,
        command_id=command.command_id,
        reason_code=command.reason_code,
        evidence=TransitionEvidence(refs=(failure_ref,), observed_state_hash=failure_ref.content_sha256),
    )
    return _DelayedTransitionPlan(
        command=transition_command,
        artifact_materializations=((failure_ref, failure_payload),),
    )


def _validate_claim_child(command: Any, claim: Mapping[str, Any]) -> None:
    if claim.get("parent_action_id") != command.parent_action_id or claim.get("parent_effect_id") != command.parent_effect_id:
        raise ValueError("compensation claim is not bound to parent action/effect")
    child_action_id = str(claim.get("child_action_id") or "")
    if child_action_id and child_action_id != command.child_action_id:
        raise ValueError("compensation claim is linked to a different child action")


__all__ = [
    "ACTION_DELAYED_CONSEQUENCE_SCHEMA_VERSION",
    "CanonicalActionDelayedConsequenceService",
    "CompensationChildActionCommand",
    "CompensationClaimCommand",
    "CompensationFailureCommand",
    "CompensationResolutionCommand",
    "DelayedConsequenceResult",
    "ExistingCompensationChildLinkCommand",
    "SettlementObligationCommand",
    "SettlementPollCommand",
]
