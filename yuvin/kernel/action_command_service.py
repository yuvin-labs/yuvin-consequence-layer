"""Phase 5 action command service.

The service maps operator/API commands to kernel-owned transitions or subordinate
records. It never accepts caller-supplied target, parameters, authority,
effect identity, readback result, or completion state.
"""
from __future__ import annotations

from dataclasses import dataclass
from collections.abc import Callable, Mapping
import logging
from typing import Any

from yuvin.kernel.action_command_contracts import (
    ActionCommandKind,
    ActionCommandRequest,
    TrustedActionPrincipal,
)
from yuvin.kernel.action_command_journal import InMemoryActionCommandJournal
from yuvin.kernel.action_command_work import (
    ActionCommandWorkRequest,
    CompensationCommandOwner,
    InMemoryActionCommandWorkQueue,
    ReadbackCommandOwner,
)
from yuvin.kernel.action_descriptor_store import InMemoryActionDescriptorStore
from yuvin.kernel.action_lifecycle import (
    ArtifactKind,
    ArtifactRef,
    ComponentPrincipalContext,
    TransitionEvidence,
    ActionState,
)
from yuvin.kernel.action_proof_holds import InMemoryProofHoldStore, ProofHoldRecord
from yuvin.kernel.action_read_models import CanonicalActionView, canonical_payload_hash
from yuvin.kernel.action_transition_artifacts import ArtifactResolver, InMemoryArtifactResolver
from yuvin.kernel.action_transition_service import (
    CanonicalActionTransitionService,
    TransitionActionCommand,
    TransitionActionResult,
)
from yuvin.kernel.stable_identity import stable_id


ACTION_COMMAND_SERVICE_SCHEMA_VERSION = "yuvin.action_command_service.v1"
LOGGER = logging.getLogger(__name__)


class ActionCommandError(RuntimeError):
    def __init__(self, code: str, message: str, *, executed: bool = False) -> None:
        super().__init__(message)
        self.code = code
        self.executed = executed


@dataclass(frozen=True)
class ActionCommandResult:
    command: ActionCommandRequest
    view: CanonicalActionView
    status: str
    transition: TransitionActionResult | None = None
    proof_hold: ProofHoldRecord | None = None
    work_request: ActionCommandWorkRequest | None = None
    idempotent_replay: bool = False
    receipt_ids: tuple[str, ...] = ()
    schema_version: str = ACTION_COMMAND_SERVICE_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "status": self.status,
            "command": self.command.to_dict(),
            "action": self.view.to_dict(),
            "transition": self.transition.to_dict() if self.transition else None,
            "proof_hold": self.proof_hold.to_dict() if self.proof_hold else None,
            "work_request": self.work_request.to_dict() if self.work_request else None,
            "idempotent_replay": self.idempotent_replay,
            "receipt_ids": list(self.receipt_ids),
            "executed": False,
        }


class SimpleAuthorityService:
    """Minimal authority adapter for Phase 5 command tests and local console use."""

    def authorize(self, *, actor: TrustedActionPrincipal, command: ActionCommandRequest) -> None:
        if not actor.has_role("authority", "operator_command"):
            raise ActionCommandError("operator_command_required", "command requires trusted operator context")
        if command.command == ActionCommandKind.APPROVE and not actor.has_role("authority"):
            raise ActionCommandError("authority_required", "approval requires trusted authority role")
        if command.command in {ActionCommandKind.DENY, ActionCommandKind.CANCEL} and not actor.has_role(
            "authority",
            "operator_command",
        ):
            raise ActionCommandError("operator_command_required", "command requires trusted operator role")


class FailClosedAuthorityService(SimpleAuthorityService):
    """Production containment when proof-carrying authority is unavailable."""

    def authorize(self, *, actor: TrustedActionPrincipal, command: ActionCommandRequest) -> None:
        super().authorize(actor=actor, command=command)
        if command.command == ActionCommandKind.APPROVE:
            raise ActionCommandError(
                "authority_closure_required",
                "approval is blocked until proof-carrying authority and deployment signing are configured",
            )


class ActionCommandService:
    def __init__(
        self,
        *,
        transition_service: CanonicalActionTransitionService,
        descriptor_store: InMemoryActionDescriptorStore | None = None,
        proof_hold_store: InMemoryProofHoldStore | None = None,
        command_journal: InMemoryActionCommandJournal | None = None,
        artifact_resolver: ArtifactResolver | None = None,
        authority_service: SimpleAuthorityService | None = None,
        readback_owner: ReadbackCommandOwner | None = None,
        compensation_owner: CompensationCommandOwner | None = None,
        evidence_admission_service: Any | None = None,
        post_command_hook: Callable[[ActionCommandResult], None] | None = None,
    ) -> None:
        self._transition_service = transition_service
        self._descriptor_store = descriptor_store or InMemoryActionDescriptorStore()
        self._proof_holds = proof_hold_store or InMemoryProofHoldStore()
        self._journal = command_journal or InMemoryActionCommandJournal()
        self._artifact_resolver = artifact_resolver or getattr(transition_service, "_artifact_resolver", None)
        self._authority = authority_service or SimpleAuthorityService()
        work_queue = InMemoryActionCommandWorkQueue()
        self._readback_owner = readback_owner or ReadbackCommandOwner(work_queue)
        self._compensation_owner = compensation_owner or CompensationCommandOwner(work_queue)
        self._evidence_admission_service = evidence_admission_service
        self._post_command_hook = post_command_hook

    def set_post_command_hook(
        self,
        hook: Callable[[ActionCommandResult], None] | None,
    ) -> None:
        """Attach the app-owned, enqueue-only follow-up hook.

        The hook is not an action writer.  It is used by the canonical flow to
        put an already-authorized action onto its durable worker queue.  A
        temporary queue failure must never roll back or misreport a committed
        approval command, so hook errors are deliberately isolated.
        """

        if hook is not None and not callable(hook):
            raise TypeError("post_command_hook must be callable")
        if self._post_command_hook is not None and hook is not self._post_command_hook:
            raise ValueError("post_command_hook is already configured")
        self._post_command_hook = hook

    def handle(self, command: ActionCommandRequest) -> ActionCommandResult:
        fingerprint = canonical_payload_hash(command.to_dict(include_actor=True))
        existing = self._journal.get(command.tenant_id, command.command_id)
        binding_reserved = False
        if existing is not None:
            if existing.fingerprint != fingerprint:
                raise ActionCommandError("command_id_conflict", f"conflicting command_id reuse: {command.command_id}")
            status = str(existing.result.get("status") or "")
            if status == "binding_reserved":
                recovered = self._recover_unjournaled_result(command)
                if recovered is None:
                    raise ActionCommandError(
                        "command_recovery_unavailable",
                        "a reserved command binding exists but its committed result is unavailable",
                    )
                self._journal.replace_result(
                    tenant_id=command.tenant_id,
                    command_id=command.command_id,
                    fingerprint=fingerprint,
                    result=recovered.to_dict(),
                )
                return self._finish(recovered)
            if status != "binding_failed":
                return self._finish(self._result_from_journal(command, existing.result))
            binding_reserved = True
        record = self._transition_service.get_action(command.tenant_id, command.action_id)
        if record is None:
            raise ActionCommandError("action_not_found", "canonical action not found")
        if record.identity.tenant_id != command.actor.tenant_id:
            raise ActionCommandError("tenant_mismatch", "principal tenant does not match action tenant")
        if record.state != command.expected_state:
            recovered = self._recover_unjournaled_result(command)
            if recovered is not None:
                self._journal.record(
                    tenant_id=command.tenant_id,
                    command_id=command.command_id,
                    fingerprint=fingerprint,
                    result=recovered.to_dict(),
                )
                return self._finish(recovered)
            raise ActionCommandError(
                "stale_action_state",
                f"stale action state: expected {command.expected_state.value}, got {record.state.value}",
            )
        if record.state_version != command.expected_state_version:
            recovered = self._recover_unjournaled_result(command)
            if recovered is not None:
                self._journal.record(
                    tenant_id=command.tenant_id,
                    command_id=command.command_id,
                    fingerprint=fingerprint,
                    result=recovered.to_dict(),
                )
                return self._finish(recovered)
            raise ActionCommandError(
                "stale_action_version",
                f"stale action state_version: expected {command.expected_state_version}, got {record.state_version}",
            )
        reserve = getattr(self._journal, "reserve", None)
        if not binding_reserved and callable(reserve):
            entry, created = reserve(
                tenant_id=command.tenant_id,
                command_id=command.command_id,
                fingerprint=fingerprint,
                result={
                    "status": "binding_reserved",
                    "command": command.to_dict(include_actor=True),
                },
            )
            if not created and entry.fingerprint != fingerprint:
                raise ActionCommandError(
                    "command_id_conflict",
                    f"conflicting command_id reuse: {command.command_id}",
                )
            binding_reserved = True
        try:
            result = self._dispatch(command, record.state)
        except Exception as exc:
            if binding_reserved:
                try:
                    self._journal.replace_result(
                        tenant_id=command.tenant_id,
                        command_id=command.command_id,
                        fingerprint=fingerprint,
                        result={
                            "status": "binding_failed",
                            "error_type": type(exc).__name__,
                        },
                    )
                except Exception:
                    LOGGER.exception("failed to mark command binding as failed")
            raise
        if binding_reserved:
            self._journal.replace_result(
                tenant_id=command.tenant_id,
                command_id=command.command_id,
                fingerprint=fingerprint,
                result=result.to_dict(),
            )
        else:
            self._journal.record(
                tenant_id=command.tenant_id,
                command_id=command.command_id,
                fingerprint=fingerprint,
                result=result.to_dict(),
            )
        return self._finish(result)

    def _finish(self, result: ActionCommandResult) -> ActionCommandResult:
        hook = self._post_command_hook
        if hook is None:
            return result
        try:
            hook(result)
        except Exception:
            LOGGER.exception("post-command action-flow hook failed")
        return result

    def _dispatch(self, command: ActionCommandRequest, state: ActionState) -> ActionCommandResult:
        if command.command == ActionCommandKind.ADMIT_EVIDENCE:
            return self._admit_evidence(command, state)
        if command.command == ActionCommandKind.REQUEST_PROOF:
            return self._request_proof(command, state)
        if command.command == ActionCommandKind.RETRY_READBACK:
            return self._retry_readback(command, state)
        if command.command == ActionCommandKind.START_COMPENSATION:
            return self._start_compensation(command, state)
        if command.command == ActionCommandKind.APPROVE:
            return self._approve(command, state)
        if command.command == ActionCommandKind.DENY:
            return self._transition(
                command,
                from_state=ActionState.PENDING_APPROVAL,
                to_state=ActionState.DENIED,
                reason_code="approval_denied",
                artifact_kinds=(ArtifactKind.AUTHORITY_DECISION,),
                role="operator_command",
            )
        if command.command == ActionCommandKind.CANCEL:
            if command.expected_state not in {ActionState.PROPOSED, ActionState.EVIDENCE_VERIFIED, ActionState.PENDING_APPROVAL}:
                raise ActionCommandError("state_not_cancellable", f"cannot cancel action in {command.expected_state.value}")
            role = "operator_command" if command.expected_state == ActionState.PENDING_APPROVAL else "command_service"
            return self._transition(
                command,
                from_state=command.expected_state,
                to_state=ActionState.CANCELLED,
                reason_code="cancellation_requested",
                artifact_kinds=(ArtifactKind.CANCELLATION_COMMAND,),
                role=role,
            )
        raise ActionCommandError("unsupported_command", f"unsupported action command: {command.command.value}")

    def _admit_evidence(
        self,
        command: ActionCommandRequest,
        state: ActionState,
    ) -> ActionCommandResult:
        if state is not ActionState.PROPOSED:
            raise ActionCommandError(
                "wrong_command_state",
                "admit_evidence requires PROPOSED",
            )
        if not command.actor.has_role("evidence_verifier"):
            raise ActionCommandError(
                "evidence_verifier_required",
                "evidence admission requires a trusted evidence verifier",
            )
        if not command.evidence_refs:
            raise ActionCommandError(
                "trusted_evidence_handle_required",
                "evidence admission requires at least one trusted evidence handle",
            )
        admit = getattr(self._evidence_admission_service, "admit_evidence", None)
        if not callable(admit):
            raise ActionCommandError(
                "evidence_admission_unavailable",
                "the canonical trusted-evidence admission service is unavailable",
            )
        try:
            admitted = admit(
                command.action_id,
                principal=command.actor,
                evidence_handles=command.evidence_refs,
            )
        except ValueError as exc:
            raise ActionCommandError(
                "evidence_admission_failed",
                "trusted evidence could not be admitted",
            ) from exc
        evidence_status = str(getattr(admitted, "evidence_status", "") or "")
        if evidence_status not in {
            "admitted",
            "already_admitted",
            "resumed_admitted",
        }:
            raise ActionCommandError(
                "evidence_admission_rejected",
                "trusted evidence did not satisfy the canonical evidence policy",
            )
        record = self._transition_service.get_action(
            command.tenant_id,
            command.action_id,
        )
        if record is None:
            raise ActionCommandError("action_not_found", "canonical action not found")
        if record.state is not ActionState.EVIDENCE_VERIFIED:
            raise ActionCommandError(
                "evidence_admission_state_mismatch",
                "trusted evidence admission did not reach EVIDENCE_VERIFIED",
            )
        descriptor = self._descriptor_store.get_descriptor(
            command.tenant_id,
            command.action_id,
        )
        return ActionCommandResult(
            command=command,
            view=CanonicalActionView(
                record=record,
                state_source="canonical",
                descriptor=descriptor,
                descriptor_status="hash_valid" if descriptor else "missing",
            ),
            status="evidence_admitted",
            receipt_ids=tuple(
                item for item in (record.last_transition_id,) if item
            ),
        )

    def _approve(self, command: ActionCommandRequest, state: ActionState) -> ActionCommandResult:
        if state != ActionState.PENDING_APPROVAL:
            raise ActionCommandError("wrong_command_state", "approve requires PENDING_APPROVAL")
        self._authority.authorize(actor=command.actor, command=command)
        record = self._transition_service.get_action(command.tenant_id, command.action_id)
        if record is None:
            raise ActionCommandError("action_not_found", "canonical action not found")
        try:
            descriptor = self._descriptor_store.require_descriptor(record.identity)
        except ValueError as exc:
            raise ActionCommandError("descriptor_unavailable", str(exc)) from exc
        if self._proof_holds.open_hold_for_action(command.tenant_id, command.action_id) is not None:
            raise ActionCommandError("proof_hold_open", "approval is blocked while a proof hold is open")
        submit_approval = getattr(self._authority, "submit_approval", None)
        if not callable(submit_approval):
            return self._transition(
                command,
                from_state=ActionState.PENDING_APPROVAL,
                to_state=ActionState.AUTHORIZED,
                reason_code="authorized_with_readback_required",
                artifact_kinds=(ArtifactKind.AUTHORITY_DECISION, ArtifactKind.POLICY_SNAPSHOT),
                role="authority",
                require_descriptor=False,
            )
        try:
            decision = submit_approval(action=record, descriptor=descriptor, command=command)
        except ValueError as exc:
            raise ActionCommandError("authority_closure_failed", str(exc)) from exc
        lease = getattr(decision, "authorization_lease", None)
        if lease is None:
            current = self._transition_service.get_action(command.tenant_id, command.action_id)
            return ActionCommandResult(
                command=command,
                view=CanonicalActionView(
                    record=current,
                    state_source="canonical",
                    descriptor=descriptor,
                    descriptor_status="hash_valid",
                )
                if current
                else self._missing(command),
                status="approval_recorded_pending_quorum",
                receipt_ids=(),
            )
        artifacts = tuple(lease.artifact_refs())
        materialize_artifacts = getattr(
            self._authority,
            "authorization_artifact_materializations",
            None,
        )
        artifact_materializations: tuple[tuple[ArtifactRef, Mapping[str, Any]], ...] = ()
        durable_artifact_registry = callable(
            getattr(self._artifact_resolver, "register_artifact_on_connection", None)
        )
        if callable(materialize_artifacts) and durable_artifact_registry:
            if not bool(
                getattr(
                    self._transition_service,
                    "supports_atomic_artifact_materializations",
                    False,
                )
            ):
                raise ActionCommandError(
                    "authority_artifact_atomicity_unavailable",
                    "canonical transition cannot atomically persist authority artifacts",
                )
            try:
                artifact_materializations = tuple(
                    materialize_artifacts(authorization_lease=lease)
                )
            except (TypeError, ValueError) as exc:
                raise ActionCommandError(
                    "authority_artifact_materialization_failed",
                    "trusted authority artifact materialization failed",
                ) from exc
        authority_bundle = getattr(decision, "authority_bundle", None)
        if authority_bundle is not None and not bool(
            getattr(self._transition_service, "supports_atomic_authority_bundle", False)
        ):
            commit_staged = getattr(self._authority, "commit_staged_authorization", None)
            if not callable(commit_staged):
                raise ActionCommandError(
                    "authority_atomicity_unavailable",
                    "canonical store cannot commit the closed authority transaction",
                )
            commit_staged(authority_bundle)
            authority_bundle = None
        return self._transition(
            command,
            from_state=ActionState.PENDING_APPROVAL,
            to_state=ActionState.AUTHORIZED,
            reason_code="authority_quorum_closed",
            artifact_kinds=(),
            role="authority",
            require_descriptor=False,
            resolved_artifacts=artifacts,
            authority_bundle=authority_bundle,
            artifact_materializations=artifact_materializations,
        )

    def _transition(
        self,
        command: ActionCommandRequest,
        *,
        from_state: ActionState,
        to_state: ActionState,
        reason_code: str,
        artifact_kinds: tuple[ArtifactKind, ...],
        role: str,
        require_descriptor: bool = False,
        resolved_artifacts: tuple[ArtifactRef, ...] | None = None,
        authority_bundle: object | None = None,
        artifact_materializations: tuple[tuple[ArtifactRef, Mapping[str, Any]], ...] = (),
    ) -> ActionCommandResult:
        if command.expected_state != from_state:
            raise ActionCommandError("wrong_command_state", f"{command.command.value} requires {from_state.value}")
        self._authority.authorize(actor=command.actor, command=command)
        record = self._transition_service.get_action(command.tenant_id, command.action_id)
        if record is None:
            raise ActionCommandError("action_not_found", "canonical action not found")
        if require_descriptor:
            try:
                self._descriptor_store.require_descriptor(record.identity)
            except ValueError as exc:
                raise ActionCommandError("descriptor_unavailable", str(exc)) from exc
            if self._proof_holds.open_hold_for_action(command.tenant_id, command.action_id) is not None:
                raise ActionCommandError("proof_hold_open", "approval is blocked while a proof hold is open")
        artifacts = (
            tuple(resolved_artifacts)
            if resolved_artifacts is not None
            else tuple(self._artifact(command, kind) for kind in artifact_kinds)
        )
        materialized_refs = {ref for ref, _payload in artifact_materializations}
        for artifact in artifacts:
            if artifact in materialized_refs:
                continue
            self._register_artifact(artifact)
        transition = self._transition_service.transition(
            TransitionActionCommand(
                tenant_id=command.tenant_id,
                action_id=command.action_id,
                expected_state=from_state,
                expected_state_version=command.expected_state_version,
                to_state=to_state,
                command_id=command.command_id,
                reason_code=reason_code,
                evidence=TransitionEvidence(refs=artifacts),
            ),
            principal=ComponentPrincipalContext(
                tenant_id=command.tenant_id,
                principal_id=command.actor.principal_id,
                component_class="action_command_service",
                allowed_transition_roles=(role,),
            ),
            authority_bundle=authority_bundle,
            artifact_materializations=artifact_materializations,
        )
        view = CanonicalActionView(
            record=transition.record,
            state_source="canonical",
            descriptor=self._descriptor_store.get_descriptor(command.tenant_id, command.action_id),
            descriptor_status="hash_valid" if self._descriptor_store.get_descriptor(command.tenant_id, command.action_id) else "missing",
        )
        return ActionCommandResult(
            command=command,
            view=view,
            status=f"{command.command.value}_accepted",
            transition=transition,
            idempotent_replay=transition.idempotent_replay,
            receipt_ids=(transition.receipt_id,),
        )

    def _request_proof(self, command: ActionCommandRequest, state: ActionState) -> ActionCommandResult:
        if state != ActionState.PENDING_APPROVAL:
            raise ActionCommandError("wrong_command_state", "request_proof requires PENDING_APPROVAL")
        self._authority.authorize(actor=command.actor, command=command)
        lookup = getattr(self._proof_holds, "get_by_command", None)
        existing_hold = lookup(command.tenant_id, command.command_id) if callable(lookup) else None
        hold = self._proof_holds.open_hold(
            tenant_id=command.tenant_id,
            action_id=command.action_id,
            state_version=command.expected_state_version,
            command_id=command.command_id,
            actor_principal_id=command.actor.principal_id,
            reason=command.note,
        )
        record = self._transition_service.get_action(command.tenant_id, command.action_id)
        return ActionCommandResult(
            command=command,
            view=CanonicalActionView(record=record, state_source="canonical", proof_hold_open=True) if record else self._missing(command),
            status="proof_hold_opened",
            proof_hold=hold,
            idempotent_replay=existing_hold is not None,
            receipt_ids=(hold.hold_id,),
        )

    def _retry_readback(self, command: ActionCommandRequest, state: ActionState) -> ActionCommandResult:
        if state not in {ActionState.READBACK_PENDING, ActionState.SETTLEMENT_PENDING}:
            raise ActionCommandError("wrong_command_state", "retry_readback requires READBACK_PENDING or SETTLEMENT_PENDING")
        self._authority.authorize(actor=command.actor, command=command)
        record = self._transition_service.get_action(command.tenant_id, command.action_id)
        if record is None:
            return ActionCommandResult(command=command, view=self._missing(command), status="missing")
        existing = self._readback_owner.get_by_command(command.tenant_id, command.command_id)
        work = self._readback_owner.request_retry(command, record)
        return ActionCommandResult(
            command=command,
            view=CanonicalActionView(record=record, state_source="canonical"),
            status="readback_retry_requested",
            work_request=work,
            idempotent_replay=existing is not None,
            receipt_ids=tuple(item for item in (work.work_id, work.owner_receipt_id) if item),
        )

    def _start_compensation(self, command: ActionCommandRequest, state: ActionState) -> ActionCommandResult:
        if state != ActionState.COMPENSATION_REQUIRED:
            raise ActionCommandError("wrong_command_state", "start_compensation requires COMPENSATION_REQUIRED")
        self._authority.authorize(actor=command.actor, command=command)
        record = self._transition_service.get_action(command.tenant_id, command.action_id)
        if record is None:
            return ActionCommandResult(command=command, view=self._missing(command), status="missing")
        existing = self._compensation_owner.get_by_command(command.tenant_id, command.command_id)
        work = self._compensation_owner.start(command, record)
        return ActionCommandResult(
            command=command,
            view=CanonicalActionView(record=record, state_source="canonical"),
            status="compensation_start_requested",
            work_request=work,
            idempotent_replay=existing is not None,
            receipt_ids=tuple(item for item in (work.work_id, work.owner_receipt_id) if item),
        )

    def _artifact(self, command: ActionCommandRequest, kind: ArtifactKind) -> ArtifactRef:
        artifact_id = stable_id(
            f"phase5_{kind.value}",
            {
                "tenant_id": command.tenant_id,
                "action_id": command.action_id,
                "command_id": command.command_id,
                "command": command.command.value,
                "payload_hash": command.raw_payload_hash,
            },
            n=24,
        )
        return ArtifactRef(
            tenant_id=command.tenant_id,
            kind=kind,
            artifact_id=artifact_id,
            subject_action_id=command.action_id,
            source_system="action_command_service",
            content_sha256=canonical_payload_hash(command.to_dict(include_actor=True)),
        )

    def _register_artifact(self, artifact: ArtifactRef) -> None:
        add = getattr(self._artifact_resolver, "add", None)
        if callable(add):
            add(artifact)
            return
        if self._artifact_resolver is None:
            resolver = InMemoryArtifactResolver((artifact,))
            self._artifact_resolver = resolver

    def _result_from_journal(self, command: ActionCommandRequest, payload: dict[str, Any]) -> ActionCommandResult:
        record = self._transition_service.get_action(command.tenant_id, command.action_id)
        if record is None:
            raise ActionCommandError("action_not_found", "canonical action not found")
        return ActionCommandResult(
            command=command,
            view=CanonicalActionView(record=record, state_source="canonical"),
            status=str(payload.get("status") or "idempotent_replay"),
            idempotent_replay=True,
            receipt_ids=tuple(payload.get("receipt_ids") or ()),
        )

    def _recover_unjournaled_result(self, command: ActionCommandRequest) -> ActionCommandResult | None:
        record = self._transition_service.get_action(command.tenant_id, command.action_id)
        if record is None:
            return None
        transition_lookup = getattr(self._transition_service, "transition_result_for_command", None)
        if callable(transition_lookup):
            transition = transition_lookup(command.tenant_id, command.command_id)
            if transition is not None and self._transition_matches_command(transition, command):
                return ActionCommandResult(
                    command=command,
                    view=CanonicalActionView(
                        record=transition.record,
                        state_source="canonical",
                        descriptor=self._descriptor_store.get_descriptor(command.tenant_id, command.action_id),
                        descriptor_status=(
                            "hash_valid"
                            if self._descriptor_store.get_descriptor(command.tenant_id, command.action_id)
                            else "missing"
                        ),
                    ),
                    status=f"{command.command.value}_accepted",
                    transition=transition,
                    idempotent_replay=True,
                    receipt_ids=(transition.receipt_id,),
                )
        if command.command == ActionCommandKind.REQUEST_PROOF:
            lookup = getattr(self._proof_holds, "get_by_command", None)
            hold = lookup(command.tenant_id, command.command_id) if callable(lookup) else None
            if hold is not None and self._proof_hold_matches_command(hold, command):
                return ActionCommandResult(
                    command=command,
                    view=CanonicalActionView(record=record, state_source="canonical", proof_hold_open=hold.open),
                    status="proof_hold_opened",
                    proof_hold=hold,
                    idempotent_replay=True,
                    receipt_ids=(hold.hold_id,),
                )
        if command.command == ActionCommandKind.RETRY_READBACK:
            work = self._readback_owner.get_by_command(command.tenant_id, command.command_id)
            if work is not None and self._work_matches_command(work, command, work_type="readback_retry"):
                return ActionCommandResult(
                    command=command,
                    view=CanonicalActionView(record=record, state_source="canonical"),
                    status="readback_retry_requested",
                    work_request=work,
                    idempotent_replay=True,
                    receipt_ids=tuple(item for item in (work.work_id, work.owner_receipt_id) if item),
                )
        if command.command == ActionCommandKind.START_COMPENSATION:
            work = self._compensation_owner.get_by_command(command.tenant_id, command.command_id)
            if work is not None and self._work_matches_command(work, command, work_type="compensation_start"):
                return ActionCommandResult(
                    command=command,
                    view=CanonicalActionView(record=record, state_source="canonical"),
                    status="compensation_start_requested",
                    work_request=work,
                    idempotent_replay=True,
                    receipt_ids=tuple(item for item in (work.work_id, work.owner_receipt_id) if item),
                )
        return None

    def _transition_matches_command(self, transition: TransitionActionResult, command: ActionCommandRequest) -> bool:
        stored = transition.transition
        if stored.tenant_id != command.tenant_id or stored.action_id != command.action_id:
            return False
        if stored.command_id != command.command_id:
            return False
        if stored.from_state != command.expected_state:
            return False
        if stored.expected_state_version != command.expected_state_version:
            return False
        if stored.command_actor_principal_id != command.actor.principal_id:
            return False
        expected_target = _expected_transition_target(command)
        if expected_target is None or stored.to_state != expected_target:
            return False
        return True

    def _proof_hold_matches_command(self, hold: ProofHoldRecord, command: ActionCommandRequest) -> bool:
        return (
            hold.tenant_id == command.tenant_id
            and hold.action_id == command.action_id
            and hold.command_id == command.command_id
            and hold.state_version == command.expected_state_version
        )

    def _work_matches_command(
        self,
        work: ActionCommandWorkRequest,
        command: ActionCommandRequest,
        *,
        work_type: str,
    ) -> bool:
        return (
            work.tenant_id == command.tenant_id
            and work.action_id == command.action_id
            and work.command_id == command.command_id
            and work.work_type == work_type
            and work.state_version == command.expected_state_version
        )

    def _missing(self, command: ActionCommandRequest) -> CanonicalActionView:
        raise ActionCommandError("action_not_found", f"canonical action not found: {command.action_id}")


def _expected_transition_target(command: ActionCommandRequest) -> ActionState | None:
    if command.command == ActionCommandKind.APPROVE:
        return ActionState.AUTHORIZED
    if command.command == ActionCommandKind.DENY:
        return ActionState.DENIED
    if command.command == ActionCommandKind.CANCEL:
        return ActionState.CANCELLED
    return None


__all__ = [
    "ACTION_COMMAND_SERVICE_SCHEMA_VERSION",
    "ActionCommandError",
    "ActionCommandResult",
    "ActionCommandService",
    "FailClosedAuthorityService",
    "SimpleAuthorityService",
]
