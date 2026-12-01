from __future__ import annotations

from types import SimpleNamespace

from yuvin.kernel.action_command_contracts import (
    ActionCommandKind,
    ActionCommandRequest,
    TrustedActionPrincipal,
)
from yuvin.kernel.action_command_work import ActionCommandWorkRequest
from yuvin.kernel.action_lifecycle import ActionState
from yuvin.kernel.readback import ReadbackDecision, source_bound_readback_metadata


def _command(kind: ActionCommandKind) -> ActionCommandRequest:
    return ActionCommandRequest(
        action_id="action-1",
        command=kind,
        expected_state=(
            ActionState.READBACK_PENDING
            if kind == ActionCommandKind.RETRY_READBACK
            else ActionState.COMPENSATION_REQUIRED
        ),
        expected_state_version=6,
        command_id=f"command:{kind.value}",
        actor=TrustedActionPrincipal(
            tenant_id="tenant-1",
            principal_id="operator-1",
            roles=("operator",),
        ),
    )


def _work(work_type: str) -> ActionCommandWorkRequest:
    return ActionCommandWorkRequest(
        tenant_id="tenant-1",
        action_id="action-1",
        command_id=f"command:{work_type}",
        work_type=work_type,
        owner_service="readback_kernel" if work_type == "readback_retry" else "compensation_kernel",
        state_version=6,
        actor_principal_id="operator-1",
    )


def _attempt() -> dict[str, object]:
    return {
        "tenant_id": "tenant-1",
        "action_id": "action-1",
        "action_state_version": 5,
        "attempt_id": "attempt-1",
        "connector_id": "stripe",
        "operation_id": "refund.create",
        "effect_id": "refund:1",
        "idempotency_key": "commit-1",
        "request_hash": "sha256:request",
        "readback_plan_id": "stripe.refund.readback.v1",
        "source_system": "stripe-api",
        "dispatch_status": "READBACK_REQUIRED",
    }


class _AttemptStore:
    def latest_connector_attempt_for_action_v2(self, tenant_id: str, action_id: str):
        assert (tenant_id, action_id) == ("tenant-1", "action-1")
        return _attempt()


class _ReadbackService:
    def __init__(self) -> None:
        self.command = None

    def apply(self, command):
        self.command = command
        return SimpleNamespace(
            applied=True,
            pending_reason="",
            receipt_id="receipt-readback",
            record=SimpleNamespace(state=ActionState.VERIFIED, state_version=7),
        )


def _decision() -> ReadbackDecision:
    binding = source_bound_readback_metadata(
        action_id="action-1",
        effect_id="refund:1",
        operation_id="refund.create",
        commit_token="commit-1",
        readback_plan_id="stripe.refund.readback.v1",
        source_system="stripe-api",
    )
    return ReadbackDecision(
        decision_id="decision-1",
        plan_id="stripe.refund.readback.v1",
        contract_id="stripe.refund.readback.contract.v1",
        state={"status": "succeeded"},
        observed=True,
        source_system="stripe-api",
        verification_status="readback_verified",
        consistency_status="consistent",
        commit_token_observed=True,
        metadata=binding,
    )


def test_readback_kernel_uses_persisted_attempt_binding_and_canonical_decider(tmp_path):
    from yuvin.kernel.action_closure_runtime import (
        CanonicalReadbackRetryKernel,
        SQLiteRecoveryCaseStore,
        TrustedSourceReaderRegistry,
    )

    readers = TrustedSourceReaderRegistry()
    readers.register(
        connector_id="stripe",
        source_system="stripe-api",
        readback_plan_id="stripe.refund.readback.v1",
        release_id="stripe-reader@1",
        reader=lambda request: _decision(),
    )
    decider = _ReadbackService()
    kernel = CanonicalReadbackRetryKernel(
        action_store=_AttemptStore(),
        readback_service=decider,
        source_readers=readers,
        recovery_cases=SQLiteRecoveryCaseStore(tmp_path / "recovery.sqlite3"),
    )

    result = kernel.execute(
        work=_work("readback_retry"),
        command=_command(ActionCommandKind.RETRY_READBACK),
        record=SimpleNamespace(state=ActionState.READBACK_PENDING, state_version=6),
    )

    assert result["canonical_transition_applied"] is True
    assert result["canonical_state"] == "VERIFIED"
    assert result["success_state_claimed"] is False
    assert decider.command.effect_id == "refund:1"
    assert decider.command.commit_token == "commit-1"
    assert decider.command.readback_plan_id == "stripe.refund.readback.v1"


def test_missing_source_reader_opens_durable_recovery_case_without_success(tmp_path):
    from yuvin.kernel.action_closure_runtime import (
        CanonicalReadbackRetryKernel,
        SQLiteRecoveryCaseStore,
        TrustedSourceReaderRegistry,
    )

    cases = SQLiteRecoveryCaseStore(tmp_path / "recovery.sqlite3")
    kernel = CanonicalReadbackRetryKernel(
        action_store=_AttemptStore(),
        readback_service=_ReadbackService(),
        source_readers=TrustedSourceReaderRegistry(),
        recovery_cases=cases,
    )

    result = kernel.execute(
        work=_work("readback_retry"),
        command=_command(ActionCommandKind.RETRY_READBACK),
        record=SimpleNamespace(state=ActionState.READBACK_PENDING, state_version=6),
    )

    assert result["canonical_transition_applied"] is False
    assert result["recovery_class"] == "SOURCE_UNAVAILABLE"
    assert result["success_state_claimed"] is False
    stored = cases.get("tenant-1", result["recovery_case_id"])
    assert stored is not None
    assert stored["action_id"] == "action-1"
    assert stored["effect_id"] == "refund:1"


class _DelayedService:
    def __init__(self) -> None:
        self.claim = None
        self.child = None

    def claim_compensation(self, command):
        self.claim = command
        return SimpleNamespace(applied=True, compensation_claim={"status": "claimed"})

    def create_compensation_child_action(self, command):
        self.child = command
        return SimpleNamespace(
            applied=True,
            receipt_id="receipt-child",
            record=SimpleNamespace(
                identity=SimpleNamespace(action_id=command.child_action_id),
                state=ActionState.PROPOSED,
                state_version=1,
            ),
        )

    def link_existing_compensation_child_action(self, command):
        self.child = command
        return SimpleNamespace(
            applied=True,
            receipt_id="receipt-child-link",
            record=SimpleNamespace(
                identity=SimpleNamespace(action_id=command.child_action_id),
                state=ActionState.EVIDENCE_VERIFIED,
                state_version=2,
            ),
        )


def test_compensation_kernel_creates_separate_canonical_child_from_typed_program(tmp_path):
    from yuvin.kernel.action_closure_runtime import (
        CanonicalCompensationStartKernel,
        CompensationProgramRegistry,
        CompensationProgramV2,
        SQLiteRecoveryCaseStore,
    )

    programs = CompensationProgramRegistry()
    programs.register(
        CompensationProgramV2(
            connector_id="stripe",
            parent_action_type="refund_customer",
            program_id="refund.compensation.v1",
            reversibility_class="reversible",
            child_action_type="reverse_refund",
            target_hash="sha256:target",
            parameters_hash="sha256:parameters",
            intent_fingerprint="sha256:intent",
            scope_id="payments",
        )
    )
    delayed = _DelayedService()
    kernel = CanonicalCompensationStartKernel(
        action_store=_AttemptStore(),
        delayed_service=delayed,
        programs=programs,
        recovery_cases=SQLiteRecoveryCaseStore(tmp_path / "recovery.sqlite3"),
    )

    result = kernel.execute(
        work=_work("compensation_start"),
        command=_command(ActionCommandKind.START_COMPENSATION),
        record=SimpleNamespace(
            state=ActionState.COMPENSATION_REQUIRED,
            state_version=6,
            identity=SimpleNamespace(action_type="refund_customer"),
        ),
    )

    assert result["child_action_created"] is True
    assert result["child_canonical_state"] == "PROPOSED"
    assert result["success_state_claimed"] is False
    assert delayed.claim.parent_effect_id == "refund:1"
    assert delayed.child.parent_action_id == "action-1"
    assert delayed.child.action_type == "reverse_refund"


def test_manual_compensation_program_creates_child_even_with_proposal_intake(tmp_path):
    from yuvin.kernel.action_closure_runtime import (
        CanonicalCompensationStartKernel,
        CompensationProgramRegistry,
        CompensationProgramV2,
        SQLiteRecoveryCaseStore,
    )

    class _ProposalIntakeMustNotRun:
        def submit(self, *args, **kwargs):  # pragma: no cover - assertion path
            raise AssertionError("manual compensation must not create a connector proposal")

    programs = CompensationProgramRegistry()
    programs.register(
        CompensationProgramV2(
            connector_id="stripe",
            parent_action_type="refund_customer",
            program_id="refund.manual.compensation.v1",
            reversibility_class="reversible",
            child_action_type="manual_compensation_review",
            target_hash="sha256:manual-target",
            parameters_hash="sha256:manual-parameters",
            intent_fingerprint="sha256:manual-intent",
            scope_id="payments",
            capability_mode="manual",
        )
    )
    delayed = _DelayedService()
    kernel = CanonicalCompensationStartKernel(
        action_store=_AttemptStore(),
        delayed_service=delayed,
        programs=programs,
        recovery_cases=SQLiteRecoveryCaseStore(tmp_path / "recovery.sqlite3"),
        proposal_intake_service=_ProposalIntakeMustNotRun(),
    )

    result = kernel.execute(
        work=_work("compensation_start"),
        command=_command(ActionCommandKind.START_COMPENSATION),
        record=SimpleNamespace(
            state=ActionState.COMPENSATION_REQUIRED,
            state_version=6,
            identity=SimpleNamespace(action_type="refund_customer"),
        ),
    )

    assert result["child_action_created"] is True
    assert result["child_canonical_state"] == "PROPOSED"
    assert result["next_step"] == "route_child_through_canonical_governance"
    assert result["success_state_claimed"] is False
    assert delayed.claim.capability_mode == "manual"
    assert delayed.child.action_type == "manual_compensation_review"


def test_production_compensation_kernel_submits_child_through_canonical_intake(tmp_path):
    from yuvin.kernel.action_closure_runtime import (
        CanonicalCompensationStartKernel,
        CompensationProgramRegistry,
        CompensationProgramV2,
        SQLiteRecoveryCaseStore,
    )
    from yuvin.kernel.action_read_models import canonical_payload_hash

    target = {"refund_id": "re_1"}
    parameters = {"reason": "reverse_incorrect_refund"}
    programs = CompensationProgramRegistry()
    programs.register(
        CompensationProgramV2(
            connector_id="stripe",
            parent_action_type="refund_customer",
            program_id="refund.compensation.v2",
            reversibility_class="reversible",
            child_action_type="refund.reverse",
            child_connector_id="stripe",
            target_claim=target,
            parameters_claim=parameters,
            evidence_handles=("evidence:refund-reversal-1",),
            target_hash=canonical_payload_hash(target),
            parameters_hash=canonical_payload_hash(parameters),
            intent_fingerprint="sha256:intent",
            scope_id="payments",
        )
    )

    class _ProposalIntake:
        def __init__(self):
            self.candidate = None
            self.principal = None
            self.evidence_handles = ()

        def submit(self, candidate, *, principal, evidence_handles):
            self.candidate = candidate
            self.principal = principal
            self.evidence_handles = evidence_handles
            return SimpleNamespace(
                canonical_action_id="canonical-child-1",
                canonical_state="EVIDENCE_VERIFIED",
                state_version=2,
                intake_receipt_id="receipt:intake",
            )

    delayed = _DelayedService()
    intake = _ProposalIntake()
    kernel = CanonicalCompensationStartKernel(
        action_store=_AttemptStore(),
        delayed_service=delayed,
        programs=programs,
        recovery_cases=SQLiteRecoveryCaseStore(tmp_path / "recovery.sqlite3"),
        proposal_intake_service=intake,
    )

    result = kernel.execute(
        work=_work("compensation_start"),
        command=_command(ActionCommandKind.START_COMPENSATION),
        record=SimpleNamespace(
            state=ActionState.COMPENSATION_REQUIRED,
            state_version=6,
            identity=SimpleNamespace(action_type="refund_customer"),
        ),
    )

    assert result["child_action_created"] is True
    assert result["child_action_id"] == "canonical-child-1"
    assert result["child_canonical_state"] == "EVIDENCE_VERIFIED"
    assert intake.candidate.connector_id == "stripe"
    assert intake.candidate.action_type == "refund.reverse"
    assert intake.evidence_handles == ("evidence:refund-reversal-1",)
    assert intake.principal.has_role("proposal_submitter")
    assert delayed.child.child_action_id == "canonical-child-1"
    assert not hasattr(delayed.child, "action_type")
