from dataclasses import FrozenInstanceError, replace

import pytest

from tests.test_decision_contracts import case_payload, observation_payload


EXPECTED_STATES = [
    ("PROPOSED", "inspect_evidence", False),
    ("EVIDENCE_VERIFIED", "inspect_evidence", False),
    ("PENDING_APPROVAL", "inspect_authority", False),
    ("AUTHORIZED", "inspect_attempt", False),
    ("RESERVED", "inspect_attempt", True),
    ("EXECUTING", "inspect_attempt", True),
    ("READBACK_PENDING", "refresh_readback", True),
    ("SETTLEMENT_PENDING", "refresh_readback", True),
    ("COMPENSATION_REQUIRED", "escalate", True),
    ("VERIFIED", "review_record", False),
    ("REJECTED", "review_record", False),
    ("DENIED", "review_record", False),
    ("DUPLICATE_BLOCKED", "inspect_attempt", True),
    ("EXPIRED", "review_record", False),
    ("REVOKED", "review_record", False),
    ("CANCELLED", "review_record", False),
    ("EXECUTION_FAILED", "escalate", False),
    ("COMPENSATED", "escalate", True),
    ("COMPENSATION_FAILED", "escalate", True),
]


@pytest.mark.parametrize("state,wanted,blocked", EXPECTED_STATES)
def test_every_canonical_state_has_a_hand_derived_advisory_recommendation(state, wanted, blocked):
    from yuvin.decision.contracts import InvestigationCase
    from yuvin.decision.runbook import eligible_steps, recommend

    case = InvestigationCase.from_mapping(case_payload(canonical_state=state, observations=[]))
    decision = recommend(case)
    assert decision.recommended_step.step_id == wanted
    assert decision.retry_new_effect_blocked is blocked
    assert decision.recommended_step in eligible_steps(case)
    assert decision.strategy == "runbook"
    assert decision.model_status == "not_configured"
    result = decision.to_dict()
    assert result["advisory_only"] is True
    assert result["can_authorize"] is result["can_execute"] is result["can_verify"] is False
    assert result["state_version"] == 7
    assert result["action_id"] == "action-1"
    assert result["reason_codes"]


def test_state_fixture_covers_the_existing_kernel_enum():
    from yuvin.kernel.action_lifecycle import ActionState

    assert {row[0] for row in EXPECTED_STATES} == {state.value for state in ActionState}


@pytest.mark.parametrize("deadline,wait", [(None, False), ("2026-10-13T10:02:00Z", False),
                                           ("2026-10-13T10:01:00Z", False),
                                           ("2026-10-13T10:03:00Z", True)])
def test_wait_requires_an_explicit_future_deadline(deadline, wait):
    from yuvin.decision.contracts import InvestigationCase
    from yuvin.decision.runbook import eligible_steps, recommend

    case = InvestigationCase.from_mapping(case_payload(deadline_at=deadline))
    assert ("wait" in {step.step_id for step in eligible_steps(case)}) is wait
    if deadline is not None and not wait:
        assert recommend(case).recommended_step.step_id == "escalate"
        assert "deadline_overdue" in recommend(case).reason_codes


@pytest.mark.parametrize("state", ["VERIFIED", "DENIED", "REJECTED", "CANCELLED", "EXPIRED", "REVOKED"])
def test_closed_records_remain_record_reviews_even_with_overdue_deadlines(state):
    from yuvin.decision.contracts import InvestigationCase
    from yuvin.decision.runbook import eligible_steps, recommend

    case = InvestigationCase.from_mapping(case_payload(canonical_state=state, deadline_at="2026-10-13T09:00:00Z"))
    assert [step.step_id for step in eligible_steps(case)] == ["review_record"]
    assert recommend(case).recommended_step.step_id == "review_record"


@pytest.mark.parametrize("status", ["missing", "unknown", "incomplete", "stale", "contradictory"])
def test_accepted_effect_lost_response_and_incomplete_read_cannot_become_no_effect(status):
    from yuvin.decision.contracts import InvestigationCase
    from yuvin.decision.runbook import recommend

    case = InvestigationCase.from_mapping(case_payload(observations=[
        observation_payload(observation_id="attempt-1", kind="attempt", status="present"),
        observation_payload(status=status),
    ]))
    before = case.to_dict()
    decision = recommend(case)
    assert decision.recommended_step.step_id == "refresh_readback"
    assert decision.retry_new_effect_blocked is True
    assert decision.unresolved_questions
    assert f"readback_{status}" in decision.reason_codes
    assert case.to_dict() == before
    assert case.canonical_state == "READBACK_PENDING"
    assert case.observations[1].status == status
    assert "no_effect" not in str(decision.to_dict())


def test_absent_readback_produces_an_explicit_unresolved_question():
    from yuvin.decision.contracts import InvestigationCase
    from yuvin.decision.runbook import recommend

    decision = recommend(InvestigationCase.from_mapping(case_payload(observations=[])))
    assert "readback_unavailable" in decision.reason_codes
    assert any("readback" in question.lower() for question in decision.unresolved_questions)
    assert decision.retry_new_effect_blocked is True


def test_qualified_authority_observation_adds_only_advice_to_eligible_set():
    from yuvin.decision.contracts import InvestigationCase
    from yuvin.decision.runbook import eligible_steps

    case = InvestigationCase.from_mapping(case_payload(canonical_state="RESERVED", observations=[
        observation_payload(kind="authority", status="contradictory"),
    ]))
    assert {step.step_id for step in eligible_steps(case)} == {"inspect_attempt", "inspect_authority", "escalate"}


class Scores:
    def __init__(self, result):
        self.result = result

    def score_steps(self, case):
        return self.result


def test_model_ranks_only_eligible_steps_and_cannot_change_the_boundary():
    from yuvin.decision.contracts import InvestigationCase
    from yuvin.decision.runbook import recommend

    case = InvestigationCase.from_mapping(case_payload(observations=[]))
    decision = recommend(case, Scores({"inspect_attempt": 0.9, "refresh_readback": 0.1,
                                       "review_record": 99.0, "wait": 100.0}))
    assert decision.recommended_step.step_id == "inspect_attempt"
    assert decision.strategy == "model"
    assert decision.model_status == "used"
    assert decision.retry_new_effect_blocked is True
    assert decision.can_execute is decision.can_authorize is decision.can_verify is False
    assert {step.step_id for step in decision.eligible_alternatives} == {"refresh_readback", "escalate"}


@pytest.mark.parametrize("scores", [None, [], {}, {"wait": 99}, {"authorize": 99},
                                     {"refresh_readback": True}, {"refresh_readback": float("nan")},
                                     {"refresh_readback": float("inf")}, {"refresh_readback": "1"}])
def test_invalid_or_ineligible_model_scores_fall_back_to_runbook(scores):
    from yuvin.decision.contracts import InvestigationCase
    from yuvin.decision.runbook import recommend

    decision = recommend(InvestigationCase.from_mapping(case_payload()), Scores(scores))
    assert decision.recommended_step.step_id == "refresh_readback"
    assert decision.strategy == "runbook"
    assert decision.model_status in {"invalid", "no_eligible_scores"}
    assert decision.retry_new_effect_blocked is True


def test_model_exceptions_are_path_free_and_ties_deterministic():
    from yuvin.decision.contracts import InvestigationCase
    from yuvin.decision.runbook import recommend

    class Broken:
        def score_steps(self, case):
            raise RuntimeError("C:/private/model.json credential")

    case = InvestigationCase.from_mapping(case_payload())
    failed = recommend(case, Broken())
    assert failed.model_status == "invalid"
    assert "private" not in str(failed.to_dict())
    tied = recommend(case, Scores({"inspect_attempt": 1, "refresh_readback": 1}))
    assert tied.recommended_step.step_id == "refresh_readback"


def test_overdue_escalation_cannot_be_suppressed_by_a_model():
    from yuvin.decision.contracts import InvestigationCase
    from yuvin.decision.runbook import recommend

    decision = recommend(InvestigationCase.from_mapping(case_payload(deadline_at="2026-10-13T10:00:00Z")),
                         Scores({"refresh_readback": 100, "escalate": 0}))
    assert decision.recommended_step.step_id == "escalate"
    assert decision.retry_new_effect_blocked is True


def test_step_vocabulary_and_decision_flags_are_immutable():
    from yuvin.decision.contracts import InvestigationCase, InvestigationStep
    from yuvin.decision.runbook import recommend

    with pytest.raises(ValueError, match="^invalid_step$"):
        InvestigationStep("execute", "Execute", "bad")
    decision = recommend(InvestigationCase.from_mapping(case_payload()))
    with pytest.raises(FrozenInstanceError):
        decision.can_execute = True
    with pytest.raises(ValueError):
        replace(decision, can_execute=True)
