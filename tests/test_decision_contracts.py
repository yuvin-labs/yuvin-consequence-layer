import json
from dataclasses import FrozenInstanceError, replace
from types import MappingProxyType

import pytest


def observation_payload(**updates):
    return {
        "observation_id": "read-1", "kind": "readback", "status": "incomplete",
        "source": "canonical_projection", "observed_at": "2026-10-13T10:00:00Z",
        "available_at": "2026-10-13T10:01:00Z", "source_ref": "readback:1", **updates,
    }


def case_payload(**updates):
    return {
        "case_id": "case-1", "tenant_id": "tenant-1", "action_id": "action-1",
        "connector_id": "github", "action_type": "create_issue",
        "canonical_state": "READBACK_PENDING", "state_version": 7,
        "as_of": "2026-10-13T10:02:00Z", "deadline_at": None,
        "observations": [observation_payload()], **updates,
    }


def test_case_roundtrip_normalizes_offset_and_keeps_evidence_qualified():
    from yuvin.decision.contracts import InvestigationCase

    case = InvestigationCase.from_mapping(case_payload(as_of="2026-10-13T15:32:00+05:30"))
    result = case.to_dict()
    assert result == case_payload()
    assert result["observations"][0]["status"] == "incomplete"
    assert json.loads(json.dumps(result, allow_nan=False)) == result
    assert isinstance(case.observations, tuple)
    with pytest.raises(FrozenInstanceError):
        case.state_version = 8


@pytest.mark.parametrize("field", ["case_id", "tenant_id", "action_id", "connector_id", "action_type"])
@pytest.mark.parametrize("value", [None, "", " ", 17, "a" * 257])
def test_case_rejects_missing_or_unbounded_identity(field, value):
    from yuvin.decision.contracts import InvestigationCase

    with pytest.raises(ValueError, match="^invalid_identity$"):
        InvestigationCase.from_mapping(case_payload(**{field: value}))


@pytest.mark.parametrize("version", [True, False, 0, -1, 1.0, float("nan"), float("inf"), "7"])
def test_case_version_is_a_positive_nonboolean_integer(version):
    from yuvin.decision.contracts import InvestigationCase

    with pytest.raises(ValueError, match="^invalid_integer$"):
        InvestigationCase.from_mapping(case_payload(state_version=version))


@pytest.mark.parametrize("value", ["2026-10-13", "2026-10-13T10:00:00", "2026-10-13 10:00:00Z",
                                       "2026-02-30T10:00:00Z", "now", 3, True,
                                       "2026-10-13T10:00:00+24:00", "2026-10-13T10:00:00Zjunk"])
def test_timestamps_reject_malformed_or_naive_values(value):
    from yuvin.decision.contracts import InvestigationCase

    with pytest.raises(ValueError, match="^invalid_timestamp$"):
        InvestigationCase.from_mapping(case_payload(as_of=value))


@pytest.mark.parametrize("changes,code", [
    ({"observed_at": "2026-10-13T10:02:00Z"}, "observation_time_order"),
    ({"available_at": "2026-10-13T10:03:00Z"}, "future_observation"),
])
def test_observations_require_observed_then_available_then_as_of(changes, code):
    from yuvin.decision.contracts import InvestigationCase

    with pytest.raises(ValueError, match=f"^{code}$"):
        InvestigationCase.from_mapping(case_payload(observations=[observation_payload(**changes)]))


def test_case_rejects_duplicate_and_excessive_observations():
    from yuvin.decision.contracts import InvestigationCase

    with pytest.raises(ValueError, match="^duplicate_observation$"):
        InvestigationCase.from_mapping(case_payload(observations=[observation_payload()] * 2))
    with pytest.raises(ValueError, match="^too_many_observations$"):
        InvestigationCase.from_mapping(case_payload(observations=[observation_payload()] * 65))


@pytest.mark.parametrize("kind,status", [("outcome_witness", "present"), ("readback", "success")])
def test_observation_vocabulary_does_not_accept_outcome_claims(kind, status):
    from yuvin.decision.contracts import Observation

    with pytest.raises(ValueError, match="^invalid_observation_vocabulary$"):
        Observation.from_mapping(observation_payload(kind=kind, status=status))


def test_unknown_fields_fail_without_reflecting_payloads():
    from yuvin.decision.contracts import InvestigationCase, Observation

    for parser, payload in [(InvestigationCase.from_mapping, case_payload()),
                            (Observation.from_mapping, observation_payload())]:
        payload["C:/secret/private-key"] = "credential-payload"
        with pytest.raises(ValueError) as error:
            parser(payload)
        assert str(error.value) == "unknown_fields"
        assert error.value.code == "unknown_fields"


@pytest.mark.parametrize("state", ["verified", "UNKNOWN", "FAILED", None, 3])
def test_case_rejects_unsupported_or_noncanonical_state(state):
    from yuvin.decision.contracts import InvestigationCase

    with pytest.raises(ValueError, match="^invalid_canonical_state$"):
        InvestigationCase.from_mapping(case_payload(canonical_state=state))


def test_direct_construction_and_replace_cannot_bypass_validation():
    from yuvin.decision.contracts import InvestigationCase, Observation

    case = InvestigationCase.from_mapping(case_payload())
    with pytest.raises(ValueError, match="^invalid_integer$"):
        replace(case, state_version=True)
    with pytest.raises(ValueError, match="^invalid_identity$"):
        replace(case.observations[0], source_ref="x" * 257)
    with pytest.raises(ValueError, match="^invalid_observation$"):
        replace(case, observations=({"unvalidated": True},))
    observation = Observation.from_mapping(observation_payload())
    assert observation.to_dict() == observation_payload()


def test_required_fields_and_bounded_json_reject_unstructured_input():
    from yuvin.decision.contracts import InvestigationCase

    for payload in [None, [], {"observations": []}]:
        with pytest.raises(ValueError, match="^(invalid_mapping|missing_fields)$"):
            InvestigationCase.from_mapping(payload)
    with pytest.raises(ValueError, match="^case_too_large$"):
        InvestigationCase.from_mapping({"extra": "x" * (1024 * 1024 + 1)})


def test_deadline_can_be_overdue_and_timestamps_accept_equal_instants():
    from yuvin.decision.contracts import InvestigationCase

    case = InvestigationCase.from_mapping(case_payload(
        deadline_at="2026-10-13T09:00:00Z",
        observations=[observation_payload(observed_at="2026-10-13T10:02:00Z",
                                          available_at="2026-10-13T10:02:00Z")],
    ))
    assert case.deadline_at == "2026-10-13T09:00:00Z"


def test_mapping_contract_accepts_read_only_mappings_at_both_levels():
    from yuvin.decision.contracts import InvestigationCase

    payload = case_payload(observations=[MappingProxyType(observation_payload())])
    case = InvestigationCase.from_mapping(MappingProxyType(payload))
    assert case.to_dict() == case_payload()


@pytest.mark.parametrize("offset", ["+00:60", "+01:99", "-00:60", "-01:99"])
@pytest.mark.parametrize("field", ["observed_at", "available_at", "as_of", "deadline_at"])
@pytest.mark.parametrize("direct", [False, True], ids=["mapping", "direct"])
def test_malformed_offset_minutes_cannot_change_evidence_or_deadline_instants(offset, field, direct):
    from yuvin.decision.contracts import InvestigationCase, Observation

    timestamp = "2026-10-13T10:00:00" + offset
    if field in {"observed_at", "available_at"}:
        # A wide valid interval isolates each field from time-order checks.
        payload = observation_payload(observed_at="2026-10-12T10:00:00Z",
                                      available_at="2026-10-14T10:00:00Z")
        payload[field] = timestamp
        contract = Observation
    else:
        payload = case_payload(observations=[], **{field: timestamp})
        contract = InvestigationCase
    with pytest.raises(ValueError, match="^invalid_timestamp$"):
        if direct:
            contract(**payload)
        else:
            contract.from_mapping(payload)
