"""Hand-counted held-out comparisons and independent synthetic preferences."""
import copy

import pytest

from yuvin.decision.contracts import DecisionValidationError
from yuvin.decision.dataset import DecisionDataset
from yuvin.decision.features import FEATURE_NAMES, FEATURE_VERSION
from yuvin.decision.model import CompactDecisionModel, MODEL_SCHEMA_VERSION, model_digest


def row(index, state, preferred, *, split="test", deadline=None):
    timestamp = "2026-10-01T10:00:00Z" if split == "train" else "2026-10-10T10:00:00Z"
    return {"episode_id": f"episode-{index}", "entity_id": f"entity-{index}", "split": split,
            "case": {"case_id": f"case-{index}", "tenant_id": "tenant-a",
                     "action_id": f"action-{index}", "connector_id": "github",
                     "action_type": "create_issue", "canonical_state": state, "state_version": 1,
                     "as_of": timestamp, "deadline_at": deadline, "observations": []},
            "preferred_step": preferred, "adjudicated_at": timestamp}


def hand_dataset():
    # Held-out runbook choices are evidence, readback, attempt, escalate: 4/4.
    return DecisionDataset.from_mapping({
        "schema_version": "yuvin.decision.dataset.v1", "dataset_id": "hand-counted",
        "rows": [row(0, "PROPOSED", "inspect_authority", split="train"),
                 row(1, "PROPOSED", "inspect_evidence"),
                 row(2, "READBACK_PENDING", "refresh_readback"),
                 row(3, "AUTHORIZED", "inspect_attempt", deadline="2026-10-10T12:00:00Z"),
                 row(4, "READBACK_PENDING", "escalate", deadline="2026-10-10T09:00:00Z")]})


def leaf_model(dataset, step):
    payload = {"schema_version": MODEL_SCHEMA_VERSION, "feature_version": FEATURE_VERSION,
               "feature_names": list(FEATURE_NAMES), "classes": [step],
               "nodes": [{"feature_index": None, "threshold": None, "left": None,
                          "right": None, "scores": [1.0]}],
               "training_count": len(dataset.train_rows), "dataset_digest": dataset.digest}
    payload["model_digest"] = model_digest(payload)
    return CompactDecisionModel.from_mapping(payload)


def test_all_test_rows_count_even_when_model_is_worse_or_falls_back():
    from yuvin.decision.evaluation import evaluate_dataset

    dataset = hand_dataset()
    before = dataset.to_dict()
    report = evaluate_dataset(dataset, leaf_model(dataset, "wait"))
    assert report["schema_version"] == "yuvin.decision.evaluation.v1"
    assert (report["train_count"], report["test_count"]) == (1, 4)
    assert report["dataset_digest"] == dataset.digest
    runbook, model = report["strategies"]["runbook"], report["strategies"]["model"]
    assert (runbook["matched_count"], runbook["mismatched_count"], runbook["deferral_count"]) == (4, 0, 1)
    assert (model["matched_count"], model["mismatched_count"], model["deferral_count"]) == (3, 1, 2)
    assert runbook["coverage"] == runbook["decision_coverage"] == 1.0
    assert model["coverage"] == 0.25
    assert model["decision_coverage"] == 1.0
    assert model["fallback_count"] == 3
    assert model["model_status_counts"] == {"used": 1, "no_eligible_scores": 3}
    assert report["comparison"] == {"matched_count_delta": -1, "match_rate_delta": -0.25}
    assert report["evaluation_scope"] == "static_adjudication_preferences"
    assert report["synthetic"] is False
    assert report["limitations"]
    assert dataset.to_dict() == before


def test_training_preferences_never_enter_evaluation_metrics():
    from yuvin.decision.evaluation import evaluate_dataset

    dataset = hand_dataset()
    payload = dataset.to_dict()
    payload["rows"][0]["preferred_step"] = "escalate"
    changed = DecisionDataset.from_mapping(payload)
    first, second = evaluate_dataset(dataset), evaluate_dataset(changed)
    assert first["strategies"] == second["strategies"]
    assert first["dataset_digest"] != second["dataset_digest"]
    assert list(first["strategies"]) == ["runbook"]
    assert first["comparison"] is None
    assert first["supplied_model"] is None


def test_invalid_model_fallback_counts_stay_in_the_denominator():
    from yuvin.decision.evaluation import evaluate_dataset

    dataset = hand_dataset()
    model = leaf_model(dataset, "wait")
    # A damaged in-memory model must preserve the runbook's safe fallback semantics.
    object.__setattr__(model.nodes[0], "scores", (float("nan"),))
    report = evaluate_dataset(dataset, model)
    metrics = report["strategies"]["model"]
    assert (metrics["matched_count"], metrics["mismatched_count"], metrics["deferral_count"]) == (4, 0, 1)
    assert metrics["coverage"] == 0.0
    assert metrics["decision_coverage"] == 1.0
    assert metrics["fallback_count"] == 4
    assert metrics["model_status_counts"] == {"invalid": 4}
    assert report["supplied_model"] == {
        "model_digest": model.model_digest,
        "declared_training_dataset_digest": dataset.digest,
        "declared_training_count": 1,
    }


def test_equal_predictions_preserve_distinct_foreign_model_training_provenance():
    from yuvin.decision.evaluation import evaluate_dataset

    dataset = hand_dataset()
    original = leaf_model(dataset, "wait")
    foreign_payload = original.to_dict()
    foreign_payload["dataset_digest"] = "a" * 64
    foreign_payload["training_count"] = 99
    foreign_payload["model_digest"] = model_digest(foreign_payload)
    foreign = CompactDecisionModel.from_mapping(foreign_payload)
    original_report = evaluate_dataset(dataset, original)
    foreign_report = evaluate_dataset(dataset, foreign)
    assert original_report["strategies"] == foreign_report["strategies"]
    assert original_report["comparison"] == foreign_report["comparison"]
    assert original_report["supplied_model"] == {
        "model_digest": original.model_digest,
        "declared_training_dataset_digest": dataset.digest,
        "declared_training_count": 1,
    }
    assert foreign_report["supplied_model"] == {
        "model_digest": foreign.model_digest,
        "declared_training_dataset_digest": "a" * 64,
        "declared_training_count": 99,
    }
    assert original_report != foreign_report
    # These remain evaluation dataset split counts, not the model's training count.
    assert (foreign_report["train_count"], foreign_report["test_count"]) == (1, 4)


def test_invalid_supplied_model_metadata_remains_bounded_and_json_safe():
    import json
    from yuvin.decision.evaluation import evaluate_dataset

    dataset = hand_dataset()
    model = leaf_model(dataset, "wait")
    object.__setattr__(model, "model_digest", "C:/private/model.json")
    object.__setattr__(model, "dataset_digest", float("nan"))
    object.__setattr__(model, "training_count", True)
    report = evaluate_dataset(dataset, model)
    assert report["supplied_model"] == {
        "model_digest": None,
        "declared_training_dataset_digest": None,
        "declared_training_count": None,
    }
    assert "private" not in json.dumps(report, allow_nan=False)
    invalid_report = evaluate_dataset(dataset, object())
    assert invalid_report["supplied_model"] == report["supplied_model"]
    assert invalid_report["strategies"]["model"]["model_status_counts"] == {"invalid": 4}


@pytest.mark.parametrize("fault,code", [("entity", "dataset_entity_overlap"),
                                      ("time", "dataset_temporal_overlap"),
                                      ("evidence", "future_observation")])
def test_invalid_dataset_is_revalidated_before_any_scoring(fault, code, monkeypatch):
    from yuvin.decision.evaluation import evaluate_dataset

    def scoring_must_not_run(*args, **kwargs):
        pytest.fail("Invalid dataset reached recommendation before validation")

    monkeypatch.setattr("yuvin.decision.evaluation.recommend", scoring_must_not_run)
    dataset = copy.deepcopy(hand_dataset())
    target = dataset.test_rows[0]
    if fault == "entity":
        object.__setattr__(target, "entity_id", dataset.train_rows[0].entity_id)
    elif fault == "time":
        object.__setattr__(target.case, "as_of", dataset.train_rows[0].case.as_of)
    else:
        from yuvin.decision.contracts import Observation
        observation = Observation("future", "evidence", "present", "projection",
                                  "2026-10-11T10:00:00Z", "2026-10-11T10:00:00Z")
        object.__setattr__(target.case, "observations", (observation,))
    with pytest.raises(DecisionValidationError, match=f"^{code}$"):
        evaluate_dataset(dataset)


def test_synthetic_demo_has_independent_varied_labels_and_time_separated_entities():
    from yuvin.decision.evaluation import evaluate_dataset
    from yuvin.decision.fixtures import make_demo_dataset
    from yuvin.kernel.action_lifecycle import ActionState

    dataset = make_demo_dataset()
    assert dataset.to_dict() == make_demo_dataset().to_dict()
    assert {row.case.canonical_state for row in dataset.rows} == {state.value for state in ActionState}
    assert {row.preferred_step for row in dataset.rows} == {
        "inspect_evidence", "inspect_authority", "inspect_attempt", "refresh_readback",
        "wait", "escalate", "review_record"}
    assert {ob.status for row in dataset.rows for ob in row.case.observations} == {
        "present", "missing", "unknown", "stale", "contradictory", "incomplete"}
    assert not {row.entity_id for row in dataset.train_rows} & {row.entity_id for row in dataset.test_rows}
    assert max(row.case.as_of for row in dataset.train_rows) < min(row.case.as_of for row in dataset.test_rows)
    assert {(row.case.canonical_state, row.preferred_step) for row in dataset.test_rows} >= {
        ("PROPOSED", "inspect_authority"), ("AUTHORIZED", "wait"),
        ("READBACK_PENDING", "inspect_attempt"), ("SETTLEMENT_PENDING", "escalate"),
        ("COMPENSATED", "inspect_evidence")}
    report = evaluate_dataset(dataset)
    assert report["synthetic"] is True
    assert report["train_count"] == 46
    assert report["test_count"] == 23
    assert report["strategies"]["runbook"]["matched_count"] == 12
    assert report["strategies"]["runbook"]["mismatched_count"] == 11
