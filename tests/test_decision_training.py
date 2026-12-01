"""Leakage, training provenance and local publication boundaries."""
import builtins
import copy
import json

import pytest

from tests.test_decision_model import case_mapping


def dataset_mapping():
    return {"schema_version": "yuvin.decision.dataset.v1", "dataset_id": "synthetic-fixture",
            "rows": [
                {"episode_id": "ep-1", "entity_id": "entity-1", "split": "train",
                 "case": case_mapping(), "preferred_step": "inspect_authority",
                 "adjudicated_at": "2026-10-13T12:00:00Z"},
                {"episode_id": "ep-2", "entity_id": "entity-2", "split": "test",
                 "case": case_mapping(case_id="case-b", action_id="action-b",
                                      as_of="2026-10-14T10:00:00Z"),
                 "preferred_step": "escalate", "adjudicated_at": "2026-10-15T12:00:00Z"},
            ]}


@pytest.mark.parametrize("change,code", [
    ("entity", "dataset_entity_overlap"), ("episode", "duplicate_episode"),
    ("time", "dataset_temporal_overlap"), ("label", "ineligible_label"),
    ("future_evidence", "future_observation"), ("adjudication", "adjudication_before_case"),
    ("missing_test", "dataset_split_missing"), ("unknown", "unknown_fields"),
])
def test_dataset_rejects_leakage_and_ineligible_labels(change, code):
    from yuvin.decision.dataset import DecisionDataset

    payload = dataset_mapping()
    test = payload["rows"][1]
    if change == "entity":
        test["entity_id"] = "entity-1"
    elif change == "episode":
        test["episode_id"] = "ep-1"
    elif change == "time":
        test["case"]["as_of"] = "2026-10-13T10:00:00Z"
    elif change == "label":
        test["preferred_step"] = "refresh_readback"
    elif change == "adjudication":
        test["adjudicated_at"] = "2026-10-13T09:00:00Z"
    elif change == "future_evidence":
        test["case"]["observations"] = [{
            "observation_id": "o", "kind": "evidence", "status": "present", "source": "projection",
            "observed_at": "2026-10-14T09:00:00Z", "available_at": "2026-10-14T11:00:00Z"}]
    elif change == "missing_test":
        test["split"] = "train"
    else:
        test["later_annotation"] = "hidden"
    with pytest.raises(ValueError, match=code):
        DecisionDataset.from_mapping(payload)


def test_features_exclude_identity_versions_labels_and_annotations():
    from yuvin.decision.contracts import InvestigationCase
    from yuvin.decision.dataset import DecisionDataset
    from yuvin.decision.features import FEATURE_NAMES, case_features

    case = InvestigationCase.from_mapping(case_mapping())
    different = InvestigationCase.from_mapping(case_mapping(
        case_id="different", tenant_id="other", action_id="another", connector_id="stripe",
        action_type="issue_refund", state_version=99))
    assert case_features(case) == case_features(different)
    assert len(case_features(case)) == len(FEATURE_NAMES)
    first = DecisionDataset.from_mapping(dataset_mapping())
    payload = dataset_mapping()
    payload["rows"][0]["preferred_step"] = "escalate"
    payload["rows"][0]["adjudicated_at"] = "2026-11-13T12:00:00Z"
    second = DecisionDataset.from_mapping(payload)
    assert case_features(first.rows[0].case) == case_features(second.rows[0].case)
    assert first.digest != second.digest


def test_features_count_qualifications_and_available_evidence_ages():
    from yuvin.decision.contracts import InvestigationCase
    from yuvin.decision.features import FEATURE_NAMES, case_features

    case = InvestigationCase.from_mapping(case_mapping(
        deadline_at="2026-10-13T11:00:00Z", observations=[{
            "observation_id": "o", "kind": "readback", "status": "incomplete", "source": "projection",
            "observed_at": "2026-10-13T09:58:00Z", "available_at": "2026-10-13T09:59:00Z"}]))
    features = dict(zip(FEATURE_NAMES, case_features(case)))
    assert features["state_PROPOSED"] == 1.0
    assert features["count_readback_incomplete"] == 1.0
    assert features["count_readback_present"] == 0.0
    assert features["deadline_future"] == 1.0
    assert features["age_readback_observed_mean_seconds"] == 120.0
    assert features["age_readback_available_max_seconds"] == 60.0


def test_dataset_roundtrip_digest_and_bounded_local_load(tmp_path):
    from yuvin.decision.dataset import DecisionDataset, load_dataset

    dataset = DecisionDataset.from_mapping(dataset_mapping())
    path = tmp_path / "dataset.json"
    path.write_text(json.dumps(dataset.to_dict()), encoding="utf-8")
    assert load_dataset(path).digest == dataset.digest
    assert len(dataset.train_rows) == len(dataset.test_rows) == 1
    payload = dataset_mapping()
    payload["rows"] = payload["rows"] * 5001
    with pytest.raises(ValueError, match="dataset_rows_exceeded"):
        DecisionDataset.from_mapping(payload)
    path.write_bytes(b" " * (8 * 1024 * 1024 + 1))
    with pytest.raises(ValueError, match="dataset_too_large"):
        load_dataset(path)


def test_training_uses_only_train_rows_and_exports_no_case_identities():
    pytest.importorskip("sklearn")
    from yuvin.decision.dataset import DecisionDataset
    from yuvin.decision.model import CompactDecisionModel
    from yuvin.decision.runbook import recommend
    from yuvin.decision.training import train_model

    model = train_model(DecisionDataset.from_mapping(dataset_mapping()))
    assert model.training_count == 1
    assert model.classes == ("inspect_authority",)
    result = model.to_dict()
    text = json.dumps(result)
    for value in ("entity-1", "ep-1", "case-a", "action-a", "tenant-a"):
        assert value not in text
    restored = CompactDecisionModel.from_mapping(json.loads(text))
    case = DecisionDataset.from_mapping(dataset_mapping()).test_rows[0].case
    assert recommend(case, restored).recommended_step.step_id == "inspect_authority"
    assert restored.score_steps(case) == model.score_steps(case)
    payload = copy.deepcopy(dataset_mapping())
    payload["rows"][1]["preferred_step"] = "inspect_evidence"
    other = train_model(DecisionDataset.from_mapping(payload))
    assert other.nodes == model.nodes and other.classes == model.classes
    assert other.dataset_digest != model.dataset_digest


@pytest.mark.parametrize("kwargs", [{"max_depth": True}, {"max_depth": 17},
                                     {"max_depth": 0}, {"random_state": True},
                                     {"random_state": -1}])
def test_training_validates_controls(kwargs):
    from yuvin.decision.dataset import DecisionDataset
    from yuvin.decision.training import train_model

    with pytest.raises(ValueError):
        train_model(DecisionDataset.from_mapping(dataset_mapping()), **kwargs)


def test_missing_training_extra_returns_bounded_install_error(monkeypatch):
    from yuvin.decision.dataset import DecisionDataset
    from yuvin.decision.training import train_model

    real_import = builtins.__import__

    def missing(name, *args, **kwargs):
        if name == "sklearn.tree":
            raise ImportError("C:/private/absolute/path")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", missing)
    with pytest.raises(ValueError, match="^decision_training_requires_install_yuvin_decision_extra$"):
        train_model(DecisionDataset.from_mapping(dataset_mapping()))


def test_atomic_publication_requires_overwrite_and_preserves_original_on_failures(tmp_path):
    from yuvin.decision.training import write_json_atomic

    path = tmp_path / "model.json"
    write_json_atomic(path, {"version": 1})
    original = path.read_bytes()
    with pytest.raises(ValueError, match="output_exists"):
        write_json_atomic(path, {"version": 2})
    assert path.read_bytes() == original
    with pytest.raises(ValueError, match="invalid_json"):
        write_json_atomic(path, {"bad": float("nan")}, overwrite=True)
    assert path.read_bytes() == original
    write_json_atomic(path, {"version": 2}, overwrite=True)
    assert json.loads(path.read_text()) == {"version": 2}
    assert list(tmp_path.iterdir()) == [path]


def test_atomic_publication_temp_file_is_local_and_publish_fault_preserves_original(tmp_path, monkeypatch):
    import os

    from yuvin.decision.training import write_json_atomic

    path = tmp_path / "model.json"
    path.write_text("original", encoding="utf-8")

    def failed_replace(source, target):
        assert source.parent == path.parent
        assert json.loads(source.read_text()) == {"new": 1}
        raise OSError("private path detail")

    monkeypatch.setattr(os, "replace", failed_replace)
    with pytest.raises(ValueError, match="^output_write_failed$"):
        write_json_atomic(path, {"new": 1}, overwrite=True)
    assert path.read_text() == "original"
    assert list(tmp_path.iterdir()) == [path]


def test_no_overwrite_refuses_a_target_created_during_publication(tmp_path, monkeypatch):
    import os

    from yuvin.decision.training import write_json_atomic

    path = tmp_path / "model.json"
    real_link = os.link

    def raced_link(source, target):
        path.write_text("foreign", encoding="utf-8")
        return real_link(source, target)

    monkeypatch.setattr(os, "link", raced_link)
    with pytest.raises(ValueError, match="output_exists"):
        write_json_atomic(path, {"new": 1})
    assert path.read_text() == "foreign"
    assert list(tmp_path.iterdir()) == [path]


def test_fitted_branch_export_matches_sklearn_scores_on_all_rows():
    pytest.importorskip("sklearn")
    from sklearn.tree import DecisionTreeClassifier

    from yuvin.decision.dataset import DecisionDataset
    from yuvin.decision.features import case_features
    from yuvin.decision.model import CompactDecisionModel
    from yuvin.decision.training import train_model

    payload = dataset_mapping()
    payload["rows"].insert(1, {
        "episode_id": "ep-3", "entity_id": "entity-3", "split": "train",
        "case": case_mapping(canonical_state="VERIFIED", case_id="case-c", action_id="action-c"),
        "preferred_step": "review_record", "adjudicated_at": "2026-10-13T12:00:00Z"})
    dataset = DecisionDataset.from_mapping(payload)
    fitted = DecisionTreeClassifier(max_depth=4, random_state=0, max_leaf_nodes=2048)
    fitted.fit([case_features(row.case) for row in dataset.train_rows],
               [row.preferred_step for row in dataset.train_rows])
    model = CompactDecisionModel.from_mapping(train_model(dataset).to_dict())
    assert len(model.nodes) == 3
    for row in dataset.rows:
        wanted = dict(zip(fitted.classes_, fitted.predict_proba([case_features(row.case)])[0]))
        assert model.score_steps(row.case) == wanted
