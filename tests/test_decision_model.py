"""Behavioral boundaries for portable advisory tree inference."""
import hashlib
import json
import subprocess
import sys

import pytest


def case_mapping(**updates):
    return {
        "case_id": "case-a", "tenant_id": "tenant-a", "action_id": "action-a",
        "connector_id": "github", "action_type": "create_issue",
        "canonical_state": "PROPOSED", "state_version": 1,
        "as_of": "2026-10-13T10:00:00Z", "deadline_at": None,
        "observations": [], **updates,
    }


def signed(payload):
    payload = dict(payload)
    payload.pop("model_digest", None)
    payload["model_digest"] = hashlib.sha256(json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        allow_nan=False).encode()).hexdigest()
    return payload


def model_mapping():
    from yuvin.decision.features import FEATURE_NAMES, FEATURE_VERSION
    from yuvin.decision.model import MODEL_SCHEMA_VERSION

    return signed({
        "schema_version": MODEL_SCHEMA_VERSION, "feature_version": FEATURE_VERSION,
        "feature_names": list(FEATURE_NAMES), "classes": ["inspect_evidence", "escalate"],
        "nodes": [{"feature_index": None, "threshold": None, "left": None,
                   "right": None, "scores": [1.0, 3.0]}],
        "training_count": 4, "dataset_digest": "a" * 64,
    })


def branch(feature=0, left=1, right=2):
    return {"feature_index": feature, "threshold": 0.5, "left": left,
            "right": right, "scores": [1.0, 1.0]}


def leaf():
    return {"feature_index": None, "threshold": None, "left": None,
            "right": None, "scores": [1.0, 0.0]}


def test_scores_roundtrip_and_runbook_only_selects_eligible_advice():
    from yuvin.decision.contracts import InvestigationCase
    from yuvin.decision.model import CompactDecisionModel
    from yuvin.decision.runbook import recommend

    model = CompactDecisionModel.from_mapping(model_mapping())
    case = InvestigationCase.from_mapping(case_mapping(canonical_state="VERIFIED"))
    assert model.score_steps(case) == {"inspect_evidence": 0.25, "escalate": 0.75}
    assert CompactDecisionModel.from_mapping(model.to_dict()).score_steps(case) == model.score_steps(case)
    decision = recommend(case, model)
    assert decision.recommended_step.step_id == "review_record"
    assert decision.model_status == "no_eligible_scores"


@pytest.mark.parametrize("field,value", [
    ("classes", ["execute"]), ("classes", ["escalate", "escalate"]),
    ("feature_names", ["tenant_id"]), ("feature_version", "future"),
    ("schema_version", "future"), ("training_count", True),
    ("dataset_digest", "not-a-digest"), ("model_digest", "b" * 64),
])
def test_rejects_unknown_vocabulary_features_versions_and_digest(field, value):
    from yuvin.decision.model import CompactDecisionModel

    payload = model_mapping()
    payload[field] = value
    if field != "model_digest":
        payload = signed(payload)
    with pytest.raises(ValueError):
        CompactDecisionModel.from_mapping(payload)


@pytest.mark.parametrize("nodes", [
    [branch(left=0), leaf(), leaf()],  # cycle
    [branch(left=99), leaf(), leaf()],
    [branch(left=True), leaf(), leaf()],
    [branch(feature=-1), leaf(), leaf()],
    [branch(left=1, right=1), leaf()],  # shared child
    [leaf(), leaf()],  # unreachable
    [dict(leaf(), scores=[1.0])],
    [dict(leaf(), scores=[-1.0, 2.0])],
    [dict(leaf(), scores=[0.0, 0.0])],
    [dict(leaf(), extra="unknown")],
])
def test_rejects_bad_graphs_and_distributions(nodes):
    from yuvin.decision.model import CompactDecisionModel

    payload = model_mapping()
    payload["nodes"] = nodes
    with pytest.raises(ValueError):
        CompactDecisionModel.from_mapping(signed(payload))


@pytest.mark.parametrize("field,value", [("threshold", float("inf")),
                                         ("scores", [float("nan"), 1.0]),
                                         ("scores", [True, 1.0])])
def test_rejects_nonfinite_and_boolean_tree_numbers(field, value):
    from yuvin.decision.model import CompactDecisionModel

    payload = model_mapping()
    payload["nodes"] = [branch(), leaf(), leaf()]
    payload["nodes"][0][field] = value
    with pytest.raises(ValueError):
        CompactDecisionModel.from_mapping(payload)


def test_enforces_depth_and_node_bounds_before_inference():
    from yuvin.decision.model import CompactDecisionModel

    payload = model_mapping()
    nodes = []
    for _ in range(17):
        index = len(nodes)
        nodes.extend([branch(left=index + 1, right=index + 2), leaf()])
    nodes.append(leaf())
    payload["nodes"] = nodes
    with pytest.raises(ValueError, match="model_depth_exceeded"):
        CompactDecisionModel.from_mapping(signed(payload))
    payload["nodes"] = [leaf()] * 4096
    with pytest.raises(ValueError, match="model_nodes_exceeded"):
        CompactDecisionModel.from_mapping(signed(payload))


def test_file_loader_rejects_oversize_duplicate_keys_and_invalid_json(tmp_path):
    from yuvin.decision.model import load_model

    path = tmp_path / "tree.json"
    path.write_bytes(b" " * (512 * 1024 + 1))
    with pytest.raises(ValueError, match="model_too_large"):
        load_model(path)
    path.write_text('{"nodes":[],"nodes":[]}', encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate_json_key"):
        load_model(path)
    path.write_text("not json", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid_json"):
        load_model(path)


def test_inference_imports_and_runs_without_sklearn(tmp_path):
    path = tmp_path / "model.json"
    path.write_text(json.dumps(model_mapping()), encoding="utf-8")
    script = """
import builtins, sys
real_import = builtins.__import__
def guarded(name, *args, **kwargs):
    if name == 'sklearn' or name.startswith('sklearn.'):
        raise AssertionError('runtime imported sklearn')
    return real_import(name, *args, **kwargs)
builtins.__import__ = guarded
from yuvin.decision.model import load_model
from yuvin.decision.contracts import InvestigationCase
from yuvin.decision.training import train_model
model = load_model(sys.argv[1])
case = InvestigationCase.from_mapping(__import__('json').loads(sys.argv[2]))
assert model.score_steps(case)['escalate'] == 0.75
assert not any(name.startswith('sklearn') for name in sys.modules)
"""
    result = subprocess.run([sys.executable, "-c", script, str(path), json.dumps(case_mapping())],
                            capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr


def test_signed_integer_numbers_roundtrip_without_digest_drift():
    from yuvin.decision.contracts import InvestigationCase
    from yuvin.decision.model import CompactDecisionModel

    payload = model_mapping()
    payload["nodes"] = [dict(branch(), threshold=1), dict(leaf(), scores=[1, 0]),
                        dict(leaf(), scores=[0, 2])]
    payload = signed(payload)
    model = CompactDecisionModel.from_mapping(payload)
    restored = CompactDecisionModel.from_mapping(model.to_dict())
    assert restored.model_digest == payload["model_digest"]
    assert restored.score_steps(InvestigationCase.from_mapping(case_mapping())) == {
        "inspect_evidence": 1.0, "escalate": 0.0}


def test_huge_json_integer_distribution_returns_stable_validation_error():
    from yuvin.decision.contracts import DecisionValidationError
    from yuvin.decision.model import CompactDecisionModel

    payload = model_mapping()
    payload["nodes"][0]["scores"] = [10**1000, 1]
    with pytest.raises(DecisionValidationError, match="invalid_model_distribution"):
        CompactDecisionModel.from_mapping(signed(payload))


def test_direct_mapping_byte_bound_is_checked_before_tree_processing():
    from yuvin.decision.model import CompactDecisionModel

    payload = model_mapping()
    payload["feature_names"] = ["x" * (512 * 1024)]
    with pytest.raises(ValueError, match="model_too_large"):
        CompactDecisionModel.from_mapping(payload)


def test_deepest_permitted_tree_traverses_to_leaf():
    from yuvin.decision.contracts import InvestigationCase
    from yuvin.decision.model import CompactDecisionModel

    payload = model_mapping()
    nodes = []
    for _ in range(16):
        index = len(nodes)
        nodes.extend([dict(branch(left=index + 1, right=index + 2), threshold=0.5), leaf()])
    nodes.append(dict(leaf(), scores=[0.0, 1.0]))
    payload["nodes"] = nodes
    model = CompactDecisionModel.from_mapping(signed(payload))
    assert model.score_steps(InvestigationCase.from_mapping(case_mapping()))["escalate"] == 1.0
