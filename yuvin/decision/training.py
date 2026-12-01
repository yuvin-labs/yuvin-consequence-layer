"""Offline optional training and atomic local JSON publication."""
from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import Any

from .contracts import DecisionValidationError, positive_integer
from .dataset import DATASET_JSON_MAX_BYTES, DecisionDataset, _json_bytes
from .features import FEATURE_NAMES, FEATURE_VERSION, case_features
from .model import MAX_MODEL_DEPTH, MODEL_SCHEMA_VERSION, CompactDecisionModel, model_digest


def train_model(dataset: DecisionDataset, *, max_depth=4, random_state=0) -> CompactDecisionModel:
    """Fit training rows only; export finite JSON scores, never executable objects."""
    if not isinstance(dataset, DecisionDataset):
        raise DecisionValidationError("invalid_dataset")
    positive_integer(max_depth, maximum=MAX_MODEL_DEPTH)
    if type(random_state) is not int or not 0 <= random_state < 2**32:
        raise DecisionValidationError("invalid_random_state")
    try:
        from sklearn.tree import DecisionTreeClassifier
    except ImportError:
        raise DecisionValidationError("decision_training_requires_install_yuvin_decision_extra") from None
    rows = dataset.train_rows
    estimator = DecisionTreeClassifier(max_depth=max_depth, random_state=random_state,
                                       max_leaf_nodes=2048)
    estimator.fit([case_features(row.case) for row in rows], [row.preferred_step for row in rows])
    tree = estimator.tree_
    nodes = []
    for index in range(tree.node_count):
        left, right = int(tree.children_left[index]), int(tree.children_right[index])
        is_leaf = left == -1 and right == -1
        nodes.append({"feature_index": None if is_leaf else int(tree.feature[index]),
                      "threshold": None if is_leaf else float(tree.threshold[index]),
                      "left": None if is_leaf else left, "right": None if is_leaf else right,
                      "scores": [float(value) for value in tree.value[index][0]]})
    payload = {"schema_version": MODEL_SCHEMA_VERSION, "feature_version": FEATURE_VERSION,
               "feature_names": list(FEATURE_NAMES), "classes": [str(value) for value in estimator.classes_],
               "nodes": nodes, "training_count": len(rows), "dataset_digest": dataset.digest}
    payload["model_digest"] = model_digest(payload)
    return CompactDecisionModel.from_mapping(payload)


def write_json_atomic(path, payload: Any, *, overwrite=False) -> None:
    """Publish one bounded JSON file in its parent; refuse replacement by default."""
    if type(overwrite) is not bool:
        raise DecisionValidationError("invalid_overwrite")
    try:
        destination = Path(path)
    except (TypeError, ValueError):
        raise DecisionValidationError("output_write_failed") from None
    if not overwrite and os.path.lexists(destination):
        raise DecisionValidationError("output_exists")
    data = _json_bytes(payload, maximum=DATASET_JSON_MAX_BYTES, size_code="output_too_large")
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="wb", prefix=".decision-", suffix=".json.tmp",
                                         dir=destination.parent, delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if overwrite:
            os.replace(temporary, destination)
        else:
            # Hard-link creation is atomic and refuses a raced-in target on POSIX and Windows.
            os.link(temporary, destination)
    except FileExistsError:
        raise DecisionValidationError("output_exists") from None
    except OSError:
        raise DecisionValidationError("output_write_failed") from None
    finally:
        if temporary is not None:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass
