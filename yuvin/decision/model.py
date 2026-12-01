"""Validated JSON decision trees; inference requires only the standard library."""
from __future__ import annotations

import hashlib
import hmac
import math
import re
import struct
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from .contracts import STEP_IDS, DecisionValidationError, InvestigationCase, positive_integer, validate_mapping
from .dataset import MAX_DATASET_ROWS, _json_bytes, _load_json
from .features import FEATURE_NAMES, FEATURE_VERSION, case_features

MODEL_SCHEMA_VERSION = "yuvin.decision.model.v1"
MODEL_JSON_MAX_BYTES = 512 * 1024
MAX_MODEL_NODES = 4095
MAX_MODEL_DEPTH = 16
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_MODEL_FIELDS = frozenset({"schema_version", "feature_version", "feature_names", "classes", "nodes",
                           "training_count", "dataset_digest", "model_digest"})
_NODE_FIELDS = frozenset({"feature_index", "threshold", "left", "right", "scores"})


def model_digest(payload: Mapping[str, Any]) -> str:
    """Hash the complete canonical model except its self-digest field."""
    body = {key: value for key, value in payload.items() if key != "model_digest"}
    return hashlib.sha256(_json_bytes(body, maximum=MODEL_JSON_MAX_BYTES,
                                     size_code="model_too_large")).hexdigest()


def _finite_number(value) -> bool:
    try:
        return type(value) in (int, float) and math.isfinite(value)
    except OverflowError:
        return False


@dataclass(frozen=True)
class TreeNode:
    feature_index: int | None
    threshold: float | None
    left: int | None
    right: int | None
    scores: tuple[float, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.scores, (list, tuple)):
            raise DecisionValidationError("invalid_model_distribution")
        if (not self.scores or len(self.scores) > len(STEP_IDS)
                or any(not _finite_number(score) or score < 0 for score in self.scores)):
            raise DecisionValidationError("invalid_model_distribution")
        total = sum(float(score) for score in self.scores)
        if not math.isfinite(total) or total <= 0:
            raise DecisionValidationError("invalid_model_distribution")
        # Preserve JSON integer/float spellings so round-trips retain the signed digest.
        object.__setattr__(self, "scores", tuple(self.scores))
        if self.feature_index is None:
            if self.threshold is not None or self.left is not None or self.right is not None:
                raise DecisionValidationError("invalid_model_leaf")
        else:
            if type(self.feature_index) is not int or not 0 <= self.feature_index < len(FEATURE_NAMES):
                raise DecisionValidationError("invalid_model_feature")
            if not _finite_number(self.threshold):
                raise DecisionValidationError("invalid_model_threshold")
            if any(type(child) is not int or child < 0 for child in (self.left, self.right)):
                raise DecisionValidationError("invalid_model_index")

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> TreeNode:
        return cls(**validate_mapping(value, required=_NODE_FIELDS))

    def to_dict(self) -> dict[str, Any]:
        return {"feature_index": self.feature_index, "threshold": self.threshold,
                "left": self.left, "right": self.right, "scores": list(self.scores)}


@dataclass(frozen=True)
class CompactDecisionModel:
    schema_version: str
    feature_version: str
    feature_names: tuple[str, ...]
    classes: tuple[str, ...]
    nodes: tuple[TreeNode, ...]
    training_count: int
    dataset_digest: str
    model_digest: str

    def __post_init__(self) -> None:
        if self.schema_version != MODEL_SCHEMA_VERSION or self.feature_version != FEATURE_VERSION:
            raise DecisionValidationError("invalid_model_version")
        if not isinstance(self.feature_names, (list, tuple)) or tuple(self.feature_names) != FEATURE_NAMES:
            raise DecisionValidationError("invalid_model_features")
        object.__setattr__(self, "feature_names", tuple(self.feature_names))
        if (not isinstance(self.classes, (list, tuple)) or not self.classes
                or len(self.classes) > len(STEP_IDS)
                or any(not isinstance(item, str) or item not in STEP_IDS for item in self.classes)
                or len(set(self.classes)) != len(self.classes)):
            raise DecisionValidationError("invalid_model_classes")
        object.__setattr__(self, "classes", tuple(self.classes))
        positive_integer(self.training_count, maximum=MAX_DATASET_ROWS)
        for digest in (self.dataset_digest, self.model_digest):
            if not isinstance(digest, str) or _DIGEST.fullmatch(digest) is None:
                raise DecisionValidationError("invalid_model_digest")
        if not isinstance(self.nodes, (list, tuple)) or not self.nodes:
            raise DecisionValidationError("invalid_model_nodes")
        if len(self.nodes) > MAX_MODEL_NODES:
            raise DecisionValidationError("model_nodes_exceeded")
        object.__setattr__(self, "nodes", tuple(self.nodes))
        if any(not isinstance(node, TreeNode) or len(node.scores) != len(self.classes) for node in self.nodes):
            raise DecisionValidationError("invalid_model_distribution")
        # An iterative walk bounds depth, rejects cycles/shared children and proves reachability.
        seen = set()
        pending = [(0, 0)]
        while pending:
            index, depth = pending.pop()
            if index >= len(self.nodes):
                raise DecisionValidationError("invalid_model_index")
            if index in seen:
                raise DecisionValidationError("model_cycle_or_shared_child")
            if depth > MAX_MODEL_DEPTH:
                raise DecisionValidationError("model_depth_exceeded")
            seen.add(index)
            node = self.nodes[index]
            if node.feature_index is not None:
                pending.extend(((node.left, depth + 1), (node.right, depth + 1)))
        if len(seen) != len(self.nodes):
            raise DecisionValidationError("model_unreachable_nodes")
        payload = self.to_dict()
        _json_bytes(payload, maximum=MODEL_JSON_MAX_BYTES, size_code="model_too_large")
        if not hmac.compare_digest(self.model_digest, model_digest(payload)):
            raise DecisionValidationError("model_digest_mismatch")

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> CompactDecisionModel:
        payload = dict(validate_mapping(value, required=_MODEL_FIELDS))
        nodes = payload["nodes"]
        if not isinstance(nodes, (list, tuple)) or not nodes:
            raise DecisionValidationError("invalid_model_nodes")
        if len(nodes) > MAX_MODEL_NODES:
            raise DecisionValidationError("model_nodes_exceeded")
        _json_bytes(value, maximum=MODEL_JSON_MAX_BYTES, size_code="model_too_large")
        payload["nodes"] = tuple(TreeNode.from_mapping(node) for node in nodes)
        return cls(**payload)

    def to_dict(self) -> dict[str, Any]:
        return {"schema_version": self.schema_version, "feature_version": self.feature_version,
                "feature_names": list(self.feature_names), "classes": list(self.classes),
                "nodes": [node.to_dict() for node in self.nodes], "training_count": self.training_count,
                "dataset_digest": self.dataset_digest, "model_digest": self.model_digest}

    def score_steps(self, case: InvestigationCase) -> Mapping[str, float]:
        # sklearn trees compare float32 inputs; match that rounding without importing numpy.
        features = tuple(struct.unpack("f", struct.pack("f", value))[0] for value in case_features(case))
        index = 0
        for _ in range(MAX_MODEL_DEPTH + 1):
            node = self.nodes[index]
            if node.feature_index is None:
                total = sum(float(score) for score in node.scores)
                return {step: score / total for step, score in zip(self.classes, node.scores)}
            index = node.left if features[node.feature_index] <= node.threshold else node.right
        raise DecisionValidationError("model_depth_exceeded")


def load_model(path) -> CompactDecisionModel:
    return CompactDecisionModel.from_mapping(_load_json(
        path, maximum=MODEL_JSON_MAX_BYTES, size_code="model_too_large"))
