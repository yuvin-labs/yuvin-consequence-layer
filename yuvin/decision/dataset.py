"""Bounded local adjudication datasets with entity and temporal holdouts."""
from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .contracts import (
    STEP_IDS, DecisionValidationError, InvestigationCase, bounded_text,
    parse_timestamp, utc_timestamp, validate_mapping,
)
from .runbook import eligible_steps

DATASET_SCHEMA_VERSION = "yuvin.decision.dataset.v1"
DATASET_JSON_MAX_BYTES = 8 * 1024 * 1024
MAX_DATASET_ROWS = 10_000
_DATASET_FIELDS = frozenset({"schema_version", "dataset_id", "rows"})
_ROW_FIELDS = frozenset({"episode_id", "entity_id", "split", "case", "preferred_step", "adjudicated_at"})


def _json_bytes(payload: Any, *, maximum: int, size_code: str) -> bytes:
    """Canonical, finite JSON encoding, stopped at its documented byte bound."""
    def mapping_default(value):
        if isinstance(value, Mapping):
            return dict(value)
        raise TypeError

    result = bytearray()
    encoder = json.JSONEncoder(sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                               allow_nan=False, default=mapping_default)
    try:
        for chunk in encoder.iterencode(payload):
            result.extend(chunk.encode("utf-8"))
            if len(result) > maximum:
                raise DecisionValidationError(size_code)
    except DecisionValidationError:
        raise
    except (TypeError, ValueError, OverflowError, RecursionError):
        raise DecisionValidationError("invalid_json") from None
    return bytes(result)


def _load_json(path, *, maximum: int, size_code: str) -> Any:
    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise DecisionValidationError("duplicate_json_key")
            result[key] = value
        return result

    def invalid_constant(_value):
        raise DecisionValidationError("invalid_json")

    try:
        with Path(path).open("rb") as stream:
            raw = stream.read(maximum + 1)
    except (OSError, TypeError, ValueError):
        raise DecisionValidationError("file_read_failed") from None
    if len(raw) > maximum:
        raise DecisionValidationError(size_code)
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                          parse_constant=invalid_constant)
    except DecisionValidationError:
        raise
    except (UnicodeError, ValueError, OverflowError, RecursionError):
        raise DecisionValidationError("invalid_json") from None


@dataclass(frozen=True)
class DatasetRow:
    episode_id: str
    entity_id: str
    split: str
    case: InvestigationCase
    preferred_step: str
    adjudicated_at: str

    def __post_init__(self) -> None:
        bounded_text(self.episode_id)
        bounded_text(self.entity_id)
        if not isinstance(self.split, str) or self.split not in ("train", "test"):
            raise DecisionValidationError("invalid_dataset_split")
        if not isinstance(self.case, InvestigationCase):
            raise DecisionValidationError("invalid_case")
        if (not isinstance(self.preferred_step, str) or self.preferred_step not in STEP_IDS
                or self.preferred_step not in {step.step_id for step in eligible_steps(self.case)}):
            raise DecisionValidationError("ineligible_label")
        object.__setattr__(self, "adjudicated_at", utc_timestamp(self.adjudicated_at))
        if parse_timestamp(self.adjudicated_at) < parse_timestamp(self.case.as_of):
            raise DecisionValidationError("adjudication_before_case")

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> DatasetRow:
        payload = dict(validate_mapping(value, required=_ROW_FIELDS))
        payload["case"] = InvestigationCase.from_mapping(payload["case"])
        return cls(**payload)

    def to_dict(self) -> dict[str, Any]:
        return {"episode_id": self.episode_id, "entity_id": self.entity_id, "split": self.split,
                "case": self.case.to_dict(), "preferred_step": self.preferred_step,
                "adjudicated_at": self.adjudicated_at}


@dataclass(frozen=True)
class DecisionDataset:
    schema_version: str
    dataset_id: str
    rows: tuple[DatasetRow, ...]

    def __post_init__(self) -> None:
        if self.schema_version != DATASET_SCHEMA_VERSION:
            raise DecisionValidationError("invalid_dataset_schema")
        bounded_text(self.dataset_id)
        if not isinstance(self.rows, (tuple, list)):
            raise DecisionValidationError("invalid_dataset_rows")
        if len(self.rows) > MAX_DATASET_ROWS:
            raise DecisionValidationError("dataset_rows_exceeded")
        object.__setattr__(self, "rows", tuple(self.rows))
        if any(not isinstance(row, DatasetRow) for row in self.rows):
            raise DecisionValidationError("invalid_dataset_row")
        episodes = [row.episode_id for row in self.rows]
        if len(set(episodes)) != len(episodes):
            raise DecisionValidationError("duplicate_episode")
        if not self.train_rows or not self.test_rows:
            raise DecisionValidationError("dataset_split_missing")
        if {row.entity_id for row in self.train_rows} & {row.entity_id for row in self.test_rows}:
            raise DecisionValidationError("dataset_entity_overlap")
        if max(parse_timestamp(row.case.as_of) for row in self.train_rows) >= min(
                parse_timestamp(row.case.as_of) for row in self.test_rows):
            raise DecisionValidationError("dataset_temporal_overlap")
        _json_bytes(self.to_dict(), maximum=DATASET_JSON_MAX_BYTES, size_code="dataset_too_large")

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> DecisionDataset:
        payload = dict(validate_mapping(value, required=_DATASET_FIELDS))
        rows = payload["rows"]
        if not isinstance(rows, (list, tuple)):
            raise DecisionValidationError("invalid_dataset_rows")
        if len(rows) > MAX_DATASET_ROWS:
            raise DecisionValidationError("dataset_rows_exceeded")
        _json_bytes(value, maximum=DATASET_JSON_MAX_BYTES, size_code="dataset_too_large")
        payload["rows"] = tuple(DatasetRow.from_mapping(row) for row in rows)
        return cls(**payload)

    @property
    def train_rows(self) -> tuple[DatasetRow, ...]:
        return tuple(row for row in self.rows if row.split == "train")

    @property
    def test_rows(self) -> tuple[DatasetRow, ...]:
        return tuple(row for row in self.rows if row.split == "test")

    @property
    def digest(self) -> str:
        return hashlib.sha256(_json_bytes(self.to_dict(), maximum=DATASET_JSON_MAX_BYTES,
                                         size_code="dataset_too_large")).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {"schema_version": self.schema_version, "dataset_id": self.dataset_id,
                "rows": [row.to_dict() for row in self.rows]}


def load_dataset(path) -> DecisionDataset:
    return DecisionDataset.from_mapping(_load_json(
        path, maximum=DATASET_JSON_MAX_BYTES, size_code="dataset_too_large"))
