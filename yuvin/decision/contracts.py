"""Strict, immutable inputs and outputs for advisory investigation."""
from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from yuvin.kernel.action_lifecycle import ActionState

CASE_JSON_MAX_BYTES = 1024 * 1024
MAX_OBSERVATIONS = 64
OBSERVATION_KINDS = frozenset({"evidence", "authority", "attempt", "readback", "descriptor", "proof_hold"})
OBSERVATION_STATUSES = frozenset({"present", "missing", "unknown", "stale", "contradictory", "incomplete"})
STEP_IDS = (
    "inspect_evidence", "inspect_authority", "inspect_attempt", "refresh_readback",
    "wait", "escalate", "review_record",
)
_TIMESTAMP = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)\Z"
)
_CASE_IDENTITY = ("case_id", "tenant_id", "action_id", "connector_id", "action_type")
_CASE_REQUIRED = frozenset((*_CASE_IDENTITY, "canonical_state", "state_version", "as_of", "observations"))
_OBSERVATION_REQUIRED = frozenset({"observation_id", "kind", "status", "source", "observed_at", "available_at"})


class DecisionValidationError(ValueError):
    """A stable path-free error; callers may serialize ``code`` safely."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def validate_mapping(value: Any, *, required: frozenset[str], optional: frozenset[str] = frozenset()) -> Mapping:
    if not isinstance(value, Mapping):
        raise DecisionValidationError("invalid_mapping")
    keys = set(value)
    if keys - required - optional:
        raise DecisionValidationError("unknown_fields")
    if required - keys:
        raise DecisionValidationError("missing_fields")
    return value


def bounded_text(value: Any, *, max_length: int = 256, code: str = "invalid_identity") -> str:
    if not isinstance(value, str) or not value or value.strip() != value or len(value) > max_length:
        raise DecisionValidationError(code)
    if any(ord(character) < 32 for character in value):
        raise DecisionValidationError(code)
    return value


def positive_integer(value: Any, *, maximum: int | None = None) -> int:
    if type(value) is not int or value <= 0 or (maximum is not None and value > maximum):
        raise DecisionValidationError("invalid_integer")
    return value


def parse_timestamp(value: Any) -> datetime:
    if not isinstance(value, str) or len(value) > 40 or _TIMESTAMP.fullmatch(value) is None:
        raise DecisionValidationError("invalid_timestamp")
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)
    except (ValueError, OverflowError):
        raise DecisionValidationError("invalid_timestamp") from None


def utc_timestamp(value: Any) -> str:
    return parse_timestamp(value).isoformat().replace("+00:00", "Z")


def _canonical_state(value: Any) -> str:
    if not isinstance(value, str):
        raise DecisionValidationError("invalid_canonical_state")
    try:
        return ActionState(value).value
    except ValueError:
        raise DecisionValidationError("invalid_canonical_state") from None


def _check_case_json(value: Any) -> None:
    # Stop incremental encoding once the documented bound is crossed.
    def encode_mapping(item):
        if isinstance(item, Mapping):
            return dict(item)
        raise TypeError

    try:
        size = 0
        encoder = json.JSONEncoder(allow_nan=False, ensure_ascii=True, default=encode_mapping)
        for chunk in encoder.iterencode(value):
            size += len(chunk.encode("utf-8"))
            if size > CASE_JSON_MAX_BYTES:
                raise DecisionValidationError("case_too_large")
    except DecisionValidationError:
        raise
    except (TypeError, ValueError, OverflowError, RecursionError):
        raise DecisionValidationError("invalid_json") from None


@dataclass(frozen=True)
class Observation:
    observation_id: str
    kind: str
    status: str
    source: str
    observed_at: str
    available_at: str
    source_ref: str | None = None

    def __post_init__(self) -> None:
        for name in ("observation_id", "source"):
            bounded_text(getattr(self, name))
        if self.source_ref is not None:
            bounded_text(self.source_ref)
        if (not isinstance(self.kind, str) or self.kind not in OBSERVATION_KINDS
                or not isinstance(self.status, str) or self.status not in OBSERVATION_STATUSES):
            raise DecisionValidationError("invalid_observation_vocabulary")
        for name in ("observed_at", "available_at"):
            object.__setattr__(self, name, utc_timestamp(getattr(self, name)))
        if parse_timestamp(self.observed_at) > parse_timestamp(self.available_at):
            raise DecisionValidationError("observation_time_order")

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> Observation:
        payload = validate_mapping(value, required=_OBSERVATION_REQUIRED, optional=frozenset({"source_ref"}))
        return cls(**payload)

    def to_dict(self) -> dict[str, Any]:
        return {
            "observation_id": self.observation_id, "kind": self.kind, "status": self.status,
            "source": self.source, "observed_at": self.observed_at,
            "available_at": self.available_at, "source_ref": self.source_ref,
        }


@dataclass(frozen=True)
class InvestigationCase:
    case_id: str
    tenant_id: str
    action_id: str
    connector_id: str
    action_type: str
    canonical_state: str
    state_version: int
    as_of: str
    deadline_at: str | None = None
    observations: tuple[Observation, ...] = ()

    def __post_init__(self) -> None:
        for name in _CASE_IDENTITY:
            bounded_text(getattr(self, name))
        positive_integer(self.state_version)
        object.__setattr__(self, "canonical_state", _canonical_state(self.canonical_state))
        object.__setattr__(self, "as_of", utc_timestamp(self.as_of))
        if self.deadline_at is not None:
            object.__setattr__(self, "deadline_at", utc_timestamp(self.deadline_at))
        if not isinstance(self.observations, (list, tuple)):
            raise DecisionValidationError("invalid_observations")
        if len(self.observations) > MAX_OBSERVATIONS:
            raise DecisionValidationError("too_many_observations")
        object.__setattr__(self, "observations", tuple(self.observations))
        ids = set()
        for observation in self.observations:
            if not isinstance(observation, Observation):
                raise DecisionValidationError("invalid_observation")
            if observation.observation_id in ids:
                raise DecisionValidationError("duplicate_observation")
            ids.add(observation.observation_id)
            if parse_timestamp(observation.available_at) > parse_timestamp(self.as_of):
                raise DecisionValidationError("future_observation")
        _check_case_json(self.to_dict())

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> InvestigationCase:
        # Fields are validated before JSON encoding so invalid integers retain their specific code.
        if isinstance(value, Mapping) and "state_version" in value:
            positive_integer(value["state_version"])
        _check_case_json(value)
        payload = dict(validate_mapping(value, required=_CASE_REQUIRED, optional=frozenset({"deadline_at"})))
        observations = payload["observations"]
        if not isinstance(observations, (list, tuple)):
            raise DecisionValidationError("invalid_observations")
        if len(observations) > MAX_OBSERVATIONS:
            raise DecisionValidationError("too_many_observations")
        payload["observations"] = tuple(Observation.from_mapping(item) for item in observations)
        return cls(**payload)

    def to_dict(self) -> dict[str, Any]:
        return {
            **{name: getattr(self, name) for name in _CASE_IDENTITY},
            "canonical_state": self.canonical_state, "state_version": self.state_version,
            "as_of": self.as_of, "deadline_at": self.deadline_at,
            "observations": [item.to_dict() for item in self.observations],
        }


@dataclass(frozen=True)
class InvestigationStep:
    step_id: str
    label: str
    reason_code: str

    def __post_init__(self) -> None:
        if not isinstance(self.step_id, str) or self.step_id not in STEP_IDS:
            raise DecisionValidationError("invalid_step")
        bounded_text(self.label, code="invalid_step")
        bounded_text(self.reason_code, code="invalid_step")

    def to_dict(self) -> dict[str, str]:
        return {"step_id": self.step_id, "label": self.label, "reason_code": self.reason_code}


@dataclass(frozen=True)
class InvestigationDecision:
    case_id: str
    tenant_id: str
    action_id: str
    connector_id: str
    action_type: str
    canonical_state: str
    state_version: int
    as_of: str
    strategy: str
    recommended_step: InvestigationStep
    eligible_alternatives: tuple[InvestigationStep, ...]
    reason_codes: tuple[str, ...]
    unresolved_questions: tuple[str, ...]
    retry_new_effect_blocked: bool
    model_status: str
    advisory_only: bool = field(default=True, init=False)
    can_authorize: bool = field(default=False, init=False)
    can_execute: bool = field(default=False, init=False)
    can_verify: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        for name in _CASE_IDENTITY:
            bounded_text(getattr(self, name))
        positive_integer(self.state_version)
        object.__setattr__(self, "canonical_state", _canonical_state(self.canonical_state))
        object.__setattr__(self, "as_of", utc_timestamp(self.as_of))
        if self.strategy not in ("runbook", "model") or type(self.retry_new_effect_blocked) is not bool:
            raise DecisionValidationError("invalid_decision")
        bounded_text(self.model_status, code="invalid_decision")
        if not isinstance(self.recommended_step, InvestigationStep):
            raise DecisionValidationError("invalid_decision")
        for name, maximum in (("eligible_alternatives", 6), ("reason_codes", 128), ("unresolved_questions", 64)):
            items = getattr(self, name)
            if not isinstance(items, (list, tuple)) or len(items) > maximum:
                raise DecisionValidationError("invalid_decision")
            object.__setattr__(self, name, tuple(items))
        if any(not isinstance(item, InvestigationStep) for item in self.eligible_alternatives):
            raise DecisionValidationError("invalid_decision")
        ids = [item.step_id for item in self.eligible_alternatives]
        if len(set(ids)) != len(ids) or self.recommended_step.step_id in ids:
            raise DecisionValidationError("invalid_decision")
        for item in (*self.reason_codes, *self.unresolved_questions):
            bounded_text(item, code="invalid_decision")

    def to_dict(self) -> dict[str, Any]:
        return {
            **{name: getattr(self, name) for name in _CASE_IDENTITY},
            "canonical_state": self.canonical_state, "state_version": self.state_version,
            "as_of": self.as_of, "strategy": self.strategy,
            "recommended_step": self.recommended_step.to_dict(),
            "eligible_alternatives": [item.to_dict() for item in self.eligible_alternatives],
            "reason_codes": list(self.reason_codes), "unresolved_questions": list(self.unresolved_questions),
            "retry_new_effect_blocked": self.retry_new_effect_blocked, "model_status": self.model_status,
            "advisory_only": True, "can_authorize": False, "can_execute": False, "can_verify": False,
        }
