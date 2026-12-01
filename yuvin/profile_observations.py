"""Redacted profile rollout observation events."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any


PROFILE_OBSERVATION_SCHEMA_VERSION = "yuvin.profile_observation.v1"


@dataclass(frozen=True)
class ProfileObservation:
    event_type: str
    profile_id: str
    selection_source: str
    decision_hash: str
    counters: dict[str, int]
    schema_version: str = PROFILE_OBSERVATION_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        payload = {
            "schema_version": self.schema_version,
            "event_type": self.event_type,
            "profile_id": self.profile_id,
            "selection_source": self.selection_source,
            "decision_hash": self.decision_hash,
            "counters": {str(key): int(value) for key, value in sorted(self.counters.items())},
            "secret_values": "<never emitted>",
        }
        payload["observation_hash"] = _sha256_json(payload)
        return payload


def _sha256_json(payload: Any) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


__all__ = ["PROFILE_OBSERVATION_SCHEMA_VERSION", "ProfileObservation"]
