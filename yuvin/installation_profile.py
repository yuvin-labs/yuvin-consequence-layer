"""Immutable Phase 7 installation-profile contracts."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Literal


INSTALLATION_PROFILE_SCHEMA_VERSION = "yuvin.installation_profile.v1"
PROFILE_SELECTION_SCHEMA_VERSION = "yuvin.profile_selection.v1"
STATE_ROOT_OBSERVATION_SCHEMA_VERSION = "yuvin.state_root_observation.v1"

StateRootClassification = Literal["new", "existing", "ambiguous", "unavailable"]
ProfileSelectionSource = Literal[
    "explicit_invocation",
    "persisted_installation",
    "new_install_claim",
    "migration_required",
]


@dataclass(frozen=True)
class StateRootObservation:
    classification: StateRootClassification
    marker_ids: tuple[str, ...] = ()
    unknown_entry_count: int = 0
    root_existed: bool = False
    writable: bool = False
    is_symlink_or_reparse_point: bool = False
    failure_reason: str = ""
    root_identity_hash: str = ""
    observation_hash: str = ""
    schema_version: str = STATE_ROOT_OBSERVATION_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "classification", str(self.classification or "ambiguous"))
        object.__setattr__(self, "marker_ids", tuple(sorted(str(value) for value in self.marker_ids if str(value))))
        if not self.observation_hash:
            object.__setattr__(self, "observation_hash", _hash_payload(self.stable_payload(include_hash=False)))

    def stable_payload(self, *, include_hash: bool = True) -> dict[str, Any]:
        payload = {
            "schema_version": self.schema_version,
            "classification": self.classification,
            "marker_ids": list(self.marker_ids),
            "unknown_entry_count": int(self.unknown_entry_count),
            "root_existed": bool(self.root_existed),
            "writable": bool(self.writable),
            "is_symlink_or_reparse_point": bool(self.is_symlink_or_reparse_point),
            "failure_reason": self.failure_reason,
            "root_identity_hash": self.root_identity_hash,
        }
        if include_hash:
            payload["observation_hash"] = self.observation_hash
        return payload

    def to_dict(self) -> dict[str, Any]:
        return self.stable_payload()


@dataclass(frozen=True)
class InstallationProfileRecord:
    installation_id: str
    profile_id: str
    generation: int
    selection_reason: str
    created_at_utc: str
    created_by_release: str
    previous_event_hash: str | None = None
    record_hash: str = ""
    schema_version: str = INSTALLATION_PROFILE_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "installation_id", str(self.installation_id or "").strip())
        object.__setattr__(self, "profile_id", str(self.profile_id or "").strip())
        object.__setattr__(self, "generation", int(self.generation))
        if not self.record_hash:
            object.__setattr__(self, "record_hash", _hash_payload(self.stable_payload(include_hash=False)))

    def stable_payload(self, *, include_hash: bool = True) -> dict[str, Any]:
        payload = {
            "schema_version": self.schema_version,
            "installation_id": self.installation_id,
            "profile_id": self.profile_id,
            "generation": self.generation,
            "selection_reason": self.selection_reason,
            "created_at_utc": self.created_at_utc,
            "created_by_release": self.created_by_release,
            "previous_event_hash": self.previous_event_hash,
        }
        if include_hash:
            payload["record_hash"] = self.record_hash
        return payload

    def to_dict(self) -> dict[str, Any]:
        return self.stable_payload()


@dataclass(frozen=True)
class ProfileSelectionDecision:
    effective_profile_id: str
    persisted_profile_id: str | None
    selection_source: ProfileSelectionSource
    state_root_classification: str
    persistence_changed: bool
    migration_required: bool
    decision_hash: str = ""
    state_root_observation_hash: str = ""
    installation_id_hash: str = ""
    persisted_generation: int = 0
    profile_chain_valid: bool = True
    action_mutation_count: int = 0
    connector_invocation_count: int = 0
    diagnostics: dict[str, Any] = field(default_factory=dict)
    schema_version: str = PROFILE_SELECTION_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if not self.decision_hash:
            object.__setattr__(self, "decision_hash", _hash_payload(self.stable_payload(include_hash=False)))

    def stable_payload(self, *, include_hash: bool = True) -> dict[str, Any]:
        payload = {
            "schema_version": self.schema_version,
            "effective_profile_id": self.effective_profile_id,
            "persisted_profile_id": self.persisted_profile_id,
            "selection_source": self.selection_source,
            "state_root_classification": self.state_root_classification,
            "persistence_changed": bool(self.persistence_changed),
            "migration_required": bool(self.migration_required),
            "state_root_observation_hash": self.state_root_observation_hash,
            "installation_id_hash": self.installation_id_hash,
            "persisted_generation": int(self.persisted_generation),
            "profile_chain_valid": bool(self.profile_chain_valid),
            "action_mutation_count": int(self.action_mutation_count),
            "connector_invocation_count": int(self.connector_invocation_count),
            "diagnostics": _redacted_diagnostics(self.diagnostics),
        }
        if include_hash:
            payload["decision_hash"] = self.decision_hash
        return payload

    def diagnostic_dict(self) -> dict[str, Any]:
        return self.stable_payload()

    def to_dict(self) -> dict[str, Any]:
        return self.diagnostic_dict()


def hash_public_identifier(value: str) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    return _hash_payload({"value": text})


def _hash_payload(payload: Any) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def _redacted_diagnostics(payload: dict[str, Any]) -> dict[str, Any]:
    safe: dict[str, Any] = {}
    for key, value in dict(payload or {}).items():
        normalized = str(key).lower()
        if any(word in normalized for word in ("path", "root", "secret", "token", "password", "credential")):
            safe[str(key)] = "<redacted>"
        elif isinstance(value, (str, int, float, bool)) or value is None:
            safe[str(key)] = value
        elif isinstance(value, (list, tuple)):
            safe[str(key)] = [item for item in value if isinstance(item, (str, int, float, bool)) or item is None][:20]
        else:
            safe[str(key)] = "<redacted>"
    return safe


__all__ = [
    "INSTALLATION_PROFILE_SCHEMA_VERSION",
    "PROFILE_SELECTION_SCHEMA_VERSION",
    "STATE_ROOT_OBSERVATION_SCHEMA_VERSION",
    "InstallationProfileRecord",
    "ProfileSelectionDecision",
    "ProfileSelectionSource",
    "StateRootClassification",
    "StateRootObservation",
    "hash_public_identifier",
]
