"""Canonical reader rollout policy for Phase 5."""
from __future__ import annotations

from dataclasses import dataclass


ACTION_READER_POLICY_SCHEMA_VERSION = "yuvin.action_reader_policy.v1"
READER_MODES = frozenset({"disabled", "shadow", "preferred", "required"})


@dataclass(frozen=True)
class ActionReaderPolicy:
    mode: str = "disabled"
    schema_version: str = ACTION_READER_POLICY_SCHEMA_VERSION

    def __post_init__(self) -> None:
        mode = str(self.mode or "").strip().lower() or "disabled"
        if mode not in READER_MODES:
            raise ValueError(f"unknown action reader mode: {self.mode!r}")
        object.__setattr__(self, "mode", mode)

    @property
    def canonical_enabled(self) -> bool:
        return self.mode in {"shadow", "preferred", "required"}

    @property
    def canonical_preferred(self) -> bool:
        return self.mode in {"preferred", "required"}

    @property
    def canonical_required(self) -> bool:
        return self.mode == "required"

    def to_dict(self) -> dict[str, str | bool]:
        return {
            "schema_version": self.schema_version,
            "mode": self.mode,
            "canonical_enabled": self.canonical_enabled,
            "canonical_preferred": self.canonical_preferred,
            "canonical_required": self.canonical_required,
        }


__all__ = ["ACTION_READER_POLICY_SCHEMA_VERSION", "ActionReaderPolicy", "READER_MODES"]
