"""Rollout policy for the Phase 3 canonical action writer."""
from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any


ACTION_WRITER_POLICY_SCHEMA_VERSION = "yuvin.action_writer_policy.v1"
PRODUCT_ACTION_WRITER_POLICY_SCHEMA_VERSION = "yuvin.product_action_writer_policy.v1"
ACTION_WRITER_MODE_ENV_KEY = "YUVIN_CANONICAL_ACTION_WRITER"
ACTION_WRITER_STATE_ROOT_ENV_KEY = "YUVIN_ACTION_STATE_ROOT"
REDACTED_ACTION_WRITER_VALUE = "<redacted>"
PRODUCT_EFFECT_PROFILE_IDS = frozenset(
    {
        "governance",
    }
)
BARE_PRODUCT_WRITER_MODE_KEYS = frozenset(
    {
        "action_writer_mode",
        "writer_mode",
        "canonical_action_writer_mode",
        ACTION_WRITER_MODE_ENV_KEY,
    }
)


class ActionWriterMode(str, Enum):
    DISABLED = "disabled"
    SHADOW = "shadow"
    ENFORCED = "enforced"


@dataclass(frozen=True)
class ActionWriterPolicy:
    mode: ActionWriterMode | str = ActionWriterMode.DISABLED
    state_root: str = ""
    schema_version: str = ACTION_WRITER_POLICY_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "mode", normalize_action_writer_mode(self.mode))
        object.__setattr__(self, "state_root", str(self.state_root or "").strip())

    @property
    def enabled(self) -> bool:
        return self.mode != ActionWriterMode.DISABLED

    @property
    def enforced(self) -> bool:
        return self.mode == ActionWriterMode.ENFORCED

    @property
    def store_required(self) -> bool:
        return self.mode in {ActionWriterMode.SHADOW, ActionWriterMode.ENFORCED}

    def to_diagnostics(self) -> dict[str, Any]:
        return {
            "mode": self.mode.value,
            "enabled": self.enabled,
            "store_required": self.store_required,
            "state_root_configured": bool(self.state_root),
            "state_root": REDACTED_ACTION_WRITER_VALUE,
        }


@dataclass(frozen=True)
class ProductActionWriterPolicy:
    profile_id: str
    surface_mode: str
    effect_commit_mode: ActionWriterMode | str = ActionWriterMode.ENFORCED
    non_effect_mode: ActionWriterMode | str = ActionWriterMode.DISABLED
    state_root: str = ""
    action_db_path: str = ""
    service_owner: str = "yuvin.service_container"
    caller_downgrade_allowed: bool = False
    read_only_planning_allowed: bool = True
    reason_codes: tuple[str, ...] = field(default_factory=tuple)
    schema_version: str = PRODUCT_ACTION_WRITER_POLICY_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "profile_id", str(self.profile_id or "").strip())
        object.__setattr__(self, "surface_mode", str(self.surface_mode or "").strip().lower())
        object.__setattr__(self, "effect_commit_mode", normalize_action_writer_mode(self.effect_commit_mode))
        object.__setattr__(self, "non_effect_mode", normalize_action_writer_mode(self.non_effect_mode))
        object.__setattr__(self, "state_root", str(self.state_root or "").strip())
        object.__setattr__(self, "action_db_path", str(self.action_db_path or "").strip())
        object.__setattr__(self, "service_owner", str(self.service_owner or "").strip() or "yuvin.service_container")
        object.__setattr__(self, "reason_codes", tuple(str(code or "").strip() for code in self.reason_codes if str(code or "").strip()))

    @property
    def effect_commit_enforced(self) -> bool:
        return self.effect_commit_mode == ActionWriterMode.ENFORCED

    def writer_policy_for_commit(self, *, commit_requested: bool) -> ActionWriterPolicy:
        mode = self.effect_commit_mode if commit_requested else self.non_effect_mode
        return ActionWriterPolicy(mode=mode, state_root=self.state_root)

    def to_diagnostics(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "profile_id": self.profile_id,
            "surface_mode": self.surface_mode,
            "effect_commit_mode": self.effect_commit_mode.value,
            "non_effect_mode": self.non_effect_mode.value,
            "effect_commit_enforced": self.effect_commit_enforced,
            "caller_downgrade_allowed": bool(self.caller_downgrade_allowed),
            "read_only_planning_allowed": bool(self.read_only_planning_allowed),
            "state_root_configured": bool(self.state_root),
            "action_db_path_configured": bool(self.action_db_path),
            "state_root": REDACTED_ACTION_WRITER_VALUE,
            "action_db_path": REDACTED_ACTION_WRITER_VALUE,
            "service_owner": self.service_owner,
            "reason_codes": list(self.reason_codes),
        }


def normalize_action_writer_mode(value: ActionWriterMode | str) -> ActionWriterMode:
    if isinstance(value, ActionWriterMode):
        return value
    normalized = str(value or "").strip().lower().replace("-", "_")
    if not normalized:
        return ActionWriterMode.DISABLED
    normalized = normalized.replace("_", "")
    aliases = {
        "disabled": ActionWriterMode.DISABLED,
        "off": ActionWriterMode.DISABLED,
        "shadow": ActionWriterMode.SHADOW,
        "enforced": ActionWriterMode.ENFORCED,
        "on": ActionWriterMode.ENFORCED,
    }
    mode = aliases.get(normalized)
    if mode is None:
        raise ValueError(f"unknown action writer mode: {value}")
    return mode


def reject_bare_product_writer_mode(values: Mapping[str, Any]) -> None:
    supplied = sorted(key for key in BARE_PRODUCT_WRITER_MODE_KEYS if key in values and str(values.get(key) or "").strip())
    if supplied:
        raise ValueError(
            "product action writer policy is owned by resolved Yuvin settings; "
            f"bare writer mode override is forbidden: {supplied}"
        )


def resolve_product_action_writer_policy(
    *,
    profile_id: str,
    surface_mode: str,
    state_root: str | os.PathLike[str],
    action_db_path: str | os.PathLike[str],
) -> ProductActionWriterPolicy:
    normalized_profile = str(profile_id or "").strip() or "governance"
    normalized_surface = str(surface_mode or "").strip().lower() or "canonical"
    if normalized_profile not in PRODUCT_EFFECT_PROFILE_IDS:
        raise ValueError(f"unknown product profile for action writer policy: {profile_id}")
    effect_mode = ActionWriterMode.ENFORCED
    non_effect_mode = ActionWriterMode.DISABLED
    reasons = ["product_effect_commits_require_canonical_owner"]
    reasons.append("governance_is_the_only_effect_authority")
    return ProductActionWriterPolicy(
        profile_id=normalized_profile,
        surface_mode=normalized_surface,
        effect_commit_mode=effect_mode,
        non_effect_mode=non_effect_mode,
        state_root=str(state_root or ""),
        action_db_path=str(action_db_path or ""),
        caller_downgrade_allowed=False,
        read_only_planning_allowed=True,
        reason_codes=tuple(reasons),
    )


def resolve_action_writer_policy(
    *,
    env: Mapping[str, str] | None = None,
    mode: ActionWriterMode | str | None = None,
    state_root: str | os.PathLike[str] | None = None,
) -> ActionWriterPolicy:
    resolved_env = os.environ if env is None else env
    selected_mode = normalize_action_writer_mode(
        mode if mode is not None else resolved_env.get(ACTION_WRITER_MODE_ENV_KEY, "")
    )
    selected_root = str(
        state_root
        if state_root is not None
        else resolved_env.get(ACTION_WRITER_STATE_ROOT_ENV_KEY, "")
    ).strip()
    policy = ActionWriterPolicy(mode=selected_mode, state_root=selected_root)
    if policy.store_required and not policy.state_root:
        raise ValueError("action writer state root is required for shadow or enforced mode")
    if policy.store_required and _is_volatile_state_root(policy.state_root):
        raise ValueError("action writer requires a persistent state root")
    if policy.enforced and not Path(policy.state_root).exists():
        raise ValueError("missing action writer state root")
    return policy


def _is_volatile_state_root(value: str) -> bool:
    normalized = str(value or "").strip().lower()
    return normalized in {":memory:", "memory://volatile", "memory://"} or normalized.startswith("memory:")


__all__ = [
    "ACTION_WRITER_MODE_ENV_KEY",
    "ACTION_WRITER_POLICY_SCHEMA_VERSION",
    "ACTION_WRITER_STATE_ROOT_ENV_KEY",
    "ActionWriterMode",
    "ActionWriterPolicy",
    "BARE_PRODUCT_WRITER_MODE_KEYS",
    "PRODUCT_ACTION_WRITER_POLICY_SCHEMA_VERSION",
    "PRODUCT_EFFECT_PROFILE_IDS",
    "ProductActionWriterPolicy",
    "REDACTED_ACTION_WRITER_VALUE",
    "normalize_action_writer_mode",
    "reject_bare_product_writer_mode",
    "resolve_action_writer_policy",
    "resolve_product_action_writer_policy",
]
