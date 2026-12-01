"""The sole bootable Consequence Layer runtime profile."""
from __future__ import annotations


SOLE_PROFILE_ID = "governance"


def resolve_sole_profile(profile_id: str = "") -> str:
    selected = str(profile_id or SOLE_PROFILE_ID).strip()
    if selected != SOLE_PROFILE_ID:
        raise ValueError(f"unsupported Consequence Layer profile: {selected}")
    return SOLE_PROFILE_ID


__all__ = ["SOLE_PROFILE_ID", "resolve_sole_profile"]
