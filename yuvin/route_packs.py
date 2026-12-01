"""Consequence Layer HTTP route-pack ownership manifest."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from fastapi import APIRouter

from yuvin.profiles import SOLE_PROFILE_ID, resolve_sole_profile
from yuvin.surface_registry import ProductSurfaceClass


ROUTE_PACKS_SCHEMA_VERSION = "yuvin.route_packs.v1"


@dataclass(frozen=True)
class RoutePack:
    pack_id: str
    surface_class: ProductSurfaceClass
    router_factories: tuple[Callable[[], APIRouter], ...]
    profile_ids: tuple[str, ...]
    required_capability_pack_ids: tuple[str, ...] = ()
    replacement: str = ""
    mutating: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "pack_id", str(self.pack_id or "").strip())
        object.__setattr__(self, "surface_class", ProductSurfaceClass(self.surface_class))
        object.__setattr__(
            self,
            "profile_ids",
            tuple(str(value or "").strip() for value in self.profile_ids or () if str(value or "").strip()),
        )
        object.__setattr__(
            self,
            "required_capability_pack_ids",
            tuple(
                str(value or "").strip()
                for value in self.required_capability_pack_ids or ()
                if str(value or "").strip()
            ),
        )
        if not self.pack_id:
            raise ValueError("route pack_id is required")
        if self.surface_class == ProductSurfaceClass.COMPATIBILITY and not self.replacement:
            raise ValueError(f"compatibility route pack requires replacement: {self.pack_id}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": ROUTE_PACKS_SCHEMA_VERSION,
            "pack_id": self.pack_id,
            "surface_class": self.surface_class.value,
            "profile_ids": list(self.profile_ids),
            "required_capability_pack_ids": list(self.required_capability_pack_ids),
            "replacement": self.replacement,
            "mutating": self.mutating,
        }


def route_pack_ids_for_profile(profile_id: str, *, surface_mode: str = "canonical") -> tuple[str, ...]:
    mode = str(surface_mode or "").strip().lower() or "canonical"
    if mode != "canonical":
        raise ValueError(f"unknown product surface mode: {surface_mode}")
    if resolve_sole_profile(profile_id) != SOLE_PROFILE_ID:
        raise ValueError(f"unsupported Consequence Layer profile: {profile_id}")
    return ("canonical_shell", "canonical_core")


__all__ = ["ROUTE_PACKS_SCHEMA_VERSION", "RoutePack", "route_pack_ids_for_profile"]
