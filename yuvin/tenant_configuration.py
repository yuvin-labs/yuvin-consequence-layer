"""One fail-closed tenant configuration contract for every Yuvin surface."""
from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass


CANONICAL_TENANT_ENV = "YUVIN_TENANT_ID"
LEGACY_TENANT_ENV_ALIASES = (
    "YUVIN_MCP_TENANT_ID",
    "YUVIN_TRUSTED_TENANT",
)


@dataclass(frozen=True)
class ResolvedYuvinTenant:
    tenant_id: str
    source: str
    configured_names: tuple[str, ...]


def resolve_yuvin_tenant(
    environ: Mapping[str, str] | None = None,
    *,
    required: bool = False,
    default: str = "default",
) -> ResolvedYuvinTenant:
    """Resolve one tenant and reject split MCP/operator configuration.

    The two historical surface-specific names remain read-only aliases during
    migration.  If more than one name is configured, every value must agree.
    New deployments should configure only ``YUVIN_TENANT_ID``.
    """

    env = os.environ if environ is None else environ
    names = (CANONICAL_TENANT_ENV, *LEGACY_TENANT_ENV_ALIASES)
    configured = {
        name: str(env.get(name) or "").strip()
        for name in names
        if str(env.get(name) or "").strip()
    }
    if len(set(configured.values())) > 1:
        raise ValueError("tenant_configuration_mismatch")
    tenant_id = str(
        configured.get(CANONICAL_TENANT_ENV)
        or next(iter(configured.values()), "")
        or ("" if required else default)
    ).strip()
    if not tenant_id:
        raise ValueError("YUVIN_TENANT_ID is required")
    if len(tenant_id) > 160 or any(ord(char) < 32 for char in tenant_id):
        raise ValueError("tenant_configuration_invalid")
    source = (
        CANONICAL_TENANT_ENV
        if CANONICAL_TENANT_ENV in configured
        else next(iter(configured), "default")
    )
    return ResolvedYuvinTenant(
        tenant_id=tenant_id,
        source=source,
        configured_names=tuple(configured),
    )


__all__ = [
    "CANONICAL_TENANT_ENV",
    "LEGACY_TENANT_ENV_ALIASES",
    "ResolvedYuvinTenant",
    "resolve_yuvin_tenant",
]
