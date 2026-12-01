"""Product-readiness runtime mode gates for Yuvin."""
from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from yuvin.kernel.reason_codes import public_reason_code_for


YUVIN_PRODUCT_READINESS_SCHEMA_VERSION = "yuvin.product_readiness.v1"

VALID_RUNTIME_MODES = frozenset({"dev", "demo", "single_tenant_pilot", "production"})
_STRICT_MODES = frozenset({"single_tenant_pilot", "production"})
_SAFE_IDENTITY_MODES = frozenset({"oidc", "saml", "jwt", "trusted_proxy", "single_tenant_admin_token"})
_SAFE_SECRET_BACKENDS = frozenset({"vault", "kms", "secret_manager", "dpapi", "keychain", "encrypted_file"})
_KNOWN_CONNECTOR_MODES = frozenset({"sandbox", "test", "live", "disabled"})


@dataclass(frozen=True)
class RuntimeModeGateConfig:
    identity_mode: str = ""
    secret_backend: str = ""
    persistent_storage_path: str = ""
    receipt_ledger_durable: bool = False
    effect_ledger_durable: bool = False
    semantic_lock_ledger_durable: bool = False
    backup_configured: bool = False
    health_endpoints_configured: bool = False
    connector_modes: Mapping[str, str] = field(default_factory=dict)
    unsafe_dev_bypass_flags: tuple[str, ...] = ()
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "identity_mode", str(self.identity_mode or "").strip().lower())
        object.__setattr__(self, "secret_backend", str(self.secret_backend or "").strip().lower())
        object.__setattr__(self, "persistent_storage_path", str(self.persistent_storage_path or "").strip())
        object.__setattr__(
            self,
            "connector_modes",
            {str(key): str(value or "").strip().lower() for key, value in dict(self.connector_modes or {}).items()},
        )
        object.__setattr__(
            self,
            "unsafe_dev_bypass_flags",
            tuple(str(flag or "").strip() for flag in self.unsafe_dev_bypass_flags if str(flag or "").strip()),
        )
        object.__setattr__(self, "metadata", dict(self.metadata or {}))

    def to_dict(self) -> dict[str, Any]:
        return {
            "identity_mode": self.identity_mode,
            "secret_backend": self.secret_backend,
            "persistent_storage_path": (
                "<configured>" if self.persistent_storage_path else "<unset>"
            ),
            "receipt_ledger_durable": bool(self.receipt_ledger_durable),
            "effect_ledger_durable": bool(self.effect_ledger_durable),
            "semantic_lock_ledger_durable": bool(self.semantic_lock_ledger_durable),
            "backup_configured": bool(self.backup_configured),
            "health_endpoints_configured": bool(self.health_endpoints_configured),
            "connector_modes": dict(self.connector_modes),
            "unsafe_dev_bypass_flags": list(self.unsafe_dev_bypass_flags),
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class RuntimeModeGateDecision:
    mode: str
    allowed: bool
    reason_codes: tuple[str, ...] = ()
    receipts: tuple[dict[str, Any], ...] = ()
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "reason_codes", tuple(dict.fromkeys(public_reason_code_for(code) for code in self.reason_codes)))
        object.__setattr__(self, "receipts", tuple(dict(receipt) for receipt in self.receipts))
        object.__setattr__(self, "metadata", dict(self.metadata or {}))

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "allowed": self.allowed,
            "reason_codes": list(self.reason_codes),
            "receipts": [dict(receipt) for receipt in self.receipts],
            "metadata": dict(self.metadata),
        }


def runtime_mode_from_env(environ: Mapping[str, str] | None = None) -> str:
    env = os.environ if environ is None else environ
    mode = str(env.get("YUVIN_RUNTIME_MODE") or "dev").strip().lower()
    return mode or "dev"


def _connector_mode_reason(connector_modes: Mapping[str, str]) -> tuple[str, ...]:
    reasons: list[str] = []
    for mode in (connector_modes or {}).values():
        normalized = str(mode or "").strip().lower()
        if not normalized or normalized == "unknown":
            reasons.append("startup_connector_mode_unknown")
        elif normalized.startswith("demo"):
            reasons.append("startup_connector_demo_mode")
        elif normalized not in _KNOWN_CONNECTOR_MODES and not normalized.startswith("live"):
            reasons.append("startup_connector_mode_unknown")
    return tuple(reasons)


def _strict_mode_reasons(config: RuntimeModeGateConfig) -> tuple[str, ...]:
    reasons: list[str] = []
    if config.identity_mode not in _SAFE_IDENTITY_MODES:
        reasons.append("startup_identity_missing")
    if config.secret_backend not in _SAFE_SECRET_BACKENDS:
        reasons.append("startup_secret_backend_unsafe")
    if not config.persistent_storage_path:
        reasons.append("startup_persistence_missing")
    if not config.receipt_ledger_durable:
        reasons.append("startup_receipt_ledger_volatile")
    if not config.effect_ledger_durable:
        reasons.append("startup_effect_ledger_volatile")
    if not config.semantic_lock_ledger_durable:
        reasons.append("startup_semantic_lock_ledger_volatile")
    if not config.backup_configured:
        reasons.append("startup_backup_missing")
    if not config.health_endpoints_configured:
        reasons.append("startup_health_missing")
    reasons.extend(_connector_mode_reason(config.connector_modes))
    if config.unsafe_dev_bypass_flags:
        reasons.append("startup_unsafe_dev_bypass_enabled")
    return tuple(reasons)


def evaluate_runtime_mode_gate(
    *,
    mode: str | None = None,
    config: RuntimeModeGateConfig | None = None,
) -> RuntimeModeGateDecision:
    selected_mode = str(mode or runtime_mode_from_env()).strip().lower() or "dev"
    gate_config = config or RuntimeModeGateConfig()
    receipts: list[dict[str, Any]] = [
        {
            "receipt_type": "runtime_mode_selected",
            "mode": selected_mode,
            "schema_version": YUVIN_PRODUCT_READINESS_SCHEMA_VERSION,
        }
    ]

    if selected_mode not in VALID_RUNTIME_MODES:
        reasons = ("startup_mode_invalid",)
        receipts.append(
            {
                "receipt_type": "runtime_mode_gate_failed",
                "mode": selected_mode,
                "reason_codes": list(reasons),
                "schema_version": YUVIN_PRODUCT_READINESS_SCHEMA_VERSION,
            }
        )
        return RuntimeModeGateDecision(mode=selected_mode, allowed=False, reason_codes=reasons, receipts=tuple(receipts))

    if selected_mode in {"dev", "demo"}:
        reasons = ("startup_dev_mode_permissive",)
        receipts.append(
            {
                "receipt_type": "runtime_mode_gate_passed",
                "mode": selected_mode,
                "reason_codes": list(reasons),
                "warning_only": True,
                "schema_version": YUVIN_PRODUCT_READINESS_SCHEMA_VERSION,
            }
        )
        return RuntimeModeGateDecision(
            mode=selected_mode,
            allowed=True,
            reason_codes=reasons,
            receipts=tuple(receipts),
            metadata={"strict_mode": False},
        )

    reasons = _strict_mode_reasons(gate_config)
    allowed = not reasons
    receipts.append(
        {
            "receipt_type": "runtime_mode_gate_passed" if allowed else "runtime_mode_gate_failed",
            "mode": selected_mode,
            "reason_codes": list(reasons or ("startup_gate_passed",)),
            "warning_only": False,
            "schema_version": YUVIN_PRODUCT_READINESS_SCHEMA_VERSION,
        }
    )
    return RuntimeModeGateDecision(
        mode=selected_mode,
        allowed=allowed,
        reason_codes=reasons or ("startup_gate_passed",),
        receipts=tuple(receipts),
        metadata={"strict_mode": selected_mode in _STRICT_MODES, "config": gate_config.to_dict()},
    )


__all__ = [
    "YUVIN_PRODUCT_READINESS_SCHEMA_VERSION",
    "VALID_RUNTIME_MODES",
    "RuntimeModeGateConfig",
    "RuntimeModeGateDecision",
    "evaluate_runtime_mode_gate",
    "runtime_mode_from_env",
]
