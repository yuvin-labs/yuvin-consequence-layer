"""Production-readiness checks owned by the Consequence Layer product kernel."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any


class RuntimeStartupGateError(RuntimeError):
    """Raised when pilot or production runtime configuration fails closed."""

    def __init__(
        self,
        *,
        mode: str,
        reason_codes: list[str],
        report: dict[str, Any],
    ) -> None:
        self.mode = str(mode or "")
        self.reason_codes = tuple(str(value) for value in reason_codes)
        self.report = report
        super().__init__(
            "Consequence Layer runtime startup gate failed for "
            f"mode={self.mode}: {', '.join(self.reason_codes)}"
        )


def _env_bool(name: str, default: bool = False) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def _connector_modes_from_env() -> dict[str, str]:
    modes: dict[str, str] = {}
    for item in os.environ.get("YUVIN_CONNECTOR_MODES", "").split(","):
        if ":" not in item:
            continue
        name, mode = item.split(":", 1)
        if name.strip() and mode.strip():
            modes[name.strip()] = mode.strip()
    for key, value in os.environ.items():
        if key.startswith("YUVIN_CONNECTOR_MODE_"):
            connector = key.removeprefix("YUVIN_CONNECTOR_MODE_").lower()
            if connector:
                modes[connector] = str(value)
    return modes


def _runtime_gate_config(*, settings: Any | None = None) -> Any:
    from yuvin.kernel.product_readiness import (
        RuntimeModeGateConfig,
        runtime_mode_from_env,
    )

    mode = runtime_mode_from_env()
    identity_mode = os.environ.get("YUVIN_IDENTITY_MODE", "")
    persistent_storage_path = os.environ.get(
        "YUVIN_PERSISTENT_STORAGE_PATH",
        "",
    )
    metadata: dict[str, Any] = {"configuration_source": "operator_environment"}
    if settings is not None:
        auth_mode = str(getattr(settings, "auth_mode", "") or "").strip().lower()
        if auth_mode == "oidc_jwks":
            identity_mode = "oidc"
        elif auth_mode == "local_token" and mode == "single_tenant_pilot":
            identity_mode = "single_tenant_admin_token"
        else:
            identity_mode = auth_mode
        persistent_storage_path = (
            "configured"
            if str(getattr(settings, "storage_backend", "") or "").strip()
            else ""
        )
        metadata = {
            "configuration_source": "resolved_yuvin_settings",
            "storage_backend": str(
                getattr(settings, "storage_backend", "") or ""
            ).strip().lower(),
        }
    unsafe_flags = tuple(
        key
        for key in (
            "ALLOW_UNSAFE_DEV_AUTH",
            "YUVIN_ALLOW_PLAINTEXT_SECRETS",
            "YUVIN_DISABLE_WEBHOOK_SIGNATURE_CHECK",
            "YUVIN_DETERMINISTIC_SIGNING_KEY",
        )
        if _env_bool(key)
    )
    return RuntimeModeGateConfig(
        identity_mode=identity_mode,
        secret_backend=os.environ.get("YUVIN_SECRET_BACKEND", ""),
        persistent_storage_path=persistent_storage_path,
        receipt_ledger_durable=_env_bool("YUVIN_RECEIPT_LEDGER_DURABLE"),
        effect_ledger_durable=_env_bool("YUVIN_EFFECT_LEDGER_DURABLE"),
        semantic_lock_ledger_durable=_env_bool(
            "YUVIN_SEMANTIC_LOCK_LEDGER_DURABLE"
        ),
        backup_configured=_env_bool("YUVIN_BACKUP_CONFIGURED"),
        health_endpoints_configured=_env_bool(
            "YUVIN_HEALTH_ENDPOINTS_CONFIGURED"
        ),
        connector_modes=_connector_modes_from_env(),
        unsafe_dev_bypass_flags=unsafe_flags,
        metadata=metadata,
    )


def production_doctor_report(*, settings: Any | None = None) -> dict[str, Any]:
    from yuvin.kernel.connector_contract_registry import (
        production_connector_contract_registry,
    )
    from yuvin.kernel.product_readiness import (
        evaluate_runtime_mode_gate,
    )

    checks: list[dict[str, Any]] = []

    def add(
        name: str,
        ok: bool,
        detail: str = "",
        *,
        severity: str = "error",
        **extra: Any,
    ) -> None:
        row = {
            "name": str(name),
            "ok": bool(ok),
            "detail": str(detail),
            "severity": str(severity),
        }
        row.update(extra)
        checks.append(row)

    runtime_gate = evaluate_runtime_mode_gate(
        config=_runtime_gate_config(settings=settings)
    )
    add(
        "runtime_mode_gate",
        runtime_gate.allowed,
        f"mode={runtime_gate.mode}",
        reason_codes=list(runtime_gate.reason_codes),
        receipts=[dict(receipt) for receipt in runtime_gate.receipts],
    )

    requested_profile = (
        str(getattr(settings, "profile_id", "") or "governance")
        if settings is not None
        else "governance"
    )
    profile_ok = requested_profile == "governance"
    profile_detail = f"profile_id={requested_profile}"
    add("governance_profile", profile_ok, profile_detail)

    registry = production_connector_contract_registry()
    action_keys = sorted(
        f"{snapshot.connector_id}.{snapshot.action_type}"
        for snapshot in registry.snapshots()
    )
    expected_action_keys = [
        "github.close_issue",
        "github.create_issue",
        "stripe.issue_refund",
    ]
    add(
        "published_action_inventory",
        action_keys == expected_action_keys,
        ",".join(action_keys),
        action_keys=action_keys,
        expected_action_keys=expected_action_keys,
    )

    if settings is not None:
        storage_backend = str(
            getattr(settings, "storage_backend", "") or ""
        ).strip().lower()
        add(
            "canonical_storage_backend",
            storage_backend in {"sqlite", "postgresql"},
            f"storage_backend={storage_backend}",
        )
        state_root = Path(str(getattr(settings, "state_root", "") or ""))
        add(
            "state_root_configured",
            bool(str(state_root)) and state_root.is_absolute(),
            "configured" if state_root.is_absolute() else "not_absolute",
        )
        console_root = Path(
            str(getattr(settings, "console_asset_root", "") or "")
        )
        add(
            "console_assets_present",
            (console_root / "index.html").is_file(),
            "packaged_console_present"
            if (console_root / "index.html").is_file()
            else "packaged_console_missing",
        )
    else:
        add(
            "settings_binding",
            True,
            "standalone doctor; serving startup binds resolved settings",
            severity="warning",
        )

    failed = [row for row in checks if not row["ok"] and row["severity"] == "error"]
    warnings = [
        row for row in checks if not row["ok"] and row["severity"] == "warning"
    ]
    return {
        "schema_version": "yuvin.production_doctor.v2",
        "ok": not failed,
        "grade": (
            "production_ready"
            if not failed and not warnings
            else "ready_with_warnings"
            if not failed
            else "not_ready"
        ),
        "checks": checks,
        "failed": failed,
        "warnings": warnings,
        "runtime_mode": runtime_gate.to_dict(),
    }


def enforce_runtime_startup_gate(*, settings: Any | None = None) -> dict[str, Any]:
    report = production_doctor_report(settings=settings)
    gate = dict(report.get("runtime_mode") or {})
    if not bool(gate.get("allowed", False)):
        raise RuntimeStartupGateError(
            mode=str(gate.get("mode") or ""),
            reason_codes=list(gate.get("reason_codes") or ()),
            report=report,
        )
    return report


__all__ = [
    "RuntimeStartupGateError",
    "enforce_runtime_startup_gate",
    "production_doctor_report",
]
