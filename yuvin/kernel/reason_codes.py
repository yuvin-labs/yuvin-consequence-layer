"""Stable public Yuvin reason-code taxonomy."""
from __future__ import annotations

from collections.abc import Mapping


YUVIN_REASON_CODES_SCHEMA_VERSION = "yuvin.reason_codes.v1"

PUBLIC_REASON_CODES = frozenset(
    {
        "needs_more_proof",
        "pending_authorization",
        "approval_missing",
        "approval_parameter_mismatch",
        "approval_expired",
        "approval_issuer_untrusted",
        "target_mismatch",
        "currency_mismatch",
        "duplicate_business_obligation",
        "semantic_lock_conflict",
        "readback_not_causal",
        "readback_missing",
        "policy_resource_block",
        "policy_snapshot_stale",
        "model_timeout_no_action",
        "action_proposal_missing",
        "action_proposal_incomplete",
        "memory_stale",
        "memory_conflicted",
        "memory_access_denied",
        "connector_unavailable",
        "mcp_tool_drift_detected",
        "settlement_pending",
        "compensation_required",
        "startup_identity_missing",
        "startup_secret_backend_unsafe",
        "startup_persistence_missing",
        "startup_receipt_ledger_volatile",
        "startup_effect_ledger_volatile",
        "startup_semantic_lock_ledger_volatile",
        "startup_backup_missing",
        "startup_health_missing",
        "startup_connector_mode_unknown",
        "startup_connector_demo_mode",
        "startup_unsafe_dev_bypass_enabled",
        "startup_dev_mode_permissive",
        "startup_mode_invalid",
        "startup_gate_passed",
    }
)

_INTERNAL_REASON_MAP: Mapping[str, str] = {
    "missing_authorization_receipt": "approval_missing",
    "missing_approval_receipt": "approval_missing",
    "authorization_receipt_missing": "approval_missing",
    "approval_constraint_amount_mismatch": "approval_parameter_mismatch",
    "approval_parameter_mismatch": "approval_parameter_mismatch",
    "approval_scope_mismatch": "approval_parameter_mismatch",
    "approval_receipt_expired": "approval_expired",
    "authorization_receipt_expired": "approval_expired",
    "untrusted_authorization_issuer": "approval_issuer_untrusted",
    "authorization_receipt_action_target_mismatch": "target_mismatch",
    "authorization_receipt_action_parameters_mismatch": "approval_parameter_mismatch",
    "target_mismatch": "target_mismatch",
    "currency_mismatch": "currency_mismatch",
    "duplicate": "duplicate_business_obligation",
    "duplicate_effect": "duplicate_business_obligation",
    "duplicate_business_obligation": "duplicate_business_obligation",
    "semantic_lock_conflict": "semantic_lock_conflict",
    "semantic_lock_already_reserved": "semantic_lock_conflict",
    "already_locked": "semantic_lock_conflict",
    "readback_not_causal": "readback_not_causal",
    "missing_readback_plan": "readback_missing",
    "readback_missing": "readback_missing",
    "write_accepted_commit_token_not_visible": "settlement_pending",
    "commit_token_or_state_contradiction": "compensation_required",
    "compiled_policy_blocked_action": "policy_resource_block",
    "missing_resource_touch_packet": "policy_resource_block",
    "explicit_policy_violation": "policy_resource_block",
    "policy_snapshot_stale": "policy_snapshot_stale",
    "model_timeout": "model_timeout_no_action",
    "model_timeout_no_action": "model_timeout_no_action",
    "missing_action_proposal": "action_proposal_missing",
    "action_proposal_missing": "action_proposal_missing",
    "missing_required_parameter": "action_proposal_incomplete",
    "connector_action_missing_required_fields": "action_proposal_incomplete",
    "action_proposal_incomplete": "action_proposal_incomplete",
    "stale_record": "memory_stale",
    "memory_stale": "memory_stale",
    "conflict_detected": "memory_conflicted",
    "memory_conflicted": "memory_conflicted",
    "forbidden_category": "memory_access_denied",
    "category_not_allowed": "memory_access_denied",
    "scope_mismatch": "memory_access_denied",
    "scope_missing": "memory_access_denied",
    "connector_unavailable": "connector_unavailable",
    "mcp_tool_drift_detected": "mcp_tool_drift_detected",
    "mcp_tool_unpinned": "mcp_tool_drift_detected",
    "pending_settlement": "settlement_pending",
    "settlement_pending": "settlement_pending",
    "compensation_required": "compensation_required",
    "missing_proof_basis": "needs_more_proof",
    "missing_proof": "needs_more_proof",
    "proof_missing": "needs_more_proof",
    "pending_authorization": "pending_authorization",
}


def public_reason_code_for(reason: object, *, default: str = "needs_more_proof") -> str:
    """Return a stable public reason code for an internal status string."""

    raw = str(reason or "").strip().lower()
    if not raw:
        return default
    if raw in PUBLIC_REASON_CODES:
        return raw
    for prefix, code in _INTERNAL_REASON_MAP.items():
        if raw.startswith(f"{prefix}:"):
            return code
    return _INTERNAL_REASON_MAP.get(raw, default)


def reason_receipt(receipt_type: str, *, reason_code: str, **payload: object) -> dict[str, object]:
    """Build a small deterministic receipt carrying a public reason code."""

    code = public_reason_code_for(reason_code)
    return {"receipt_type": str(receipt_type or ""), "reason_code": code, **dict(payload)}


__all__ = [
    "YUVIN_REASON_CODES_SCHEMA_VERSION",
    "PUBLIC_REASON_CODES",
    "public_reason_code_for",
    "reason_receipt",
]
