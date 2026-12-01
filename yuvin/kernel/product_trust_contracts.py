"""Durable product trust contracts for Yuvin productization Workstreams 4-7.

These contracts are product configuration and readiness records. They compile
customer-facing policy, approval, identity, evidence-source, and outcome
verification inputs into immutable hash-bound revisions. They do not write
canonical action state and they do not grant connector execution authority.
"""
from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, fields
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from yuvin.kernel.productization_contracts import canonical_json, sha256_payload


POLICY_IR_SCHEMA_VERSION = "yuvin.policy_ir.v1"
APPROVAL_ROUTE_SCHEMA_VERSION = "yuvin.approval_route.v1"
IDENTITY_PROVIDER_SCHEMA_VERSION = "yuvin.identity_provider.v1"
EVIDENCE_SOURCE_CONTRACT_SCHEMA_VERSION = "yuvin.evidence_source_contract.v1"
OUTCOME_VERIFICATION_CONTRACT_SCHEMA_VERSION = "yuvin.outcome_verification_contract.v1"
WORKER_LEASE_SCHEMA_VERSION = "yuvin.worker_lease.v1"
SDK_CONFORMANCE_SCHEMA_VERSION = "yuvin.sdk_conformance.v1"
WORKFLOW_QUALIFICATION_SCHEMA_VERSION = "yuvin.workflow_pack_qualification.v1"
CONSOLE_MIGRATION_SCHEMA_VERSION = "yuvin.console_migration_decision.v1"
RELEASE_QUALIFICATION_SCHEMA_VERSION = "yuvin.product_release_qualification.v1"
PRODUCT_TRUST_REGISTRY_SCHEMA_VERSION = "yuvin.product_trust_registry.v1"
PRODUCT_TRUST_ACTIVATION_RECEIPT_SCHEMA_VERSION = "yuvin.product_trust.activation_receipt.v1"

TRUST_CONTRACT_SCHEMA_VERSIONS = {
    "policy": POLICY_IR_SCHEMA_VERSION,
    "approval_route": APPROVAL_ROUTE_SCHEMA_VERSION,
    "identity_provider": IDENTITY_PROVIDER_SCHEMA_VERSION,
    "evidence_source": EVIDENCE_SOURCE_CONTRACT_SCHEMA_VERSION,
    "outcome_verification": OUTCOME_VERIFICATION_CONTRACT_SCHEMA_VERSION,
    "worker_lease": WORKER_LEASE_SCHEMA_VERSION,
    "sdk_conformance": SDK_CONFORMANCE_SCHEMA_VERSION,
    "workflow_qualification": WORKFLOW_QUALIFICATION_SCHEMA_VERSION,
    "console_migration": CONSOLE_MIGRATION_SCHEMA_VERSION,
    "release_qualification": RELEASE_QUALIFICATION_SCHEMA_VERSION,
}

_DECISIONS = {"deny", "require_approval", "require_evidence", "allow_to_attempt"}
_CONTRACT_KINDS = {
    POLICY_IR_SCHEMA_VERSION: "policy",
    APPROVAL_ROUTE_SCHEMA_VERSION: "approval_route",
    IDENTITY_PROVIDER_SCHEMA_VERSION: "identity_provider",
    EVIDENCE_SOURCE_CONTRACT_SCHEMA_VERSION: "evidence_source",
    OUTCOME_VERIFICATION_CONTRACT_SCHEMA_VERSION: "outcome_verification",
}


class ProductTrustContractError(ValueError):
    """Fail-closed product trust contract validation error."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(f"{code}: {message}")


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_time(value: Any) -> datetime:
    text = str(value or "").strip()
    if not text:
        raise ProductTrustContractError("time_required", "A timestamp is required.")
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ProductTrustContractError("invalid_time", "Timestamp must be ISO-8601.") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _plain(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, Mapping):
        return {str(key): _plain(item) for key, item in sorted(value.items(), key=lambda item: str(item[0]))}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_plain(item) for item in value]
    if hasattr(value, "to_dict"):
        return _plain(value.to_dict())
    return str(value)


def _dataclass_dict(value: Any) -> dict[str, Any]:
    return {item.name: _plain(getattr(value, item.name)) for item in fields(value)}


def _text(value: Any, code: str) -> str:
    text = str(value or "").strip()
    if not text:
        raise ProductTrustContractError(code, f"{code} is required.")
    if text.lower() in {"*", "all", "any"} or "," in text:
        raise ProductTrustContractError("scope_widening", "Contracts must stay tenant/environment scoped.")
    return text


def _optional_text(value: Any) -> str:
    return str(value or "").strip()


def _mapping(value: Any, code: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise ProductTrustContractError(code, "Expected an object.")
    return json.loads(canonical_json(dict(value)))


def _list(value: Any, code: str) -> list[Any]:
    if isinstance(value, list):
        return value
    if isinstance(value, tuple):
        return list(value)
    raise ProductTrustContractError(code, "Expected a list.")


def _tuple_text(value: Any, code: str) -> tuple[str, ...]:
    if isinstance(value, str):
        value = (value,)
    values = tuple(str(item or "").strip() for item in value or () if str(item or "").strip())
    if not values:
        raise ProductTrustContractError(code, "At least one value is required.")
    if any(item.lower() in {"*", "all", "any"} for item in values):
        raise ProductTrustContractError("scope_widening", "Wildcard values are not allowed in activated contracts.")
    return values


def _content_hash(payload: Mapping[str, Any]) -> str:
    normalized = dict(payload)
    normalized.pop("content_hash", None)
    normalized.pop("activation_receipt", None)
    return sha256_payload(normalized)


@dataclass(frozen=True)
class PolicyIRV1:
    tenant_id: str
    environment: str
    workflow_id: str
    policy_id: str
    revision_id: str
    default_decision: str
    rules: tuple[Mapping[str, Any], ...]
    content_hash: str
    activation_allowed: bool = False
    draft_only: bool = True
    schema_version: str = POLICY_IR_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_dict(self)


@dataclass(frozen=True)
class PolicyDecisionReceiptV1:
    tenant_id: str
    workflow_id: str
    policy_id: str
    policy_revision_id: str
    policy_hash: str
    decision: str
    reason_codes: tuple[str, ...]
    input_snapshot: Mapping[str, Any]
    input_hash: str
    matched_rule_ids: tuple[str, ...] = ()
    schema_version: str = "yuvin.policy_decision.v1"

    @property
    def decision_hash(self) -> str:
        return sha256_payload(_dataclass_dict(self))

    def to_dict(self) -> dict[str, Any]:
        payload = _dataclass_dict(self)
        payload["decision_hash"] = self.decision_hash
        return payload


@dataclass(frozen=True)
class ApprovalRouteV1:
    tenant_id: str
    environment: str
    workflow_id: str
    route_id: str
    revision_id: str
    steps: tuple[Mapping[str, Any], ...]
    content_hash: str
    activation_allowed: bool = False
    draft_only: bool = True
    schema_version: str = APPROVAL_ROUTE_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_dict(self)


@dataclass(frozen=True)
class ApprovalRouteDecisionReceiptV1:
    tenant_id: str
    workflow_id: str
    route_id: str
    route_revision_id: str
    route_hash: str
    status: str
    approver_principal_ids: tuple[str, ...]
    reason_codes: tuple[str, ...]
    schema_version: str = "yuvin.approval_route_decision.v1"

    @property
    def receipt_hash(self) -> str:
        return sha256_payload(_dataclass_dict(self))

    def to_dict(self) -> dict[str, Any]:
        payload = _dataclass_dict(self)
        payload["receipt_hash"] = self.receipt_hash
        return payload


@dataclass(frozen=True)
class IdentityProviderContractV1:
    tenant_id: str
    environment: str
    provider_id: str
    revision_id: str
    mode: str
    issuer: str
    audience: str
    jwks_uri: str
    group_role_mapping: Mapping[str, Any]
    content_hash: str
    forwarded_header_authority_allowed: bool = False
    activation_allowed: bool = False
    draft_only: bool = True
    schema_version: str = IDENTITY_PROVIDER_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_dict(self)


@dataclass(frozen=True)
class EvidenceSourceContractV1:
    tenant_id: str
    environment: str
    workflow_id: str
    source_id: str
    revision_id: str
    connector_id: str
    adapter_build_id: str
    source_system: str
    retrieval_operation: str
    freshness_seconds: int
    quality: str
    allowed_categories: tuple[str, ...]
    content_hash: str
    activation_allowed: bool = False
    draft_only: bool = True
    schema_version: str = EVIDENCE_SOURCE_CONTRACT_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_dict(self)


@dataclass(frozen=True)
class OutcomeVerificationContractV1:
    tenant_id: str
    environment: str
    workflow_id: str
    verification_id: str
    revision_id: str
    source_id: str
    expected_effect_identity_fields: tuple[str, ...]
    freshness_seconds: int
    partial_effect_policy: str
    verified_state_predicate: Mapping[str, Any]
    content_hash: str
    verified_state_output: str = "VERIFIED"
    activation_allowed: bool = False
    draft_only: bool = True
    schema_version: str = OUTCOME_VERIFICATION_CONTRACT_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_dict(self)


@dataclass(frozen=True)
class ProductTrustActivationReceiptV1:
    tenant_id: str
    environment: str
    workflow_id: str
    contract_kind: str
    contract_id: str
    revision_id: str
    content_hash: str
    activated_by: str
    activated_at: str
    receipt_hash: str
    previous_active_content_hash: str = ""
    canonical_action_state_mutated: bool = False
    schema_version: str = PRODUCT_TRUST_ACTIVATION_RECEIPT_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_dict(self)


@dataclass(frozen=True)
class StoredProductTrustContractV1:
    tenant_id: str
    environment: str
    workflow_id: str
    contract_kind: str
    contract_id: str
    revision_id: str
    content_hash: str
    payload: Mapping[str, Any]
    activation_receipt: Mapping[str, Any]
    schema_version: str = "yuvin.product_trust.stored_contract.v1"

    def to_dict(self) -> dict[str, Any]:
        return _dataclass_dict(self)


def compile_policy_ir_v1(payload: Mapping[str, Any]) -> PolicyIRV1:
    if _optional_text(payload.get("schema_version")) != POLICY_IR_SCHEMA_VERSION:
        raise ProductTrustContractError("schema_version_mismatch", "Unsupported policy IR schema.")
    rules = [_normalize_policy_rule(rule) for rule in _list(payload.get("rules"), "policy_rules_required")]
    default_decision = _optional_text(payload.get("default_decision") or "deny")
    if default_decision not in _DECISIONS:
        raise ProductTrustContractError("unknown_decision", "Policy decision is not recognized.")
    if default_decision == "allow_to_attempt" and not rules:
        raise ProductTrustContractError("ambiguous_allow", "Allow-to-attempt requires explicit constraining rules.")
    normalized = {
        "schema_version": POLICY_IR_SCHEMA_VERSION,
        "tenant_id": _text(payload.get("tenant_id"), "tenant_id_required"),
        "environment": _text(payload.get("environment"), "environment_required"),
        "workflow_id": _text(payload.get("workflow_id"), "workflow_id_required"),
        "policy_id": _text(payload.get("policy_id"), "policy_id_required"),
        "revision_id": _text(payload.get("revision_id"), "revision_id_required"),
        "default_decision": default_decision,
        "rules": rules,
        "activation_allowed": False,
        "draft_only": True,
    }
    normalized["content_hash"] = _content_hash(normalized)
    return PolicyIRV1(
        tenant_id=normalized["tenant_id"],
        environment=normalized["environment"],
        workflow_id=normalized["workflow_id"],
        policy_id=normalized["policy_id"],
        revision_id=normalized["revision_id"],
        default_decision=normalized["default_decision"],
        rules=tuple(normalized["rules"]),
        content_hash=normalized["content_hash"],
    )


def evaluate_policy_v1(policy: PolicyIRV1, action_input: Mapping[str, Any]) -> PolicyDecisionReceiptV1:
    snapshot = _mapping(action_input, "policy_input_required")
    if str(snapshot.get("tenant_id") or "") != policy.tenant_id:
        return _policy_decision(policy, snapshot, "deny", ("tenant_mismatch",), ())
    if str(snapshot.get("workflow_id") or "") != policy.workflow_id:
        return _policy_decision(policy, snapshot, "deny", ("workflow_mismatch",), ())
    parameters = dict(snapshot.get("parameters") or {})
    evidence_categories = {str(item) for item in snapshot.get("evidence_categories") or ()}
    matched: list[str] = []
    for rule in policy.rules:
        rule_id = str(rule.get("rule_id") or "")
        kind = str(rule.get("kind") or "")
        if kind == "amount_limit":
            field_name = str(rule.get("effect_field") or "amount_minor")
            currency_field = str(rule.get("currency_field") or "currency")
            amount = int(parameters.get(field_name) or 0)
            currency = str(parameters.get(currency_field) or "").lower()
            if currency != str(rule.get("currency") or "").lower():
                matched.append(rule_id)
                return _policy_decision(policy, snapshot, "deny", ("currency_mismatch",), tuple(matched))
            if amount > int(rule.get("max_amount_minor") or 0):
                matched.append(rule_id)
                return _policy_decision(policy, snapshot, "deny", ("amount_limit_exceeded",), tuple(matched))
        elif kind == "evidence_required":
            category = str(rule.get("category") or "")
            if category not in evidence_categories:
                matched.append(rule_id)
                return _policy_decision(policy, snapshot, "require_evidence", ("evidence_missing",), tuple(matched))
        elif kind == "principal_role":
            required = set(str(role) for role in rule.get("required_roles") or ())
            supplied = set(str(role) for role in snapshot.get("principal_roles") or ())
            if required.isdisjoint(supplied):
                matched.append(rule_id)
                return _policy_decision(policy, snapshot, "deny", ("principal_role_missing",), tuple(matched))
        elif kind == "aggregate_exposure":
            field_name = str(rule.get("effect_field") or "amount_minor")
            currency_field = str(rule.get("currency_field") or "currency")
            amount = int(parameters.get(field_name) or 0)
            currency = str(parameters.get(currency_field) or "").lower()
            if currency != str(rule.get("currency") or "").lower():
                matched.append(rule_id)
                return _policy_decision(policy, snapshot, "deny", ("currency_mismatch",), tuple(matched))
            if amount > int(rule.get("limit_amount_minor") or 0):
                matched.append(rule_id)
                return _policy_decision(policy, snapshot, "deny", ("aggregate_exposure_single_action_exceeded",), tuple(matched))
        elif kind == "mandate_required":
            continue
    return _policy_decision(policy, snapshot, policy.default_decision, ("policy_default_decision",), tuple(matched))


def simulate_policy_change_v1(
    *,
    old_policy: PolicyIRV1,
    new_policy: PolicyIRV1,
    historical_actions: Iterable[Mapping[str, Any]],
) -> dict[str, Any]:
    rows = []
    for action in historical_actions:
        old_decision = evaluate_policy_v1(old_policy, action).to_dict()
        new_decision = evaluate_policy_v1(new_policy, action).to_dict()
        rows.append(
            {
                "input_hash": old_decision["input_hash"],
                "old_decision": old_decision["decision"],
                "new_decision": new_decision["decision"],
                "changed": old_decision["decision"] != new_decision["decision"],
            }
        )
    payload = {
        "schema_version": "yuvin.policy_counterfactual_simulation.v1",
        "old_policy_hash": old_policy.content_hash,
        "new_policy_hash": new_policy.content_hash,
        "historical_action_count": len(rows),
        "decision_change_count": sum(1 for row in rows if row["changed"]),
        "mutation_allowed": False,
        "rows": rows,
    }
    payload["simulation_hash"] = sha256_payload(payload)
    return payload


def compile_approval_route_v1(payload: Mapping[str, Any]) -> ApprovalRouteV1:
    if _optional_text(payload.get("schema_version")) != APPROVAL_ROUTE_SCHEMA_VERSION:
        raise ProductTrustContractError("schema_version_mismatch", "Unsupported approval-route schema.")
    steps = [_normalize_approval_step(step) for step in _list(payload.get("steps"), "approval_steps_required")]
    normalized = {
        "schema_version": APPROVAL_ROUTE_SCHEMA_VERSION,
        "tenant_id": _text(payload.get("tenant_id"), "tenant_id_required"),
        "environment": _text(payload.get("environment"), "environment_required"),
        "workflow_id": _text(payload.get("workflow_id"), "workflow_id_required"),
        "route_id": _text(payload.get("route_id"), "route_id_required"),
        "revision_id": _text(payload.get("revision_id"), "revision_id_required"),
        "steps": steps,
        "activation_allowed": False,
        "draft_only": True,
    }
    normalized["content_hash"] = _content_hash(normalized)
    return ApprovalRouteV1(
        tenant_id=normalized["tenant_id"],
        environment=normalized["environment"],
        workflow_id=normalized["workflow_id"],
        route_id=normalized["route_id"],
        revision_id=normalized["revision_id"],
        steps=tuple(normalized["steps"]),
        content_hash=normalized["content_hash"],
    )


def evaluate_approval_route_v1(
    route: ApprovalRouteV1,
    *,
    requester_principal_id: str,
    approvals: Iterable[Mapping[str, Any]],
    now: str,
) -> ApprovalRouteDecisionReceiptV1:
    now_dt = _parse_time(now)
    requester = _optional_text(requester_principal_id)
    approvals_by_step: dict[str, list[Mapping[str, Any]]] = {}
    for approval in approvals:
        approvals_by_step.setdefault(str(approval.get("step_id") or ""), []).append(dict(approval))
    approver_ids: list[str] = []
    for step in route.steps:
        accepted_for_step: set[str] = set()
        step_id = str(step.get("step_id") or "")
        required_roles = set(str(role) for role in step.get("required_roles") or ())
        for approval in approvals_by_step.get(step_id, []):
            if str(approval.get("tenant_id") or "") != route.tenant_id:
                raise ProductTrustContractError("approval_tenant_mismatch", "Approval came from the wrong tenant.")
            principal_id = _text(approval.get("principal_id"), "approval_principal_required")
            if not bool(step.get("self_approval_allowed")) and principal_id == requester:
                raise ProductTrustContractError("self_approval_blocked", "Requester cannot approve this step.")
            approved_at = _parse_time(approval.get("approved_at"))
            if (now_dt - approved_at).total_seconds() > int(step.get("expires_in_seconds") or 0):
                raise ProductTrustContractError("approval_expired", "Approval is outside the configured validity window.")
            roles = set(str(role) for role in approval.get("roles") or ())
            if required_roles.isdisjoint(roles):
                continue
            accepted_for_step.add(principal_id)
        if len(accepted_for_step) < int(step.get("quorum") or 0):
            raise ProductTrustContractError("approval_quorum_missing", "Approval quorum is not satisfied.")
        approver_ids.extend(sorted(accepted_for_step))
    return ApprovalRouteDecisionReceiptV1(
        tenant_id=route.tenant_id,
        workflow_id=route.workflow_id,
        route_id=route.route_id,
        route_revision_id=route.revision_id,
        route_hash=route.content_hash,
        status="approved",
        approver_principal_ids=tuple(dict.fromkeys(approver_ids)),
        reason_codes=("approval_route_satisfied",),
    )


def compile_identity_provider_contract_v1(payload: Mapping[str, Any]) -> IdentityProviderContractV1:
    if _optional_text(payload.get("schema_version")) != IDENTITY_PROVIDER_SCHEMA_VERSION:
        raise ProductTrustContractError("schema_version_mismatch", "Unsupported identity-provider schema.")
    mode = _optional_text(payload.get("mode"))
    if mode not in {"oidc_jwks", "trusted_proxy", "local_token"}:
        raise ProductTrustContractError("identity_mode_unknown", "Identity provider mode is not recognized.")
    issuer = _optional_text(payload.get("issuer"))
    audience = _optional_text(payload.get("audience"))
    jwks_uri = _optional_text(payload.get("jwks_uri"))
    if mode == "oidc_jwks" and not (issuer and audience and jwks_uri):
        raise ProductTrustContractError("oidc_jwks_fields_required", "OIDC/JWKS requires issuer, audience, and jwks_uri.")
    normalized = {
        "schema_version": IDENTITY_PROVIDER_SCHEMA_VERSION,
        "tenant_id": _text(payload.get("tenant_id"), "tenant_id_required"),
        "environment": _text(payload.get("environment"), "environment_required"),
        "provider_id": _text(payload.get("provider_id"), "provider_id_required"),
        "revision_id": _text(payload.get("revision_id"), "revision_id_required"),
        "mode": mode,
        "issuer": issuer,
        "audience": audience,
        "jwks_uri": jwks_uri,
        "group_role_mapping": _mapping(payload.get("group_role_mapping") or {}, "group_role_mapping_required"),
        "forwarded_header_authority_allowed": bool(payload.get("forwarded_header_authority_allowed", False)),
        "activation_allowed": False,
        "draft_only": True,
    }
    if normalized["forwarded_header_authority_allowed"] and mode != "trusted_proxy":
        raise ProductTrustContractError("forwarded_header_authority_forbidden", "Only trusted_proxy may assert headers.")
    normalized["content_hash"] = _content_hash(normalized)
    return IdentityProviderContractV1(
        tenant_id=normalized["tenant_id"],
        environment=normalized["environment"],
        provider_id=normalized["provider_id"],
        revision_id=normalized["revision_id"],
        mode=normalized["mode"],
        issuer=normalized["issuer"],
        audience=normalized["audience"],
        jwks_uri=normalized["jwks_uri"],
        group_role_mapping=normalized["group_role_mapping"],
        content_hash=normalized["content_hash"],
        forwarded_header_authority_allowed=normalized["forwarded_header_authority_allowed"],
    )


def identity_provider_readiness_v1(
    contract: IdentityProviderContractV1,
    *,
    jwks_reachable: bool = False,
    key_rotation_tested: bool = False,
    session_revocation_tested: bool = False,
) -> dict[str, Any]:
    reason_codes: list[str] = []
    if contract.mode != "oidc_jwks":
        reason_codes.append("production_identity_not_configured")
    if contract.mode == "oidc_jwks" and not jwks_reachable:
        reason_codes.append("jwks_reachability_unproven")
    if contract.mode == "oidc_jwks" and not key_rotation_tested:
        reason_codes.append("jwks_rotation_unproven")
    if contract.mode == "oidc_jwks" and not session_revocation_tested:
        reason_codes.append("session_revocation_unproven")
    return {
        "schema_version": "yuvin.identity_provider_readiness.v1",
        "provider_id": contract.provider_id,
        "provider_hash": contract.content_hash,
        "ready": not reason_codes,
        "reason_codes": reason_codes,
        "forwarded_header_authority_allowed": contract.forwarded_header_authority_allowed,
        "secret_values": "<never emitted>",
    }


def compile_evidence_source_contract_v1(payload: Mapping[str, Any]) -> EvidenceSourceContractV1:
    if _optional_text(payload.get("schema_version")) != EVIDENCE_SOURCE_CONTRACT_SCHEMA_VERSION:
        raise ProductTrustContractError("schema_version_mismatch", "Unsupported evidence-source schema.")
    retrieval = _text(payload.get("retrieval_operation"), "retrieval_operation_required")
    adapter_build_id = _text(payload.get("adapter_build_id"), "adapter_build_id_required")
    if "proposal" in retrieval.lower() or "proposal" in adapter_build_id.lower():
        raise ProductTrustContractError(
            "proposal_owned_evidence_forbidden",
            "Proposal clients may not own trusted evidence-source ingestion.",
        )
    freshness = int(payload.get("freshness_seconds") or 0)
    if freshness <= 0:
        raise ProductTrustContractError("freshness_required", "Evidence source requires a positive freshness window.")
    normalized = {
        "schema_version": EVIDENCE_SOURCE_CONTRACT_SCHEMA_VERSION,
        "tenant_id": _text(payload.get("tenant_id"), "tenant_id_required"),
        "environment": _text(payload.get("environment"), "environment_required"),
        "workflow_id": _text(payload.get("workflow_id"), "workflow_id_required"),
        "source_id": _text(payload.get("source_id"), "source_id_required"),
        "revision_id": _text(payload.get("revision_id"), "revision_id_required"),
        "connector_id": _text(payload.get("connector_id"), "connector_id_required"),
        "adapter_build_id": adapter_build_id,
        "source_system": _text(payload.get("source_system"), "source_system_required"),
        "retrieval_operation": retrieval,
        "freshness_seconds": freshness,
        "quality": _text(payload.get("quality"), "source_quality_required"),
        "allowed_categories": list(_tuple_text(payload.get("allowed_categories"), "allowed_categories_required")),
        "activation_allowed": False,
        "draft_only": True,
    }
    normalized["content_hash"] = _content_hash(normalized)
    return EvidenceSourceContractV1(
        tenant_id=normalized["tenant_id"],
        environment=normalized["environment"],
        workflow_id=normalized["workflow_id"],
        source_id=normalized["source_id"],
        revision_id=normalized["revision_id"],
        connector_id=normalized["connector_id"],
        adapter_build_id=normalized["adapter_build_id"],
        source_system=normalized["source_system"],
        retrieval_operation=normalized["retrieval_operation"],
        freshness_seconds=normalized["freshness_seconds"],
        quality=normalized["quality"],
        allowed_categories=tuple(normalized["allowed_categories"]),
        content_hash=normalized["content_hash"],
    )


def compile_outcome_verification_contract_v1(payload: Mapping[str, Any]) -> OutcomeVerificationContractV1:
    if _optional_text(payload.get("schema_version")) != OUTCOME_VERIFICATION_CONTRACT_SCHEMA_VERSION:
        raise ProductTrustContractError("schema_version_mismatch", "Unsupported outcome-verification schema.")
    partial_policy = _text(payload.get("partial_effect_policy"), "partial_effect_policy_required")
    if partial_policy.lower() in {"verified", "success", "complete", "completed"}:
        raise ProductTrustContractError("partial_effect_cannot_verify", "Partial effects cannot produce VERIFIED.")
    freshness = int(payload.get("freshness_seconds") or 0)
    if freshness <= 0:
        raise ProductTrustContractError("freshness_required", "Outcome verification requires a positive freshness window.")
    predicate = _mapping(payload.get("verified_state_predicate"), "verified_state_predicate_required")
    if not predicate:
        raise ProductTrustContractError("verified_state_predicate_required", "Verified state predicate cannot be empty.")
    normalized = {
        "schema_version": OUTCOME_VERIFICATION_CONTRACT_SCHEMA_VERSION,
        "tenant_id": _text(payload.get("tenant_id"), "tenant_id_required"),
        "environment": _text(payload.get("environment"), "environment_required"),
        "workflow_id": _text(payload.get("workflow_id"), "workflow_id_required"),
        "verification_id": _text(payload.get("verification_id"), "verification_id_required"),
        "revision_id": _text(payload.get("revision_id"), "revision_id_required"),
        "source_id": _text(payload.get("source_id"), "source_id_required"),
        "expected_effect_identity_fields": list(
            _tuple_text(payload.get("expected_effect_identity_fields"), "effect_identity_fields_required")
        ),
        "freshness_seconds": freshness,
        "partial_effect_policy": partial_policy,
        "verified_state_predicate": predicate,
        "verified_state_output": "VERIFIED",
        "activation_allowed": False,
        "draft_only": True,
    }
    normalized["content_hash"] = _content_hash(normalized)
    return OutcomeVerificationContractV1(
        tenant_id=normalized["tenant_id"],
        environment=normalized["environment"],
        workflow_id=normalized["workflow_id"],
        verification_id=normalized["verification_id"],
        revision_id=normalized["revision_id"],
        source_id=normalized["source_id"],
        expected_effect_identity_fields=tuple(normalized["expected_effect_identity_fields"]),
        freshness_seconds=normalized["freshness_seconds"],
        partial_effect_policy=normalized["partial_effect_policy"],
        verified_state_predicate=normalized["verified_state_predicate"],
        content_hash=normalized["content_hash"],
    )


class SQLiteProductTrustRegistry:
    """SQLite-backed immutable active product-trust revision registry."""

    def __init__(
        self,
        path: str | Path,
        *,
        allow_direct_activation: bool = True,
    ) -> None:
        self.path = Path(path)
        self.allow_direct_activation = bool(allow_direct_activation)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.path, timeout=30.0)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 5000")
        try:
            connection.execute("PRAGMA journal_mode = WAL")
        except sqlite3.OperationalError as exc:
            if "locked" not in str(exc).lower():
                raise
        try:
            yield connection
        except Exception:
            connection.rollback()
            raise
        else:
            connection.commit()
        finally:
            connection.close()

    def _init_schema(self) -> None:
        with self._connect() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS product_trust_contract_revisions_v1 (
                    tenant_id TEXT NOT NULL,
                    environment TEXT NOT NULL,
                    workflow_id TEXT NOT NULL,
                    contract_kind TEXT NOT NULL,
                    contract_id TEXT NOT NULL,
                    revision_id TEXT NOT NULL,
                    content_hash TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    created_by TEXT NOT NULL,
                    PRIMARY KEY (
                        tenant_id, environment, workflow_id, contract_kind,
                        contract_id, revision_id
                    )
                );

                CREATE TABLE IF NOT EXISTS product_trust_contract_active_v1 (
                    tenant_id TEXT NOT NULL,
                    environment TEXT NOT NULL,
                    workflow_id TEXT NOT NULL,
                    contract_kind TEXT NOT NULL,
                    contract_id TEXT NOT NULL,
                    revision_id TEXT NOT NULL,
                    content_hash TEXT NOT NULL,
                    activated_at TEXT NOT NULL,
                    activated_by TEXT NOT NULL,
                    receipt_json TEXT NOT NULL,
                    PRIMARY KEY (
                        tenant_id, environment, workflow_id, contract_kind,
                        contract_id
                    )
                );
                """
            )

    def activate(self, contract: Any, *, actor_id: str) -> ProductTrustActivationReceiptV1:
        if not self.allow_direct_activation:
            raise ProductTrustContractError(
                "direct_product_trust_activation_retired",
                "Production product-trust changes require a canonical governed configuration meta-action.",
            )
        payload = contract.to_dict()
        contract_kind = _CONTRACT_KINDS.get(str(payload.get("schema_version") or ""))
        if not contract_kind:
            raise ProductTrustContractError("contract_kind_unknown", "Unsupported product trust contract.")
        actor = _text(actor_id, "actor_required")
        tenant_id = str(payload["tenant_id"])
        environment = str(payload["environment"])
        workflow_id = str(payload.get("workflow_id") or payload.get("provider_id") or "")
        contract_id = str(
            payload.get("policy_id")
            or payload.get("route_id")
            or payload.get("provider_id")
            or payload.get("source_id")
            or payload.get("verification_id")
            or ""
        )
        revision_id = str(payload["revision_id"])
        content_hash = str(payload["content_hash"])
        now = _now_iso()
        with self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                """
                SELECT content_hash FROM product_trust_contract_revisions_v1
                 WHERE tenant_id = ? AND environment = ? AND workflow_id = ?
                   AND contract_kind = ? AND contract_id = ? AND revision_id = ?
                """,
                (tenant_id, environment, workflow_id, contract_kind, contract_id, revision_id),
            ).fetchone()
            if existing is not None and str(existing["content_hash"]) != content_hash:
                raise ProductTrustContractError("revision_identity_drift", "Immutable contract revision changed content.")
            active = connection.execute(
                """
                SELECT content_hash FROM product_trust_contract_active_v1
                 WHERE tenant_id = ? AND environment = ? AND workflow_id = ?
                   AND contract_kind = ? AND contract_id = ?
                """,
                (tenant_id, environment, workflow_id, contract_kind, contract_id),
            ).fetchone()
            previous_hash = str(active["content_hash"]) if active is not None else ""
            if previous_hash == content_hash:
                raise ProductTrustContractError("duplicate_active_contract", "This contract revision is already active.")
            if existing is None:
                connection.execute(
                    """
                    INSERT INTO product_trust_contract_revisions_v1 (
                        tenant_id, environment, workflow_id, contract_kind,
                        contract_id, revision_id, content_hash, payload_json,
                        created_at, created_by
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        tenant_id,
                        environment,
                        workflow_id,
                        contract_kind,
                        contract_id,
                        revision_id,
                        content_hash,
                        canonical_json(payload),
                        now,
                        actor,
                    ),
                )
            receipt_base = {
                "schema_version": PRODUCT_TRUST_ACTIVATION_RECEIPT_SCHEMA_VERSION,
                "tenant_id": tenant_id,
                "environment": environment,
                "workflow_id": workflow_id,
                "contract_kind": contract_kind,
                "contract_id": contract_id,
                "revision_id": revision_id,
                "content_hash": content_hash,
                "activated_by": actor,
                "activated_at": now,
                "previous_active_content_hash": previous_hash,
                "canonical_action_state_mutated": False,
            }
            receipt_hash = sha256_payload(receipt_base)
            receipt = ProductTrustActivationReceiptV1(
                tenant_id=tenant_id,
                environment=environment,
                workflow_id=workflow_id,
                contract_kind=contract_kind,
                contract_id=contract_id,
                revision_id=revision_id,
                content_hash=content_hash,
                activated_by=actor,
                activated_at=now,
                previous_active_content_hash=previous_hash,
                receipt_hash=receipt_hash,
            )
            connection.execute(
                """
                INSERT INTO product_trust_contract_active_v1 (
                    tenant_id, environment, workflow_id, contract_kind,
                    contract_id, revision_id, content_hash, activated_at,
                    activated_by, receipt_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(tenant_id, environment, workflow_id, contract_kind, contract_id)
                DO UPDATE SET
                    revision_id = excluded.revision_id,
                    content_hash = excluded.content_hash,
                    activated_at = excluded.activated_at,
                    activated_by = excluded.activated_by,
                    receipt_json = excluded.receipt_json
                """,
                (
                    tenant_id,
                    environment,
                    workflow_id,
                    contract_kind,
                    contract_id,
                    revision_id,
                    content_hash,
                    now,
                    actor,
                    canonical_json(receipt.to_dict()),
                ),
            )
        return receipt

    def list_active(self, *, tenant_id: str, environment: str, contract_kind: str = "") -> list[StoredProductTrustContractV1]:
        params: list[Any] = [str(tenant_id or "").strip(), str(environment or "").strip()]
        where = "a.tenant_id = ? AND a.environment = ?"
        if contract_kind:
            where += " AND a.contract_kind = ?"
            params.append(str(contract_kind))
        with self._connect() as connection:
            rows = connection.execute(
                f"""
                SELECT r.payload_json, a.receipt_json, a.*
                  FROM product_trust_contract_active_v1 a
                  JOIN product_trust_contract_revisions_v1 r
                    ON a.tenant_id = r.tenant_id
                   AND a.environment = r.environment
                   AND a.workflow_id = r.workflow_id
                   AND a.contract_kind = r.contract_kind
                   AND a.contract_id = r.contract_id
                   AND a.revision_id = r.revision_id
                 WHERE {where}
                 ORDER BY a.contract_kind, a.contract_id
                """,
                tuple(params),
            ).fetchall()
        return [self._stored_from_row(row) for row in rows]

    def get_active(
        self,
        *,
        tenant_id: str,
        environment: str,
        workflow_id: str,
        contract_kind: str,
        contract_id: str,
    ) -> StoredProductTrustContractV1 | None:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT r.payload_json, a.receipt_json, a.*
                  FROM product_trust_contract_active_v1 a
                  JOIN product_trust_contract_revisions_v1 r
                    ON a.tenant_id = r.tenant_id
                   AND a.environment = r.environment
                   AND a.workflow_id = r.workflow_id
                   AND a.contract_kind = r.contract_kind
                   AND a.contract_id = r.contract_id
                   AND a.revision_id = r.revision_id
                 WHERE a.tenant_id = ? AND a.environment = ?
                   AND a.workflow_id = ? AND a.contract_kind = ?
                   AND a.contract_id = ?
                """,
                (
                    _text(tenant_id, "tenant_id_required"),
                    _text(environment, "environment_required"),
                    _text(workflow_id, "workflow_id_required"),
                    _text(contract_kind, "contract_kind_required"),
                    _text(contract_id, "contract_id_required"),
                ),
            ).fetchone()
        return self._stored_from_row(row) if row is not None else None

    @staticmethod
    def _stored_from_row(row: sqlite3.Row) -> StoredProductTrustContractV1:
        return StoredProductTrustContractV1(
            tenant_id=str(row["tenant_id"]),
            environment=str(row["environment"]),
            workflow_id=str(row["workflow_id"]),
            contract_kind=str(row["contract_kind"]),
            contract_id=str(row["contract_id"]),
            revision_id=str(row["revision_id"]),
            content_hash=str(row["content_hash"]),
            payload=json.loads(str(row["payload_json"])),
            activation_receipt=json.loads(str(row["receipt_json"])),
        )


class YuvinProductTrustService:
    """Activation facade for product trust contracts."""

    def __init__(self, registry: SQLiteProductTrustRegistry) -> None:
        self.registry = registry

    def activate_policy(self, payload: Mapping[str, Any], *, actor_id: str) -> ProductTrustActivationReceiptV1:
        return self.registry.activate(compile_policy_ir_v1(payload), actor_id=actor_id)

    def activate_approval_route(self, payload: Mapping[str, Any], *, actor_id: str) -> ProductTrustActivationReceiptV1:
        return self.registry.activate(compile_approval_route_v1(payload), actor_id=actor_id)

    def activate_identity_provider(self, payload: Mapping[str, Any], *, actor_id: str) -> ProductTrustActivationReceiptV1:
        return self.registry.activate(compile_identity_provider_contract_v1(payload), actor_id=actor_id)

    def activate_evidence_source(self, payload: Mapping[str, Any], *, actor_id: str) -> ProductTrustActivationReceiptV1:
        return self.registry.activate(compile_evidence_source_contract_v1(payload), actor_id=actor_id)

    def activate_outcome_verification(self, payload: Mapping[str, Any], *, actor_id: str) -> ProductTrustActivationReceiptV1:
        return self.registry.activate(compile_outcome_verification_contract_v1(payload), actor_id=actor_id)

    def list_contracts(self, *, tenant_id: str, environment: str, contract_kind: str = "") -> list[StoredProductTrustContractV1]:
        return self.registry.list_active(tenant_id=tenant_id, environment=environment, contract_kind=contract_kind)


def _policy_decision(
    policy: PolicyIRV1,
    snapshot: Mapping[str, Any],
    decision: str,
    reason_codes: tuple[str, ...],
    matched_rule_ids: tuple[str, ...],
) -> PolicyDecisionReceiptV1:
    return PolicyDecisionReceiptV1(
        tenant_id=policy.tenant_id,
        workflow_id=policy.workflow_id,
        policy_id=policy.policy_id,
        policy_revision_id=policy.revision_id,
        policy_hash=policy.content_hash,
        decision=decision,
        reason_codes=reason_codes,
        input_snapshot=snapshot,
        input_hash=sha256_payload(snapshot),
        matched_rule_ids=matched_rule_ids,
    )


def _normalize_policy_rule(rule: Any) -> dict[str, Any]:
    row = _mapping(rule, "invalid_policy_rule")
    row["rule_id"] = _text(row.get("rule_id"), "rule_id_required")
    kind = _text(row.get("kind"), "policy_rule_kind_required")
    row["kind"] = kind
    if kind == "amount_limit":
        if not _optional_text(row.get("currency")):
            raise ProductTrustContractError("missing_numeric_bound", "Amount limit requires currency.")
        try:
            if int(row.get("max_amount_minor")) <= 0:
                raise ValueError
        except Exception as exc:
            raise ProductTrustContractError("missing_numeric_bound", "Amount limit requires a positive max_amount_minor.") from exc
        row["max_amount_minor"] = int(row["max_amount_minor"])
        row["currency"] = str(row["currency"]).lower()
        row["effect_field"] = _optional_text(row.get("effect_field") or "amount_minor")
        row["currency_field"] = _optional_text(row.get("currency_field") or "currency")
        row["on_violation"] = _optional_text(row.get("on_violation") or "deny")
    elif kind == "evidence_required":
        row["category"] = _text(row.get("category"), "evidence_category_required")
        row["source_id"] = _text(row.get("source_id"), "evidence_source_required")
        row["max_age_seconds"] = int(row.get("max_age_seconds") or 0)
        if row["max_age_seconds"] <= 0:
            raise ProductTrustContractError("evidence_freshness_required", "Evidence rule requires freshness.")
        row["on_missing"] = _optional_text(row.get("on_missing") or "require_evidence")
    elif kind == "principal_role":
        row["required_roles"] = list(_tuple_text(row.get("required_roles"), "required_roles_required"))
        row["on_missing"] = _optional_text(row.get("on_missing") or "deny")
    elif kind == "aggregate_exposure":
        row["dimension_id"] = _text(
            row.get("dimension_id"),
            "exposure_dimension_required",
        )
        row["currency"] = _text(
            row.get("currency"),
            "exposure_currency_required",
        ).lower()
        row["effect_field"] = _optional_text(
            row.get("effect_field") or "amount_minor"
        )
        row["currency_field"] = _optional_text(
            row.get("currency_field") or "currency"
        )
        row["limit_amount_minor"] = int(row.get("limit_amount_minor") or 0)
        row["window_seconds"] = int(row.get("window_seconds") or 0)
        if row["limit_amount_minor"] <= 0 or row["window_seconds"] <= 0:
            raise ProductTrustContractError(
                "exposure_bound_required",
                "Aggregate exposure requires positive limit and window.",
            )
    elif kind == "mandate_required":
        row["mandate_id"] = _text(
            row.get("mandate_id"),
            "mandate_id_required",
        )
    else:
        raise ProductTrustContractError("unknown_policy_rule", "Unsupported policy rule kind.")
    return json.loads(canonical_json(row))


def _normalize_approval_step(step: Any) -> dict[str, Any]:
    row = _mapping(step, "invalid_approval_step")
    row["step_id"] = _text(row.get("step_id"), "step_id_required")
    row["required_roles"] = list(_tuple_text(row.get("required_roles"), "required_roles_required"))
    row["quorum"] = int(row.get("quorum") or 0)
    if row["quorum"] <= 0:
        raise ProductTrustContractError("approval_quorum_required", "Approval step requires positive quorum.")
    row["self_approval_allowed"] = bool(row.get("self_approval_allowed", False))
    row["expires_in_seconds"] = int(row.get("expires_in_seconds") or 0)
    if row["expires_in_seconds"] <= 0:
        raise ProductTrustContractError("approval_expiry_required", "Approval step requires expiry.")
    return json.loads(canonical_json(row))


__all__ = [
    "APPROVAL_ROUTE_SCHEMA_VERSION",
    "ApprovalRouteDecisionReceiptV1",
    "ApprovalRouteV1",
    "CONSOLE_MIGRATION_SCHEMA_VERSION",
    "EVIDENCE_SOURCE_CONTRACT_SCHEMA_VERSION",
    "EvidenceSourceContractV1",
    "IDENTITY_PROVIDER_SCHEMA_VERSION",
    "IdentityProviderContractV1",
    "OUTCOME_VERIFICATION_CONTRACT_SCHEMA_VERSION",
    "OutcomeVerificationContractV1",
    "POLICY_IR_SCHEMA_VERSION",
    "PRODUCT_TRUST_ACTIVATION_RECEIPT_SCHEMA_VERSION",
    "PRODUCT_TRUST_REGISTRY_SCHEMA_VERSION",
    "PolicyDecisionReceiptV1",
    "PolicyIRV1",
    "ProductTrustActivationReceiptV1",
    "ProductTrustContractError",
    "RELEASE_QUALIFICATION_SCHEMA_VERSION",
    "SDK_CONFORMANCE_SCHEMA_VERSION",
    "SQLiteProductTrustRegistry",
    "StoredProductTrustContractV1",
    "TRUST_CONTRACT_SCHEMA_VERSIONS",
    "WORKER_LEASE_SCHEMA_VERSION",
    "WORKFLOW_QUALIFICATION_SCHEMA_VERSION",
    "YuvinProductTrustService",
    "compile_approval_route_v1",
    "compile_evidence_source_contract_v1",
    "compile_identity_provider_contract_v1",
    "compile_outcome_verification_contract_v1",
    "compile_policy_ir_v1",
    "evaluate_approval_route_v1",
    "evaluate_policy_v1",
    "identity_provider_readiness_v1",
    "simulate_policy_change_v1",
]
