"""Proof-carrying canonical authority contracts.

These objects are issued by trusted Yuvin services from canonical records.
Public callers may submit approval intent, but may not submit these trusted
objects as authority.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping

from yuvin.kernel.action_read_models import canonical_payload_hash
from yuvin.kernel.action_lifecycle import ArtifactKind, ArtifactRef
from yuvin.kernel.stable_identity import stable_id


GOVERNANCE_CONTEXT_SCHEMA_VERSION = "yuvin.governance_context.v2"
POLICY_DECISION_SCHEMA_VERSION = "yuvin.policy_decision.v2"
APPROVAL_ATTESTATION_SCHEMA_VERSION = "yuvin.approval_attestation.v2"
APPROVAL_ROUTE_CLOSURE_SCHEMA_VERSION = "yuvin.approval_route_closure.v2"
AUTHORIZATION_LEASE_SCHEMA_VERSION = "yuvin.authorization_lease.v2"

_POLICY_DECISIONS = frozenset({"deny", "require_evidence", "require_approval", "allow_to_attempt"})
_ATTESTATION_DECISIONS = frozenset({"approve", "deny", "revoke"})


def _text(value: Any, field_name: str) -> str:
    result = str(value or "").strip()
    if not result:
        raise ValueError(f"{field_name} is required")
    return result


def _sha256(value: Any, field_name: str) -> str:
    result = _text(value, field_name)
    if not result.startswith("sha256:") or len(result) != 71:
        raise ValueError(f"{field_name} must be a sha256 digest")
    try:
        int(result[7:], 16)
    except ValueError as exc:
        raise ValueError(f"{field_name} must be a sha256 digest") from exc
    return result.lower()


def parse_authority_time(value: Any, field_name: str = "timestamp") -> datetime:
    text = _text(value, field_name)
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(f"{field_name} must be ISO-8601") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"{field_name} must include a timezone")
    return parsed.astimezone(timezone.utc)


def _iso(value: Any, field_name: str) -> str:
    return parse_authority_time(value, field_name).isoformat().replace("+00:00", "Z")


def _hash_payload(payload: Mapping[str, Any], *excluded: str) -> str:
    return canonical_payload_hash({key: value for key, value in payload.items() if key not in set(excluded)})


def _authority_hash_payload(
    payload: Mapping[str, Any],
    hash_field: str,
) -> str:
    return canonical_payload_hash(
        authority_artifact_hash_preimage_v2(payload, hash_field=hash_field)
    )


def authority_artifact_hash_preimage_v2(
    payload: Mapping[str, Any],
    *,
    hash_field: str,
) -> dict[str, Any]:
    """Return the exact typed material committed by authority hash fields.

    Authority leases and policy decisions deliberately omit their self-hash
    and absent optional bindings before calculating their stable digest.  The
    same material is the only safe payload for a transition artifact whose
    ``content_sha256`` is that authority hash; serializing ``to_dict()`` would
    create a different digest and make a downstream canonical snapshot fail.
    """

    if not isinstance(payload, Mapping):
        raise TypeError("authority artifact payload must be a mapping")
    field = str(hash_field or "").strip()
    if not field:
        raise ValueError("authority artifact hash field is required")
    material = {
        key: value
        for key, value in payload.items()
        if key != field
    }
    for optional in ("mandate_requirements", "exposure_requirements"):
        if not material.get(optional):
            material.pop(optional, None)
    for optional in (
        "external_authority_domain_id",
        "connector_qualification_hash",
        "consequence_profile_hash",
        "required_qualification_tier",
        "connector_implementation_hash",
    ):
        if not material.get(optional):
            material.pop(optional, None)
    return material


def _governance_context_hash(payload: Mapping[str, Any]) -> str:
    material = {
        key: value
        for key, value in payload.items()
        if key != "snapshot_hash"
    }
    for optional in (
        "external_authority_domain_id",
        "connector_qualification_hash",
        "consequence_profile_hash",
        "required_qualification_tier",
        "connector_implementation_hash",
    ):
        if not material.get(optional):
            material.pop(optional, None)
    return canonical_payload_hash(material)


def _dict(value: Any) -> dict[str, Any]:
    return asdict(value)


@dataclass(frozen=True)
class GovernanceContextSnapshotV2:
    tenant_id: str
    environment: str
    workflow_id: str
    workflow_revision_id: str
    action_id: str
    proposal_id: str
    action_type: str
    effect_id: str
    operation_id: str
    target_hash: str
    parameters_hash: str
    connector_id: str
    connector_release_id: str
    connector_contract_hash: str
    connection_binding_hash: str
    requester_principal_id: str
    identity_facts_hash: str
    evidence_digest: str
    state_version: int
    captured_at: str
    snapshot_hash: str
    external_authority_domain_id: str = ""
    connector_qualification_hash: str = ""
    consequence_profile_hash: str = ""
    required_qualification_tier: str = ""
    connector_implementation_hash: str = ""
    schema_version: str = GOVERNANCE_CONTEXT_SCHEMA_VERSION

    def __post_init__(self) -> None:
        for name in (
            "tenant_id",
            "environment",
            "workflow_id",
            "workflow_revision_id",
            "action_id",
            "proposal_id",
            "action_type",
            "effect_id",
            "operation_id",
            "connector_id",
            "connector_release_id",
            "requester_principal_id",
        ):
            object.__setattr__(self, name, _text(getattr(self, name), name))
        for name in (
            "target_hash",
            "parameters_hash",
            "connector_contract_hash",
            "connection_binding_hash",
            "identity_facts_hash",
            "evidence_digest",
        ):
            object.__setattr__(self, name, _sha256(getattr(self, name), name))
        if int(self.state_version) < 1:
            raise ValueError("state_version must be positive")
        object.__setattr__(self, "state_version", int(self.state_version))
        object.__setattr__(self, "captured_at", _iso(self.captured_at, "captured_at"))
        qualification_fields = {
            "external_authority_domain_id": str(
                self.external_authority_domain_id or ""
            ).strip(),
            "connector_qualification_hash": str(
                self.connector_qualification_hash or ""
            ).strip(),
            "consequence_profile_hash": str(
                self.consequence_profile_hash or ""
            ).strip(),
            "required_qualification_tier": str(
                self.required_qualification_tier or ""
            ).strip(),
            "connector_implementation_hash": str(
                self.connector_implementation_hash or ""
            ).strip(),
        }
        if any(qualification_fields.values()) and not all(
            qualification_fields.values()
        ):
            raise ValueError(
                "connector qualification context must be complete"
            )
        for name, value in qualification_fields.items():
            if value and name.endswith("_hash"):
                value = _sha256(value, name)
            object.__setattr__(self, name, value)
        expected = _governance_context_hash(_dict(self))
        if _sha256(self.snapshot_hash, "snapshot_hash") != expected:
            raise ValueError("snapshot_hash does not match governance context")
        object.__setattr__(self, "snapshot_hash", expected)

    @classmethod
    def issue(cls, **payload: Any) -> "GovernanceContextSnapshotV2":
        base = dict(payload)
        base["schema_version"] = GOVERNANCE_CONTEXT_SCHEMA_VERSION
        base["snapshot_hash"] = _governance_context_hash(base)
        return cls(**base)

    @classmethod
    def from_mapping(cls, payload: Mapping[str, Any]) -> "GovernanceContextSnapshotV2":
        return cls(**dict(payload))

    def to_dict(self) -> dict[str, Any]:
        return _dict(self)


@dataclass(frozen=True)
class PolicyDecisionReceiptV2:
    tenant_id: str
    action_id: str
    governance_snapshot_hash: str
    policy_id: str
    policy_revision_id: str
    policy_hash: str
    evaluator_build_hash: str
    ruleset_hash: str
    decision: str
    matched_rule_ids: tuple[str, ...]
    reason_codes: tuple[str, ...]
    approval_route_id: str
    evaluated_at: str
    max_authorization_lifetime_seconds: int
    issuer_key_id: str
    decision_hash: str
    mandate_requirements: tuple[str, ...] = ()
    exposure_requirements: tuple[Mapping[str, Any], ...] = ()
    schema_version: str = POLICY_DECISION_SCHEMA_VERSION

    def __post_init__(self) -> None:
        for name in ("tenant_id", "action_id", "policy_id", "policy_revision_id", "issuer_key_id"):
            object.__setattr__(self, name, _text(getattr(self, name), name))
        for name in ("governance_snapshot_hash", "policy_hash", "evaluator_build_hash", "ruleset_hash"):
            object.__setattr__(self, name, _sha256(getattr(self, name), name))
        decision = _text(self.decision, "decision")
        if decision not in _POLICY_DECISIONS:
            raise ValueError("unknown policy decision")
        object.__setattr__(self, "decision", decision)
        route_id = str(self.approval_route_id or "").strip()
        if decision == "require_approval" and not route_id:
            raise ValueError("approval_route_id is required")
        object.__setattr__(self, "approval_route_id", route_id)
        object.__setattr__(self, "matched_rule_ids", tuple(str(value) for value in self.matched_rule_ids or ()))
        reasons = tuple(str(value or "").strip() for value in self.reason_codes or () if str(value or "").strip())
        if not reasons:
            raise ValueError("reason_codes is required")
        object.__setattr__(self, "reason_codes", reasons)
        if int(self.max_authorization_lifetime_seconds) <= 0:
            raise ValueError("max_authorization_lifetime_seconds must be positive")
        object.__setattr__(self, "max_authorization_lifetime_seconds", int(self.max_authorization_lifetime_seconds))
        object.__setattr__(self, "evaluated_at", _iso(self.evaluated_at, "evaluated_at"))
        object.__setattr__(
            self,
            "mandate_requirements",
            tuple(
                sorted(
                    set(
                        str(value or "").strip()
                        for value in self.mandate_requirements or ()
                        if str(value or "").strip()
                    )
                )
            ),
        )
        object.__setattr__(
            self,
            "exposure_requirements",
            tuple(
                sorted(
                    (dict(value) for value in self.exposure_requirements or ()),
                    key=canonical_payload_hash,
                )
            ),
        )
        expected = _authority_hash_payload(_dict(self), "decision_hash")
        if _sha256(self.decision_hash, "decision_hash") != expected:
            raise ValueError("decision_hash does not match policy decision")
        object.__setattr__(self, "decision_hash", expected)

    @classmethod
    def issue(
        cls,
        *,
        context: GovernanceContextSnapshotV2,
        **payload: Any,
    ) -> "PolicyDecisionReceiptV2":
        base = {
            "tenant_id": context.tenant_id,
            "action_id": context.action_id,
            "governance_snapshot_hash": context.snapshot_hash,
            **payload,
            "schema_version": POLICY_DECISION_SCHEMA_VERSION,
        }
        base.setdefault("mandate_requirements", ())
        base.setdefault("exposure_requirements", ())
        base["decision_hash"] = _authority_hash_payload(base, "decision_hash")
        return cls(**base)

    def to_dict(self) -> dict[str, Any]:
        return _dict(self)


@dataclass(frozen=True)
class ApprovalAttestationV2:
    tenant_id: str
    environment: str
    action_id: str
    governance_snapshot_hash: str
    policy_decision_hash: str
    route_id: str
    route_revision_id: str
    route_hash: str
    step_id: str
    principal_id: str
    eligible_roles: tuple[str, ...]
    decision: str
    identity_session_hash: str
    identity_jti_hash: str
    acr: str
    amr: tuple[str, ...]
    auth_time: str
    issued_at: str
    expires_at: str
    issuer_key_id: str
    signature: str
    attestation_id: str
    attestation_hash: str
    delegation_chain_hash: str = ""
    revoked_at: str = ""
    schema_version: str = APPROVAL_ATTESTATION_SCHEMA_VERSION

    def __post_init__(self) -> None:
        for name in (
            "tenant_id",
            "environment",
            "action_id",
            "route_id",
            "route_revision_id",
            "step_id",
            "principal_id",
            "acr",
            "issuer_key_id",
            "attestation_id",
        ):
            object.__setattr__(self, name, _text(getattr(self, name), name))
        for name in (
            "governance_snapshot_hash",
            "policy_decision_hash",
            "route_hash",
            "identity_session_hash",
            "identity_jti_hash",
            "signature",
        ):
            object.__setattr__(self, name, _sha256(getattr(self, name), name))
        roles = tuple(sorted(set(str(value or "").strip() for value in self.eligible_roles or () if str(value or "").strip())))
        if not roles:
            raise ValueError("eligible_roles is required")
        object.__setattr__(self, "eligible_roles", roles)
        amr = tuple(sorted(set(str(value or "").strip() for value in self.amr or () if str(value or "").strip())))
        if not amr:
            raise ValueError("amr is required")
        object.__setattr__(self, "amr", amr)
        decision = _text(self.decision, "decision")
        if decision not in _ATTESTATION_DECISIONS:
            raise ValueError("unknown attestation decision")
        object.__setattr__(self, "decision", decision)
        for name in ("auth_time", "issued_at", "expires_at"):
            object.__setattr__(self, name, _iso(getattr(self, name), name))
        if parse_authority_time(self.auth_time) > parse_authority_time(self.issued_at):
            raise ValueError("auth_time cannot be after issued_at")
        if parse_authority_time(self.expires_at) <= parse_authority_time(self.issued_at):
            raise ValueError("expires_at must be after issued_at")
        delegation = str(self.delegation_chain_hash or "").strip()
        if delegation:
            delegation = _sha256(delegation, "delegation_chain_hash")
        object.__setattr__(self, "delegation_chain_hash", delegation)
        revoked = str(self.revoked_at or "").strip()
        if revoked:
            revoked = _iso(revoked, "revoked_at")
        object.__setattr__(self, "revoked_at", revoked)
        expected = _hash_payload(_dict(self), "attestation_hash")
        if _sha256(self.attestation_hash, "attestation_hash") != expected:
            raise ValueError("attestation_hash does not match approval attestation")
        object.__setattr__(self, "attestation_hash", expected)

    @classmethod
    def issue_trusted(
        cls,
        *,
        context: GovernanceContextSnapshotV2,
        policy_decision: PolicyDecisionReceiptV2,
        **payload: Any,
    ) -> "ApprovalAttestationV2":
        if policy_decision.governance_snapshot_hash != context.snapshot_hash:
            raise ValueError("policy decision does not bind governance snapshot")
        base = {
            "tenant_id": context.tenant_id,
            "environment": context.environment,
            "action_id": context.action_id,
            "governance_snapshot_hash": context.snapshot_hash,
            "policy_decision_hash": policy_decision.decision_hash,
            **payload,
            "schema_version": APPROVAL_ATTESTATION_SCHEMA_VERSION,
        }
        base["eligible_roles"] = tuple(
            sorted(set(str(value or "").strip() for value in base.get("eligible_roles") or () if str(value or "").strip()))
        )
        base["amr"] = tuple(
            sorted(set(str(value or "").strip() for value in base.get("amr") or () if str(value or "").strip()))
        )
        base["auth_time"] = _iso(base.get("auth_time"), "auth_time")
        base["issued_at"] = _iso(base.get("issued_at"), "issued_at")
        base["expires_at"] = _iso(base.get("expires_at"), "expires_at")
        base["delegation_chain_hash"] = str(base.get("delegation_chain_hash") or "").strip()
        base["revoked_at"] = str(base.get("revoked_at") or "").strip()
        base["attestation_id"] = stable_id(
            "authority_attestation",
            {
                "tenant_id": base["tenant_id"],
                "action_id": base["action_id"],
                "route_id": base.get("route_id"),
                "step_id": base.get("step_id"),
                "principal_id": base.get("principal_id"),
                "decision": base.get("decision"),
                "issued_at": base.get("issued_at"),
                "identity_jti_hash": base.get("identity_jti_hash"),
            },
            n=32,
        )
        base["attestation_hash"] = _hash_payload(base, "attestation_hash")
        return cls(**base)

    def to_dict(self) -> dict[str, Any]:
        return _dict(self)


@dataclass(frozen=True)
class ApprovalRouteClosureReceiptV2:
    tenant_id: str
    action_id: str
    governance_snapshot_hash: str
    policy_decision_hash: str
    route_id: str
    route_revision_id: str
    route_hash: str
    accepted_attestation_ids: tuple[str, ...]
    rejected_attestation_ids: tuple[str, ...]
    step_quorum: Mapping[str, int]
    requester_approver_separation_satisfied: bool
    closed_at: str
    earliest_expiry: str
    revocation_watermark: int
    closure_hash: str
    schema_version: str = APPROVAL_ROUTE_CLOSURE_SCHEMA_VERSION

    def __post_init__(self) -> None:
        for name in ("tenant_id", "action_id", "route_id", "route_revision_id"):
            object.__setattr__(self, name, _text(getattr(self, name), name))
        for name in ("governance_snapshot_hash", "policy_decision_hash", "route_hash"):
            object.__setattr__(self, name, _sha256(getattr(self, name), name))
        accepted = tuple(sorted(set(str(value) for value in self.accepted_attestation_ids or () if str(value))))
        if not accepted:
            raise ValueError("accepted_attestation_ids is required")
        object.__setattr__(self, "accepted_attestation_ids", accepted)
        object.__setattr__(
            self,
            "rejected_attestation_ids",
            tuple(sorted(set(str(value) for value in self.rejected_attestation_ids or () if str(value)))),
        )
        quorum = {str(key): int(value) for key, value in dict(self.step_quorum or {}).items()}
        if not quorum or any(value <= 0 for value in quorum.values()):
            raise ValueError("step_quorum is invalid")
        object.__setattr__(self, "step_quorum", quorum)
        if not self.requester_approver_separation_satisfied:
            raise ValueError("requester approver separation is not satisfied")
        object.__setattr__(self, "closed_at", _iso(self.closed_at, "closed_at"))
        object.__setattr__(self, "earliest_expiry", _iso(self.earliest_expiry, "earliest_expiry"))
        if int(self.revocation_watermark) < 0:
            raise ValueError("revocation_watermark cannot be negative")
        object.__setattr__(self, "revocation_watermark", int(self.revocation_watermark))
        expected = _hash_payload(_dict(self), "closure_hash")
        if _sha256(self.closure_hash, "closure_hash") != expected:
            raise ValueError("closure_hash does not match route closure")
        object.__setattr__(self, "closure_hash", expected)

    @classmethod
    def issue(cls, **payload: Any) -> "ApprovalRouteClosureReceiptV2":
        base = {**payload, "schema_version": APPROVAL_ROUTE_CLOSURE_SCHEMA_VERSION}
        base["closure_hash"] = _hash_payload(base, "closure_hash")
        return cls(**base)

    def to_dict(self) -> dict[str, Any]:
        return _dict(self)


@dataclass(frozen=True)
class AuthorizationLeaseV2:
    tenant_id: str
    environment: str
    action_id: str
    expected_state_version: int
    governance_snapshot_hash: str
    policy_decision_hash: str
    route_closure_hash: str
    authorization_generation: int
    valid_from: str
    expires_at: str
    revocation_watermark: int
    effect_id: str
    target_hash: str
    parameters_hash: str
    connector_id: str
    connector_release_id: str
    connection_binding_hash: str
    issuer_key_id: str
    lease_id: str
    lease_hash: str
    external_authority_domain_id: str = ""
    connector_qualification_hash: str = ""
    consequence_profile_hash: str = ""
    required_qualification_tier: str = ""
    connector_implementation_hash: str = ""
    mandate_requirements: tuple[str, ...] = ()
    exposure_requirements: tuple[Mapping[str, Any], ...] = ()
    required_execution_profile_id: str = "controlled_connector"
    required_readback_profile_id: str = "source_bound"
    schema_version: str = AUTHORIZATION_LEASE_SCHEMA_VERSION

    def __post_init__(self) -> None:
        for name in (
            "tenant_id",
            "environment",
            "action_id",
            "effect_id",
            "connector_id",
            "connector_release_id",
            "issuer_key_id",
            "lease_id",
            "required_execution_profile_id",
            "required_readback_profile_id",
        ):
            object.__setattr__(self, name, _text(getattr(self, name), name))
        for name in (
            "governance_snapshot_hash",
            "policy_decision_hash",
            "route_closure_hash",
            "target_hash",
            "parameters_hash",
            "connection_binding_hash",
        ):
            object.__setattr__(self, name, _sha256(getattr(self, name), name))
        if int(self.expected_state_version) < 1:
            raise ValueError("expected_state_version must be positive")
        if int(self.authorization_generation) < 1:
            raise ValueError("authorization_generation must be positive")
        if int(self.revocation_watermark) < 0:
            raise ValueError("revocation_watermark cannot be negative")
        object.__setattr__(self, "expected_state_version", int(self.expected_state_version))
        object.__setattr__(self, "authorization_generation", int(self.authorization_generation))
        object.__setattr__(self, "revocation_watermark", int(self.revocation_watermark))
        object.__setattr__(
            self,
            "mandate_requirements",
            tuple(
                sorted(
                    set(
                        str(value or "").strip()
                        for value in self.mandate_requirements or ()
                        if str(value or "").strip()
                    )
                )
            ),
        )
        object.__setattr__(
            self,
            "exposure_requirements",
            tuple(
                sorted(
                    (dict(value) for value in self.exposure_requirements or ()),
                    key=canonical_payload_hash,
                )
            ),
        )
        object.__setattr__(self, "valid_from", _iso(self.valid_from, "valid_from"))
        object.__setattr__(self, "expires_at", _iso(self.expires_at, "expires_at"))
        if parse_authority_time(self.expires_at) <= parse_authority_time(self.valid_from):
            raise ValueError("authorization lease expiry must follow valid_from")
        qualification_fields = {
            "external_authority_domain_id": str(
                self.external_authority_domain_id or ""
            ).strip(),
            "connector_qualification_hash": str(
                self.connector_qualification_hash or ""
            ).strip(),
            "consequence_profile_hash": str(
                self.consequence_profile_hash or ""
            ).strip(),
            "required_qualification_tier": str(
                self.required_qualification_tier or ""
            ).strip(),
            "connector_implementation_hash": str(
                self.connector_implementation_hash or ""
            ).strip(),
        }
        if any(qualification_fields.values()) and not all(
            qualification_fields.values()
        ):
            raise ValueError(
                "connector qualification lease binding must be complete"
            )
        for name, value in qualification_fields.items():
            if value and name.endswith("_hash"):
                value = _sha256(value, name)
            object.__setattr__(self, name, value)
        expected = _authority_hash_payload(_dict(self), "lease_hash")
        if _sha256(self.lease_hash, "lease_hash") != expected:
            raise ValueError("lease_hash does not match authorization lease")
        object.__setattr__(self, "lease_hash", expected)

    @classmethod
    def issue(
        cls,
        *,
        context: GovernanceContextSnapshotV2,
        policy_decision: PolicyDecisionReceiptV2,
        route_closure: ApprovalRouteClosureReceiptV2,
        authorization_generation: int,
        valid_from: str,
        expires_at: str,
        revocation_watermark: int,
        issuer_key_id: str,
    ) -> "AuthorizationLeaseV2":
        if route_closure.governance_snapshot_hash != context.snapshot_hash:
            raise ValueError("route closure does not bind governance snapshot")
        base = {
            "tenant_id": context.tenant_id,
            "environment": context.environment,
            "action_id": context.action_id,
            "expected_state_version": context.state_version + 1,
            "governance_snapshot_hash": context.snapshot_hash,
            "policy_decision_hash": policy_decision.decision_hash,
            "route_closure_hash": route_closure.closure_hash,
            "authorization_generation": authorization_generation,
            "valid_from": valid_from,
            "expires_at": expires_at,
            "revocation_watermark": revocation_watermark,
            "effect_id": context.effect_id,
            "target_hash": context.target_hash,
            "parameters_hash": context.parameters_hash,
            "connector_id": context.connector_id,
            "connector_release_id": context.connector_release_id,
            "connection_binding_hash": context.connection_binding_hash,
            "external_authority_domain_id": (
                context.external_authority_domain_id
            ),
            "connector_qualification_hash": (
                context.connector_qualification_hash
            ),
            "consequence_profile_hash": (
                context.consequence_profile_hash
            ),
            "required_qualification_tier": (
                context.required_qualification_tier
            ),
            "connector_implementation_hash": (
                context.connector_implementation_hash
            ),
            "issuer_key_id": issuer_key_id,
            "mandate_requirements": policy_decision.mandate_requirements,
            "exposure_requirements": policy_decision.exposure_requirements,
            "required_execution_profile_id": "controlled_connector",
            "required_readback_profile_id": "source_bound",
            "schema_version": AUTHORIZATION_LEASE_SCHEMA_VERSION,
        }
        base["lease_id"] = stable_id(
            "authorization_lease",
            {
                "tenant_id": context.tenant_id,
                "action_id": context.action_id,
                "authorization_generation": authorization_generation,
                "route_closure_hash": route_closure.closure_hash,
            },
            n=32,
        )
        base["lease_hash"] = _authority_hash_payload(base, "lease_hash")
        return cls(**base)

    def artifact_refs(self) -> tuple[ArtifactRef, ArtifactRef]:
        return (
            ArtifactRef(
                tenant_id=self.tenant_id,
                kind=ArtifactKind.AUTHORITY_DECISION,
                artifact_id=self.lease_id,
                subject_action_id=self.action_id,
                subject_effect_id=self.effect_id,
                source_system="canonical_authority_closure",
                content_sha256=self.lease_hash,
            ),
            ArtifactRef(
                tenant_id=self.tenant_id,
                kind=ArtifactKind.POLICY_SNAPSHOT,
                artifact_id=stable_id(
                    "policy_snapshot",
                    {
                        "action_id": self.action_id,
                        "policy_decision_hash": self.policy_decision_hash,
                        "governance_snapshot_hash": self.governance_snapshot_hash,
                    },
                    n=32,
                ),
                subject_action_id=self.action_id,
                subject_effect_id=self.effect_id,
                source_system="canonical_authority_closure",
                content_sha256=self.policy_decision_hash,
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        return _dict(self)


__all__ = [
    "APPROVAL_ATTESTATION_SCHEMA_VERSION",
    "APPROVAL_ROUTE_CLOSURE_SCHEMA_VERSION",
    "AUTHORIZATION_LEASE_SCHEMA_VERSION",
    "GOVERNANCE_CONTEXT_SCHEMA_VERSION",
    "POLICY_DECISION_SCHEMA_VERSION",
    "ApprovalAttestationV2",
    "ApprovalRouteClosureReceiptV2",
    "AuthorizationLeaseV2",
    "GovernanceContextSnapshotV2",
    "PolicyDecisionReceiptV2",
    "authority_artifact_hash_preimage_v2",
    "parse_authority_time",
]
